#include "platform/native_fault.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

enum ish_fault_result ish_app_native_fault_recover(int sig,
        const siginfo_t *info,void *context) {
    // Gadget-replay is always allowed in the app: interpreter gadgets retain
    // the same pinned-register ABI, so SIGSEGV/SIGBUS in gadget code replay
    // through the TLB path and SIGILL reports as a guest SIGILL.
    return ish_native_fault_recover(sig,info,context,1);
}

#if defined(__aarch64__)
static struct sigaction previous_segv, previous_bus, previous_ill, previous_abrt, previous_trap;
static pthread_once_t install_once = PTHREAD_ONCE_INIT;
static int install_error;

static void default_fault(int sig, const siginfo_t *info) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    sigaction(sig, &action, NULL);
    // Hardware faults re-enter the untouched faulting instruction under the
    // default disposition, preserving its original PC/address in diagnostics.
    // An asynchronous signal needs to be raised again instead.
    if (!info || info->si_code <= 0)
        raise(sig);
}

static const struct sigaction *previous_for(int sig) {
    if (sig == SIGBUS) return &previous_bus;
    if (sig == SIGILL) return &previous_ill;
    if (sig == SIGABRT) return &previous_abrt;
    if (sig == SIGTRAP) return &previous_trap;
    return &previous_segv;
}

volatile sig_atomic_t ish_fault_consumed = 0;

void ish_app_fault_handler(int sig, siginfo_t *info, void *context) {
    ish_fault_consumed = 0;
    enum ish_fault_result result = ish_app_native_fault_recover(sig, info, context);
    ish_fault_log(sig, info, context,
                  result == ISH_FAULT_REDIRECTED ? "redirect" :
                  result == ISH_FAULT_FATAL ? "fatal" : "unhandled");
    if (result == ISH_FAULT_REDIRECTED) {
        ish_fault_consumed = 1;
        return;
    }
    // Fault in host code on a guest thread, or a fatal gadget fault: park the
    // thread so the app survives (see platform/fault_park.c). Host threads
    // fall through to the previous policy.
    if (ish_fault_park(sig, info, context)) {
        ish_fault_consumed = 1;
        return;
    }
    ish_fault_log(sig, info, context, "default");
    const struct sigaction *previous = previous_for(sig);
    if (result == ISH_FAULT_FATAL || previous->sa_handler == SIG_DFL) {
        default_fault(sig, info);
        return;
    }
    if (previous->sa_handler == SIG_IGN) {
        // Ignoring an asynchronous signal is valid; ignoring a hardware fault
        // only re-enters the same failing instruction.
        if (info && info->si_code > 0)
            default_fault(sig, info);
        return;
    }
    if (previous->sa_flags & SA_RESETHAND) {
        struct sigaction action;
        memset(&action, 0, sizeof(action));
        action.sa_handler = SIG_DFL;
        sigemptyset(&action.sa_mask);
        sigaction(sig, &action, NULL);
    }
    if (previous->sa_flags & SA_SIGINFO)
        previous->sa_sigaction(sig, info, context);
    else
        previous->sa_handler(sig);
}

static int install_one(int sig, const struct sigaction *templated, struct sigaction *previous) {
    if (sigaction(sig, NULL, previous) < 0)
        return -1;
    struct sigaction action = *templated;
    action.sa_sigaction = ish_app_fault_handler;
    action.sa_flags = (action.sa_flags & (SA_ONSTACK | SA_NODEFER | SA_RESTART)) | SA_SIGINFO;
    return sigaction(sig, &action, NULL);
}

static void install_handler(void) {
    struct sigaction templated;
    memset(&templated, 0, sizeof(templated));
    templated.sa_sigaction = ish_app_fault_handler;
    sigemptyset(&templated.sa_mask);
    templated.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (install_one(SIGSEGV, &templated, &previous_segv) < 0) {
        install_error = errno;
        return;
    }
    if (install_one(SIGBUS, &templated, &previous_bus) < 0) {
        install_error = errno;
        sigaction(SIGSEGV, &previous_segv, NULL);
        return;
    }
    if (install_one(SIGILL, &templated, &previous_ill) < 0) {
        install_error = errno;
        sigaction(SIGSEGV, &previous_segv, NULL);
        sigaction(SIGBUS, &previous_bus, NULL);
    }
    // SIGABRT/SIGTRAP are how a dying guest (V8 OOM abort, CHECK failures)
    // used to kill the whole app. They are software-raised rather than
    // hardware faults, so the gadget-recovery path never claims them, but
    // the deskrt checkpoint / fault-park path treats them like any other
    // guest-thread death. Host threads still fall through to the previous
    // disposition unchanged.
    install_one(SIGABRT, &templated, &previous_abrt);
    install_one(SIGTRAP, &templated, &previous_trap);
    // Post-install note: who is now installed vs the captured previous chain.
    char note[200];
    struct sigaction cur = {0};
    sigaction(SIGSEGV, NULL, &cur);
    snprintf(note, sizeof note, "install done segv=%p (mine=%p eq=%d fl=%x) prev=%p prev_ign=%d",
             (void *) cur.sa_sigaction, (void *) ish_app_fault_handler,
             cur.sa_sigaction == ish_app_fault_handler, cur.sa_flags,
             (void *) previous_segv.sa_handler, (int) (previous_segv.sa_handler == SIG_IGN));
    ish_fault_note(note);
}

// Diagnostic snapshot: which handler currently owns each fatal signal.
const char *ish_fault_handlers_desc(void) {
    static char desc[256];
    struct sigaction cur = {0};
    int off = 0;
    int sigs[5] = { SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGTRAP };
    for (int i = 0; i < 5; i++) {
        memset(&cur, 0, sizeof cur);
        sigaction(sigs[i], NULL, &cur);
        off += snprintf(desc + off, sizeof desc - off, "sig%d=%p%s ", sigs[i],
                        (void *) cur.sa_sigaction,
                        cur.sa_sigaction == ish_app_fault_handler ? "(ish)" : "");
    }
    return desc;
}
#endif

int ish_app_native_fault_install(void) {
#if defined(__aarch64__)
    int error = pthread_once(&install_once, install_handler);
    if (error || install_error) {
        errno = error ? error : install_error;
        return -1;
    }
    return 0;
#else
    errno = ENOTSUP;
    return -1;
#endif
}
