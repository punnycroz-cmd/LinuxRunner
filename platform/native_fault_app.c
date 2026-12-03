#include "platform/native_fault.h"
#include <errno.h>
#include <pthread.h>
#include <string.h>

enum ish_fault_result ish_app_native_fault_recover(int sig,
        const siginfo_t *info,void *context) {
    // Gadget-replay is always allowed in the app: interpreter gadgets retain
    // the same pinned-register ABI, so SIGSEGV/SIGBUS in gadget code replay
    // through the TLB path and SIGILL reports as a guest SIGILL.
    return ish_native_fault_recover(sig,info,context,1);
}

#if defined(__aarch64__)
static struct sigaction previous_segv, previous_bus, previous_ill;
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
    return &previous_segv;
}

static void app_fault_handler(int sig, siginfo_t *info, void *context) {
    enum ish_fault_result result = ish_app_native_fault_recover(sig, info, context);
    if (result == ISH_FAULT_REDIRECTED)
        return;
    // Fault in host code on a guest thread, or a fatal gadget fault: park the
    // thread so the app survives (see platform/fault_park.c). Host threads
    // fall through to the previous policy.
    if (ish_fault_park(sig, info, context))
        return;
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
    action.sa_sigaction = app_fault_handler;
    action.sa_flags = (action.sa_flags & (SA_ONSTACK | SA_NODEFER | SA_RESTART)) | SA_SIGINFO;
    return sigaction(sig, &action, NULL);
}

static void install_handler(void) {
    struct sigaction templated;
    memset(&templated, 0, sizeof(templated));
    templated.sa_sigaction = app_fault_handler;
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
