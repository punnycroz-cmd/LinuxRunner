// Crash boundary for faults in host code on guest threads.
//
// A fault inside emulator/kernel C code (locks held, state half-mutated) cannot
// safely unwind back into the run loop — the old behaviour was to let the
// signal kill the entire app. Instead the faulting thread is redirected onto a
// small dedicated stack and parked forever: the guest session freezes on the
// held locks but the app survives, and ish_runtime_fault_info() reports what
// happened so the host UI can surface it and offer a restart.
//
// Runs inside a signal handler: only async-signal-safe-ish operations below
// (the snprintf precedent is established by main.c's crash_handler).
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "platform/native_fault.h"
#include "platform/host_context_aarch64.h"
#include "kernel/task.h"

// iDesk's embed layer arms a sigjmp_buf on host threads that run deskrt guest
// code (detached pthreads, no kernel task). Weak-imported: LinuxRunner's own
// app has no such symbol, so the lookup must stay behind this NULL check.
extern sigjmp_buf *deskrt_fault_checkpoint(void) __attribute__((weak_import));

volatile sig_atomic_t ish_runtime_crashed = 0;
static volatile sig_atomic_t ish_runtime_crashed_once = 0;
static char ish_runtime_fault_text[1024];

// Breadcrumb ring: last N handler decisions for post-mortem via
// ish_runtime_fault_info(). Written lock-free inside the handler.
#define PARK_LOG 12
static char park_log[PARK_LOG][128];
static volatile sig_atomic_t park_log_next = 0;

// FP chain walk for the fault log: bounded, only follows fps that stay inside
// a plausible live-stack window (above sp, below sp+8MiB, 16-aligned) so a
// corrupt chain degrades to truncation, not a recursive fault.
static int park_frame_walk(ucontext_t *uc, uintptr_t out[/*8*/]) {
    uintptr_t sp = (uintptr_t) host_ctx_aarch64_sp(uc);
    uintptr_t fp = (uintptr_t) host_ctx_aarch64_fp(uc);
    int n = 0;
    // fp==sp is legal for the first hop: a leaf function (strlen/memcpy) leaves
    // x29 pointing at the caller's frame base, exactly at the live sp.
    while (n < 8 && fp >= sp && fp < sp + (8u << 20) && (fp & 0xf) == 0) {
        uintptr_t lr = ((uintptr_t *) fp)[1];
        out[n++] = lr;
        fp = ((uintptr_t *) fp)[0];
    }
    return n;
}

// Post-mortem channel: breadcrumbs also append to a file under the app's
// temporary dir, which survives the process and is readable via devicectl copy.
// Path resolved lazily at first use (async-signal-unsafe confstr/open, but this
// only runs on a thread already being sacrificed or in a test hook).
static char park_log_path[1024];
static volatile sig_atomic_t park_log_path_tried = 0;

static void park_log_write_file(const char *line, int len) {
    if (!park_log_path_tried) {
        park_log_path_tried = 1;
        char tmp[1024];
        size_t n = confstr(_CS_DARWIN_USER_TEMP_DIR, tmp, sizeof tmp);
        if (n > 0 && n < sizeof tmp - 32) {
            if (n > 8 && !strncmp(tmp, "/private/", 9)) memmove(tmp, tmp + 8, n - 8 + 1);
            snprintf(park_log_path, sizeof park_log_path, "%sish_fault.log", tmp);
        }
    }
    if (!park_log_path[0])
        return;
    int fd = open(park_log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0)
        return;
    (void)!write(fd, line, (size_t)len);
    close(fd);
}

// Async-signal-safe-ish breadcrumb; callable from any fault path.
void ish_fault_log(int sig, const siginfo_t *info, void *context, const char *tag) {
#if defined(__aarch64__)
    ucontext_t *uc = context;
    int n = __sync_fetch_and_add(&park_log_next, 1);
    if (n >= PARK_LOG)
        return;
    uintptr_t bt[8] = {0};
    int nbt = uc ? park_frame_walk(uc, bt) : 0;
    int len = snprintf(park_log[n], sizeof park_log[n],
             "FAULTLOG %d:%s sig=%d code=%d pc=%#llx addr=%#llx sp=%#llx lr=%#llx fp=%#llx x28=%#llx bt=%llx,%llx,%llx,%llx cur=%p",
             n, tag, sig, info ? info->si_code : -999,
             uc ? (unsigned long long) host_ctx_aarch64_pc(uc) : 0,
             info ? (unsigned long long) info->si_addr : 0,
             uc ? (unsigned long long) host_ctx_aarch64_sp(uc) : 0,
             uc ? (unsigned long long) host_ctx_aarch64_lr(uc) : 0,
             uc ? (unsigned long long) host_ctx_aarch64_fp(uc) : 0,
             uc ? (unsigned long long) host_ctx_aarch64_reg(uc, 28) : 0,
             (unsigned long long) bt[0], (unsigned long long) bt[1],
             (unsigned long long) bt[2], (unsigned long long) bt[3],
             (void *) current);
    (void) nbt;
    // stderr lands in the device syslog — readable post-mortem via idevicesyslog.
    if (len > 0) { park_log[n][len-1] = '\n'; (void)!write(2, park_log[n], (size_t)len); park_log_write_file(park_log[n], len); }
#else
    (void) sig; (void) info; (void) context; (void) tag;
#endif
}

// Free-form breadcrumb line into ring + file (install notes, reporter events).
void ish_fault_note(const char *msg) {
    int n = __sync_fetch_and_add(&park_log_next, 1);
    if (n >= PARK_LOG)
        return;
    int len = snprintf(park_log[n], sizeof park_log[n], "FAULTLOG %d:%s", n, msg);
    if (len > 0) { park_log[n][len-1] = '\n'; (void)!write(2, park_log[n], (size_t)len); park_log_write_file(park_log[n], len); }
}

const char *ish_runtime_fault_info(void) {
    if (!ish_runtime_crashed)
        return NULL;
    // Compose at read time (normal context): header + handler breadcrumbs.
    static char report[1400];
    int off = snprintf(report, sizeof report, "%s", ish_runtime_fault_text);
    int n = park_log_next < PARK_LOG ? park_log_next : PARK_LOG;
    for (int i = 0; i < n && off > 0 && off < (int) sizeof report - 100; i++)
        off += snprintf(report + off, sizeof report - off, " | %s", park_log[i]);
    return report;
}

static void ish_fault_parked(void) {
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    for (;;) pause();
}

// One 32KB stack per parked thread; 8 slots cover the realistic crash fan-out
// (the first parked thread deadlocks the session long before more pile up).
#define PARK_STACKS 8
#define PARK_STACK_SIZE (32 * 1024)
static _Alignas(16) unsigned char park_stacks[PARK_STACKS][PARK_STACK_SIZE];
static volatile sig_atomic_t park_stack_next = 0;

int ish_fault_park(int sig, const siginfo_t *info, void *context) {
#if defined(__aarch64__)
    ucontext_t *uc = context;
    if (!context)
        return 0;
    // An armed deskrt checkpoint wins over every other policy — including a
    // future kernel task on the same thread — because the runner's own unwind
    // path reports the guest dead (128+sig) and tears it down, while parking
    // would leave the guest's fds and spawn mutex held forever.
    if (deskrt_fault_checkpoint != NULL) {
        sigjmp_buf *jb = deskrt_fault_checkpoint();
        if (jb != NULL) {
            ish_fault_log(sig, info, context, "deskrt-longjmp");
            siglongjmp(*jb, sig);
            __builtin_unreachable();
        }
    }
    // Only guest threads may be parked: host threads keep the normal policy.
    if (!current)
        return 0;
    if (__sync_bool_compare_and_swap(&ish_runtime_crashed_once, 0, 1)) {
        ish_runtime_crashed = 1;
        snprintf(ish_runtime_fault_text, sizeof ish_runtime_fault_text,
                 "guest-thread host fault: signal %d code=%d addr=%p pc=%#llx pid=%d comm=%s",
                 sig, info ? info->si_code : -999, info ? info->si_addr : NULL,
                 (unsigned long long) host_ctx_aarch64_pc(uc),
                 current->pid, current->comm);
    }
    int idx = __sync_fetch_and_add(&park_stack_next, 1);
    if (idx >= PARK_STACKS)
        return 0;
    uintptr_t sp = (uintptr_t)(park_stacks[idx] + PARK_STACK_SIZE) & ~0xfULL;
    host_ctx_aarch64_set_sp(uc, sp);
    host_ctx_aarch64_set_pc(uc, (uintptr_t) ish_fault_parked);
    return 1;
#else
    (void) sig; (void) info; (void) context;
    return 0;
#endif
}
