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
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include "platform/native_fault.h"
#include "platform/host_context_aarch64.h"
#include "kernel/task.h"

volatile sig_atomic_t ish_runtime_crashed = 0;
static volatile sig_atomic_t ish_runtime_crashed_once = 0;
static char ish_runtime_fault_text[320];

const char *ish_runtime_fault_info(void) {
    return ish_runtime_crashed ? ish_runtime_fault_text : NULL;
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
    // Only guest threads may be parked: host threads keep the normal policy.
    if (!current || !context)
        return 0;
    ucontext_t *uc = context;
    if (__sync_bool_compare_and_swap(&ish_runtime_crashed_once, 0, 1)) {
        ish_runtime_crashed = 1;
        snprintf(ish_runtime_fault_text, sizeof ish_runtime_fault_text,
                 "guest-thread host fault: signal %d addr=%p pc=%#llx pid=%d comm=%s",
                 sig, info ? info->si_addr : NULL,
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
