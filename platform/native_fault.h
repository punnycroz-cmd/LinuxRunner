#ifndef ISH_NATIVE_FAULT_H
#define ISH_NATIVE_FAULT_H
#include <pthread.h>
#include <signal.h>
// Called only from an installed SA_SIGINFO adapter, on the faulting thread.
// No handler installation, allocation, locks or signal-mask changes here.
enum ish_fault_result { ISH_FAULT_UNHANDLED, ISH_FAULT_REDIRECTED, ISH_FAULT_FATAL };
enum ish_fault_result ish_native_fault_recover(int sig, const siginfo_t *info,
        void *context, int allow_gadget_replay);
// App adapter: exact native checkpoints only; does not install itself.
// Caller must fail-stop on FATAL and preserve its previous non-native policy.
enum ish_fault_result ish_app_native_fault_recover(int sig,
        const siginfo_t *info, void *context);
// Install once before starting guest threads. Preserve the previous policy for
// non-native faults; unmatched native faults terminate instead of replaying.
int ish_app_native_fault_install(void);

// Returns non-NULL once a guest thread suffered an unrecoverable host fault:
// a short static description ("signal N addr=... pc=... pid=... comm=...").
const char *ish_runtime_fault_info(void);
// Park the faulting guest thread forever on a dedicated stack; returns 1 if the
// thread was redirected (handler must then return), 0 to keep the normal
// policy. Guest threads only; faults on host threads return 0.
int ish_fault_park(int sig, const siginfo_t *info, void *context);
// Test hook for the crash boundary: deliver a host SIGSEGV to one running
// guest thread so the park path can be exercised on demand.
void ish_test_kill_one_guest_thread(void);
// Handler-path breadcrumb written into the park log ring (diagnostics).
void ish_fault_log(int sig, const siginfo_t *info, void *context, const char *tag);

// The installed SA_SIGINFO adapter. Exported (not static) so the app's own
// crash reporter can recognise it as "ours" and not stack itself on top.
void ish_app_fault_handler(int sig, siginfo_t *info, void *context);
// Set to 1 by the adapter whenever it fully consumes a signal (guest-fault
// replay or thread park). A chaining outer handler must check it after calling
// this handler: consumed means the app survives, so it must not report or
// re-raise. Cleared at the top of each handled delivery.
extern volatile sig_atomic_t ish_fault_consumed;
// 1 if the pthread belongs to the emulated guest (task->thread match).
int ish_pthread_is_guest(pthread_t thread);
// Free-form breadcrumb line into the park ring + post-mortem log file.
void ish_fault_note(const char *msg);
// Static string describing which handler owns each fatal signal (diagnostics).
const char *ish_fault_handlers_desc(void);
#endif
