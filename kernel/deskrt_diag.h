// Compile-time gate for deskrt development diagnostics (review R6).
// Hot-path traces (per-SIGCHLD, per-exit, per-veneer, per-block) must not
// ship in production builds. Crash-only breadcrumbs (gfault, bounded per
// thread) stay always-on: they cost nothing when nothing crashes.
// Build with -DISH_DESKRT_DIAG=1 while debugging spawn/emulation issues.
#pragma once

#ifndef ISH_DESKRT_DIAG
#define ISH_DESKRT_DIAG 0
#endif
