/* Copyright (C) 2025-2026 OnionHEN / LightningMods
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Sony debug-style authid (kernel R/W helpers). Not sufficient for PT_*. */
#define DEBUG_AUTHID 0x4800000000000006ULL
/** SceTracer-style authid — only value the kernel accepts for ptrace PT_*. */
#define PTRACE_AUTHID 0x4800000000010003ULL

/**
 * Set this process ucred authid to PTRACE_AUTHID for ptrace attach/load.
 * Returns previous authid (0 on failure). Caller restores with set_proc_authid.
 */
uintptr_t set_ucred_to_ptrace(void);
uintptr_t set_proc_authid(pid_t pid, uintptr_t new_authid);

/** Thread-safe, reference-counted process PTRACE_AUTHID guard for short PT_* windows. */
bool onion_ptrace_auth_acquire(void);
void onion_ptrace_auth_release(void);

/**
 * Shared self-elevation guard for the full/ptrace authid (0x4800000000010003).
 * app.db writers and ptrace/injection paths both raise this process to the
 * same authid, so they MUST share one lock and one saved previous value.
 * Two independent save/restore pairs (home_features used to keep its own)
 * let one thread record the other's elevated authid as the restore value,
 * leaving the daemon stuck at 0x4800000000010003 for the rest of its life;
 * under that authid registry queries fail and art logos cannot be synced.
 */
bool onion_full_auth_acquire(void);
void onion_full_auth_release(void);

/** Record the daemon's native authid while it is known to be unelevated. */
void onion_auth_guard_init(void);

#ifdef __cplusplus
}
#endif
