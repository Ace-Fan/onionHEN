/* Copyright (C) 2025-2026 OnionHEN / LightningMods
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

extern "C" {
#include <onion/ucred.h>
#include <ps5/kernel.h>
}

#include <onion/log.h>

#include <mutex>
#include <unistd.h>

namespace {
std::mutex g_ptrace_auth_mutex;
uint32_t g_ptrace_auth_depth = 0;
uintptr_t g_saved_authid = 0;
/* Daemon's native authid, captured before the first elevation. */
uintptr_t g_base_authid = 0;

/* Another temporary elevated authid used by the daemon kill path. */
constexpr uintptr_t kDecidAuthid = 0x4800000000000022ULL;

bool is_elevated_authid(uintptr_t a) {
  return a == PTRACE_AUTHID || a == kDecidAuthid;
}

/* kernel_get_ucred_authid() occasionally returns 0 or a torn/uninitialised
 * value under load (seen as a heap-looking number during a concurrent
 * elevation).  Accept only plausible 0x4800.... values confirmed by a second
 * read so a bad read cannot make a restore silently skip itself or record an
 * elevated value as the "previous" authid. */
bool read_authid_stable(pid_t pid, uintptr_t *out) {
  for (int i = 0; i < 8; ++i) {
    const uint64_t a = kernel_get_ucred_authid(pid);
    if (a == 0)
      continue;
    if ((a & 0xffff000000000000ULL) != 0x4800000000000000ULL)
      continue;
    const uint64_t b = kernel_get_ucred_authid(pid);
    if (b == a) {
      *out = static_cast<uintptr_t>(a);
      return true;
    }
  }
  return false;
}

/* kernel_set_ucred_authid() can fail transiently; retry and verify the
 * read-back instead of assuming the write worked.  A lost restore used to
 * leave the daemon stuck at PTRACE_AUTHID for the rest of its life, which
 * broke the registry queries behind storefront/language detection. */
bool write_authid_verified(pid_t pid, uintptr_t target) {
  for (int i = 0; i < 6; ++i) {
    if (kernel_set_ucred_authid(pid, static_cast<uint64_t>(target)) == 0) {
      uintptr_t now = 0;
      if (!read_authid_stable(pid, &now))
        return true; /* write accepted; read-back unreliable */
      if (now == target)
        return true;
    }
    usleep(1000);
  }
  return false;
}

} // namespace

extern "C" uintptr_t set_ucred_to_ptrace(void) {
  return set_proc_authid(getpid(), PTRACE_AUTHID);
}

extern "C" void onion_auth_guard_init(void) {
  std::lock_guard<std::mutex> lock(g_ptrace_auth_mutex);
  if (g_base_authid != 0)
    return;
  uintptr_t cur = 0;
  if (read_authid_stable(getpid(), &cur) && !is_elevated_authid(cur))
    g_base_authid = cur;
}

extern "C" bool onion_full_auth_acquire(void) {
  std::lock_guard<std::mutex> lock(g_ptrace_auth_mutex);
  if (g_ptrace_auth_depth == 0) {
    uintptr_t cur = 0;
    if (!read_authid_stable(getpid(), &cur) &&
        !read_authid_stable(getpid(), &cur))
      return false;
    if (is_elevated_authid(cur)) {
      /* A stale elevated authid with depth 0 means an earlier restore was
       * lost.  Recover to the native authid instead of saving the elevated
       * value as "previous". */
      if (g_base_authid == 0 || is_elevated_authid(g_base_authid))
        return false;
      cur = g_base_authid;
    } else if (g_base_authid == 0) {
      g_base_authid = cur;
    }
    if (!write_authid_verified(getpid(), PTRACE_AUTHID))
      return false;
    g_saved_authid = cur;
    g_ptrace_auth_depth = 1;
    return true;
  }
  ++g_ptrace_auth_depth;
  return true;
}

extern "C" void onion_full_auth_release(void) {
  std::lock_guard<std::mutex> lock(g_ptrace_auth_mutex);
  if (g_ptrace_auth_depth == 0)
    return;
  --g_ptrace_auth_depth;
  if (g_ptrace_auth_depth == 0) {
    uintptr_t target = g_saved_authid;
    if (target == 0 || is_elevated_authid(target))
      target = g_base_authid;
    g_saved_authid = 0;
    if (target != 0 && !is_elevated_authid(target) &&
        !write_authid_verified(getpid(), target)) {
      LOG_ERROR("auth guard: failed to restore native authid %#llx",
                static_cast<unsigned long long>(target));
    }
  }
}

extern "C" bool onion_ptrace_auth_acquire(void) {
  return onion_full_auth_acquire();
}

extern "C" void onion_ptrace_auth_release(void) {
  onion_full_auth_release();
}

extern "C" uintptr_t set_proc_authid(pid_t pid, uintptr_t new_authid) {
  if (pid <= 0 || new_authid == 0)
    return 0;
  uintptr_t prev = 0;
  if (!read_authid_stable(pid, &prev)) {
    const uint64_t raw = kernel_get_ucred_authid(pid);
    if (raw == 0)
      return 0;
    prev = static_cast<uintptr_t>(raw);
  }
  if (!write_authid_verified(pid, new_authid))
    return 0;
  return prev;
}
