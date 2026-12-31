/* Copyright (C) 2025 OnionHEN / LightningMods
 *
 * Toolbox injection for explicit commands and SceShellUI lifecycle recovery.
 */

#include "daemon_housekeeping.hpp"
#include "daemon_ops.hpp"
#include "daemon_power_state.hpp"
#include "globalconf.hpp"
#include "home_features.hpp"
#include "toolbox_injection.hpp"
#include <onion/elfldr.h>
#include <onion/platform.h>
#include <onion/proc_query.h>
#include <onion/ready.h>
#include <onion/runtime_bins.h>
#include <onion/settings.hpp>
#include <ps5/kernel.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <pthread.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <time.h>
#include <unistd.h>

extern "C" {
bool inject_toolbox(int pid, uint8_t *elf);
bool inject_probe(pid_t pid);
}

namespace {

uint64_t inject_monotonic_ms() noexcept {
  struct timespec ts = {};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return 0;
  return static_cast<uint64_t>(ts.tv_sec) * 1000ull +
         static_cast<uint64_t>(ts.tv_nsec / 1000000ull);
}

onion::ToolboxInject g_toolbox_inject;
onion::ToolboxResumeTracker g_toolbox_resume_tracker;
std::atomic<pid_t> g_last_shellui{0};
std::atomic<uint32_t> g_rest_gen{0};
std::mutex g_rest_wait_mutex;
std::condition_variable g_rest_wait_cv;

struct RestInjectJob {
  pid_t exec_pid = 0;
  pid_t previous_pid = 0;
  uint32_t gen = 0;
  bool is_rest_resume = false;
};

std::mutex g_rest_worker_mutex;
pthread_t g_rest_worker_thread{};
bool g_rest_worker_running = false;
bool g_rest_worker_joinable = false;
bool g_has_pending_rest_job = false;
RestInjectJob g_pending_rest_job{};
pid_t g_active_rest_job_pid = -1;
pid_t g_active_rest_previous_pid = 0;
bool g_active_rest_job_is_rest = false;

bool rest_job_cancelled(uint32_t gen) noexcept {
  return g_stack_shutting_down.load(std::memory_order_acquire) ||
         g_rest_gen.load(std::memory_order_acquire) != gen;
}

bool rest_wait_ms(uint32_t gen, uint32_t delay_ms) noexcept {
  if (rest_job_cancelled(gen))
    return false;
  std::unique_lock<std::mutex> lock(g_rest_wait_mutex);
  g_rest_wait_cv.wait_for(lock, std::chrono::milliseconds(delay_ms),
                          [gen] { return rest_job_cancelled(gen); });
  return !rest_job_cancelled(gen);
}

pid_t toolbox_live_pid() {
  return static_cast<pid_t>(get_shellui_pid());
}

bool toolbox_already_ready(pid_t pid) {
  return pid > 0 && g_toolbox_inject.is_ready_for(pid);
}

void toolbox_remember_pid(pid_t pid) {
  if (pid > 1) {
    g_last_shellui.store(pid, std::memory_order_release);
  }
}

/*
 * Same gate kstuff uses before touching a just-exec'd NPXS40087: userland
 * libs are mapped.  Each name is 60 x 500ms (ps5-kstuff-ldr/src/shellui_patch.c).
 * Poll is on a known pid inside the rest worker, not a process scanner.
 */
constexpr const char *kShellUiReadySprx[] = {
    "libSceNpTrophy.sprx",
    "libSceNpTrophy2.sprx",
};
constexpr useconds_t kSprxPollUs = 500 * 1000;
constexpr int kSprxPollMax = 60;

/*
 * Bounded post-resume recovery window.  The ShellUI instance alive at wake can
 * crash and be replaced by a different PID while recovery runs, and NOTE_EXEC
 * is not guaranteed to arrive for the replacement (observed on 11.60: pid 183
 * died after a failed injection and 190 came up with no event).  The worker
 * therefore re-resolves the live SceShellUI on every sweep instead of burning
 * all retries on one PID:
 *   - a replacement PID is attempted immediately (after its own SPRX gate),
 *   - a PID whose injection just failed gets a cooldown before being retried,
 *   - a missing ShellUI (respawn in progress) is polled until the window ends.
 */
constexpr uint64_t kRestRecoveryWindowMs = 180 * 1000;
constexpr uint32_t kRestRecoverySweepMs = 250;
constexpr uint32_t kRestSamePidRetryMs = 250;
constexpr uint32_t kRestFailureSettleMs = 100;
constexpr int kRestRecoveryMaxAttempts = 80;
constexpr int kRestInjectAttemptTimeoutMs = 15 * 1000;
/* A resumed SceShellUI can fail single-step/syscall injection repeatedly.
 * Rapid retries fix transient failures; a PID that still refuses after this
 * many failures and this long is wedged, so have the system respawn it. */
constexpr int kRestWedgeFailures = 20;
constexpr uint64_t kRestWedgeAgeMs = 8 * 1000;
constexpr uint32_t kRestWedgeRespawnCooldownMs = 2000;
/*
 * kstuff applies its ShellUI patch as soon as libSceNpTrophy is mapped, i.e.
 * right after the gate above.  Attaching and single-stepping a fresh ShellUI
 * in that exact window races the kernel-side patcher on the same text pages
 * and shows up as transient pt_mmap failures at boot.  Let the patch settle
 * before the probe/full injection on non-rest launches.
 *
 * After that settle, a freshly spawned ShellUI still performs its own
 * startup burst (Mono/PUI boot, HomeUI RNPS bundle decryption).  Installing
 * the toolbox detours - in particular the first SPRX-text detour (ioctl) -
 * while that burst is running occasionally crashed ShellUI (system error
 * CE-108262-9 right after OnionHEN loaded).  A fixed 4.5 s wait made the
 * toolbox icon appear late on every boot, and still broke whenever the boot
 * was slower than usual.
 *
 * Measure the ShellUI process CPU time instead: the startup burst shows up
 * as a clear step above the early baseline idle load (e.g. ~22 ms/100 ms
 * baseline vs. 35-63 ms/100 ms during the burst on 14.42).  Wait at least
 * kShellUiMinSettleMs for kstuff, then inject as soon as the burst has been
 * seen and CPU time has stayed back near the baseline for a short quiet
 * window.  If no burst is observed, fall back to the old kShellUiExecSettleMs
 * bound so behavior never regresses.
 */
constexpr uint32_t kShellUiExecSettleMs = 4500;
constexpr uint32_t kShellUiMinSettleMs = 1500;
constexpr uint32_t kShellUiSettleStepMs = 100;
constexpr int kShellUiBaselineSamples = 10;
constexpr int kShellUiBurstSamples = 3;
constexpr int kShellUiQuietSamples = 4;

struct ShellUiCpuSample {
  uint64_t runtime_us = 0;
  int threads = 0;
};

bool sample_shellui_cpu(pid_t pid, ShellUiCpuSample &out) {
  if (pid <= 1)
    return false;
  alignas(16) unsigned char buf[2048];
  size_t size = sizeof(buf);
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, static_cast<int>(pid)};
  if (sysctl(mib, 4, buf, &size, nullptr, 0) != 0 ||
      size < sizeof(struct kinfo_proc))
    return false;
  const auto *ki = reinterpret_cast<const struct kinfo_proc *>(buf);
  out.runtime_us = ki->ki_runtime;
  out.threads = ki->ki_numthreads;
  return true;
}

uint64_t median_u64(const uint64_t *values, int count) {
  if (!values || count <= 0)
    return 0;
  uint64_t sorted[16];
  if (count > static_cast<int>(sizeof(sorted) / sizeof(sorted[0])))
    count = static_cast<int>(sizeof(sorted) / sizeof(sorted[0]));
  for (int i = 0; i < count; ++i)
    sorted[i] = values[i];
  for (int i = 1; i < count; ++i) {
    const uint64_t v = sorted[i];
    int j = i - 1;
    while (j >= 0 && sorted[j] > v) {
      sorted[j + 1] = sorted[j];
      --j;
    }
    sorted[j + 1] = v;
  }
  return sorted[count / 2];
}

bool toolbox_sprx_loaded(pid_t pid, const char *name) {
  uint32_t handle = static_cast<uint32_t>(-1);
  return kernel_dynlib_handle(pid, name, &handle) == 0 &&
         handle != static_cast<uint32_t>(-1);
}

bool toolbox_wait_one_sprx(pid_t pid, uint32_t gen, const char *name) {
  for (int i = 0; i < kSprxPollMax; ++i) {
    if (rest_job_cancelled(gen)) {
      LOG_DEBUG("rest: sprx wait superseded gen=%u pid=%d name=%s", gen,
                static_cast<int>(pid), name);
      return false;
    }
    if (!isProcessAlive(pid)) {
      LOG_DEBUG("rest: sprx wait pid=%d died at try=%d name=%s",
                static_cast<int>(pid), i, name);
      return false;
    }
    if (toolbox_sprx_loaded(pid, name)) {
      LOG_DEBUG("rest: %s loaded pid=%d after %d ms", name,
                static_cast<int>(pid), i * 500);
      return true;
    }
    if (!rest_wait_ms(gen, kSprxPollUs / 1000))
      return false;
  }
  LOG_DEBUG("rest: %s still missing pid=%d after %d ms", name,
            static_cast<int>(pid), kSprxPollMax * 500);
  return false;
}

bool toolbox_wait_shellui_sprx(pid_t pid, uint32_t gen) {
  for (const char *name : kShellUiReadySprx) {
    if (!toolbox_wait_one_sprx(pid, gen, name)) {
      return false;
    }
  }
  return true;
}

bool toolbox_wait_resume_delay(pid_t pid, uint32_t gen) {
  uint64_t delay = g_settings.snapshot().rest_mode_delay_seconds;
  if (delay > static_cast<uint64_t>(onion::kRestModeDelayMaxSeconds))
    delay = onion::kRestModeDelayMaxSeconds;
  LOG_INFO("rest: resume delay %llu s after trophy sprx pid=%d",
           static_cast<unsigned long long>(delay), static_cast<int>(pid));
  if (delay == 0)
    return true;

  for (uint64_t i = 0; i < delay; ++i) {
    if (rest_job_cancelled(gen)) {
      LOG_DEBUG("rest: resume delay superseded gen=%u pid=%d", gen,
                static_cast<int>(pid));
      return false;
    }
    if (!isProcessAlive(pid)) {
      LOG_DEBUG("rest: resume delay pid=%d died at %llu/%llu s",
                static_cast<int>(pid), static_cast<unsigned long long>(i),
                static_cast<unsigned long long>(delay));
      return false;
    }
    if (!rest_wait_ms(gen, 1000))
      return false;
  }
  return !rest_job_cancelled(gen) && isProcessAlive(pid);
}

void toolbox_wait_kstuff() {
  /* Bootstrapper signals this without launching kstuff. The user's kstuff
   * is already loaded, and a second copy panics the kernel. */
  if (!onion_ready_wait(ONION_READY_KSTUFF, /*timeout_ms=*/5000,
                        /*poll_ms=*/200))
    sleep(1);
}

bool toolbox_wait_exec_settle(pid_t pid, uint32_t gen) {
  uint64_t baseline_deltas[kShellUiBaselineSamples] = {};
  int baseline_count = 0;
  uint64_t prev_runtime = 0;
  bool have_prev = false;
  bool have_baseline = false;
  uint64_t burst_threshold_us = 0;
  uint64_t quiet_threshold_us = 0;
  int burst_hits = 0;
  int quiet_streak = 0;
  uint32_t waited = 0;

  for (; waited < kShellUiExecSettleMs; waited += kShellUiSettleStepMs) {
    if (rest_job_cancelled(gen) || !isProcessAlive(pid)) {
      LOG_DEBUG("rest: exec settle aborted pid=%d waited=%u ms",
                static_cast<int>(pid), waited);
      return false;
    }
    if (!rest_wait_ms(gen, kShellUiSettleStepMs))
      return false;
    const uint32_t elapsed = waited + kShellUiSettleStepMs;

    ShellUiCpuSample sample{};
    if (!sample_shellui_cpu(pid, sample)) {
      have_prev = false;
      continue;
    }
    if (!have_prev) {
      prev_runtime = sample.runtime_us;
      have_prev = true;
      continue;
    }
    if (sample.runtime_us < prev_runtime) {
      prev_runtime = sample.runtime_us;
      continue;
    }
    const uint64_t delta_us = sample.runtime_us - prev_runtime;
    prev_runtime = sample.runtime_us;

    if (!have_baseline) {
      if (baseline_count < kShellUiBaselineSamples) {
        baseline_deltas[baseline_count++] = delta_us;
      }
      if (baseline_count >= kShellUiBaselineSamples) {
        const uint64_t baseline = median_u64(baseline_deltas, baseline_count);
        const uint64_t burst_margin =
            baseline / 2 > 8000 ? baseline / 2 : 8000;
        const uint64_t quiet_margin =
            baseline / 4 > 4000 ? baseline / 4 : 4000;
        burst_threshold_us = baseline + burst_margin;
        quiet_threshold_us = baseline + quiet_margin;
        have_baseline = true;
        LOG_DEBUG("rest: ShellUI settle baseline=%llu us burst>=%llu us "
                  "quiet<=%llu us",
                  static_cast<unsigned long long>(baseline),
                  static_cast<unsigned long long>(burst_threshold_us),
                  static_cast<unsigned long long>(quiet_threshold_us));
      }
      continue;
    }

    LOG_DEBUG("rest: settle sample pid=%d t=%u ms cpu_delta_us=%llu "
              "threads=%d burst_hits=%d quiet=%d",
              static_cast<int>(pid), elapsed,
              static_cast<unsigned long long>(delta_us), sample.threads,
              burst_hits, quiet_streak);

    if (delta_us >= burst_threshold_us) {
      ++burst_hits;
      quiet_streak = 0;
    } else if (delta_us <= quiet_threshold_us) {
      if (burst_hits >= kShellUiBurstSamples) {
        ++quiet_streak;
      } else {
        quiet_streak = 0;
      }
    } else {
      quiet_streak = 0;
    }

    if (elapsed >= kShellUiMinSettleMs &&
        burst_hits >= kShellUiBurstSamples &&
        quiet_streak >= kShellUiQuietSamples) {
      LOG_INFO("rest: ShellUI startup burst settled after %u ms",
               elapsed);
      return !rest_job_cancelled(gen) && isProcessAlive(pid);
    }
  }

  LOG_DEBUG("rest: ShellUI exec settle hit %u ms cap (burst_hits=%d "
            "burst_seen=%d), proceeding",
            kShellUiExecSettleMs, burst_hits, have_baseline ? 1 : 0);
  return !rest_job_cancelled(gen) && isProcessAlive(pid);
}

/*
 * Wait until a freshly respawned SceShellUI accepts ptrace single-stepping.
 * A full injection before that point cannot work (PT_STEP fails with EINVAL
 * on the first hijacked syscall, surfacing as pt_mmap error_code=0xffffffff),
 * so probing with a harmless remote getpid avoids loading/verifying the
 * toolbox ELF seven times and keeps the log and notifications clean.
 *
 * A ShellUI woken from Rest Mode can need ~50 s before the first remote
 * syscall succeeds (observed on 14.42: probe fails for 132 tries / 20 s, then
 * works on the third round).  When the probe window ends the round reports
 * false so the recovery loop simply opens another round; it must NOT fall
 * back to a full injection, which failed 100% of the time a probe was still
 * failing.  A dead or replaced ShellUI ends the wait early with false so the
 * loop re-resolves the live PID.
 */
bool toolbox_wait_steppable(pid_t pid, uint32_t gen) {
  constexpr uint64_t kProbeWindowMs = 20 * 1000;
  constexpr uint32_t kProbeIntervalMs = 150;
  const uint64_t start_ms = inject_monotonic_ms();
  int probes = 0;

  for (;;) {
    if (rest_job_cancelled(gen) || !isProcessAlive(pid)) {
      LOG_DEBUG("rest: steppable wait aborted pid=%d probes=%d",
                static_cast<int>(pid), probes);
      return false;
    }
    if (inject_probe(pid)) {
      LOG_DEBUG("rest: ShellUI pid=%d steppable after %d probe(s) / %llu ms",
                static_cast<int>(pid), probes + 1,
                static_cast<unsigned long long>(inject_monotonic_ms() -
                                                start_ms));
      return true;
    }
    ++probes;
    const uint64_t elapsed = inject_monotonic_ms() - start_ms;
    if (elapsed >= kProbeWindowMs) {
      LOG_WARN("rest: ShellUI pid=%d still not steppable after %d probes / "
               "%llu ms; will retry",
               static_cast<int>(pid), probes,
               static_cast<unsigned long long>(elapsed));
      return false;
    }
    uint32_t wait_ms = kProbeIntervalMs;
    if (kProbeWindowMs - elapsed < wait_ms)
      wait_ms = static_cast<uint32_t>(kProbeWindowMs - elapsed);
    if (!rest_wait_ms(gen, wait_ms))
      return false;
  }
}

void toolbox_notify_outcome(const onion::ToolboxInjectionOutcome &outcome,
                            bool quiet = false) {
  switch (outcome.result) {
  case onion::ToolboxInjectionResult::AlreadyReady:
    LOG_WARN("Toolbox already active in SceShellUI pid=%d",
             static_cast<int>(outcome.pid));
    LOG_DEBUG("rest: skip inject, ready marker matches pid=%d",
              static_cast<int>(outcome.pid));
    break;
  case onion::ToolboxInjectionResult::Injected:
    LOG_INFO("Toolbox online for SceShellUI pid=%d (ready protocol)",
             static_cast<int>(outcome.pid));
    LOG_DEBUG("rest: ensure Injected pid=%d", static_cast<int>(outcome.pid));
    break;
  case onion::ToolboxInjectionResult::TargetNotFound:
    LOG_DEBUG("rest: ensure TargetNotFound");
    if (!quiet)
      onion_notify(true, "notify.toolbox.no_shellui_pid");
    break;
  case onion::ToolboxInjectionResult::InjectFailed:
    LOG_DEBUG("rest: ensure InjectFailed pid=%d",
              static_cast<int>(outcome.pid));
    if (!quiet)
      onion_notify(true, "notify.toolbox.inject_failed");
    break;
  case onion::ToolboxInjectionResult::ReadyTimeout:
    LOG_DEBUG("rest: ensure ReadyTimeout pid=%d",
              static_cast<int>(outcome.pid));
    if (!quiet)
      onion_notify(true, "notify.toolbox.load_timeout");
    break;
  case onion::ToolboxInjectionResult::TargetChanged:
    LOG_DEBUG("rest: ensure TargetChanged pid=%d",
              static_cast<int>(outcome.pid));
    if (!quiet)
      onion_notify(true, "notify.toolbox.shellui_restarted");
    break;
  }
}

bool toolbox_inject_immediate(pid_t expected_pid = 0,
                              uint32_t watch_gen = 0,
                              bool quiet = false,
                              int ready_timeout_ms = 45 * 1000) {
  const pid_t observed_pid = expected_pid > 1 ? expected_pid : toolbox_live_pid();
  LOG_DEBUG("rest: cmd_enable_toolbox shellui_pid=%d",
            static_cast<int>(observed_pid));
  if (toolbox_already_ready(observed_pid)) {
    toolbox_remember_pid(observed_pid);
    toolbox_notify_outcome({onion::ToolboxInjectionResult::AlreadyReady,
                            observed_pid}, quiet);
    return true;
  }

  toolbox_wait_kstuff();
  LOG_INFO("Activating toolbox...");

  const onion::ToolboxInjectionOutcome outcome = g_toolbox_inject.inject(
      []() -> pid_t { return toolbox_live_pid(); },
      [](pid_t pid) -> bool {
        uint8_t *shellui_elf = nullptr;
        size_t shellui_size = 0;
        if (!onion_runtime_bin_load(ONION_RUNTIME_BIN_SHELLUI, &shellui_elf,
                                    &shellui_size)) {
          LOG_ERROR("Failed to load verified %s from %s",
                    ONION_RUNTIME_BIN_SHELLUI, ONION_RUNTIME_BIN_DIR);
          return false;
        }
        if (elfldr_sanity_check(shellui_elf, shellui_size) != 0) {
          LOG_ERROR("Staged %s failed ELF sanity check (%zu bytes)",
                    ONION_RUNTIME_BIN_SHELLUI, shellui_size);
          std::free(shellui_elf);
          return false;
        }
        LOG_DEBUG("Injecting toolbox (%zu bytes) into SceShellUI pid=%d",
                  shellui_size, static_cast<int>(pid));
        const bool ok = inject_toolbox(static_cast<int>(pid), shellui_elf);
        std::free(shellui_elf);
        return ok;
      },
      ready_timeout_ms, /*poll_ms=*/250, expected_pid,
      [expected_pid, watch_gen]() noexcept {
        if (g_stack_shutting_down.load(std::memory_order_acquire))
          return true;
        if (watch_gen != 0 && rest_job_cancelled(watch_gen))
          return true;
        if (expected_pid > 1 && !isProcessAlive(expected_pid))
          return true;
        return false;
      });

  if (outcome.ready()) {
    toolbox_remember_pid(outcome.pid);
  }
  if (watch_gen != 0 && rest_job_cancelled(watch_gen)) {
    LOG_DEBUG("rest: superseded injection outcome ignored gen=%u pid=%d",
              watch_gen, static_cast<int>(outcome.pid));
    return outcome.ready();
  }
  toolbox_notify_outcome(outcome, quiet);
  return outcome.ready();
}

bool toolbox_inject_recovered(pid_t exec_pid, pid_t previous_pid, uint32_t gen,
                              bool is_rest_resume,
                              bool &resume_delay_applied,
                              bool announce = true) {
  LOG_DEBUG("rest: SysCore EXEC shellui pid=%d previous=%d gen=%u is_rest=%d",
            static_cast<int>(exec_pid), static_cast<int>(previous_pid), gen,
            is_rest_resume ? 1 : 0);
  const bool replacement = previous_pid > 1 && previous_pid != exec_pid;
  LOG_DEBUG("rest: shellui pid %d -> %d, wait trophy sprx",
            static_cast<int>(previous_pid), static_cast<int>(exec_pid));
  if (!toolbox_wait_shellui_sprx(exec_pid, gen)) {
    LOG_DEBUG("rest: skip inject, pid=%d not ready for ELF load",
              static_cast<int>(exec_pid));
    return false;
  }
  if (is_rest_resume && !resume_delay_applied) {
    if (!toolbox_wait_resume_delay(exec_pid, gen)) {
      LOG_DEBUG("rest: skip inject after resume delay pid=%d",
                static_cast<int>(exec_pid));
      return false;
    }
    resume_delay_applied = true;
  }
  if (rest_job_cancelled(gen)) {
    LOG_DEBUG("rest: inject superseded after sprx wait gen=%u pid=%d", gen,
              static_cast<int>(exec_pid));
    return false;
  }
  if (!is_rest_resume && !toolbox_wait_exec_settle(exec_pid, gen)) {
    LOG_DEBUG("rest: exec settle ended before inject pid=%d",
              static_cast<int>(exec_pid));
    return false;
  }
  if (!toolbox_wait_steppable(exec_pid, gen)) {
    LOG_DEBUG("rest: ShellUI pid=%d not steppable yet; retrying in next round",
              static_cast<int>(exec_pid));
    return false;
  }
  if (is_rest_resume) {
    if (replacement && announce) {
      onion_notify(true, "notify.rest.reactivating");
    }
  } else if (replacement) {
    LOG_INFO("shellui: mid-session SceShellUI restart (pid %d -> %d); "
             "re-activating toolbox without rest delay",
             static_cast<int>(previous_pid), static_cast<int>(exec_pid));
  }
  const bool ok = toolbox_inject_immediate(exec_pid, gen,
                                           /*quiet=*/true,
                                           kRestInjectAttemptTimeoutMs);
  if (ok && is_rest_resume) {
    g_toolbox_resume_tracker.complete_rest_resume_injection();
  }
  return ok;
}

void run_recovery_job(const RestInjectJob &job) {
  bool resume_delay_applied = false;
  const uint64_t deadline_ms = inject_monotonic_ms() + kRestRecoveryWindowMs;
  pid_t failed_pid = 0;
  uint64_t failed_at_ms = 0;
  pid_t streak_pid = 0;
  int streak = 0;
  uint64_t streak_started_ms = 0;
  pid_t restarted_pid = 0;
  bool announced = false;
  int attempts = 0;

  for (;;) {
    if (rest_job_cancelled(job.gen)) {
      LOG_DEBUG("rest: recovery job superseded gen=%u (attempts=%d)", job.gen,
                attempts);
      return;
    }

    const uint64_t now_ms = inject_monotonic_ms();
    pid_t target = toolbox_live_pid();
    if (target <= 1 && job.exec_pid > 1 && isProcessAlive(job.exec_pid)) {
      target = job.exec_pid;
    }

    if (target <= 1) {
      if (now_ms >= deadline_ms) {
        break;
      }
      if (!rest_wait_ms(job.gen, kRestRecoverySweepMs)) {
        return;
      }
      continue;
    }

    /* get_shellui_pid() can still return a zombie/exiting ShellUI for a short
     * while.  Do not spend a cooldown or another ptrace attempt on it; poll
     * until the replacement PID shows up. */
    if (target == failed_pid && !isProcessAlive(target)) {
      if (now_ms >= deadline_ms) {
        break;
      }
      if (!rest_wait_ms(job.gen, kRestRecoverySweepMs)) {
        return;
      }
      continue;
    }

    if (toolbox_already_ready(target)) {
      toolbox_remember_pid(target);
      g_toolbox_resume_tracker.complete_rest_resume_injection();
      LOG_INFO("rest: toolbox online after recovery gen=%u pid=%d attempts=%d",
               job.gen, static_cast<int>(target), attempts);
      return;
    }

    if (target != streak_pid) {
      streak_pid = target;
      streak = 0;
      streak_started_ms = now_ms;
    }

    /* Never hammer a PID whose injection just failed: a replacement ShellUI
     * (new PID) is attempted at once, the same still-live PID only after a
     * short cooldown so a dying instance can finish exiting or respawning. */
    if (target == failed_pid) {
      const uint64_t cooldown =
          (target == restarted_pid) ? kRestWedgeRespawnCooldownMs
                                    : kRestSamePidRetryMs;
      if (now_ms < failed_at_ms + cooldown) {
        const uint64_t retry_at = failed_at_ms + cooldown;
        if (retry_at >= deadline_ms) {
          break;
        }
        uint64_t wait_ms = retry_at - now_ms;
        if (wait_ms > kRestRecoverySweepMs) {
          wait_ms = kRestRecoverySweepMs;
        }
        if (!rest_wait_ms(job.gen, static_cast<uint32_t>(wait_ms))) {
          return;
        }
        continue;
      }
    }

    /* A still-live ShellUI that has failed many remote-syscall attempts over
     * several seconds is wedged after resume.  Let the system respawn it once;
     * a freshly exec'd ShellUI accepts the toolbox reliably (same path as the
     * normal ShellUI recovery after a crash).
     *
     * Only a genuine Rest Mode resume may restart ShellUI here: at boot or on
     * a mid-session restart the instance is simply still initializing, and a
     * probe that still succeeds proves the target accepts remote syscalls, so
     * a failed full injection is transient (signal-interrupted pt_mmap) and
     * must not cost the user their ShellUI. */
    if (job.is_rest_resume && target != restarted_pid &&
        streak >= kRestWedgeFailures &&
        now_ms >= streak_started_ms + kRestWedgeAgeMs) {
      if (inject_probe(target)) {
        LOG_DEBUG("rest: SceShellUI pid=%d accepts probe after %d failed "
                  "injections; continuing without restart",
                  static_cast<int>(target), streak);
        streak = 0;
        streak_started_ms = now_ms;
      } else {
        LOG_WARN("rest: SceShellUI pid=%d wedged after %d failures in %llu ms; "
                 "restarting it",
                 static_cast<int>(target), streak,
                 static_cast<unsigned long long>(now_ms - streak_started_ms));
        restarted_pid = target;
        failed_pid = target;
        failed_at_ms = now_ms;
        streak = 0;
        streak_started_ms = now_ms;
        force_kill_proc(static_cast<int>(target));
        if (!rest_wait_ms(job.gen, 300)) {
          return;
        }
        continue;
      }
    }

    if (attempts >= kRestRecoveryMaxAttempts || now_ms >= deadline_ms) {
      break;
    }

    /* Publish the PID currently being attempted so a racing NOTE_EXEC for
     * this same replacement ShellUI dedups in start_shellui_recovery()
     * instead of superseding an injection that is already in flight. */
    {
      std::lock_guard<std::mutex> worker_lock(g_rest_worker_mutex);
      if (g_rest_gen.load(std::memory_order_acquire) != job.gen) {
        continue;
      }
      g_active_rest_job_pid = target;
    }

    ++attempts;
    ++streak;
    LOG_DEBUG("rest: toolbox recovery attempt=%d/%d target_pid=%d gen=%u "
              "is_rest=%d streak=%d",
              attempts, kRestRecoveryMaxAttempts, static_cast<int>(target),
              job.gen, job.is_rest_resume ? 1 : 0, streak);

    const bool announce_now = !announced;
    if (toolbox_inject_recovered(target, job.previous_pid, job.gen,
                                 job.is_rest_resume, resume_delay_applied,
                                 announce_now)) {
      announced = true;
      toolbox_remember_pid(target);
      return;
    }
    announced = true;

    if (rest_job_cancelled(job.gen)) {
      LOG_DEBUG("rest: recovery attempt superseded gen=%u pid=%d", job.gen,
                static_cast<int>(target));
      return;
    }

    failed_pid = target;
    failed_at_ms = inject_monotonic_ms();
    LOG_DEBUG("rest: toolbox inject failed pid=%d gen=%u attempt=%d/%d "
              "streak=%d; retrying",
              static_cast<int>(target), job.gen, attempts,
              kRestRecoveryMaxAttempts, streak);

    if (attempts >= kRestRecoveryMaxAttempts || failed_at_ms >= deadline_ms) {
      break;
    }
    if (!rest_wait_ms(job.gen, kRestFailureSettleMs)) {
      return;
    }
  }

  LOG_WARN("rest: toolbox recovery exhausted gen=%u requested_pid=%d "
           "is_rest=%d attempts=%d last_pid=%d",
           job.gen, static_cast<int>(job.exec_pid),
           job.is_rest_resume ? 1 : 0, attempts,
           static_cast<int>(failed_pid));
  onion_notify(true, "notify.toolbox.inject_failed");
}

void *toolbox_rest_worker(void *) {
  for (;;) {
    RestInjectJob job{};
    {
      std::lock_guard<std::mutex> worker_lock(g_rest_worker_mutex);
      if (!g_has_pending_rest_job ||
          g_stack_shutting_down.load(std::memory_order_acquire)) {
        g_active_rest_job_pid = -1;
        g_active_rest_previous_pid = 0;
        g_active_rest_job_is_rest = false;
        g_rest_worker_running = false;
        return nullptr;
      }
      job = g_pending_rest_job;
      g_has_pending_rest_job = false;
      g_active_rest_job_pid = job.exec_pid;
      g_active_rest_previous_pid = job.previous_pid;
      g_active_rest_job_is_rest = job.is_rest_resume;
    }
    run_recovery_job(job);
  }
}

void start_shellui_recovery(pid_t exec_pid, bool is_rest_resume) {
  if (g_stack_shutting_down.load(std::memory_order_acquire))
    return;
  if (exec_pid > 1 &&
      (daemon_power_state_is_sleeping() ||
       daemon_power_state_in_standby_cycle())) {
    toolbox_remember_pid(exec_pid);
    g_toolbox_resume_tracker.note_deferred();
    resume_recovery_notify_deferred();
    LOG_INFO("rest: defer ShellUI injection during standby/transition pid=%d",
             static_cast<int>(exec_pid));
    return;
  }
  if (exec_pid <= 1 && toolbox_live_pid() <= 1) {
    LOG_DEBUG("rest: no SceShellUI pid yet; compensation worker will retry");
  }

  std::lock_guard<std::mutex> worker_lock(g_rest_worker_mutex);
  if (g_rest_worker_running && exec_pid > 1 &&
      g_active_rest_job_pid == exec_pid &&
      (!is_rest_resume || g_active_rest_job_is_rest) &&
      !g_has_pending_rest_job) {
    LOG_DEBUG("rest: recovery already active for pid=%d (is_rest=%d)",
              static_cast<int>(exec_pid), g_active_rest_job_is_rest ? 1 : 0);
    return;
  }

  pid_t previous = exec_pid > 1
                       ? g_last_shellui.exchange(exec_pid,
                                                 std::memory_order_acq_rel)
                       : g_last_shellui.load(std::memory_order_acquire);
  if (exec_pid > 1 && previous == exec_pid) {
    if (g_has_pending_rest_job && g_pending_rest_job.exec_pid == exec_pid &&
        g_pending_rest_job.previous_pid > 1 &&
        g_pending_rest_job.previous_pid != exec_pid) {
      previous = g_pending_rest_job.previous_pid;
    } else if (g_rest_worker_running && g_active_rest_job_pid == exec_pid &&
               g_active_rest_previous_pid > 1 &&
               g_active_rest_previous_pid != exec_pid) {
      previous = g_active_rest_previous_pid;
    }
  }

  const uint32_t gen =
      g_rest_gen.fetch_add(1, std::memory_order_acq_rel) + 1;
  g_pending_rest_job = RestInjectJob{exec_pid, previous, gen, is_rest_resume};
  g_has_pending_rest_job = true;
  g_rest_wait_cv.notify_all();

  /* Never block SceSysCore kevent or KqueueReactor on a running worker. */
  if (g_rest_worker_running) {
    return;
  }

  if (g_rest_worker_joinable) {
    (void)pthread_join(g_rest_worker_thread, nullptr);
    g_rest_worker_joinable = false;
  }

  g_rest_worker_running = true;
  if (pthread_create(&g_rest_worker_thread, nullptr, toolbox_rest_worker,
                     nullptr) != 0) {
    LOG_ERROR("rest: pthread_create for shellui exec pid=%d failed",
              static_cast<int>(exec_pid));
    g_rest_worker_running = false;
    g_has_pending_rest_job = false;
    return;
  }
  g_rest_worker_joinable = true;
}

} // namespace

void toolbox_on_new_shellui(pid_t pid) {
  /* A new SceShellUI image usually follows a language/region change: let the
   * home-features worker re-check the storefront and app.db right away. */
  onion::daemon::home_features::notify_system_event();
  /* NOTE_EXEC denotes a new image, even when the kernel reuses the PID. */
  onion_ready_clear(ONION_READY_TOOLBOX);
  const DaemonPowerState power = daemon_power_state_get();
  if (daemon_power_state_is_sleeping(power) ||
      daemon_power_state_in_standby_cycle()) {
    toolbox_remember_pid(pid);
    g_toolbox_resume_tracker.note_deferred();
    resume_recovery_notify_deferred();
    LOG_INFO("rest: NOTE_EXEC during standby/transition; defer ShellUI "
             "injection pid=%d",
             static_cast<int>(pid));
    return;
  }
  const bool is_rest_resume =
      g_toolbox_resume_tracker.should_treat_exec_as_rest_resume(
          /*currently_sleeping=*/false, inject_monotonic_ms());
  start_shellui_recovery(pid, is_rest_resume);
}

void toolbox_on_shellui_respawn(pid_t pid) {
  onion::daemon::home_features::notify_system_event();
  if (pid <= 1)
    return;
  if (toolbox_already_ready(pid)) {
    toolbox_remember_pid(pid);
    LOG_DEBUG("respawn: toolbox already ready pid=%d", static_cast<int>(pid));
    return;
  }
  const DaemonPowerState power = daemon_power_state_get();
  if (daemon_power_state_is_sleeping(power) ||
      daemon_power_state_in_standby_cycle()) {
    toolbox_remember_pid(pid);
    g_toolbox_resume_tracker.note_deferred();
    resume_recovery_notify_deferred();
    LOG_INFO("rest: respawn during standby/transition; defer ShellUI "
             "injection pid=%d",
             static_cast<int>(pid));
    return;
  }
  const bool is_rest_resume =
      g_toolbox_resume_tracker.should_treat_exec_as_rest_resume(
          /*currently_sleeping=*/false, inject_monotonic_ms());
  LOG_DEBUG("respawn: scheduling toolbox recovery pid=%d is_rest=%d",
            static_cast<int>(pid), is_rest_resume ? 1 : 0);
  start_shellui_recovery(pid, is_rest_resume);
}

void toolbox_on_resume() {
  onion::daemon::home_features::notify_system_event();
  const DaemonPowerState power = daemon_power_state_get();
  if (daemon_power_state_is_sleeping(power) ||
      daemon_power_state_in_standby_cycle()) {
    g_toolbox_resume_tracker.note_deferred();
    resume_recovery_notify_deferred();
    LOG_DEBUG("rest: resume compensation still in standby; defer");
    return;
  }
  const pid_t pid = toolbox_live_pid();
  if (pid <= 1) {
    start_shellui_recovery(0, /*is_rest_resume=*/true);
    return;
  }
  if (toolbox_already_ready(pid)) {
    toolbox_remember_pid(pid);
    g_toolbox_resume_tracker.complete_rest_resume_injection();
    LOG_DEBUG("rest: resume compensation sees ready toolbox pid=%d",
              static_cast<int>(pid));
    return;
  }
  LOG_INFO("rest: resume compensation scheduling ShellUI pid=%d",
           static_cast<int>(pid));
  start_shellui_recovery(pid, /*is_rest_resume=*/true);
}

void toolbox_watchdog_tick() {
  if (g_stack_shutting_down.load(std::memory_order_acquire))
    return;
  const DaemonPowerState power = daemon_power_state_get();
  if (daemon_power_state_is_sleeping(power) ||
      daemon_power_state_in_standby_cycle())
    return;
  const pid_t live = toolbox_live_pid();
  if (live <= 1)
    return;
  if (toolbox_already_ready(live)) {
    toolbox_remember_pid(live);
    return;
  }
  {
    std::lock_guard<std::mutex> worker_lock(g_rest_worker_mutex);
    if (g_rest_worker_running)
      return;
  }
  LOG_INFO("watchdog: SceShellUI pid=%d has no toolbox; requesting injection",
           static_cast<int>(live));
  toolbox_on_shellui_respawn(live);
}

void toolbox_inject_stop() noexcept {
  pthread_t thread_to_join{};
  bool should_join = false;
  {
    std::lock_guard<std::mutex> worker_lock(g_rest_worker_mutex);
    g_has_pending_rest_job = false;
    (void)g_rest_gen.fetch_add(1, std::memory_order_acq_rel);
    g_rest_wait_cv.notify_all();
    if (g_rest_worker_joinable) {
      should_join = !pthread_equal(pthread_self(), g_rest_worker_thread);
      thread_to_join = g_rest_worker_thread;
      g_rest_worker_joinable = false;
    }
  }
  if (should_join) {
    (void)pthread_join(thread_to_join, nullptr);
  }
}

bool toolbox_poll_resume_recovery(bool is_sleeping, bool is_working,
                                  uint64_t now_ms) noexcept {
  return g_toolbox_resume_tracker.poll_should_recover(is_sleeping, is_working,
                                                      now_ms);
}

bool cmd_enable_toolbox() {
  return toolbox_inject_immediate();
}

void toolbox_ensure_startup() {
  const pid_t live = toolbox_live_pid();
  LOG_DEBUG("startup: scheduling toolbox injection shellui_pid=%d",
            static_cast<int>(live));
  start_shellui_recovery(live > 1 ? live : 0, /*is_rest_resume=*/false);
}
