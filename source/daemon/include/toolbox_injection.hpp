/* Copyright (C) 2025 OnionHEN / LightningMods
 *
 * Serialized Toolbox ELF inject into one SceShellUI PID.
 * When to inject (immediate vs rest) lives in daemon_inject.cpp.
 */
#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string_view>
#include <sys/types.h>
#include <unistd.h>

#include <onion/ready.h>

namespace onion {

inline constexpr std::string_view kShellUiProcessName = "SceShellUI";
inline constexpr std::string_view kShellUiTitleId = "NPXS40087";

/**
 * True only for the primary SceShellUI executable, never for child helper
 * processes (e.g. WebProcess) spawned inside the NPXS40087 container.
 * When sceKernelGetProcessName succeeds (name_rc == 0), process_name is
 * authoritative and a mismatch never falls back to title_id.
 */
inline bool is_shellui_exec_identity(int name_rc, const char *process_name,
                                     int app_info_rc,
                                     std::string_view title_id) noexcept {
  if (name_rc == 0) {
    return process_name != nullptr &&
           std::string_view(process_name) == kShellUiProcessName;
  }
  return app_info_rc == 0 && title_id == kShellUiTitleId;
}

enum class ToolboxInjectionResult {
  AlreadyReady,
  Injected,
  TargetNotFound,
  InjectFailed,
  ReadyTimeout,
  TargetChanged,
};

struct ToolboxInjectionOutcome {
  ToolboxInjectionResult result;
  pid_t pid;

  bool ready() const noexcept {
    return result == ToolboxInjectionResult::AlreadyReady ||
           result == ToolboxInjectionResult::Injected;
  }
};

class ToolboxInject final {
public:
  bool is_ready_for(pid_t pid) const noexcept {
    return onion_ready_matches_pid(ONION_READY_TOOLBOX, pid);
  }

  template <typename ResolvePid, typename InjectFn,
            typename AbortFn = bool (*)()>
  ToolboxInjectionOutcome
  inject(ResolvePid resolve_pid, InjectFn inject_fn, int timeout_ms,
         int poll_ms, pid_t expected_pid = 0,
         AbortFn should_abort = +[]() noexcept { return false; }) {
    std::lock_guard<std::mutex> lock(mutex_);

    const pid_t resolved_before = resolve_pid();
    if (expected_pid > 1) {
      /* An event PID is authoritative; reject only an observed replacement. */
      if (resolved_before > 1 && resolved_before != expected_pid) {
        return {ToolboxInjectionResult::TargetChanged, expected_pid};
      }
    }
    const pid_t pid = expected_pid > 1 ? expected_pid : resolved_before;
    if (pid <= 0) {
      return {ToolboxInjectionResult::TargetNotFound, pid};
    }
    if (is_ready_for(pid)) {
      return {ToolboxInjectionResult::AlreadyReady, pid};
    }

    /* Stale marker is another PID; ready file is not the rest-resume signal. */
    onion_ready_clear(ONION_READY_TOOLBOX);
    if (!inject_fn(pid)) {
      onion_ready_clear(ONION_READY_TOOLBOX);
      return {ToolboxInjectionResult::InjectFailed, pid};
    }
    if (!wait_ready_interruptible(pid, timeout_ms, poll_ms, should_abort)) {
      onion_ready_clear(ONION_READY_TOOLBOX);
      if (should_abort()) {
        return {ToolboxInjectionResult::TargetChanged, pid};
      }
      return {ToolboxInjectionResult::ReadyTimeout, pid};
    }

    const pid_t resolved_after = resolve_pid();
    if (resolved_after > 1 && resolved_after != pid) {
      onion_ready_clear(ONION_READY_TOOLBOX);
      return {ToolboxInjectionResult::TargetChanged, pid};
    }
    return {ToolboxInjectionResult::Injected, pid};
  }

private:
  template <typename AbortFn>
  static bool wait_ready_interruptible(pid_t pid, int timeout_ms, int poll_ms,
                                       AbortFn &should_abort) {
    if (timeout_ms < 0) {
      timeout_ms = 0;
    }
    if (poll_ms < 50) {
      poll_ms = 50;
    }
    int waited = 0;
    for (;;) {
      if (onion_ready_matches_pid(ONION_READY_TOOLBOX, pid)) {
        return true;
      }
      if (should_abort() || waited >= timeout_ms) {
        return false;
      }
      const int step =
          (timeout_ms - waited) < poll_ms ? (timeout_ms - waited) : poll_ms;
      usleep(static_cast<useconds_t>(step) * 1000u);
      waited += step;
    }
  }

  mutable std::mutex mutex_;
};

/**
 * Tracks genuine standby/resume transitions and ShellUI NOTE_EXEC injections
 * deferred while sleeping so:
 *   1. resume_recovery cannot miss a sub-100ms sleep->Working bounce, and
 *   2. awake mid-session SceShellUI restarts (watchdog/crash) are never
 *      mistaken for Rest Mode resumes.
 */
class ToolboxResumeTracker final {
public:
  static constexpr uint64_t kPostResumeWindowMs = 30 * 1000;

  void note_deferred() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    deferred_while_sleeping_ = true;
    rest_resume_pending_ = true;
  }

  void clear_deferred() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    deferred_while_sleeping_ = false;
  }

  bool has_deferred() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return deferred_while_sleeping_;
  }

  bool poll_should_recover(bool is_sleeping, bool is_working,
                           uint64_t now_ms = 0) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (is_sleeping) {
      was_sleeping_ = true;
      rest_resume_pending_ = true;
      return false;
    }
    if (!is_working) {
      return false;
    }
    const bool had_deferred = deferred_while_sleeping_;
    deferred_while_sleeping_ = false;
    if (!was_sleeping_ && !had_deferred) {
      return false;
    }
    was_sleeping_ = false;
    rest_resume_pending_ = true;
    has_resume_timestamp_ = true;
    last_resume_ms_ = now_ms;
    return true;
  }

  /**
   * True only when SceShellUI NOTE_EXEC belongs to an actual standby/resume
   * cycle rather than an awake mid-session crash or watchdog restart.
   */
  bool should_treat_exec_as_rest_resume(bool currently_sleeping,
                                        uint64_t now_ms) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (currently_sleeping || was_sleeping_ || deferred_while_sleeping_) {
      rest_resume_pending_ = true;
      return true;
    }
    if (rest_resume_pending_) {
      if (!has_resume_timestamp_ ||
          (now_ms >= last_resume_ms_ &&
           (now_ms - last_resume_ms_) <= kPostResumeWindowMs)) {
        return true;
      }
      rest_resume_pending_ = false;
    }
    return has_resume_timestamp_ && now_ms >= last_resume_ms_ &&
           (now_ms - last_resume_ms_) <= kPostResumeWindowMs;
  }

  void complete_rest_resume_injection() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    rest_resume_pending_ = false;
  }

private:
  mutable std::mutex mutex_;
  bool was_sleeping_ = false;
  bool deferred_while_sleeping_ = false;
  bool rest_resume_pending_ = false;
  bool has_resume_timestamp_ = false;
  uint64_t last_resume_ms_ = 0;
};

} // namespace onion
