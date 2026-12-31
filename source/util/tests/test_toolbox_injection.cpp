/* Host tests for PID-bound, serialized Toolbox inject & Rest Mode tracking. */
#include "test_harness.h"
#include "toolbox_injection.hpp"

#include <onion/shellui_instance_lock.hpp>

#include <atomic>
#include <chrono>
#include <thread>
#include <unistd.h>

using onion::ToolboxInject;
using onion::ToolboxInjectionResult;

namespace {

void reset_toolbox_marker() {
  onion_ready_clear(ONION_READY_TOOLBOX);
}

int test_injects_and_publishes_current_pid() {
  reset_toolbox_marker();
  ToolboxInject injector;
  int inject_count = 0;
  constexpr pid_t kPid = 4100;

  const auto outcome = injector.inject(
      []() -> pid_t { return kPid; },
      [&](pid_t pid) -> bool {
        ++inject_count;
        return onion_ready_signal_pid(ONION_READY_TOOLBOX, pid);
      },
      100, 50);

  TEST_ASSERT_TRUE(outcome.result == ToolboxInjectionResult::Injected);
  TEST_ASSERT_EQ_INT((int)kPid, (int)outcome.pid);
  TEST_ASSERT_EQ_INT(1, inject_count);
  TEST_ASSERT_TRUE(injector.is_ready_for(kPid));
  reset_toolbox_marker();
  return 0;
}

int test_same_pid_skips_duplicate_injection() {
  reset_toolbox_marker();
  ToolboxInject injector;
  constexpr pid_t kPid = 4200;
  TEST_ASSERT_TRUE(onion_ready_signal_pid(ONION_READY_TOOLBOX, kPid));

  int inject_count = 0;
  const auto outcome = injector.inject(
      []() -> pid_t { return kPid; },
      [&](pid_t) -> bool {
        ++inject_count;
        return true;
      },
      100, 50);

  TEST_ASSERT_TRUE(outcome.result == ToolboxInjectionResult::AlreadyReady);
  TEST_ASSERT_EQ_INT(0, inject_count);
  reset_toolbox_marker();
  return 0;
}

int test_new_pid_replaces_stale_marker() {
  reset_toolbox_marker();
  ToolboxInject injector;
  constexpr pid_t kOldPid = 4300;
  constexpr pid_t kNewPid = 4301;
  TEST_ASSERT_TRUE(onion_ready_signal_pid(ONION_READY_TOOLBOX, kOldPid));

  int inject_count = 0;
  const auto outcome = injector.inject(
      []() -> pid_t { return kNewPid; },
      [&](pid_t pid) -> bool {
        ++inject_count;
        return onion_ready_signal_pid(ONION_READY_TOOLBOX, pid);
      },
      100, 50);

  TEST_ASSERT_TRUE(outcome.result == ToolboxInjectionResult::Injected);
  TEST_ASSERT_EQ_INT(1, inject_count);
  TEST_ASSERT_TRUE(!injector.is_ready_for(kOldPid));
  TEST_ASSERT_TRUE(injector.is_ready_for(kNewPid));
  reset_toolbox_marker();
  return 0;
}

int test_expected_pid_overrides_resolver() {
  reset_toolbox_marker();
  ToolboxInject injector;
  constexpr pid_t kExpectedPid = 4351;
  int resolved = 0;
  int injected_pid = 0;

  const auto outcome = injector.inject(
      [&]() -> pid_t {
        ++resolved;
        return resolved == 1 ? 0 : kExpectedPid;
      },
      [&](pid_t pid) -> bool {
        injected_pid = static_cast<int>(pid);
        return onion_ready_signal_pid(ONION_READY_TOOLBOX, pid);
      },
      100, 50, kExpectedPid);

  TEST_ASSERT_TRUE(outcome.result == ToolboxInjectionResult::Injected);
  TEST_ASSERT_EQ_INT((int)kExpectedPid, injected_pid);
  TEST_ASSERT_EQ_INT((int)kExpectedPid, (int)outcome.pid);
  TEST_ASSERT_EQ_INT(2, resolved);
  reset_toolbox_marker();
  return 0;
}

int test_failed_or_timed_out_injection_does_not_stick() {
  reset_toolbox_marker();
  ToolboxInject injector;
  constexpr pid_t kPid = 4400;

  auto failed = injector.inject(
      []() -> pid_t { return kPid; }, [](pid_t) -> bool { return false; }, 100,
      50);
  TEST_ASSERT_TRUE(failed.result == ToolboxInjectionResult::InjectFailed);
  TEST_ASSERT_TRUE(!onion_ready_is_set(ONION_READY_TOOLBOX));

  auto timed_out = injector.inject(
      []() -> pid_t { return kPid; }, [](pid_t) -> bool { return true; }, 100,
      50);
  TEST_ASSERT_TRUE(timed_out.result == ToolboxInjectionResult::ReadyTimeout);
  TEST_ASSERT_TRUE(!onion_ready_is_set(ONION_READY_TOOLBOX));
  return 0;
}

int test_concurrent_requests_inject_once() {
  reset_toolbox_marker();
  ToolboxInject injector;
  constexpr pid_t kPid = 4500;
  std::atomic<int> inject_count{0};
  std::atomic<int> ready_count{0};

  auto request = [&]() {
    const auto outcome = injector.inject(
        []() -> pid_t { return kPid; },
        [&](pid_t pid) -> bool {
          ++inject_count;
          return onion_ready_signal_pid(ONION_READY_TOOLBOX, pid);
        },
        100, 50);
    if (outcome.ready()) {
      ++ready_count;
    }
  };

  std::thread first(request);
  std::thread second(request);
  first.join();
  second.join();

  TEST_ASSERT_EQ_INT(1, inject_count.load());
  TEST_ASSERT_EQ_INT(2, ready_count.load());
  reset_toolbox_marker();
  return 0;
}

int test_resume_tracker_catches_deferred_exec_when_sleep_sample_missed() {
  onion::ToolboxResumeTracker tracker;

  /* Steady awake state does not trigger recovery. */
  TEST_ASSERT_TRUE(!tracker.poll_should_recover(/*is_sleeping=*/false,
                                                /*is_working=*/true));

  /* Normal sleep -> Working transition triggers recovery once. */
  TEST_ASSERT_TRUE(!tracker.poll_should_recover(/*is_sleeping=*/true,
                                                /*is_working=*/false));
  TEST_ASSERT_TRUE(tracker.poll_should_recover(/*is_sleeping=*/false,
                                               /*is_working=*/true));
  TEST_ASSERT_TRUE(!tracker.poll_should_recover(/*is_sleeping=*/false,
                                                /*is_working=*/true));

  /* Sub-100ms standby bounce: kqueue saw standby during NOTE_EXEC and deferred,
   * while polling thread only ever sampled Working -> must still recover! */
  tracker.note_deferred();
  TEST_ASSERT_TRUE(tracker.has_deferred());
  TEST_ASSERT_TRUE(tracker.poll_should_recover(/*is_sleeping=*/false,
                                               /*is_working=*/true));
  TEST_ASSERT_TRUE(!tracker.has_deferred());
  TEST_ASSERT_TRUE(!tracker.poll_should_recover(/*is_sleeping=*/false,
                                                /*is_working=*/true));
  return 0;
}

int test_shellui_exec_identity_rejects_npxs40087_helpers() {
  TEST_ASSERT_TRUE(
      onion::is_shellui_exec_identity(0, "SceShellUI", 0, "NPXS40087"));
  /* Child helper processes inside NPXS40087 must never match as SceShellUI. */
  TEST_ASSERT_TRUE(
      !onion::is_shellui_exec_identity(0, "WebProcess", 0, "NPXS40087"));
  TEST_ASSERT_TRUE(
      !onion::is_shellui_exec_identity(0, "SceNKWebProcess", 0, "NPXS40087"));
  TEST_ASSERT_TRUE(!onion::is_shellui_exec_identity(0, "", 0, "NPXS40087"));
  TEST_ASSERT_TRUE(
      !onion::is_shellui_exec_identity(0, nullptr, 0, "NPXS40087"));
  /* Title-ID fallback only applies when process-name query itself failed. */
  TEST_ASSERT_TRUE(onion::is_shellui_exec_identity(-1, "", 0, "NPXS40087"));
  TEST_ASSERT_TRUE(!onion::is_shellui_exec_identity(-1, "", 0, "CUSA12345"));
  TEST_ASSERT_TRUE(!onion::is_shellui_exec_identity(-1, "", -1, "NPXS40087"));
  return 0;
}

int test_resume_tracker_distinguishes_awake_restart_from_rest_mode() {
  onion::ToolboxResumeTracker tracker;

  /* Boot and run 32 minutes awake without ever entering Rest Mode:
   * a watchdog SceShellUI restart must NOT be treated as Rest Mode resume. */
  TEST_ASSERT_TRUE(!tracker.poll_should_recover(false, true, 1000));
  TEST_ASSERT_TRUE(!tracker.should_treat_exec_as_rest_resume(false, 1935000));

  /* Enter standby -> transitional Unknown -> Working:
   * Unknown transition must preserve standby history until Working arrives. */
  TEST_ASSERT_TRUE(!tracker.poll_should_recover(true, false, 2000000));
  TEST_ASSERT_TRUE(!tracker.poll_should_recover(false, false, 2000250));
  TEST_ASSERT_TRUE(tracker.should_treat_exec_as_rest_resume(false, 2000300));
  TEST_ASSERT_TRUE(tracker.poll_should_recover(false, true, 2000500));

  /* NOTE_EXEC right after Working transition is a genuine Rest Mode resume,
   * including a superseding NOTE_EXEC within the post-resume window. */
  TEST_ASSERT_TRUE(tracker.should_treat_exec_as_rest_resume(false, 2001500));
  tracker.complete_rest_resume_injection();
  TEST_ASSERT_TRUE(tracker.should_treat_exec_as_rest_resume(false, 2005000));

  /* Once the 30s post-resume window expires, an awake crash is NOT Rest Mode. */
  const uint64_t after_window =
      2000500 + onion::ToolboxResumeTracker::kPostResumeWindowMs + 1;
  TEST_ASSERT_TRUE(!tracker.should_treat_exec_as_rest_resume(false,
                                                             after_window));

  /* NOTE_EXEC arriving on wake BEFORE the polling timer observes Working:
   * treated as Rest Mode, and poll_should_recover still fires once for IPC. */
  TEST_ASSERT_TRUE(!tracker.poll_should_recover(true, false, 3000000));
  TEST_ASSERT_TRUE(tracker.should_treat_exec_as_rest_resume(false, 3005000));
  TEST_ASSERT_TRUE(tracker.poll_should_recover(false, true, 3005200));
  return 0;
}

int test_interruptible_inject_aborts_promptly_when_target_dies() {
  reset_toolbox_marker();
  ToolboxInject injector;
  constexpr pid_t kPid = 4600;
  std::atomic<int> abort_checks{0};

  const auto start = std::chrono::steady_clock::now();
  const auto outcome = injector.inject(
      []() -> pid_t { return kPid; },
      [](pid_t) -> bool { return true; },
      /*timeout_ms=*/5000, /*poll_ms=*/50, kPid,
      [&]() noexcept { return ++abort_checks >= 2; });
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now() - start)
          .count();

  TEST_ASSERT_TRUE(outcome.result == ToolboxInjectionResult::TargetChanged);
  TEST_ASSERT_TRUE(elapsed_ms < 1000);
  TEST_ASSERT_TRUE(!onion_ready_is_set(ONION_READY_TOOLBOX));
  return 0;
}

int test_shellui_instance_lock_prevents_same_pid_double_injection() {
  const char *lock_path = ONION_SYSTEM_TMP_ROOT "/test_shellui_instance.lock";
  unlink(lock_path);

  onion::ShelluiInstanceLock first;
  TEST_ASSERT_TRUE(first.try_acquire(5100, lock_path) ==
                   onion::ShelluiInstanceLock::Result::Acquired);
  TEST_ASSERT_TRUE(first.holds_lock());

  /* Second mapping inside the same live SceShellUI PID must be rejected. */
  onion::ShelluiInstanceLock duplicate;
  TEST_ASSERT_TRUE(duplicate.try_acquire(5100, lock_path) ==
                   onion::ShelluiInstanceLock::Result::AlreadyActiveInSamePid);
  TEST_ASSERT_TRUE(!duplicate.holds_lock());

  /* Replacement SceShellUI PID waits briefly for dying peer fd teardown. */
  std::thread releaser([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(60));
    first.release();
  });

  onion::ShelluiInstanceLock replacement;
  TEST_ASSERT_TRUE(replacement.try_acquire(5101, lock_path) ==
                   onion::ShelluiInstanceLock::Result::Acquired);
  TEST_ASSERT_TRUE(replacement.holds_lock());
  releaser.join();

  replacement.release();
  unlink(lock_path);
  return 0;
}

} // namespace

extern "C" int test_toolbox_injection_suite(void) {
  int failures = 0;
  failures += onion_test_run("toolbox_injection.inject",
                             test_injects_and_publishes_current_pid);
  failures += onion_test_run("toolbox_injection.same_pid_skip",
                             test_same_pid_skips_duplicate_injection);
  failures += onion_test_run("toolbox_injection.new_pid",
                             test_new_pid_replaces_stale_marker);
  failures += onion_test_run("toolbox_injection.expected_pid",
                             test_expected_pid_overrides_resolver);
  failures += onion_test_run("toolbox_injection.failure_cleanup",
                             test_failed_or_timed_out_injection_does_not_stick);
  failures += onion_test_run("toolbox_injection.serialized",
                             test_concurrent_requests_inject_once);
  failures += onion_test_run(
      "toolbox_injection.resume_tracker_deferred_exec",
      test_resume_tracker_catches_deferred_exec_when_sleep_sample_missed);
  failures += onion_test_run(
      "toolbox_injection.exec_identity_rejects_helpers",
      test_shellui_exec_identity_rejects_npxs40087_helpers);
  failures += onion_test_run(
      "toolbox_injection.awake_restart_vs_rest_mode",
      test_resume_tracker_distinguishes_awake_restart_from_rest_mode);
  failures += onion_test_run(
      "toolbox_injection.interruptible_abort",
      test_interruptible_inject_aborts_promptly_when_target_dies);
  failures += onion_test_run(
      "toolbox_injection.instance_lock_same_pid_guard",
      test_shellui_instance_lock_prevents_same_pid_double_injection);
  return failures;
}
