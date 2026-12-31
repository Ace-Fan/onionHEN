/* Copyright (C) 2026 OnionHEN / LightningMods
 *
 * Cross-image per-process instance lock for shellui.elf inside SceShellUI.
 *
 * Because elfldr maps each injected ELF image with its own private .bss, an
 * in-image static boolean (rt.hooked) cannot detect a second shellui.elf image
 * injected into the same live SceShellUI PID. An open-file-description flock()
 * with O_CLOEXEC is kernel-owned, invisible to sibling mappings as "unlocked",
 * not inherited across child helper execve() (e.g. WebProcess), and released
 * automatically by the kernel the instant SceShellUI exits or crashes.
 */
#pragma once

#include <onion/system_tmp.h>

#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__APPLE__) || defined(__linux__)
#include <sys/file.h>
#endif

namespace onion {

class ShelluiInstanceLock final {
public:
  enum class Result : uint8_t {
    Acquired = 0,
    AlreadyActiveInSamePid,
    Unavailable,
  };

  ShelluiInstanceLock() noexcept = default;
  ~ShelluiInstanceLock() noexcept { release(); }

  ShelluiInstanceLock(const ShelluiInstanceLock &) = delete;
  ShelluiInstanceLock &operator=(const ShelluiInstanceLock &) = delete;

  Result try_acquire(
      pid_t self_pid,
      const char *lock_path = ONION_SYSTEM_TMP_SHELLUI_INSTANCE_LOCK) noexcept {
    release();
    if (self_pid <= 0 || !lock_path || !lock_path[0]) {
      return Result::Unavailable;
    }

    (void)mkdir(ONION_SYSTEM_TMP_ROOT, 0777);
    const int fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0666);
    if (fd < 0) {
      return Result::Unavailable;
    }

    constexpr int kMaxDyingPeerPolls = 100;
    constexpr useconds_t kDyingPeerPollUs = 20 * 1000;
    for (int poll_idx = 0; poll_idx <= kMaxDyingPeerPolls; ++poll_idx) {
      if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        write_owner_pid(fd, self_pid);
        fd_ = fd;
        return Result::Acquired;
      }

      if (errno != EWOULDBLOCK && errno != EAGAIN) {
        close(fd);
        return Result::Unavailable;
      }

      pid_t owner_pid = -1;
      if (read_owner_pid(fd, &owner_pid) && owner_pid == self_pid) {
        close(fd);
        return Result::AlreadyActiveInSamePid;
      }

      if (poll_idx == kMaxDyingPeerPolls) {
        break;
      }
      usleep(kDyingPeerPollUs);
    }

    pid_t final_owner = -1;
    const bool same_pid =
        read_owner_pid(fd, &final_owner) && final_owner == self_pid;
    close(fd);
    return same_pid ? Result::AlreadyActiveInSamePid : Result::Unavailable;
  }

  void release() noexcept {
    if (fd_ >= 0) {
      (void)flock(fd_, LOCK_UN);
      close(fd_);
      fd_ = -1;
    }
  }

  bool holds_lock() const noexcept { return fd_ >= 0; }

private:
  static void write_owner_pid(int fd, pid_t pid) noexcept {
    char buf[32] = {};
    (void)snprintf(buf, sizeof(buf), "%ld\n", static_cast<long>(pid));
    if (lseek(fd, 0, SEEK_SET) == 0) {
      (void)!write(fd, buf, sizeof(buf));
    }
  }

  static bool read_owner_pid(int fd, pid_t *pid_out) noexcept {
    if (!pid_out || lseek(fd, 0, SEEK_SET) != 0) {
      return false;
    }
    char buf[32] = {};
    const ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) {
      return false;
    }
    buf[n] = '\0';
    errno = 0;
    char *end = nullptr;
    const long parsed = strtol(buf, &end, 10);
    if (errno != 0 || end == buf || parsed <= 0 || parsed > INT_MAX) {
      return false;
    }
    *pid_out = static_cast<pid_t>(parsed);
    return true;
  }

  int fd_ = -1;
};

} // namespace onion
