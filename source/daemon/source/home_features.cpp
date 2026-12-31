/* Copyright (C) 2026 OnionHEN
 *
 * Home screen features driven by Toolbox toggles:
 *   1. Welcome Hub (NPXS40063): switches the hidden home-screen app visible in
 *      /system_data/priv/mms/app.db for every user.  app.db stays stock (no
 *      triggers, so system migrations and rebuilds stay healthy); a vnode
 *      watch on app.db wakes the worker the moment the system rewrites it
 *      (new home entry, ...) and re-applies visible=1, then asks the ShellUI
 *      toolbox to reload the home scene (NPXS40002) instead of restarting
 *      SceShellUI, so repairs never black-screen the console.  A console
 *      language change does not rewrite app.db or respawn SceShellUI, so the
 *      worker also probes the system language parameter once per second
 *      (single syscall) while art logos are enabled.
 *   2. Art logos: for each installed store game, fetches the official LOGO PNG
 *      from PlayStation's public catalog (m.np.playstation.com) and image host
 *      (image.api.playstation.com), writes it to /user/appmeta/<TID>/logo.png
 *      and points tbl_conceptmetadata.logoImageInfo at it.
 *
 * Console DNS (nanoDNS) maps playstation.com to 0.0.0.0, so the HTTP requests
 * for those two hosts resolve through the upstream DNS servers from
 * /data/nanodns/nanodns.ini and pin the address with CURLOPT_RESOLVE.
 */

#include "home_features.hpp"
#include "daemon_housekeeping.hpp"
#include "daemon_ops.hpp"
#include "daemon_power_state.hpp"
#include "globalconf.hpp"

#include <onion/log.h>
#include <onion/notify_i18n.h>
#include <onion/platform.h>
#include <onion/proc_query.h>
#include <onion/settings.hpp>
#include <onion/system_tmp.h>

#include <curl/curl.h>
#include <cJSON.hpp>
#include <sqlite3.h>
#include <libpng16/png.h>
#include <webp/decode.h>

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

extern "C" {
bool onion_full_auth_acquire(void);
void onion_full_auth_release(void);
void onion_auth_guard_init(void);
int sceNetInit(void);
int sceSystemServiceParamGetInt(int param_id, int *value);
int sceRegMgrGetInt(long reg_id, int *value);
int sceRegMgrGetStr(long reg_id, char *buf, int size);
int sceUserServiceGetForegroundUser(int *user_id);
int sceUserServiceGetUserName(int user_id, char *user_name, size_t size);
}

/* Embedded CA bundle (same pattern as util's http_transport_ps5.cpp). */
extern "C" {
__asm__(
    ".pushsection .rodata\n"
    ".balign 1\n"
    ".global onion_curl_ca_bundle_start\n"
    "onion_curl_ca_bundle_start:\n"
    ".incbin \"" ONION_CURL_CA_BUNDLE "\"\n"
    ".global onion_curl_ca_bundle_end\n"
    "onion_curl_ca_bundle_end:\n"
    ".popsection\n");
extern const unsigned char onion_curl_ca_bundle_start[];
extern const unsigned char onion_curl_ca_bundle_end[];
}

namespace onion::daemon::home_features {
namespace {

constexpr const char *kAppDb = "/system_data/priv/mms/app.db";
constexpr const char *kDataDir = "/data/OnionHEN/home_features";
constexpr const char *kWhTitleId = "NPXS40063";
constexpr size_t kMaxLogoBytes = 8u * 1024u * 1024u;
constexpr size_t kMaxJsonBytes = 1024u * 1024u;
constexpr time_t kNoneRetrySeconds = 7 * 24 * 3600;

std::mutex g_db_mu;

/* ------------------------------------------------------------------ */
/* Small fs helpers                                                    */
/* ------------------------------------------------------------------ */

bool file_exists(const std::string &path) {
  struct stat st {};
  return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool dir_exists(const std::string &path) {
  struct stat st {};
  return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

void mkdir_p(const std::string &path) {
  if (path.empty() || dir_exists(path))
    return;
  const size_t slash = path.find_last_of('/');
  if (slash != std::string::npos && slash > 0)
    mkdir_p(path.substr(0, slash));
  (void)mkdir(path.c_str(), 0777);
}

bool read_file(const std::string &path, std::string &out, size_t max_bytes) {
  int fd = open(path.c_str(), O_RDONLY);
  if (fd < 0)
    return false;
  out.clear();
  char buf[8192];
  for (;;) {
    const ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR)
        continue;
      close(fd);
      return false;
    }
    if (n == 0)
      break;
    if (out.size() + static_cast<size_t>(n) > max_bytes) {
      close(fd);
      return false;
    }
    out.append(buf, static_cast<size_t>(n));
  }
  close(fd);
  return true;
}

bool write_file_atomic(const std::string &path, const void *data, size_t len) {
  const std::string tmp = path + ".oniontmp";
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0)
    return false;
  const char *p = static_cast<const char *>(data);
  size_t off = 0;
  bool ok = true;
  while (off < len) {
    const ssize_t n = write(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      ok = false;
      break;
    }
    off += static_cast<size_t>(n);
  }
  if (ok)
    (void)fsync(fd);
  close(fd);
  if (!ok) {
    (void)unlink(tmp.c_str());
    return false;
  }
  if (rename(tmp.c_str(), path.c_str()) != 0) {
    (void)unlink(tmp.c_str());
    return false;
  }
  return true;
}

bool copy_file(const std::string &src, const std::string &dst) {
  std::string data;
  if (!read_file(src, data, 64u * 1024u * 1024u))
    return false;
  return write_file_atomic(dst, data.data(), data.size());
}

/* Process-wide authid elevation for app.db / user-data writes.  This is the
 * same authid value (0x4800000000010003) the ptrace/injection paths use, so
 * it must share libonion_proc's single guard: keeping a second save/restore
 * pair here let a ptrace window and an app.db write overlap, one of them
 * recorded the already-elevated authid as its "previous" value, and the
 * daemon stayed at 0x4800000000010003 for the rest of its life.  Under that
 * authid sceSystemServiceParamGetInt(1) reports English and sceRegMgrGetStr
 * fails, so the storefront query failed and art logos were skipped. */
struct ScopedFullAuth {
  bool active = false;
  ScopedFullAuth() { active = onion_full_auth_acquire(); }
  ~ScopedFullAuth() {
    if (active)
      onion_full_auth_release();
  }
  ScopedFullAuth(const ScopedFullAuth &) = delete;
  ScopedFullAuth &operator=(const ScopedFullAuth &) = delete;
};

/* ------------------------------------------------------------------ */
/* Welcome Hub (app.db)                                                */
/* ------------------------------------------------------------------ */

bool collect_icon_tables(sqlite3 *db, std::vector<std::string> &tables) {
  tables.clear();
  sqlite3_stmt *st = nullptr;
  if (sqlite3_prepare_v2(db,
                         "SELECT name FROM sqlite_master WHERE type='table' AND "
                         "name GLOB 'tbl_iconinfo_*' ORDER BY name",
                         -1, &st, nullptr) != SQLITE_OK) {
    return false;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    const unsigned char *name = sqlite3_column_text(st, 0);
    if (name)
      tables.emplace_back(reinterpret_cast<const char *>(name));
  }
  sqlite3_finalize(st);

  /* Keep only real per-user icon tables with titleId + visible columns. */
  for (size_t i = 0; i < tables.size();) {
    const std::string pragma = "PRAGMA table_info(\"" + tables[i] + "\")";
    bool has_tid = false;
    bool has_vis = false;
    sqlite3_stmt *pst = nullptr;
    if (sqlite3_prepare_v2(db, pragma.c_str(), -1, &pst, nullptr) == SQLITE_OK) {
      while (sqlite3_step(pst) == SQLITE_ROW) {
        const unsigned char *col = sqlite3_column_text(pst, 1);
        if (col && sqlite3_stricmp(reinterpret_cast<const char *>(col),
                                   "titleId") == 0)
          has_tid = true;
        if (col && sqlite3_stricmp(reinterpret_cast<const char *>(col),
                                   "visible") == 0)
          has_vis = true;
      }
    }
    sqlite3_finalize(pst);
    if (has_tid && has_vis) {
      ++i;
    } else {
      tables.erase(tables.begin() + static_cast<long>(i));
    }
  }
  return true;
}

bool icon_table_suffix(const std::string &table, std::string &suffix) {
  constexpr const char *kPrefix = "tbl_iconinfo_";
  const size_t plen = std::strlen(kPrefix);
  if (table.size() <= plen || table.compare(0, plen, kPrefix) != 0)
    return false;
  suffix = table.substr(plen);
  for (char c : suffix) {
    if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_')
      return false;
  }
  return !suffix.empty();
}

bool exec_sql(sqlite3 *db, const std::string &sql) {
  char *err = nullptr;
  const int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err);
  if (rc != SQLITE_OK) {
    LOG_ERROR("home_features: sql failed: %s (%s)", err ? err : "?", sql.c_str());
    sqlite3_free(err);
    return false;
  }
  return true;
}

bool trigger_exists(sqlite3 *db, const std::string &name) {
  sqlite3_stmt *st = nullptr;
  bool found = false;
  if (sqlite3_prepare_v2(db,
                         "SELECT 1 FROM sqlite_master WHERE type='trigger' AND "
                         "name=?1",
                         -1, &st, nullptr) == SQLITE_OK) {
    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    found = sqlite3_step(st) == SQLITE_ROW;
  }
  sqlite3_finalize(st);
  return found;
}

bool ensure_contentinfo_row(sqlite3 *db, bool *changed) {
  sqlite3_stmt *st = nullptr;
  bool exists = false;
  if (sqlite3_prepare_v2(db,
                         "SELECT 1 FROM tbl_contentinfo WHERE titleId=?1 LIMIT 1",
                         -1, &st, nullptr) == SQLITE_OK) {
    sqlite3_bind_text(st, 1, kWhTitleId, -1, SQLITE_STATIC);
    exists = sqlite3_step(st) == SQLITE_ROW;
  }
  sqlite3_finalize(st);
  if (exists)
    return true;
  const std::string sql =
      std::string("INSERT INTO tbl_contentinfo (titleId, titleName, "
                  "installStatus, dispLocation, contentStatus, viewCategory, "
                  "categoryType, localConceptId) VALUES ('") +
      kWhTitleId + "', 'Welcome', 0, 147, 0, 'game', 67108864, 'cid:local:" +
      kWhTitleId + "')";
  if (!exec_sql(db, sql))
    return false;
  *changed = true;
  return true;
}

bool ensure_appdb_backup() {
  const std::string backup = std::string(kDataDir) + "/app.db.bak";
  if (file_exists(backup))
    return true;
  mkdir_p(kDataDir);
  if (!copy_file(kAppDb, backup)) {
    LOG_ERROR("home_features: app.db backup failed");
    return false;
  }
  return true;
}

/* Read-only state check used by the periodic watchdog: true when a user icon
 * table exists in which the hub row is still hidden. */
bool welcome_hub_needs_repair_locked() {
  ScopedFullAuth auth;
  sqlite3 *db = nullptr;
  if (sqlite3_open_v2(kAppDb, &db, SQLITE_OPEN_READONLY, nullptr) !=
      SQLITE_OK) {
    if (db)
      sqlite3_close(db);
    return false;
  }
  sqlite3_busy_timeout(db, 3000);
  bool need = false;
  std::vector<std::string> tables;
  if (collect_icon_tables(db, tables)) {
    for (const std::string &table : tables) {
      sqlite3_stmt *st = nullptr;
      const std::string sql = "SELECT 1 FROM \"" + table +
                              "\" WHERE titleId='" + kWhTitleId +
                              "' AND visible IS NOT 1 LIMIT 1";
      if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW)
          need = true;
      }
      sqlite3_finalize(st);
      if (need)
        break;
    }
  }
  sqlite3_close(db);
  return need;
}

bool welcome_hub_apply_locked(bool enabled, bool *changed) {
  if (changed)
    *changed = false;
  if (!dir_exists("/system_data/priv/mms"))
    return false;

  ScopedFullAuth auth;
  if (!enabled) {
    /* Disabling also needs no backup. */
  } else if (!ensure_appdb_backup()) {
    return false;
  }

  sqlite3 *db = nullptr;
  if (sqlite3_open_v2(kAppDb, &db, SQLITE_OPEN_READWRITE, nullptr) !=
      SQLITE_OK) {
    LOG_ERROR("home_features: open app.db failed: %s",
              db ? sqlite3_errmsg(db) : "oom");
    if (db)
      sqlite3_close(db);
    return false;
  }
  sqlite3_busy_timeout(db, 5000);

  bool ok = exec_sql(db, "BEGIN IMMEDIATE");
  std::vector<std::string> tables;
  if (ok)
    ok = collect_icon_tables(db, tables);
  if (ok) {
    if (enabled) {
      ok = ensure_contentinfo_row(db, changed);
    }
    for (const std::string &table : tables) {
      if (!ok)
        break;
      std::string suffix;
      const bool named = icon_table_suffix(table, suffix);
      if (enabled) {
        const std::string upd = "UPDATE \"" + table +
                                "\" SET visible=1 WHERE titleId='" +
                                kWhTitleId + "' AND visible IS NOT 1";
        ok = exec_sql(db, upd);
        if (ok && sqlite3_changes(db) > 0 && changed)
          *changed = true;
        if (ok && named) {
          /* Older builds added whact_* triggers to keep the row visible.  The
           * system rejects the modified schema when it migrates app.db (e.g.
           * after a console language change), reporting a corrupted database
           * and rebuilding it.  Keep the stock schema and let the watchdog
           * re-apply visibility instead. */
          for (const char *op : {"u", "i"}) {
            const std::string trg =
                std::string("whact_") + op + "_" + suffix;
            if (trigger_exists(db, trg)) {
              ok = exec_sql(db, "DROP TRIGGER IF EXISTS \"" + trg + "\"");
              if (ok && changed)
                *changed = true;
              if (!ok)
                break;
            }
          }
        }
      } else {
        if (named) {
          const bool had_triggers =
              trigger_exists(db, "whact_u_" + suffix) ||
              trigger_exists(db, "whact_i_" + suffix);
          ok = exec_sql(db, "DROP TRIGGER IF EXISTS \"whact_u_" + suffix +
                                "\"") &&
               exec_sql(db, "DROP TRIGGER IF EXISTS \"whact_i_" + suffix +
                                "\"");
          if (ok && had_triggers && changed)
            *changed = true;
        }
        if (ok) {
          ok = exec_sql(db, "UPDATE \"" + table +
                                "\" SET visible=0 WHERE titleId='" +
                                kWhTitleId + "' AND visible IS NOT 0");
          if (ok && sqlite3_changes(db) > 0 && changed)
            *changed = true;
        }
      }
    }
  }
  if (ok) {
    ok = exec_sql(db, "COMMIT");
  } else {
    (void)exec_sql(db, "ROLLBACK");
  }
  sqlite3_close(db);
  return ok;
}

/* ------------------------------------------------------------------ */
/* HTTP + DNS bypass                                                   */
/* ------------------------------------------------------------------ */

std::once_flag g_curl_once;
bool g_curl_ok = false;

void ensure_curl() {
  std::call_once(g_curl_once, []() {
    (void)sceNetInit();
    const CURLcode rc = curl_global_init(CURL_GLOBAL_DEFAULT);
    g_curl_ok = (rc == CURLE_OK);
    if (!g_curl_ok)
      LOG_ERROR("home_features: curl_global_init failed (%d)",
                static_cast<int>(rc));
  });
}

bool host_is_playstation(const std::string &host) {
  static const char *kSuffix = ".playstation.com";
  const size_t slen = std::strlen(kSuffix);
  if (host.size() > slen &&
      host.compare(host.size() - slen, slen, kSuffix) == 0)
    return true;
  return host == "playstation.com";
}

void collect_nanodns_upstreams(std::vector<std::string> &servers) {
  std::string ini;
  if (!read_file("/data/nanodns/nanodns.ini", ini, 64 * 1024))
    return;
  bool in_upstream = false;
  size_t pos = 0;
  while (pos <= ini.size()) {
    size_t eol = ini.find('\n', pos);
    if (eol == std::string::npos)
      eol = ini.size();
    std::string line = ini.substr(pos, eol - pos);
    pos = eol + 1;
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' ||
                             line.back() == '\t'))
      line.pop_back();
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
      line.erase(line.begin());
    if (line.empty() || line[0] == '#' || line[0] == ';')
      continue;
    if (line.front() == '[') {
      in_upstream = line == "[upstream]";
      continue;
    }
    if (!in_upstream)
      continue;
    const size_t eq = line.find('=');
    if (eq == std::string::npos)
      continue;
    std::string key = line.substr(0, eq);
    std::string val = line.substr(eq + 1);
    while (!key.empty() && key.back() == ' ')
      key.pop_back();
    while (!val.empty() && val.front() == ' ')
      val.erase(val.begin());
    if (key != "server")
      continue;
    struct in_addr a {};
    if (inet_pton(AF_INET, val.c_str(), &a) == 1)
      servers.push_back(val);
  }
}

void dns_skip_name(const uint8_t *buf, size_t len, size_t &off) {
  int guard = 0;
  while (off < len && guard++ < 128) {
    const uint8_t c = buf[off];
    if (c == 0) {
      ++off;
      return;
    }
    if ((c & 0xC0) == 0xC0) {
      off += 2;
      return;
    }
    off += static_cast<size_t>(c) + 1;
  }
}

bool dns_query_a(const std::string &server, const std::string &host,
                 std::string &ip_out) {
  uint8_t q[512];
  size_t n = 0;
  const uint16_t txid = static_cast<uint16_t>(
      (static_cast<unsigned>(time(nullptr)) ^ static_cast<unsigned>(getpid()) ^
       static_cast<unsigned>(reinterpret_cast<uintptr_t>(&n))) &
      0xFFFFu);
  q[n++] = static_cast<uint8_t>(txid >> 8);
  q[n++] = static_cast<uint8_t>(txid & 0xFF);
  q[n++] = 0x01; /* RD */
  q[n++] = 0x00;
  q[n++] = 0x00;
  q[n++] = 0x01; /* QDCOUNT=1 */
  for (int i = 0; i < 6; ++i)
    q[n++] = 0x00;
  size_t start = 0;
  while (start <= host.size()) {
    size_t dot = host.find('.', start);
    if (dot == std::string::npos)
      dot = host.size();
    const size_t lab = dot - start;
    if (lab == 0 || lab > 63 || n + lab + 2 > sizeof(q))
      return false;
    q[n++] = static_cast<uint8_t>(lab);
    std::memcpy(q + n, host.data() + start, lab);
    n += lab;
    if (dot == host.size())
      break;
    start = dot + 1;
  }
  q[n++] = 0x00;
  q[n++] = 0x00;
  q[n++] = 0x01; /* QTYPE A */
  q[n++] = 0x00;
  q[n++] = 0x01; /* QCLASS IN */

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    return false;
  struct sockaddr_in sa {};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(53);
  if (inet_pton(AF_INET, server.c_str(), &sa.sin_addr) != 1) {
    close(fd);
    return false;
  }
  if (sendto(fd, q, n, 0, reinterpret_cast<struct sockaddr *>(&sa),
             sizeof(sa)) < 0) {
    close(fd);
    return false;
  }
  struct pollfd pfd {};
  pfd.fd = fd;
  pfd.events = POLLIN;
  bool found = false;
  if (poll(&pfd, 1, 2500) > 0) {
    uint8_t ans[1024];
    const ssize_t r =
        recvfrom(fd, ans, sizeof(ans), 0, nullptr, nullptr);
    if (r >= 12) {
      const size_t alen = static_cast<size_t>(r);
      const uint16_t rid =
          static_cast<uint16_t>((ans[0] << 8) | ans[1]);
      const uint16_t qd = static_cast<uint16_t>((ans[4] << 8) | ans[5]);
      const uint16_t an = static_cast<uint16_t>((ans[6] << 8) | ans[7]);
      if (rid == txid && an > 0) {
        size_t off = 12;
        for (uint16_t i = 0; i < qd && off < alen; ++i) {
          dns_skip_name(ans, alen, off);
          off += 4;
        }
        for (uint16_t i = 0; i < an && off + 10 <= alen; ++i) {
          dns_skip_name(ans, alen, off);
          if (off + 10 > alen)
            break;
          const uint16_t type =
              static_cast<uint16_t>((ans[off] << 8) | ans[off + 1]);
          const uint16_t rdlen =
              static_cast<uint16_t>((ans[off + 8] << 8) | ans[off + 9]);
          off += 10;
          if (off + rdlen > alen)
            break;
          if (type == 1 && rdlen == 4) {
            char ip[INET_ADDRSTRLEN] = {};
            inet_ntop(AF_INET, ans + off, ip, sizeof(ip));
            ip_out = ip;
            found = true;
            break;
          }
          off += rdlen;
        }
      }
    }
  }
  close(fd);
  return found;
}

std::mutex g_resolve_mu;

struct ResolveEnt {
  std::string host;
  std::string ip;
  time_t expires = 0;
};

std::vector<ResolveEnt> g_resolve_cache;

void clear_resolve_cache() {
  std::lock_guard<std::mutex> lock(g_resolve_mu);
  g_resolve_cache.clear();
}

bool is_usable_ipv4(const std::string &ip) {
  struct in_addr a {};
  if (inet_pton(AF_INET, ip.c_str(), &a) != 1)
    return false;
  const uint32_t v = ntohl(a.s_addr);
  if (v == 0 || v == 0xFFFFFFFFu)
    return false;
  /* 198.18.0.0/15 is the benchmarking range used by transparent proxies for
   * fake-IP answers; the console cannot complete TLS to those addresses. */
  if ((v & 0xFFFE0000u) == 0xC6120000u)
    return false;
  return true;
}

bool http_get(const std::string &url, std::string &out, long &status,
              size_t max_bytes);

/* DNS-over-HTTPS fallback: some networks intercept or fake-IP all UDP/53
 * answers for the console. AliDNS answers plain JSON over HTTPS on an IP
 * literal, so no DNS is needed to reach it. */
bool tcp_probe(const std::string &ip, int port, int timeout_ms) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
    return false;
  struct sockaddr_in sa {};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(static_cast<uint16_t>(port));
  if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) {
    close(fd);
    return false;
  }
  const int fl = fcntl(fd, F_GETFL, 0);
  (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  int rc = connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa));
  bool ok = false;
  if (rc == 0) {
    ok = true;
  } else if (errno == EINPROGRESS) {
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    if (poll(&pfd, 1, timeout_ms) > 0) {
      int err = 0;
      socklen_t len = sizeof(err);
      if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0)
        ok = true;
    }
  }
  close(fd);
  return ok;
}

bool doh_resolve(const std::string &host, std::string &ip_out) {
  static const char *kEndpoints[] = {"https://223.5.5.5/resolve?name=",
                                     "https://223.6.6.6/resolve?name="};
  for (const char *base : kEndpoints) {
    const std::string url = std::string(base) + host + "&type=A";
    std::string body;
    long status = 0;
    if (!http_get(url, body, status, 64 * 1024) || status != 200)
      continue;
    cJSON *root = cJSON_ParseWithLength(body.data(), body.size());
    if (!root)
      continue;
    std::vector<std::string> candidates;
    const cJSON *ans = cJSON_GetObjectItemCaseSensitive(root, "Answer");
    const cJSON *item = nullptr;
    cJSON_ArrayForEach(item, ans) {
      const cJSON *type = cJSON_GetObjectItemCaseSensitive(item, "type");
      const cJSON *data = cJSON_GetObjectItemCaseSensitive(item, "data");
      if (cJSON_IsNumber(type) && type->valueint == 1 &&
          cJSON_IsString(data) && is_usable_ipv4(data->valuestring)) {
        candidates.emplace_back(data->valuestring);
      }
    }
    cJSON_Delete(root);
    if (candidates.empty())
      continue;
    /* Akamai answers can include addresses that are blocked from here; pick
     * the first one that accepts a TCP connection on 443. */
    for (const std::string &cand : candidates) {
      if (tcp_probe(cand, 443, 1200)) {
        ip_out = cand;
        LOG_DEBUG("home_features: doh %s -> %s", host.c_str(), ip_out.c_str());
        return true;
      }
    }
    ip_out = candidates.front();
    return true;
  }
  return false;
}

bool resolve_bypass_uncached(const std::string &host, std::string &ip_out) {
  std::vector<std::string> servers;
  collect_nanodns_upstreams(servers);
  /* Public resolvers as fallbacks when the configured upstream answers with
   * a fake-IP placeholder (or does not answer at all). */
  for (const char *s : {"223.5.5.5", "119.29.29.29", "114.114.114.114"}) {
    if (std::find(servers.begin(), servers.end(), s) == servers.end())
      servers.emplace_back(s);
  }
  for (const std::string &s : servers) {
    std::string ip;
    if (dns_query_a(s, host, ip)) {
      if (is_usable_ipv4(ip)) {
        ip_out = ip;
        LOG_DEBUG("home_features: dns %s via %s -> %s", host.c_str(),
                  s.c_str(), ip.c_str());
        return true;
      }
      LOG_DEBUG("home_features: dns %s via %s gave unusable %s", host.c_str(),
                s.c_str(), ip.c_str());
    }
  }
  if (doh_resolve(host, ip_out)) {
    LOG_DEBUG("home_features: dns %s via DoH -> %s", host.c_str(),
              ip_out.c_str());
    return true;
  }
  return false;
}

bool resolve_bypass(const std::string &host, std::string &ip_out,
                    bool refresh) {
  if (!file_exists("/data/nanodns/nanodns.ini"))
    return false; /* console DNS is not hijacked: let libcurl resolve */
  if (!refresh) {
    std::lock_guard<std::mutex> lock(g_resolve_mu);
    for (const auto &e : g_resolve_cache) {
      if (e.host == host && e.expires > time(nullptr)) {
        ip_out = e.ip;
        return true;
      }
    }
  }
  if (!resolve_bypass_uncached(host, ip_out))
    return false;
  {
    std::lock_guard<std::mutex> lock(g_resolve_mu);
    bool updated = false;
    for (auto &e : g_resolve_cache) {
      if (e.host == host) {
        e.ip = ip_out;
        e.expires = time(nullptr) + 600;
        updated = true;
        break;
      }
    }
    if (!updated) {
      if (g_resolve_cache.size() >= 16)
        g_resolve_cache.erase(g_resolve_cache.begin());
      g_resolve_cache.push_back(ResolveEnt{host, ip_out, time(nullptr) + 600});
    }
  }
  return true;
}

std::string url_host(const std::string &url) {
  const size_t p = url.find("://");
  if (p == std::string::npos)
    return {};
  const size_t b = p + 3;
  size_t e = url.find_first_of(":/", b);
  if (e == std::string::npos)
    e = url.size();
  return url.substr(b, e - b);
}

struct WriteCtx {
  std::string *out = nullptr;
  size_t max = 0;
  bool overflow = false;
};

size_t curl_write_cb(char *ptr, size_t size, size_t nmemb, void *ud) {
  auto *ctx = static_cast<WriteCtx *>(ud);
  const size_t n = size * nmemb;
  if (ctx->out->size() + n > ctx->max) {
    ctx->overflow = true;
    return 0;
  }
  ctx->out->append(ptr, n);
  return n;
}

bool http_get(const std::string &url, std::string &out, long &status,
              size_t max_bytes) {
  ensure_curl();
  if (!g_curl_ok)
    return false;
  out.clear();
  status = 0;
  CURL *c = curl_easy_init();
  if (!c)
    return false;
  WriteCtx ctx;
  ctx.out = &out;
  ctx.max = max_bytes;
  curl_easy_setopt(c, CURLOPT_URL, url.c_str());
  curl_easy_setopt(c, CURLOPT_USERAGENT,
                   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/124.0 Safari/537.36");
  curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(c, CURLOPT_MAXREDIRS, 3L);
  curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, 6000L);
  curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, 20000L);
  const size_t ca_size = static_cast<size_t>(
      reinterpret_cast<uintptr_t>(onion_curl_ca_bundle_end) -
      reinterpret_cast<uintptr_t>(onion_curl_ca_bundle_start));
  struct curl_blob ca {};
  ca.data = const_cast<unsigned char *>(onion_curl_ca_bundle_start);
  ca.len = ca_size;
  ca.flags = CURL_BLOB_NOCOPY;
  curl_easy_setopt(c, CURLOPT_CAINFO_BLOB, &ca);
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
  curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, curl_write_cb);
  curl_easy_setopt(c, CURLOPT_WRITEDATA, &ctx);

  struct curl_slist *resolve = nullptr;
  const std::string host = url_host(url);
  const bool ps_host = !host.empty() && host_is_playstation(host);
  bool pinned = false;
  for (int attempt = 0; attempt < 2; ++attempt) {
    if (resolve) {
      curl_slist_free_all(resolve);
      resolve = nullptr;
    }
    if (ps_host) {
      std::string ip;
      if (resolve_bypass(host, ip, attempt > 0)) {
        const std::string entry = host + ":443:" + ip;
        resolve = curl_slist_append(resolve, entry.c_str());
        curl_easy_setopt(c, CURLOPT_RESOLVE, resolve);
        pinned = true;
        LOG_DEBUG("home_features: %s -> %s", host.c_str(), ip.c_str());
      }
    }
    out.clear();
    ctx.overflow = false;
    const CURLcode rc = curl_easy_perform(c);
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    if (rc == CURLE_OK || !pinned || attempt > 0)
      break;
    /* A pinned address can go stale (e.g. router proxy fake-IP mapping was
     * evicted). Resolve again once and retry before giving up. */
    LOG_WARN("home_features: GET %s failed with pinned address: %s (%d); "
             "retrying with fresh DNS",
             url.c_str(), curl_easy_strerror(rc), static_cast<int>(rc));
  }
  if (resolve)
    curl_slist_free_all(resolve);
  curl_easy_cleanup(c);
  if (status == 0) {
    LOG_WARN("home_features: GET %s failed (no HTTP response)", url.c_str());
    return false;
  }
  return !ctx.overflow;
}

/* ------------------------------------------------------------------ */
/* Art logo sync                                                       */
/* ------------------------------------------------------------------ */

std::string orig_dir() { return std::string(kDataDir) + "/artlogo/orig"; }

/* Cached "no logo" misses: current marker and the legacy one (re-resolved). */
constexpr const char *kNoLogoCache = "none2";
constexpr const char *kLegacyNoLogoCache = "none";

std::string trim(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' ||
                        s.back() == ' ' || s.back() == '\t'))
    s.pop_back();
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
    s.erase(s.begin());
  return s;
}

/* ---- System storefront / language ---------------------------------- */

/* The console's PSN account country (per-user registry entry
 * USER_01_16_NP_country_code) decides which PlayStation Store catalogue is
 * queried, and the system language decides the wordmark language.  Both are
 * read at sync time so changing the console region or language in Settings
 * takes effect on the next logo sync without touching config.ini. */
struct StoreLocale {
  std::string country;  /* upper-case storefront country, e.g. "CN" */
  std::string language; /* catalogue language tag, e.g. "zh-CN" */
};

constexpr long kRegSystemLanguage = 0x2020000L;
constexpr long kRegUserStride = 65536L;
constexpr long kRegUserUserId = 125829376L;
constexpr long kRegUserUserName = 125829632L;
constexpr long kRegUserNpCountry = 125874190L;

bool read_reg_int(long key, int &value) {
  int v = 0;
  if (sceRegMgrGetInt(key, &v) != 0)
    return false;
  value = v;
  return true;
}

bool read_reg_string(long key, std::string &value) {
  char buf[256];
  std::memset(buf, 0, sizeof(buf));
  if (sceRegMgrGetStr(key, buf, static_cast<int>(sizeof(buf))) != 0)
    return false;
  buf[sizeof(buf) - 1] = 0;
  value = trim(buf);
  return true;
}

bool read_system_language_enum(int &lang) {
  lang = -1;
  if (sceSystemServiceParamGetInt(1, &lang) == 0 && lang >= 0)
    return true;
  lang = -1;
  return read_reg_int(kRegSystemLanguage, lang) && lang >= 0;
}

/* PSN account country of the foreground user (falls back to the first user
 * slot with a country set).  Returns a lower-case two-letter code or "".
 * *read_ok is false only when every registry query failed (e.g. RegMgr
 * rejects the daemon because its authid is transiently elevated); an empty
 * string with *read_ok true simply means no account country is stored. */
std::string read_psn_country_code(bool *read_ok) {
  if (read_ok)
    *read_ok = false;
  int fg_uid = -1;
  const bool have_fg =
      sceUserServiceGetForegroundUser(&fg_uid) == 0 && fg_uid >= 0;
  char fg_name[64];
  std::memset(fg_name, 0, sizeof(fg_name));
  if (have_fg)
    (void)sceUserServiceGetUserName(fg_uid, fg_name, sizeof(fg_name));

  std::string first;
  bool saw_ok = false;
  bool saw_err = false;
  for (int slot = 1; slot <= 16; ++slot) {
    const long base = static_cast<long>(slot - 1) * kRegUserStride;
    std::string cc;
    if (!read_reg_string(base + kRegUserNpCountry, cc)) {
      saw_err = true;
      continue;
    }
    saw_ok = true;
    if (cc.size() != 2)
      continue;
    if (!std::isalpha(static_cast<unsigned char>(cc[0])) ||
        !std::isalpha(static_cast<unsigned char>(cc[1])))
      continue;
    if (first.empty())
      first = cc;
    if (!have_fg)
      continue;
    int slot_uid = -1;
    if (read_reg_int(base + kRegUserUserId, slot_uid) && slot_uid == fg_uid) {
      if (read_ok)
        *read_ok = true;
      return cc;
    }
    std::string slot_name;
    if (fg_name[0] &&
        read_reg_string(base + kRegUserUserName, slot_name) &&
        slot_name == fg_name) {
      if (read_ok)
        *read_ok = true;
      return cc;
    }
  }
  if (read_ok)
    *read_ok = saw_ok || !saw_err;
  return first;
}

/* SCE_SYSTEM_SERVICE_PARAM_ID_LANG value -> BCP-47 tag accepted by the
 * catalogue API.  Chinese tags are adjusted to the storefront country. */
std::string language_tag_for(int lang, const std::string &country) {
  switch (lang) {
  case 0:
    return "ja-JP";
  case 1:
    return "en-US";
  case 2:
    return "fr-FR";
  case 3:
    return "es-ES";
  case 4:
    return "de-DE";
  case 5:
    return "it-IT";
  case 6:
    return "nl-NL";
  case 7:
    return "pt-PT";
  case 8:
    return "ru-RU";
  case 9:
    return "ko-KR";
  case 10: /* Traditional Chinese */
    if (country == "TW")
      return "zh-TW";
    if (country == "HK" || country == "MO")
      return "zh-HK";
    return "zh-Hant";
  case 11: /* Simplified Chinese */
    if (country == "CN")
      return "zh-CN";
    return "zh-Hans";
  case 12:
    return "fi-FI";
  case 13:
    return "sv-SE";
  case 14:
    return "da-DK";
  case 15:
    return "nb-NO";
  case 16:
    return "pl-PL";
  case 17:
    return "pt-BR";
  case 18:
    return "en-GB";
  case 19:
    return "tr-TR";
  case 20:
    return "es-MX";
  case 21:
    return "ar-AE";
  case 22:
    return "fr-CA";
  case 23:
    return "cs-CZ";
  case 24:
    return "hu-HU";
  case 25:
    return "el-GR";
  case 26:
    return "ro-RO";
  case 27:
    return "th-TH";
  case 28:
    return "vi-VN";
  case 29:
    return "id-ID";
  default:
    return "en-US";
  }
}

/* Used when no PSN account country is stored yet (no account signed in). */
std::string default_country_for_language(int lang) {
  switch (lang) {
  case 0:
    return "JP";
  case 9:
    return "KR";
  case 10:
    return "HK";
  case 11:
    return "CN";
  case 18:
    return "GB";
  default:
    return "US";
  }
}

/* Resolve the console storefront/language.  Returns false when the queries
 * could not be answered reliably; callers must then keep their previous
 * locale instead of falling back to the US/en-US defaults, otherwise a
 * transient permission hiccup would flip every art logo to English. */
bool resolve_store_locale(StoreLocale &loc) {
  for (int attempt = 0; attempt < 3; ++attempt) {
    int lang = -1;
    const bool lang_ok = read_system_language_enum(lang);
    bool country_ok = false;
    std::string country = read_psn_country_code(&country_ok);
    LOG_DEBUG("home_features: locale raw lang=%d country='%s' ok=%d/%d", lang,
              country.c_str(), static_cast<int>(lang_ok),
              static_cast<int>(country_ok));
    if (!lang_ok || !country_ok) {
      if (attempt < 2)
        usleep(15 * 1000);
      continue;
    }
    for (char &c : country)
      c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (country.size() != 2)
      country = default_country_for_language(lang);
    loc.country = country;
    loc.language = language_tag_for(lang, country);
    return true;
  }
  return false;
}

/* Cache is keyed by storefront + language: logos are localised (each
 * storefront/language can serve a different wordmark), so switching the
 * console region or language gets a fresh cache namespace. */
std::string cache_dir(const StoreLocale &loc) {
  return std::string(kDataDir) + "/artlogo/cache_locale/" + loc.country + "_" +
         loc.language;
}

/* Extract the LOGO url of the default "en-US" localizedMedia block, if any.
 * Returns an empty string when the payload has none. */
std::string default_en_logo_from_json(const cJSON *root) {
  const cJSON *lm = cJSON_GetObjectItemCaseSensitive(root, "localizedMedia");
  const cJSON *md =
      lm ? cJSON_GetObjectItemCaseSensitive(lm, "metadata") : nullptr;
  const cJSON *en =
      md ? cJSON_GetObjectItemCaseSensitive(md, "en-US") : nullptr;
  const cJSON *images =
      en ? cJSON_GetObjectItemCaseSensitive(en, "images") : nullptr;
  const cJSON *img = nullptr;
  cJSON_ArrayForEach(img, images) {
    const cJSON *type = cJSON_GetObjectItemCaseSensitive(img, "type");
    const cJSON *addr = cJSON_GetObjectItemCaseSensitive(img, "url");
    if (cJSON_IsString(type) && cJSON_IsString(addr) &&
        std::strcmp(type->valuestring, "LOGO") == 0)
      return addr->valuestring;
  }
  return std::string();
}

bool logo_url_from_json(const std::string &json, std::string &url_out,
                        bool prefer_localized) {
  cJSON *root = cJSON_ParseWithLength(json.data(), json.size());
  if (!root)
    return false;
  static const char kImagePrefix[] =
      "https://image.api.playstation.com/";
  const cJSON *media = cJSON_GetObjectItemCaseSensitive(root, "media");
  const cJSON *images =
      media ? cJSON_GetObjectItemCaseSensitive(media, "images") : nullptr;
  std::string fallback;
  std::vector<std::string> logos;
  const cJSON *img = nullptr;
  cJSON_ArrayForEach(img, images) {
    const cJSON *type = cJSON_GetObjectItemCaseSensitive(img, "type");
    const cJSON *addr = cJSON_GetObjectItemCaseSensitive(img, "url");
    if (!cJSON_IsString(type) || !cJSON_IsString(addr) ||
        std::strncmp(addr->valuestring, kImagePrefix,
                     sizeof(kImagePrefix) - 1) != 0) {
      continue;
    }
    if (std::strcmp(type->valuestring, "LOGO") == 0) {
      logos.emplace_back(addr->valuestring);
    } else if (fallback.empty() &&
               std::strcmp(type->valuestring, "APPLICATION_LOGO") == 0) {
      /* Store applications (e.g. YouTube) publish APPLICATION_LOGO instead of
       * the game-style LOGO; keep it as a fallback for concepts without LOGO. */
      fallback = addr->valuestring;
    }
  }
  bool found = false;
  if (!logos.empty()) {
    url_out = logos.front();
    found = true;
    /* Some storefronts (e.g. TW/zh-TW) list the default English wordmark
     * first and the localized one second.  For a localized (Chinese)
     * request, skip the en-US localizedMedia logo when another LOGO
     * candidate exists, otherwise the home screen shows the English
     * PHANTOM BLADE ZERO wordmark instead of the Chinese calligraphy. */
    if (prefer_localized && logos.size() > 1) {
      const std::string en_logo = default_en_logo_from_json(root);
      if (!en_logo.empty()) {
        for (const std::string &u : logos) {
          if (u != en_logo) {
            url_out = u;
            break;
          }
        }
      }
    }
  } else if (!fallback.empty()) {
    url_out = fallback;
    found = true;
  }
  cJSON_Delete(root);
  return found;
}

/* Returns true when the lookup completed (url may be empty = no logo). */
bool lookup_logo_url(long concept_id, const StoreLocale &loc,
                     std::string &url_out) {
  url_out.clear();
  const std::string cdir = cache_dir(loc);
  const std::string cpath = cdir + "/" + std::to_string(concept_id) + ".txt";
  if (file_exists(cpath)) {
    std::string cached;
    if (read_file(cpath, cached, 2048)) {
      cached = trim(cached);
      if (!cached.empty() && cached != kNoLogoCache &&
          cached != kLegacyNoLogoCache) {
        url_out = cached;
        return true;
      }
      /* Only the current marker is honoured as a cached miss; the legacy
       * "none" marker is re-resolved once so concepts that gained an
       * APPLICATION_LOGO logo are picked up immediately. */
      if (cached == kNoLogoCache) {
        struct stat st {};
        if (stat(cpath.c_str(), &st) == 0 &&
            time(nullptr) - st.st_mtime < kNoneRetrySeconds)
          return true;
      }
    }
  }

  /* Primary query follows the console: PSN account country (storefront) and
   * system language.  Fallbacks cover titles the local storefront does not
   * list; Chinese systems try the other Chinese storefronts before the
   * English/Japanese ones so a localised wordmark is preferred. */
  std::vector<std::pair<std::string, std::string>> stores;
  stores.emplace_back(loc.country, loc.language);
  const bool chinese = loc.language.compare(0, 2, "zh") == 0;
  static const char *kFallbacks[][2] = {
      {"US", "en-US"}, {"GB", "en-GB"}, {"JP", "ja-JP"}};
  if (chinese) {
    static const char *kChineseFallbacks[][2] = {{"HK", "zh-HK"},
                                                 {"TW", "zh-TW"}};
    for (const auto &fb : kChineseFallbacks) {
      if (loc.country == fb[0] && loc.language == fb[1])
        continue;
      stores.emplace_back(fb[0], fb[1]);
    }
  }
  for (const auto &fb : kFallbacks) {
    if (loc.country == fb[0] && loc.language == fb[1])
      continue;
    stores.emplace_back(fb[0], fb[1]);
  }

  std::string found;
  bool saw_error = false;
  for (const auto &store : stores) {
    char url[256];
    std::snprintf(url, sizeof(url),
                  "https://m.np.playstation.com/api/catalog/v2/concepts/%ld"
                  "?country=%s&language=%s&age=99",
                  concept_id, store.first.c_str(), store.second.c_str());
    std::string body;
    long status = 0;
    if (!http_get(url, body, status, kMaxJsonBytes)) {
      /* Transport failure: do not cache, try again later. */
      return false;
    }
    if (status == 200) {
      if (logo_url_from_json(body, found,
                             loc.language.compare(0, 2, "zh") == 0))
        break;
    } else if (status != 404) {
      /* Unsupported language/country pair or store error: try the next
       * candidate, but remember not to cache a miss from this run. */
      saw_error = true;
      LOG_DEBUG("home_features: concept %ld %s/%s returned HTTP %ld",
                concept_id, store.first.c_str(), store.second.c_str(), status);
    }
  }
  if (found.empty() && saw_error)
    return false;
  mkdir_p(cdir);
  const std::string line = found.empty() ? kNoLogoCache : found;
  (void)write_file_atomic(cpath, line.data(), line.size());
  url_out = found;
  if (found.empty())
    LOG_INFO("home_features: concept %ld has no store logo (%s/%s)",
             concept_id, loc.country.c_str(), loc.language.c_str());
  return true;
}

std::string appmeta_folder(const std::string &tid) {
  static const char *kRoots[] = {"/user/appmeta", "/user/appmeta/external"};
  for (const char *root : kRoots) {
    const std::string p = std::string(root) + "/" + tid;
    if (dir_exists(p))
      return p;
  }
  return {};
}

bool title_id_ok(const std::string &tid) {
  if (tid.size() != 9)
    return false;
  for (char c : tid) {
    if (!std::isalnum(static_cast<unsigned char>(c)))
      return false;
  }
  return true;
}

bool is_store_title(const std::string &tid, long concept_id) {
  if (concept_id <= 0)
    return false;
  if (tid.compare(0, 4, "PPSA") != 0 && tid.compare(0, 4, "CUSA") != 0)
    return false;
  const long own = std::strtol(tid.c_str() + 4, nullptr, 10);
  return concept_id != own;
}

int restore_all_logos() {
  ScopedFullAuth auth;
  int restored = 0;
  DIR *dir = opendir(orig_dir().c_str());
  if (!dir)
    return 0;
  std::vector<std::string> ids;
  while (struct dirent *e = readdir(dir)) {
    const std::string name = e->d_name;
    if (name.size() == 13 && name.compare(9, 4, ".txt") == 0 &&
        title_id_ok(name.substr(0, 9)))
      ids.push_back(name.substr(0, 9));
  }
  closedir(dir);
  if (ids.empty())
    return 0;

  sqlite3 *db = nullptr;
  if (sqlite3_open_v2(kAppDb, &db, SQLITE_OPEN_READWRITE, nullptr) !=
      SQLITE_OK) {
    if (db)
      sqlite3_close(db);
    return 0;
  }
  sqlite3_busy_timeout(db, 5000);

  for (const std::string &tid : ids) {
    std::string orig;
    (void)read_file(orig_dir() + "/" + tid + ".txt", orig, 4096);
    orig = trim(orig);

    sqlite3_stmt *st = nullptr;
    if (sqlite3_prepare_v2(
            db,
            "UPDATE tbl_conceptmetadata SET logoImageInfo="
            "(CASE WHEN ?1='' THEN NULL ELSE ?1 END) WHERE localConceptId="
            "(SELECT localConceptId FROM tbl_contentinfo WHERE titleId=?2)",
            -1, &st, nullptr) == SQLITE_OK) {
      sqlite3_bind_text(st, 1, orig.c_str(), -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(st, 2, tid.c_str(), -1, SQLITE_TRANSIENT);
      (void)sqlite3_step(st);
    }
    sqlite3_finalize(st);

    const std::string folder = appmeta_folder(tid);
    if (!folder.empty()) {
      const std::string logo = folder + "/logo.png";
      const std::string bak = logo + ".onionbak";
      if (file_exists(bak))
        (void)rename(bak.c_str(), logo.c_str());
      else
        (void)unlink(logo.c_str());
    }
    (void)unlink((orig_dir() + "/" + tid + ".txt").c_str());
    (void)unlink((orig_dir() + "/" + tid + ".url").c_str());
    ++restored;
    LOG_INFO("home_features: restored logo for %s", tid.c_str());
  }
  sqlite3_close(db);
  return restored;
}

/* Some store logo assets are WebP (RIFF/WEBP) even though the URL ends .png;
 * the home screen wants a real PNG, so decode and re-encode here. */
bool convert_webp_to_png(const std::string &in, std::string &out) {
  if (in.size() < 16 || in.compare(0, 4, "RIFF") != 0 ||
      in.compare(8, 4, "WEBP") != 0)
    return false;
  int w = 0;
  int h = 0;
  if (!WebPGetInfo(reinterpret_cast<const uint8_t *>(in.data()), in.size(), &w,
                   &h) ||
      w <= 0 || h <= 0 || w > 4096 || h > 2048)
    return false;
  uint8_t *rgba =
      WebPDecodeRGBA(reinterpret_cast<const uint8_t *>(in.data()), in.size(),
                     &w, &h);
  if (!rgba)
    return false;
  png_image image {};
  image.version = PNG_IMAGE_VERSION;
  image.width = static_cast<png_uint_32>(w);
  image.height = static_cast<png_uint_32>(h);
  image.format = PNG_FORMAT_RGBA;
  png_alloc_size_t size = 0;
  bool ok = png_image_write_to_memory(&image, nullptr, &size, 0, rgba, 0,
                                      nullptr) != 0 &&
            size > 0;
  if (ok) {
    out.resize(size);
    image.warning_or_error = 0;
    ok = png_image_write_to_memory(&image, out.data(), &size, 0, rgba, 0,
                                   nullptr) != 0;
    if (ok)
      out.resize(size);
  }
  WebPFree(rgba);
  if (ok)
    LOG_DEBUG("home_features: converted WebP logo %dx%d to PNG", w, h);
  return ok;
}

int apply_logos(const StoreLocale &loc) {
  if (!dir_exists("/system_data/priv/mms"))
    return 0;
  mkdir_p(orig_dir());
  mkdir_p(cache_dir(loc));
  /* Fresh lookups per sync so router/proxy DNS mappings are current. */
  clear_resolve_cache();

  struct Row {
    std::string tid;
    std::string local_cid;
    std::string logo_info;
    long concept_id = 0;
  };
  std::vector<Row> rows;
  {
    /* app.db lives under /system_data/priv/mms: elevate only for this short
     * read, never across the store/DNS/HTTP phase below.  Holding the shared
     * full-auth guard during network I/O also blocks ptrace toolbox injection
     * (same guard) for as long as a request hangs. */
    ScopedFullAuth auth;
    sqlite3 *db = nullptr;
    if (sqlite3_open_v2(kAppDb, &db, SQLITE_OPEN_READWRITE, nullptr) !=
        SQLITE_OK) {
      if (db)
        sqlite3_close(db);
      return 0;
    }
    sqlite3_busy_timeout(db, 5000);
    sqlite3_stmt *st = nullptr;
    if (sqlite3_prepare_v2(
            db,
            "SELECT c.titleId, m.localConceptId, IFNULL(m.logoImageInfo,''), "
            "IFNULL(m.conceptId,0) FROM tbl_contentinfo c JOIN "
            "tbl_conceptmetadata m ON m.localConceptId=c.localConceptId",
            -1, &st, nullptr) == SQLITE_OK) {
      while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *t = sqlite3_column_text(st, 0);
        const unsigned char *l = sqlite3_column_text(st, 1);
        const unsigned char *v = sqlite3_column_text(st, 2);
        if (!t || !l)
          continue;
        Row r;
        r.tid = reinterpret_cast<const char *>(t);
        r.local_cid = reinterpret_cast<const char *>(l);
        r.logo_info = v ? reinterpret_cast<const char *>(v) : "";
        r.concept_id = static_cast<long>(sqlite3_column_int64(st, 3));
        rows.push_back(std::move(r));
      }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
  }

  struct Job {
    const Row *row = nullptr;
    std::string target;
    std::string orig_path;
    std::string url_path;
    std::string orig_info;
    bool ours = false;
    bool points_to_us = false;
    bool ready = false;
    std::string url;
    std::string png;
  };
  std::vector<Job> jobs;
  for (const Row &r : rows) {
    if (!title_id_ok(r.tid) || !is_store_title(r.tid, r.concept_id))
      continue;
    const std::string folder = appmeta_folder(r.tid);
    if (folder.empty())
      continue;
    Job j;
    j.row = &r;
    j.target = folder + "/logo.png";
    j.orig_path = orig_dir() + "/" + r.tid + ".txt";
    j.url_path = orig_dir() + "/" + r.tid + ".url";
    j.orig_info = r.logo_info;
    j.ours = file_exists(j.orig_path);
    j.points_to_us = r.logo_info.compare(0, j.target.size(), j.target) == 0 &&
                     file_exists(j.target);
    if (j.points_to_us && !j.ours)
      continue; /* the page already points at that file: leave it alone */
    if (!j.ours && !r.logo_info.empty())
      continue; /* the page already has its own logo: leave it alone */
    jobs.push_back(std::move(j));
  }
  if (jobs.empty())
    return 0;

  ensure_curl();

  struct JobQueue {
    std::vector<Job> *jobs = nullptr;
    const StoreLocale *loc = nullptr;
    std::atomic<size_t> next{0};
  };
  JobQueue queue;
  queue.jobs = &jobs;
  queue.loc = &loc;
  auto run_jobs = [](void *arg) -> void * {
    auto *q = static_cast<JobQueue *>(arg);
    for (;;) {
      const size_t i = q->next.fetch_add(1);
      if (i >= q->jobs->size())
        break;
      Job &j = (*q->jobs)[i];

      std::string url;
      if (!lookup_logo_url(j.row->concept_id, *q->loc, url) || url.empty())
        continue;

      /* Already applied from this exact store URL: nothing to refresh.  A
       * different URL (e.g. storefront switched to HK) re-downloads and bumps
       * the ts= so the home screen reloads the image. */
      if (j.points_to_us) {
        std::string applied_url;
        if (read_file(j.url_path, applied_url, 2048) &&
            trim(applied_url) == url)
          continue;
      }

      std::string png;
      long status = 0;
      if (!http_get(url, png, status, kMaxLogoBytes) || status != 200) {
        LOG_WARN("home_features: logo download failed for %s (status %ld)",
                 j.row->tid.c_str(), status);
        continue;
      }
      bool is_png = png.size() > 64 &&
                    png.compare(0, 8, "\x89PNG\r\n\x1a\n", 8) == 0;
      if (!is_png) {
        std::string converted;
        if (convert_webp_to_png(png, converted)) {
          png.swap(converted);
          is_png = png.size() > 64 &&
                   png.compare(0, 8, "\x89PNG\r\n\x1a\n", 8) == 0;
        }
      }
      if (!is_png) {
        LOG_WARN("home_features: logo for %s is not PNG/WebP (%zu bytes)",
                 j.row->tid.c_str(), png.size());
        continue;
      }
      j.url = std::move(url);
      j.png = std::move(png);
      j.ready = true;
    }
    return nullptr;
  };

  /* Store lookups and image downloads dominate a cold sync (seconds each,
   * previously serial).  Fan them out over a few workers; app.db updates
   * stay serial below. */
  const size_t worker_count = std::min<size_t>(4, jobs.size());
  void *(*run_jobs_fn)(void *) = run_jobs;
  std::vector<pthread_t> threads;
  threads.reserve(worker_count > 0 ? worker_count - 1 : 0);
  for (size_t t = 1; t < worker_count; ++t) {
    pthread_t th {};
    if (pthread_create(&th, nullptr, run_jobs_fn, &queue) == 0)
      threads.push_back(th);
  }
  (void)run_jobs_fn(&queue);
  for (pthread_t th : threads)
    (void)pthread_join(th, nullptr);

  int applied = 0;
  for (Job &j : jobs) {
    if (!j.ready)
      continue;
    /* Only the local user-data/app.db phase needs the full authid; the
     * downloads above already completed without holding the guard. */
    {
      ScopedFullAuth auth;
      if (!j.ours) {
        if (!write_file_atomic(j.orig_path, j.orig_info.data(),
                               j.orig_info.size())) {
          LOG_ERROR("home_features: cannot record original logo info for %s",
                    j.row->tid.c_str());
          continue;
        }
        const std::string bak = j.target + ".onionbak";
        if (file_exists(j.target) && !file_exists(bak))
          (void)rename(j.target.c_str(), bak.c_str());
      }
      if (!write_file_atomic(j.target, j.png.data(), j.png.size())) {
        LOG_ERROR("home_features: cannot write %s", j.target.c_str());
        continue;
      }
      (void)write_file_atomic(j.url_path, j.url.data(), j.url.size());
      const std::string value =
          j.target + "?ts=" +
          std::to_string(static_cast<long long>(time(nullptr)));
      bool updated = false;
      sqlite3 *db = nullptr;
      if (sqlite3_open_v2(kAppDb, &db, SQLITE_OPEN_READWRITE, nullptr) ==
          SQLITE_OK) {
        sqlite3_busy_timeout(db, 5000);
        sqlite3_stmt *st = nullptr;
        if (sqlite3_prepare_v2(
                db,
                "UPDATE tbl_conceptmetadata SET logoImageInfo=?1 WHERE "
                "localConceptId=?2",
                -1, &st, nullptr) == SQLITE_OK) {
          sqlite3_bind_text(st, 1, value.c_str(), -1, SQLITE_TRANSIENT);
          sqlite3_bind_text(st, 2, j.row->local_cid.c_str(), -1,
                            SQLITE_TRANSIENT);
          updated = sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db) > 0;
        }
        sqlite3_finalize(st);
        sqlite3_close(db);
      }
      if (updated) {
        ++applied;
        LOG_INFO("home_features: art logo applied for %s (%s)",
                 j.row->tid.c_str(), j.url.c_str());
      } else {
        LOG_WARN("home_features: logo db update failed for %s",
                 j.row->tid.c_str());
      }
    }
  }
  return applied;
}

/* ------------------------------------------------------------------ */
/* Worker thread                                                       */
/* ------------------------------------------------------------------ */

struct WorkerState {
  pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
  pthread_t thread{};
  bool started = false;
  bool stop = false;
  bool pending_welcome = false;
  bool pending_restart = false;
  bool pending_logo = false;
  bool pending_check = false;
};

WorkerState g_worker;
std::atomic_bool g_stopping{false};

/* Poll for the SceShellUI instance the system respawns after we kill the old
 * one.  Returns the new PID (>1) or -1 on timeout / daemon shutdown. */
int wait_for_shellui_respawn(int old_pid, uint32_t timeout_ms) {
  const uint32_t step_ms = 250;
  for (uint32_t waited = 0; waited <= timeout_ms; waited += step_ms) {
    if (g_stopping.load()) {
      return -1;
    }
    const int pid = get_shellui_pid();
    if (pid > 1 && pid != old_pid && isProcessAlive(pid)) {
      return pid;
    }
    usleep(step_ms * 1000);
  }
  return -1;
}

uint64_t monotonic_ms() noexcept {
  struct timespec ts {};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return 0;
  return static_cast<uint64_t>(ts.tv_sec) * 1000ull +
         static_cast<uint64_t>(ts.tv_nsec / 1000000ull);
}

/* How often the art logo state is re-checked while enabled. */
constexpr uint64_t kLogoPeriodicMs = 5 * 60 * 1000;

/* A console language change neither rewrites app.db nor respawns SceShellUI,
 * so the vnode / respawn events never fire for it and the old 5 minute
 * fallback delayed the wordmark refresh by minutes.  While art logos are
 * enabled, wake the worker once per second to read only the system language
 * parameter (one syscall, no I/O).  Two consecutive readings must disagree
 * with the last seen value so a transient result during a ptrace window
 * cannot trigger a refresh.  Database checks stay event-driven. */
constexpr uint64_t kLocalePollMs = 1000;
constexpr uint32_t kLocaleConfirmPolls = 2;

/* Ask the injected ShellUI toolbox to reload the home scene
 * (NPXS40002 ReloadApp).  The reload re-reads app.db, so a Welcome Hub
 * visibility change shows up without killing SceShellUI: no black screen and
 * the toolbox stays injected.  Signal is a monotonic counter in a tiny
 * /system_tmp file polled by ShellUI's render tick. */
bool request_shellui_home_reload() {
  const std::string path = ONION_SYSTEM_TMP_HOME_RELOAD_REQ;
  mkdir_p(ONION_SYSTEM_TMP_ROOT);
  unsigned long long seq = 0;
  std::string cur;
  if (read_file(path, cur, 60)) {
    char *end = nullptr;
    const unsigned long long v = strtoull(cur.c_str(), &end, 10);
    if (end != cur.c_str())
      seq = v;
  }
  const std::string next = std::to_string(seq + 1) + "\n";
  if (!write_file_atomic(path, next.data(), next.size())) {
    LOG_WARN("home_features: cannot write %s", path.c_str());
    return false;
  }
  LOG_DEBUG("home_features: ShellUI home reload requested (seq=%llu)",
            seq + 1);
  return true;
}

/* How long to wait after asking ShellUI to reload the home scene before
 * checking whether the system immediately re-hid the welcome hub again. */
constexpr uint32_t kSoftReloadVerifyMs = 2500;

/* Wake the worker for an event-driven re-check (app.db changed, ShellUI
 * respawned, console resumed).  Safe from any thread; never touches I/O. */
void wake_worker_check() noexcept {
  pthread_mutex_lock(&g_worker.mu);
  g_worker.pending_check = true;
  pthread_cond_broadcast(&g_worker.cv);
  pthread_mutex_unlock(&g_worker.mu);
}

/* Runs on the housekeeping kqueue thread when app.db is written: debounce a
 * burst of SQLite writes, then wake the worker to inspect the database. */
void on_app_db_vnode(uintptr_t, uint32_t, void *) noexcept {
  (void)onion::daemon::housekeeping::reactor().set_oneshot_timer(
      onion::daemon::housekeeping::kTimerHomeDbDebounce, 250,
      [](uintptr_t, void *) { wake_worker_check(); }, nullptr);
}

/* Kill SceShellUI and wait for the system to respawn it, then re-activate the
 * toolbox.  Last-resort refresh: costs a multi-second black screen. */
void restart_shellui_for_toolbox() {
  /* Give the toolbox/settings reply time to finish before ShellUI dies. */
  usleep(1200 * 1000);
  const int pid = get_shellui_pid();
  if (pid <= 1)
    return;
  LOG_INFO("home_features: restarting SceShellUI pid=%d", pid);
  force_kill_proc(pid);
  /* The system respawns SceShellUI, but the SysCore EXEC event does not
   * reliably reach the toolbox recovery path (e.g. the new PID's exec
   * identity is not recognised).  Wait for the replacement and ask for
   * toolbox recovery explicitly; the recovery scheduler dedups with any
   * SysCore-triggered job for the same PID. */
  const int new_pid = wait_for_shellui_respawn(pid, 30000);
  if (new_pid > 1) {
    LOG_INFO("home_features: SceShellUI respawned pid=%d (old=%d); "
             "requesting toolbox recovery",
             new_pid, pid);
    toolbox_on_shellui_respawn(new_pid);
  } else if (!g_stopping.load()) {
    LOG_WARN("home_features: SceShellUI did not respawn within 30s "
             "(old pid=%d)",
             pid);
  }
}

void *worker_main(void *) {
  uint64_t last_logo_sync_ms = 0;
  StoreLocale last_loc;
  bool last_loc_valid = false;
  int lang_seen = -1;
  uint32_t lang_diff_polls = 0;
  for (;;) {
    bool do_welcome = false;
    bool do_restart = false;
    bool do_logo = false;
    bool do_check = false;
    bool tick = false;
    bool watchdog_repair = false;
    bool poll_locale = false;
    pthread_mutex_lock(&g_worker.mu);
    if (!g_worker.stop && !g_worker.pending_welcome &&
        !g_worker.pending_logo && !g_worker.pending_check) {
      /* Event-driven: wait for a settings change, an app.db vnode event or a
       * ShellUI respawn.  The timeout is sliced to kLocalePollMs for the
       * cheap language probe; the full periodic fallback (art-logo refresh /
       * last-resort welcome-hub self-heal) still runs every 5 minutes. */
      uint64_t wait_ms = kLogoPeriodicMs;
      if (last_logo_sync_ms != 0) {
        const uint64_t now_ms = monotonic_ms();
        if (now_ms > last_logo_sync_ms &&
            now_ms - last_logo_sync_ms < kLogoPeriodicMs)
          wait_ms = kLogoPeriodicMs - (now_ms - last_logo_sync_ms);
      }
      if (wait_ms > kLocalePollMs)
        wait_ms = kLocalePollMs;
      struct timespec ts {};
      clock_gettime(CLOCK_REALTIME, &ts);
      ts.tv_sec += static_cast<time_t>((wait_ms + 999) / 1000);
      const int rc = pthread_cond_timedwait(&g_worker.cv, &g_worker.mu, &ts);
      if (rc == ETIMEDOUT) {
        poll_locale = true;
        const uint64_t now_ms = monotonic_ms();
        if (last_logo_sync_ms == 0 ||
            now_ms - last_logo_sync_ms >= kLogoPeriodicMs)
          tick = true;
      }
    }
    if (g_worker.stop) {
      pthread_mutex_unlock(&g_worker.mu);
      break;
    }
    do_welcome = g_worker.pending_welcome;
    do_restart = g_worker.pending_restart;
    do_logo = g_worker.pending_logo;
    do_check = g_worker.pending_check;
    const bool explicit_work =
        do_welcome || do_logo || do_restart || do_check;
    g_worker.pending_welcome = false;
    g_worker.pending_restart = false;
    g_worker.pending_logo = false;
    g_worker.pending_check = false;
    pthread_mutex_unlock(&g_worker.mu);

    const onion::Settings s = g_settings.snapshot();
    if (daemon_power_state_get() != DaemonPowerState::Working) {
      /* Never write app.db while the console is suspended, resuming or
       * shutting down: a write cut short at a power transition (hot journal)
       * makes the system report a corrupted database and rebuild it on the
       * next boot.  Keep the request pending and retry when WORKING again. */
      if (explicit_work) {
        pthread_mutex_lock(&g_worker.mu);
        if (do_welcome)
          g_worker.pending_welcome = true;
        if (do_restart)
          g_worker.pending_restart = true;
        if (do_logo)
          g_worker.pending_logo = true;
        if (do_check)
          g_worker.pending_check = true;
        pthread_mutex_unlock(&g_worker.mu);
      }
      usleep(1000 * 1000);
      continue;
    }

    if (poll_locale && s.art_logo_enabled && !do_logo) {
      int lang_now = -1;
      if (sceSystemServiceParamGetInt(1, &lang_now) == 0 && lang_now >= 0) {
        if (lang_seen < 0) {
          lang_seen = lang_now;
          lang_diff_polls = 0;
        } else if (lang_now != lang_seen) {
          if (++lang_diff_polls >= kLocaleConfirmPolls) {
            LOG_INFO("home_features: system language changed %d -> %d; "
                     "checking art logos",
                     lang_seen, lang_now);
            lang_seen = lang_now;
            lang_diff_polls = 0;
            do_check = true;
          }
        } else {
          lang_diff_polls = 0;
        }
      }
    }

    const bool check_now = do_check || tick;
    if (!do_welcome && check_now && s.welcome_hub_enabled) {
      bool need = false;
      {
        std::lock_guard<std::mutex> lock(g_db_mu);
        need = welcome_hub_needs_repair_locked();
      }
      if (need) {
        LOG_INFO("home_features: welcome hub hidden by the system; repairing");
        do_welcome = true;
        do_restart = true;
        watchdog_repair = true;
      }
    }

    if (!do_logo && check_now && s.art_logo_enabled) {
      StoreLocale cur{};
      if (resolve_store_locale(cur)) {
        if (last_loc_valid && (cur.country != last_loc.country ||
                               cur.language != last_loc.language)) {
          LOG_INFO("home_features: storefront changed %s/%s -> %s/%s; "
                   "refreshing art logos now",
                   last_loc.country.c_str(), last_loc.language.c_str(),
                   cur.country.c_str(), cur.language.c_str());
          do_logo = true;
        } else if (tick) {
          const uint64_t now_ms = monotonic_ms();
          if (now_ms - last_logo_sync_ms >= kLogoPeriodicMs)
            do_logo = true;
        }
      } else if (tick) {
        /* Keep the periodic fallback alive even if this probe failed. */
        const uint64_t now_ms = monotonic_ms();
        if (now_ms - last_logo_sync_ms >= kLogoPeriodicMs)
          do_logo = true;
      }
    }

    bool tick_logo_soon = false;
    if (do_welcome) {
      bool changed = false;
      bool ok = false;
      {
        std::lock_guard<std::mutex> lock(g_db_mu);
        ok = welcome_hub_apply_locked(s.welcome_hub_enabled, &changed);
      }
      if (ok) {
        LOG_INFO("home_features: welcome hub %s (changed=%d)",
                 s.welcome_hub_enabled ? "enabled" : "disabled", changed);
        const bool user_change = do_restart && !watchdog_repair;
        if (changed && user_change) {
          onion_notify(true, s.welcome_hub_enabled
                                ? "notify.welcome_hub.enabled"
                                : "notify.welcome_hub.disabled");
        }
        if (changed) {
          /* A system-triggered reset (e.g. after a language change, or when
           * another app is registered on the home screen, as DoggoPan does on
           * every launch) rewrites app.db icon rows and wipes logoImageInfo
           * together with the hub visibility.  Re-apply the art logos right
           * away instead of waiting for the next periodic (5 min) sync,
           * otherwise the old-language wordmark stays on screen for minutes. */
          if (s.art_logo_enabled)
            tick_logo_soon = true;
          /* Soft refresh first: the injected ShellUI toolbox reloads the home
           * scene (NPXS40002) and re-reads app.db, so the change shows up
           * without killing SceShellUI (no black screen, no toolbox loss).
           * The hub row is re-hidden every time the system rewrites the home
           * content, so a kill per repair would black-screen the console on
           * each such event (e.g. loading DoggoPan).  If the system re-hides
           * the row again right after the reload, fall back to a restart. */
          bool soft_ok = false;
          if (do_restart && request_shellui_home_reload()) {
            usleep(kSoftReloadVerifyMs * 1000);
            bool still_hidden = true;
            {
              std::lock_guard<std::mutex> lock(g_db_mu);
              still_hidden = welcome_hub_needs_repair_locked();
            }
            if (!still_hidden) {
              soft_ok = true;
              LOG_INFO("home_features: home scene reloaded by toolbox; "
                       "SceShellUI restart skipped");
            } else {
              LOG_WARN("home_features: welcome hub hidden again right after "
                       "soft reload; falling back to SceShellUI restart");
            }
          }
          if (!soft_ok && do_restart)
            restart_shellui_for_toolbox();
        }
      } else {
        LOG_ERROR("home_features: welcome hub apply failed");
        onion_notify(true, "notify.welcome_hub.failed");
      }
    }

    if (tick_logo_soon && !do_logo && s.art_logo_enabled)
      do_logo = true;

    if (do_logo) {
      last_logo_sync_ms = monotonic_ms();
      int n = 0;
      /* The registry/system-service queries used to detect the storefront
       * need the daemon's own credentials: resolve the locale before
       * elevating to the full authid required for app.db/user writes. */
      StoreLocale loc;
      bool have_loc = false;
      if (s.art_logo_enabled) {
        if (resolve_store_locale(loc)) {
          last_loc = loc;
          last_loc_valid = true;
          have_loc = true;
          LOG_INFO("home_features: art logo storefront %s/%s",
                   loc.country.c_str(), loc.language.c_str());
        } else if (last_loc_valid) {
          loc = last_loc;
          have_loc = true;
          LOG_WARN("home_features: storefront query failed; keeping last "
                   "locale %s/%s",
                   loc.country.c_str(), loc.language.c_str());
        } else {
          LOG_WARN("home_features: storefront query failed; skipping art "
                   "logo sync");
        }
      }
      {
        std::lock_guard<std::mutex> lock(g_db_mu);
        if (s.art_logo_enabled && have_loc) {
          n = apply_logos(loc);
          LOG_DEBUG("home_features: art logo sync applied %d", n);
        } else if (!s.art_logo_enabled) {
          n = restore_all_logos();
          if (n > 0)
            LOG_INFO("home_features: restored %d art logo(s)", n);
        }
      }
      /* The home scene read app.db before this sync finished; ask the toolbox
       * to reload it so freshly applied logos show up without waiting for a
       * manual restart.  A no-op when nothing changed (n == 0). */
      if (s.art_logo_enabled && have_loc && n > 0 &&
          request_shellui_home_reload())
        LOG_DEBUG("home_features: home scene reload requested after logo sync");
      (void)n;
    }
  }
  return nullptr;
}

} // namespace

bool welcome_hub_apply(bool enabled, bool *changed) {
  std::lock_guard<std::mutex> lock(g_db_mu);
  return welcome_hub_apply_locked(enabled, changed);
}

int art_logo_sync(bool enabled) {
  std::lock_guard<std::mutex> lock(g_db_mu);
  if (!enabled)
    return restore_all_logos();
  StoreLocale loc{};
  if (!resolve_store_locale(loc))
    return 0;
  return apply_logos(loc);
}

bool start() noexcept {
  /* Record the daemon's native authid before any elevation happens so the
   * shared guard can heal a lost restore instead of treating the elevated
   * value as the baseline. */
  onion_auth_guard_init();
  pthread_mutex_lock(&g_worker.mu);
  if (g_worker.started) {
    pthread_mutex_unlock(&g_worker.mu);
    return true;
  }
  g_worker.stop = false;
  g_stopping.store(false);
  const int rc =
      pthread_create(&g_worker.thread, nullptr, worker_main, nullptr);
  if (rc != 0) {
    pthread_mutex_unlock(&g_worker.mu);
    LOG_ERROR("home_features: worker thread create failed (%d)", rc);
    return false;
  }
  g_worker.started = true;
  pthread_mutex_unlock(&g_worker.mu);
  /* Watch app.db so a system rewrite (new home entry, ...) wakes the worker
   * immediately instead of waiting for a periodic poll (language changes are
   * picked up by the lightweight system-language probe in worker_main).  The
   * reactor auto-reopens the watch if the database file is recreated. */
  const bool db_watch =
      onion::daemon::housekeeping::reactor().set_vnode_watch(
          onion::daemon::housekeeping::kVnodeAppDb, kAppDb,
          /*is_directory=*/false,
          onion::lifecycle::KqueueReactor::kDefaultVnodeFlags, on_app_db_vnode,
          nullptr, /*ensure_dir=*/false, /*auto_reopen_ms=*/1000);
  LOG_INFO("home_features: app.db vnode watch %s",
           db_watch ? "active" : "unavailable");
  return true;
}

void stop() noexcept {
  pthread_mutex_lock(&g_worker.mu);
  if (!g_worker.started) {
    pthread_mutex_unlock(&g_worker.mu);
    return;
  }
  g_worker.stop = true;
  g_stopping.store(true);
  pthread_cond_broadcast(&g_worker.cv);
  const pthread_t th = g_worker.thread;
  g_worker.started = false;
  pthread_mutex_unlock(&g_worker.mu);
  (void)pthread_join(th, nullptr);
  onion::daemon::housekeeping::reactor().remove_vnode_watch(
      onion::daemon::housekeeping::kVnodeAppDb);
  onion::daemon::housekeeping::reactor().cancel_timer(
      onion::daemon::housekeeping::kTimerHomeDbDebounce);
}

void notify_system_event() noexcept { wake_worker_check(); }

void notify_settings(const onion::Settings &previous,
                     const onion::Settings &next, bool was_loaded) noexcept {
  const bool wh_changed =
      !was_loaded || previous.welcome_hub_enabled != next.welcome_hub_enabled;
  const bool logo_changed =
      !was_loaded || previous.art_logo_enabled != next.art_logo_enabled;
  const bool restart_ui =
      was_loaded && previous.welcome_hub_enabled != next.welcome_hub_enabled;
  const bool want_logo = logo_changed || next.art_logo_enabled;
  if (!wh_changed && !want_logo)
    return;

  pthread_mutex_lock(&g_worker.mu);
  if (wh_changed) {
    g_worker.pending_welcome = true;
    if (restart_ui)
      g_worker.pending_restart = true;
  }
  if (want_logo)
    g_worker.pending_logo = true;
  pthread_cond_broadcast(&g_worker.cv);
  pthread_mutex_unlock(&g_worker.mu);
}

} // namespace onion::daemon::home_features
