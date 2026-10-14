/* Copyright © Advanced Micro Devices, Inc., or its affiliates.
 *
 * SPDX-License-Identifier: MIT
 *
 * Dest I/O for file.write. Dest-root comes from an operator roots file
 * (catalog snapshot at applier start). The CLI refuses --dest-root.
 * Traversal/escape from the pinned dest_root is prevented by openat2
 * RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS (chosen
 * policy: no in-tree symlinks on a fresh dest-root) plus refusing
 * destinations with st_nlink > 1 before hashing. Dest open is O_NONBLOCK
 * and S_ISREG so a FIFO does not hang the helper. Same-uid is not a
 * boundary: this does not make the gateway unable to write.
 *
 * Apply is reserve-then-act: fsync intent (grant_id, path, from, to) before
 * rename; receipt after is bookkeeping. Retry reads that intent: dest == to
 * and the journal has this grant_id for that path+to is applied. Same bytes
 * from another grant is stale. dest == from (and not to) is the first write.
 * from == to matches both predicates; the journal branch decides, not order.
 * Lock body is the intent, never empty. Recovery parses that from/to and
 * resolves dest before reaping. Journal records resolved dest_root and
 * catalog_id (hash of the roots file) so a later slot retarget cannot
 * rewrite history.
 *
 * CAS is per path, not per grant_id: a paths/ lock is held from dest hash
 * through rename. Create (from empty) uses renameat2 RENAME_NOREPLACE so
 * two grants cannot both report applied. from/to/grant_id are hex-shaped;
 * resolve journals the lock's from/to, never the caller's raw strings.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02
#endif
#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04
#endif
#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH 0x08
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 02000000
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0400000
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0200000
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 04000
#endif

#define JOURNAL_DIR ".gas-file-journal"
#define MAX_LINE 8192
#define MAX_PATH 4096
#define MAX_SLOT 64
#define MAX_HASH 80
#define MAX_GRANT 80
#define MAX_BYTES (8 * 1024 * 1024)
#define HASH_LEN 64
#define EMPTY_PRE "0000000000000000000000000000000000000000"
#define DEFAULT_TTL_MS 60000
#define RESOLVE_FLAGS (RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)

struct open_how {
  uint64_t flags;
  uint64_t mode;
  uint64_t resolve;
};

static int g_ttl_ms = DEFAULT_TTL_MS;

static void emit(int ok, const char *reason, const char *status, const char *pre,
                 const char *source, const char *dest_hash) {
  printf("{\"ok\":%s,\"reason\":%s%s%s,\"status\":%s%s%s,"
         "\"precondition\":%s%s%s,\"source\":%s%s%s,\"dest_hash\":%s%s%s}\n",
         ok ? "true" : "false",
         reason && reason[0] ? "\"" : "null", reason && reason[0] ? reason : "",
         reason && reason[0] ? "\"" : "",
         status && status[0] ? "\"" : "null", status && status[0] ? status : "",
         status && status[0] ? "\"" : "",
         pre && pre[0] ? "\"" : "null", pre && pre[0] ? pre : "",
         pre && pre[0] ? "\"" : "",
         source && source[0] ? "\"" : "null", source && source[0] ? source : "",
         source && source[0] ? "\"" : "",
         dest_hash && dest_hash[0] ? "\"" : "null", dest_hash && dest_hash[0] ? dest_hash : "",
         dest_hash && dest_hash[0] ? "\"" : "");
}

static int fail(const char *reason) {
  emit(0, reason, NULL, NULL, NULL, NULL);
  return 1;
}

static int hashes_equal(const char *a, const char *b);
static int lock_unlink(int rootfd, const char *grant);
static int tmp_unlink(int rootfd, const char *grant);

static int json_str(const char *body, const char *key, char *out, size_t cap) {
  char pat[80];
  const char *p, *e;
  size_t n;
  if (snprintf(pat, sizeof(pat), "\"%s\":\"", key) >= (int)sizeof(pat)) return -1;
  p = strstr(body, pat);
  if (!p) return -1;
  p += strlen(pat);
  e = strchr(p, '"');
  if (!e) return -1;
  n = (size_t)(e - p);
  if (n >= cap) return -1;
  memcpy(out, p, n);
  out[n] = 0;
  return 0;
}

static int map_hash(int rc) {
  if (rc == 0) return 0;
  if (rc == -2) return fail("no_openat2");
  if (rc == -3) return fail("hardlink");
  if (rc == -4) return fail("not_a_file");
  if (rc == -5) return fail("too_large");
  if (rc == -7) return fail("permission");
  if (rc == -8) return fail("not_a_file");
  return fail("escape");
}

/* SHA-256 (public-domain compact). */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2};

static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  uint8_t buf[128];
  size_t n = len;
  const uint8_t *p = data;
  uint64_t bitlen = (uint64_t)len * 8;
  while (n >= 64) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
             ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
    p += 64;
    n -= 64;
  }
  memcpy(buf, p, n);
  buf[n++] = 0x80;
  if (n > 56) {
    while (n < 64) buf[n++] = 0;
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      w[i] = ((uint32_t)buf[i * 4] << 24) | ((uint32_t)buf[i * 4 + 1] << 16) |
             ((uint32_t)buf[i * 4 + 2] << 8) | (uint32_t)buf[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
    n = 0;
    memset(buf, 0, sizeof(buf));
  }
  while (n < 56) buf[n++] = 0;
  for (int i = 0; i < 8; i++) buf[56 + i] = (uint8_t)(bitlen >> (56 - 8 * i));
  {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      w[i] = ((uint32_t)buf[i * 4] << 24) | ((uint32_t)buf[i * 4 + 1] << 16) |
             ((uint32_t)buf[i * 4 + 2] << 8) | (uint32_t)buf[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  }
  for (int i = 0; i < 8; i++) {
    out[i * 4] = (uint8_t)(h[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
    out[i * 4 + 3] = (uint8_t)h[i];
  }
}

static void sha256_hex_prefix(const uint8_t *data, size_t len, char out[MAX_HASH]) {
  uint8_t d[32];
  sha256(data, len, d);
  memcpy(out, "sha256:", 7);
  static const char *hex = "0123456789abcdef";
  for (int i = 0; i < 32; i++) {
    out[7 + i * 2] = hex[d[i] >> 4];
    out[7 + i * 2 + 1] = hex[d[i] & 0xf];
  }
  out[7 + 64] = 0;
}

static int hexid(const char *s, char out[65]) {
  size_t n = strlen(s);
  if (n < 8 || n > 64) return -1;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -1;
    out[i] = c;
  }
  out[n] = 0;
  return 0;
}

static int valid_hash(const char *s) {
  size_t n;
  if (!s || strchr(s, '"') || strchr(s, '\\') || strchr(s, '\n') || strchr(s, '\r')) return 0;
  n = strlen(s);
  if (n == 40) {
    for (size_t i = 0; i < 40; i++) {
      if (s[i] != '0') return 0;
    }
    return 1;
  }
  if (n != 7 + HASH_LEN) return 0;
  if (memcmp(s, "sha256:", 7) != 0) return 0;
  for (size_t i = 7; i < n; i++) {
    char c = s[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
  }
  return 1;
}

static int openat2_rel(int dirfd, const char *rel, uint64_t flags, uint64_t mode) {
  struct open_how how;
  memset(&how, 0, sizeof(how));
  how.flags = flags | (uint64_t)O_CLOEXEC;
  how.mode = mode;
  how.resolve = RESOLVE_FLAGS;
  long fd = syscall(__NR_openat2, dirfd, rel, &how, sizeof(how));
  if (fd < 0 && errno == ENOSYS) return -2;
  return (int)fd;
}

static int valid_slot(const char *s) {
  size_t n = strlen(s);
  if (n < 1 || n > MAX_SLOT) return 0;
  if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9')))
    return 0;
  for (size_t i = 1; i < n; i++) {
    char c = s[i];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
          c == '_' || c == '-'))
      return 0;
  }
  return 1;
}

static int valid_relpath(const char *p) {
  size_t n;
  const char *s;
  if (!p || !p[0] || p[0] == '/' || strchr(p, '\\') || strchr(p, '\n') || strchr(p, '\r')) return 0;
  n = strlen(p);
  if (n >= MAX_PATH - 64) return 0;
  if (p[n - 1] == '/') return 0;
  s = p;
  while (*s) {
    const char *slash = strchr(s, '/');
    size_t cn = slash ? (size_t)(slash - s) : strlen(s);
    if (cn == 0) return 0;
    if (cn == 1 && s[0] == '.') return 0;
    if (cn == 2 && s[0] == '.' && s[1] == '.') return 0;
    if (cn == 17 && memcmp(s, JOURNAL_DIR, 17) == 0) return 0;
    if (!slash) break;
    s = slash + 1;
  }
  return 1;
}

static int lookup_slot(const char *roots, const char *slot, char dest[MAX_PATH]) {
  FILE *f;
  char line[MAX_PATH + MAX_SLOT + 8];
  if (!valid_slot(slot)) return -1;
  f = fopen(roots, "r");
  if (!f) return -1;
  dest[0] = 0;
  while (fgets(line, sizeof(line), f)) {
    char *tab = strchr(line, '\t');
    char *nl;
    size_t slen;
    if (!tab) continue;
    *tab = 0;
    nl = strchr(tab + 1, '\n');
    if (nl) *nl = 0;
    slen = strlen(line);
    if (slen == strlen(slot) && memcmp(line, slot, slen) == 0) {
      if (tab[1] != '/' || tab[2] == '/' || strstr(tab + 1, "..") || strchr(tab + 1, '"')) {
        fclose(f);
        return -1;
      }
      if (strlen(tab + 1) >= MAX_PATH) {
        fclose(f);
        return -1;
      }
      memcpy(dest, tab + 1, strlen(tab + 1) + 1);
      fclose(f);
      return 0;
    }
  }
  fclose(f);
  return -1;
}

static int open_root(const char *path) {
  int fd;
  if (!path || path[0] != '/' || path[1] == '/' || strstr(path, "..")) return -1;
  fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  return fd;
}

static int fsync_fd(int fd) {
  if (fd < 0) return -1;
  return fsync(fd);
}

static int mkdir_journal(int rootfd) {
  int d, t, l, p;
  if (mkdirat(rootfd, JOURNAL_DIR, 0700) < 0 && errno != EEXIST) return -1;
  d = openat2_rel(rootfd, JOURNAL_DIR, O_RDONLY | O_DIRECTORY, 0);
  if (d == -2) return -2;
  if (d < 0) return -1;
  if (mkdirat(d, "locks", 0700) < 0 && errno != EEXIST) {
    close(d);
    return -1;
  }
  if (mkdirat(d, "tmp", 0700) < 0 && errno != EEXIST) {
    close(d);
    return -1;
  }
  if (mkdirat(d, "paths", 0700) < 0 && errno != EEXIST) {
    close(d);
    return -1;
  }
  t = openat2_rel(d, "tmp", O_RDONLY | O_DIRECTORY, 0);
  l = openat2_rel(d, "locks", O_RDONLY | O_DIRECTORY, 0);
  p = openat2_rel(d, "paths", O_RDONLY | O_DIRECTORY, 0);
  if (t == -2 || l == -2 || p == -2) {
    if (t >= 0) close(t);
    if (l >= 0) close(l);
    if (p >= 0) close(p);
    close(d);
    return -2;
  }
  if (t < 0 || l < 0 || p < 0) {
    if (t >= 0) close(t);
    if (l >= 0) close(l);
    if (p >= 0) close(p);
    close(d);
    return -1;
  }
  close(t);
  close(l);
  close(p);
  close(d);
  return 0;
}

static int open_journal_dir(int rootfd) {
  return openat2_rel(rootfd, JOURNAL_DIR, O_RDONLY | O_DIRECTORY, 0);
}

static int hash_fd(int fd, char out[MAX_HASH]) {
  uint8_t *buf;
  size_t cap = 0, n = 0;
  ssize_t r;
  buf = malloc(MAX_BYTES);
  if (!buf) return -1;
  (void)cap;
  while ((r = read(fd, buf + n, MAX_BYTES - n)) > 0) {
    n += (size_t)r;
    if (n == MAX_BYTES) {
      uint8_t extra;
      ssize_t more = read(fd, &extra, 1);
      if (more > 0) {
        free(buf);
        return -5;
      }
      break;
    }
  }
  if (r < 0) {
    free(buf);
    return -1;
  }
  sha256_hex_prefix(buf, n, out);
  free(buf);
  return 0;
}

static int hash_dest(int rootfd, const char *rel, char out[MAX_HASH]) {
  struct stat st;
  int hr;
  int fd = openat2_rel(rootfd, rel, O_RDONLY | O_NONBLOCK, 0);
  if (fd == -2) return -2;
  if (fd < 0) {
    if (errno == ENOENT) {
      memcpy(out, EMPTY_PRE, sizeof(EMPTY_PRE));
      return 0;
    }
    if (errno == EACCES || errno == EPERM) return -7;
    if (errno == ENOTDIR) return -8;
    return -1;
  }
  if (fstat(fd, &st) < 0) {
    close(fd);
    return -1;
  }
  if (!S_ISREG(st.st_mode)) {
    close(fd);
    return -4;
  }
  if (st.st_nlink > 1) {
    close(fd);
    return -3;
  }
  hr = hash_fd(fd, out);
  close(fd);
  if (hr == -5) return -5;
  if (hr < 0) return -1;
  return 0;
}

static int catalog_id_of(const char *roots, char out[MAX_HASH]) {
  int fd = open(roots, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return -1;
  if (hash_fd(fd, out) < 0) {
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

static int format_intent(char *buf, size_t cap, const char *grant, const char *rel, const char *from,
                         const char *to, const char *dest_root, const char *catalog_id) {
  int n = snprintf(buf, cap,
                   "{\"kind\":\"intent\",\"grant_id\":\"%s\",\"path\":\"%s\",\"from\":\"%s\","
                   "\"to\":\"%s\",\"dest_root\":\"%s\",\"catalog_id\":\"%s\"}\n",
                   grant, rel, from, to, dest_root, catalog_id);
  return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static int format_receipt(char *buf, size_t cap, const char *grant, const char *rel, const char *from,
                          const char *to, const char *dest_root, const char *catalog_id,
                          const char *dest_hash) {
  int n = snprintf(buf, cap,
                   "{\"kind\":\"receipt\",\"grant_id\":\"%s\",\"path\":\"%s\",\"from\":\"%s\","
                   "\"to\":\"%s\",\"dest_root\":\"%s\",\"catalog_id\":\"%s\",\"status\":\"applied\","
                   "\"dest_hash\":\"%s\"}\n",
                   grant, rel, from, to, dest_root, catalog_id, dest_hash);
  return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static int format_lock(char *buf, size_t cap, const char *grant, const char *rel, const char *from,
                       const char *to, const char *dest_root, const char *catalog_id) {
  int n = snprintf(buf, cap,
                   "{\"grant_id\":\"%s\",\"path\":\"%s\",\"from\":\"%s\",\"to\":\"%s\","
                   "\"dest_root\":\"%s\",\"catalog_id\":\"%s\"}\n",
                   grant, rel, from, to, dest_root, catalog_id);
  return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static int split_parent(const char *rel, char parent[MAX_PATH], char base[MAX_PATH]) {
  const char *slash = strrchr(rel, '/');
  if (!slash) {
    parent[0] = '.';
    parent[1] = 0;
    if (strlen(rel) >= MAX_PATH) return -1;
    memcpy(base, rel, strlen(rel) + 1);
    return 0;
  }
  if ((size_t)(slash - rel) >= MAX_PATH) return -1;
  memcpy(parent, rel, (size_t)(slash - rel));
  parent[slash - rel] = 0;
  if (strlen(slash + 1) >= MAX_PATH || !slash[1]) return -1;
  memcpy(base, slash + 1, strlen(slash + 1) + 1);
  return 0;
}

static int ensure_parent(int rootfd, const char *parent) {
  char buf[MAX_PATH];
  char *s;
  int dir;
  if (strcmp(parent, ".") == 0) return 0;
  if (strlen(parent) >= MAX_PATH) return -1;
  memcpy(buf, parent, strlen(parent) + 1);
  dir = dup(rootfd);
  if (dir < 0) return -1;
  s = buf;
  while (*s) {
    char *slash = strchr(s, '/');
    int next;
    if (slash) *slash = 0;
    if (!s[0] || strcmp(s, ".") == 0 || strcmp(s, "..") == 0) {
      close(dir);
      return -1;
    }
    next = openat2_rel(dir, s, O_RDONLY | O_DIRECTORY, 0);
    if (next == -2) {
      close(dir);
      return -2;
    }
    if (next < 0) {
      if (errno != ENOENT) {
        close(dir);
        return -1;
      }
      if (mkdirat(dir, s, 0700) < 0 && errno != EEXIST) {
        close(dir);
        return -1;
      }
      next = openat2_rel(dir, s, O_RDONLY | O_DIRECTORY, 0);
      if (next == -2) {
        close(dir);
        return -2;
      }
      if (next < 0) {
        close(dir);
        return -1;
      }
    }
    close(dir);
    dir = next;
    if (!slash) break;
    s = slash + 1;
  }
  close(dir);
  return 0;
}

static int journal_append(int rootfd, const char *line) {
  int jdir, fd;
  size_t n;
  jdir = open_journal_dir(rootfd);
  if (jdir == -2) return -2;
  if (jdir < 0) return -1;
  fd = openat2_rel(jdir, "log", O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (fd == -2) {
    close(jdir);
    return -2;
  }
  if (fd < 0) {
    close(jdir);
    return -1;
  }
  n = strlen(line);
  if (write(fd, line, n) != (ssize_t)n || fsync_fd(fd) < 0) {
    close(fd);
    close(jdir);
    return -1;
  }
  close(fd);
  if (fsync_fd(jdir) < 0) {
    close(jdir);
    return -1;
  }
  close(jdir);
  return 0;
}

static int match_grant_line(const char *line, const char *grant, const char *rel, const char *to) {
  char gid[MAX_GRANT], path[MAX_PATH], jto[MAX_HASH];
  if (json_str(line, "grant_id", gid, sizeof(gid)) < 0) return 0;
  if (json_str(line, "path", path, sizeof(path)) < 0) return 0;
  if (json_str(line, "to", jto, sizeof(jto)) < 0) return 0;
  return hashes_equal(gid, grant) && strcmp(path, rel) == 0 && hashes_equal(jto, to);
}

/* Write-ahead intent (and later receipt) for this grant. Crash after rename
 * still has dest == to and this line; that is what makes retry applied. */
static int journal_has_grant(int rootfd, const char *grant, const char *rel, const char *to) {
  int jdir, fd;
  char line[MAX_LINE];
  size_t n = 0;
  uint8_t buf[4096];
  ssize_t r;
  int found = 0;
  jdir = open_journal_dir(rootfd);
  if (jdir < 0) return 0;
  fd = openat2_rel(jdir, "log", O_RDONLY, 0);
  close(jdir);
  if (fd < 0) return 0;
  while (!found && (r = read(fd, buf, sizeof(buf))) > 0) {
    ssize_t i;
    for (i = 0; i < r; i++) {
      if (buf[i] == '\n') {
        line[n] = 0;
        if (n && match_grant_line(line, grant, rel, to)) {
          found = 1;
          break;
        }
        n = 0;
      } else if (n < sizeof(line) - 1) {
        line[n++] = (char)buf[i];
      }
    }
  }
  if (!found && n > 0) {
    line[n] = 0;
    found = match_grant_line(line, grant, rel, to);
  }
  close(fd);
  return found;
}

static int complete_applied(int rootfd, const char *grant, const char *rel, const char *from,
                            const char *to, const char *dest_root, const char *catalog_id,
                            const char *nowhash) {
  char receipt[MAX_LINE];
  if (format_receipt(receipt, sizeof(receipt), grant, rel, from, to, dest_root, catalog_id, nowhash) < 0 ||
      journal_append(rootfd, receipt) < 0) {
    return fail("journal_failed");
  }
  lock_unlink(rootfd, grant);
  tmp_unlink(rootfd, grant);
  emit(1, NULL, "applied", from, "applier", nowhash);
  return 0;
}

static int lock_create(int rootfd, const char *grant, const char *body) {
  int jdir, ldir, fd;
  size_t n;
  jdir = open_journal_dir(rootfd);
  if (jdir < 0) return jdir;
  ldir = openat2_rel(jdir, "locks", O_RDONLY | O_DIRECTORY, 0);
  close(jdir);
  if (ldir == -2) return -2;
  if (ldir < 0) return -1;
  fd = openat2_rel(ldir, grant, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd == -2) {
    close(ldir);
    return -2;
  }
  if (fd < 0) {
    close(ldir);
    return errno == EEXIST ? -3 : -1;
  }
  n = strlen(body);
  if (write(fd, body, n) != (ssize_t)n || fsync_fd(fd) < 0) {
    close(fd);
    unlinkat(ldir, grant, 0);
    close(ldir);
    return -1;
  }
  close(fd);
  fsync_fd(ldir);
  close(ldir);
  return 0;
}

static int lock_stat_age_ms(int rootfd, const char *grant, long *age_ms, char *body, size_t bodycap) {
  int jdir, ldir, fd;
  struct stat st;
  ssize_t r;
  struct timespec now;
  jdir = open_journal_dir(rootfd);
  if (jdir < 0) return jdir;
  ldir = openat2_rel(jdir, "locks", O_RDONLY | O_DIRECTORY, 0);
  close(jdir);
  if (ldir < 0) return ldir;
  fd = openat2_rel(ldir, grant, O_RDONLY, 0);
  close(ldir);
  if (fd == -2) return -2;
  if (fd < 0) return -1;
  if (fstat(fd, &st) < 0) {
    close(fd);
    return -1;
  }
  clock_gettime(CLOCK_REALTIME, &now);
  *age_ms = (long)((now.tv_sec - st.st_mtime) * 1000);
  if (*age_ms < 0) *age_ms = 0;
  r = read(fd, body, bodycap - 1);
  close(fd);
  if (r < 0) return -1;
  body[r < 0 ? 0 : r] = 0;
  if (r == 0) return -4; /* empty lock: refuse */
  return 0;
}

static int lock_unlink(int rootfd, const char *grant) {
  int jdir, ldir, rc;
  jdir = open_journal_dir(rootfd);
  if (jdir < 0) return jdir;
  ldir = openat2_rel(jdir, "locks", O_RDONLY | O_DIRECTORY, 0);
  close(jdir);
  if (ldir < 0) return ldir;
  rc = unlinkat(ldir, grant, 0);
  fsync_fd(ldir);
  close(ldir);
  return rc;
}

static void path_lock_id(const char *rel, char out[65]) {
  uint8_t d[32];
  static const char *hex = "0123456789abcdef";
  sha256((const uint8_t *)rel, strlen(rel), d);
  for (int i = 0; i < 32; i++) {
    out[i * 2] = hex[d[i] >> 4];
    out[i * 2 + 1] = hex[d[i] & 0xf];
  }
  out[64] = 0;
}

static int open_paths_dir(int rootfd) {
  int jdir, pdir;
  jdir = open_journal_dir(rootfd);
  if (jdir < 0) return jdir;
  pdir = openat2_rel(jdir, "paths", O_RDONLY | O_DIRECTORY, 0);
  close(jdir);
  return pdir;
}

static int path_lock_unlink(int rootfd, const char *name) {
  int pdir, rc;
  pdir = open_paths_dir(rootfd);
  if (pdir < 0) return pdir;
  rc = unlinkat(pdir, name, 0);
  fsync_fd(pdir);
  close(pdir);
  return rc;
}

static int path_lock_create(int rootfd, const char *name) {
  int pdir, fd, attempt;
  pdir = open_paths_dir(rootfd);
  if (pdir < 0) return pdir;
  for (attempt = 0; attempt < 2; attempt++) {
    struct stat st;
    struct timespec now;
    long age;
    int rfd;
    fd = openat2_rel(pdir, name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd == -2) {
      close(pdir);
      return -2;
    }
    if (fd >= 0) {
      if (write(fd, "1\n", 2) != 2 || fsync_fd(fd) < 0) {
        close(fd);
        unlinkat(pdir, name, 0);
        close(pdir);
        return -1;
      }
      close(fd);
      fsync_fd(pdir);
      close(pdir);
      return 0;
    }
    if (errno != EEXIST) {
      close(pdir);
      return -1;
    }
    rfd = openat2_rel(pdir, name, O_RDONLY, 0);
    if (rfd < 0) {
      close(pdir);
      return -3;
    }
    if (fstat(rfd, &st) < 0) {
      close(rfd);
      close(pdir);
      return -3;
    }
    close(rfd);
    clock_gettime(CLOCK_REALTIME, &now);
    age = (long)((now.tv_sec - st.st_mtime) * 1000);
    if (age < 0) age = 0;
    if (age < g_ttl_ms || attempt == 1) {
      close(pdir);
      return -3;
    }
    unlinkat(pdir, name, 0);
  }
  close(pdir);
  return -3;
}

static int tmp_write(int rootfd, const char *grant, const uint8_t *bytes, size_t n) {
  int jdir, tdir, fd;
  jdir = open_journal_dir(rootfd);
  if (jdir < 0) return jdir;
  tdir = openat2_rel(jdir, "tmp", O_RDONLY | O_DIRECTORY, 0);
  close(jdir);
  if (tdir < 0) return tdir;
  fd = openat2_rel(tdir, grant, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd == -2) {
    close(tdir);
    return -2;
  }
  if (fd < 0) {
    close(tdir);
    return -1;
  }
  if (write(fd, bytes, n) != (ssize_t)n || fsync_fd(fd) < 0) {
    close(fd);
    unlinkat(tdir, grant, 0);
    close(tdir);
    return -1;
  }
  close(fd);
  fsync_fd(tdir);
  close(tdir);
  return 0;
}

static int tmp_unlink(int rootfd, const char *grant) {
  int jdir, tdir, rc;
  jdir = open_journal_dir(rootfd);
  if (jdir < 0) return jdir;
  tdir = openat2_rel(jdir, "tmp", O_RDONLY | O_DIRECTORY, 0);
  close(jdir);
  if (tdir < 0) return tdir;
  rc = unlinkat(tdir, grant, 0);
  fsync_fd(tdir);
  close(tdir);
  return rc;
}

static int rename_tmp_to_dest(int rootfd, const char *grant, const char *rel, int noreplace) {
  char parent[MAX_PATH], base[MAX_PATH];
  int jdir, tdir, pdir, rc;
  unsigned int flags = noreplace ? RENAME_NOREPLACE : 0;
  if (split_parent(rel, parent, base) < 0) return -1;
  if (ensure_parent(rootfd, parent) < 0) return -1;
  jdir = open_journal_dir(rootfd);
  if (jdir < 0) return jdir;
  tdir = openat2_rel(jdir, "tmp", O_RDONLY | O_DIRECTORY, 0);
  close(jdir);
  if (tdir < 0) return tdir;
  if (strcmp(parent, ".") == 0) {
    pdir = dup(rootfd);
  } else {
    pdir = openat2_rel(rootfd, parent, O_RDONLY | O_DIRECTORY, 0);
  }
  if (pdir == -2) {
    close(tdir);
    return -2;
  }
  if (pdir < 0) {
    close(tdir);
    return -1;
  }
#ifdef SYS_renameat2
  rc = (int)syscall(SYS_renameat2, tdir, grant, pdir, base, flags);
#else
  if (noreplace) {
    close(pdir);
    close(tdir);
    return -6;
  }
  rc = renameat(tdir, grant, pdir, base);
#endif
  if (rc == 0) {
    fsync_fd(pdir);
    fsync_fd(rootfd);
    close(pdir);
    close(tdir);
    return 0;
  }
  close(pdir);
  close(tdir);
  if (noreplace && errno == EEXIST) return -5;
  return -1;
}

static int hashes_equal(const char *a, const char *b) { return a && b && strcmp(a, b) == 0; }

static int op_hash(int rootfd, const char *rel) {
  char pre[MAX_HASH];
  int rc = hash_dest(rootfd, rel, pre);
  if (map_hash(rc)) return 1;
  emit(1, NULL, NULL, pre, "applier", pre);
  return 0;
}

static int read_stdin(uint8_t **out, size_t *n) {
  uint8_t *buf = malloc(MAX_BYTES);
  size_t got = 0;
  ssize_t r;
  if (!buf) return -1;
  while ((r = read(0, buf + got, MAX_BYTES - got)) > 0) {
    got += (size_t)r;
    if (got == MAX_BYTES) {
      uint8_t extra;
      ssize_t more = read(0, &extra, 1);
      if (more > 0) {
        free(buf);
        return -1;
      }
      break;
    }
  }
  if (r < 0) {
    free(buf);
    return -1;
  }
  *out = buf;
  *n = got;
  return 0;
}

static int handle_existing_lock(int rootfd, const char *grant, const char *rel, const char *req_from,
                                const char *req_to, const char *dest_root, const char *catalog_id) {
  long age = 0;
  char body[MAX_LINE];
  char lock_from[MAX_HASH], lock_to[MAX_HASH], lock_path[MAX_PATH];
  char nowhash[MAX_HASH];
  char receipt[MAX_LINE];
  int st = lock_stat_age_ms(rootfd, grant, &age, body, sizeof(body));
  int hr;
  if (st == -4) return fail("stale_lock");
  if (st == -2) return fail("no_openat2");
  if (st < 0) return fail("locked");
  if (json_str(body, "from", lock_from, sizeof(lock_from)) < 0 ||
      json_str(body, "to", lock_to, sizeof(lock_to)) < 0) {
    return fail("stale_lock");
  }
  if (json_str(body, "path", lock_path, sizeof(lock_path)) == 0 && lock_path[0] &&
      strcmp(lock_path, rel) != 0) {
    return fail("stale_lock");
  }
  hr = hash_dest(rootfd, rel, nowhash);
  if (map_hash(hr)) return 1;
  if (hashes_equal(lock_from, lock_to) && hashes_equal(nowhash, lock_to)) {
    if (format_receipt(receipt, sizeof(receipt), grant, rel, lock_from, lock_to, dest_root, catalog_id,
                       nowhash) < 0 ||
        journal_append(rootfd, receipt) < 0) {
      return fail("journal_failed");
    }
    lock_unlink(rootfd, grant);
    tmp_unlink(rootfd, grant);
    emit(1, NULL, "applied", lock_from, "applier", nowhash);
    return 0;
  }
  if (hashes_equal(nowhash, lock_to)) {
    if (format_receipt(receipt, sizeof(receipt), grant, rel, lock_from, lock_to, dest_root, catalog_id,
                       nowhash) < 0 ||
        journal_append(rootfd, receipt) < 0) {
      return fail("journal_failed");
    }
    lock_unlink(rootfd, grant);
    tmp_unlink(rootfd, grant);
    emit(1, NULL, "applied", lock_from, "applier", nowhash);
    return 0;
  }
  if (hashes_equal(nowhash, lock_from)) {
    if (age < g_ttl_ms) return fail("locked");
    lock_unlink(rootfd, grant);
    tmp_unlink(rootfd, grant);
    if (hashes_equal(req_from, lock_from) && hashes_equal(req_to, lock_to)) return 2;
    return fail("stale_lock");
  }
  return fail("stale_lock");
}

static int op_apply(int rootfd, const char *rel, const char *from, const char *to, const char *grant,
                    const char *dest_root, const char *catalog_id) {
  char nowhash[MAX_HASH];
  char bytehash[MAX_HASH];
  char pathkey[65];
  uint8_t *bytes = NULL;
  size_t n = 0;
  char intent[MAX_LINE], receipt[MAX_LINE], lockbody[MAX_LINE];
  int hr, lk, rr;
  int mj = mkdir_journal(rootfd);
  if (mj == -2) return fail("no_openat2");
  if (mj < 0) return fail("journal_failed");
  if (read_stdin(&bytes, &n) < 0) return fail("too_large");
  sha256_hex_prefix(bytes, n, bytehash);
  if (!hashes_equal(bytehash, to)) {
    free(bytes);
    return fail("hash_mismatch");
  }
  path_lock_id(rel, pathkey);
  lk = path_lock_create(rootfd, pathkey);
  if (lk == -2) {
    free(bytes);
    return fail("no_openat2");
  }
  if (lk < 0) {
    free(bytes);
    return fail("locked");
  }
  hr = hash_dest(rootfd, rel, nowhash);
  if (hr != 0) {
    free(bytes);
    path_lock_unlink(rootfd, pathkey);
    return map_hash(hr);
  }
  /* dest == to first: from == to would also match dest == from. Same grant
   * retry is applied; another grant that wrote the same bytes is stale. */
  if (hashes_equal(nowhash, to)) {
    if (journal_has_grant(rootfd, grant, rel, to)) {
      free(bytes);
      path_lock_unlink(rootfd, pathkey);
      return complete_applied(rootfd, grant, rel, from, to, dest_root, catalog_id, nowhash);
    }
    free(bytes);
    path_lock_unlink(rootfd, pathkey);
    emit(0, "stale", "stale", nowhash, "applier", nowhash);
    return 1;
  }
  if (!hashes_equal(nowhash, from)) {
    free(bytes);
    path_lock_unlink(rootfd, pathkey);
    emit(0, "stale", "stale", nowhash, "applier", nowhash);
    return 1;
  }
  if (format_intent(intent, sizeof(intent), grant, rel, from, to, dest_root, catalog_id) < 0 ||
      journal_append(rootfd, intent) < 0) {
    free(bytes);
    path_lock_unlink(rootfd, pathkey);
    return fail("journal_failed");
  }
  if (format_lock(lockbody, sizeof(lockbody), grant, rel, from, to, dest_root, catalog_id) < 0) {
    free(bytes);
    path_lock_unlink(rootfd, pathkey);
    return fail("journal_failed");
  }
  lk = lock_create(rootfd, grant, lockbody);
  if (lk == -3) {
    int handled = handle_existing_lock(rootfd, grant, rel, from, to, dest_root, catalog_id);
    if (handled != 2) {
      free(bytes);
      path_lock_unlink(rootfd, pathkey);
      return handled;
    }
    lk = lock_create(rootfd, grant, lockbody);
  }
  if (lk == -2) {
    free(bytes);
    path_lock_unlink(rootfd, pathkey);
    return fail("no_openat2");
  }
  if (lk < 0) {
    free(bytes);
    path_lock_unlink(rootfd, pathkey);
    return fail("locked");
  }
  if (tmp_write(rootfd, grant, bytes, n) < 0) {
    free(bytes);
    lock_unlink(rootfd, grant);
    path_lock_unlink(rootfd, pathkey);
    return fail("io");
  }
  free(bytes);
  bytes = NULL;
  rr = rename_tmp_to_dest(rootfd, grant, rel, hashes_equal(from, EMPTY_PRE));
  if (rr == -5) {
    tmp_unlink(rootfd, grant);
    lock_unlink(rootfd, grant);
    path_lock_unlink(rootfd, pathkey);
    emit(0, "stale", "stale", nowhash, "applier", nowhash);
    return 1;
  }
  if (rr < 0) {
    tmp_unlink(rootfd, grant);
    lock_unlink(rootfd, grant);
    path_lock_unlink(rootfd, pathkey);
    return fail("io");
  }
  hr = hash_dest(rootfd, rel, nowhash);
  if (hr != 0 || !hashes_equal(nowhash, to)) {
    lock_unlink(rootfd, grant);
    path_lock_unlink(rootfd, pathkey);
    return hr != 0 ? map_hash(hr) : fail("io");
  }
  if (format_receipt(receipt, sizeof(receipt), grant, rel, from, to, dest_root, catalog_id, nowhash) < 0 ||
      journal_append(rootfd, receipt) < 0) {
    path_lock_unlink(rootfd, pathkey);
    return fail("journal_failed");
  }
  lock_unlink(rootfd, grant);
  path_lock_unlink(rootfd, pathkey);
  emit(1, NULL, "applied", from, "applier", nowhash);
  return 0;
}

static int op_resolve(int rootfd, const char *rel, const char *from, const char *to, const char *grant,
                      const char *dest_root, const char *catalog_id) {
  char nowhash[MAX_HASH];
  char body[MAX_LINE];
  char lock_from[MAX_HASH], lock_to[MAX_HASH], lock_path[MAX_PATH];
  const char *use_from = NULL;
  const char *use_to = NULL;
  long age = 0;
  int hr, st, have_lock = 0;
  int mj = mkdir_journal(rootfd);
  (void)from;
  (void)age;
  if (mj == -2) return fail("no_openat2");
  if (mj < 0) return fail("journal_failed");
  st = lock_stat_age_ms(rootfd, grant, &age, body, sizeof(body));
  if (st == -4) return fail("stale_lock");
  if (st == -2) return fail("no_openat2");
  if (st == 0) {
    if (json_str(body, "from", lock_from, sizeof(lock_from)) < 0 ||
        json_str(body, "to", lock_to, sizeof(lock_to)) < 0) {
      return fail("stale_lock");
    }
    if (json_str(body, "path", lock_path, sizeof(lock_path)) == 0 && lock_path[0] &&
        strcmp(lock_path, rel) != 0) {
      return fail("stale_lock");
    }
    if (!valid_hash(lock_from) || !valid_hash(lock_to)) return fail("stale_lock");
    use_from = lock_from;
    use_to = lock_to;
    have_lock = 1;
  }
  hr = hash_dest(rootfd, rel, nowhash);
  if (map_hash(hr)) return 1;
  if (hashes_equal(nowhash, to) && journal_has_grant(rootfd, grant, rel, to)) {
    if (have_lock) {
      return complete_applied(rootfd, grant, rel, use_from, use_to, dest_root, catalog_id, nowhash);
    }
    return complete_applied(rootfd, grant, rel, nowhash, to, dest_root, catalog_id, nowhash);
  }
  if (have_lock && hashes_equal(nowhash, use_to)) {
    return complete_applied(rootfd, grant, rel, use_from, use_to, dest_root, catalog_id, nowhash);
  }
  if (hashes_equal(nowhash, to)) {
    emit(0, "stale", "stale", nowhash, "applier", nowhash);
    return 1;
  }
  return fail("stale_lock");
}

int main(int argc, char **argv) {
  const char *op = NULL, *roots = NULL, *slot = NULL, *path = NULL, *from = NULL, *to = NULL,
             *grant = NULL;
  char dest[MAX_PATH];
  char catalog_id[MAX_HASH];
  char gid[65];
  int rootfd;
  int i;
  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--dest-root") == 0 || strncmp(argv[i], "--dest-root=", 12) == 0 ||
        strcmp(argv[i], "--destRoot") == 0 || strncmp(argv[i], "dest_root", 9) == 0) {
      return fail("dest_root_not_allowed");
    }
    if (strcmp(argv[i], "--op") == 0 && i + 1 < argc) op = argv[++i];
    else if (strcmp(argv[i], "--roots") == 0 && i + 1 < argc) roots = argv[++i];
    else if (strcmp(argv[i], "--slot") == 0 && i + 1 < argc) slot = argv[++i];
    else if (strcmp(argv[i], "--path") == 0 && i + 1 < argc) path = argv[++i];
    else if (strcmp(argv[i], "--from") == 0 && i + 1 < argc) from = argv[++i];
    else if (strcmp(argv[i], "--to") == 0 && i + 1 < argc) to = argv[++i];
    else if (strcmp(argv[i], "--grant-id") == 0 && i + 1 < argc) grant = argv[++i];
    else if (strcmp(argv[i], "--ttl-ms") == 0 && i + 1 < argc) g_ttl_ms = atoi(argv[++i]);
    else return fail("usage");
  }
  if (g_ttl_ms <= 0) g_ttl_ms = DEFAULT_TTL_MS;
  if (!op || !roots || !slot) return fail("usage");
  if (lookup_slot(roots, slot, dest) < 0) return fail("unknown_slot");
  if (catalog_id_of(roots, catalog_id) < 0) return fail("bad_roots");
  if (path && !valid_relpath(path)) return fail("bad_path");
  if (grant && hexid(grant, gid) < 0) return fail("usage");
  if (grant) grant = gid;
  rootfd = open_root(dest);
  if (rootfd < 0) return fail("not_a_dir");
  if (strcmp(op, "hash") == 0) {
    int rc;
    if (!path) {
      close(rootfd);
      return fail("usage");
    }
    rc = op_hash(rootfd, path);
    close(rootfd);
    return rc;
  }
  if (strcmp(op, "apply") == 0) {
    int rc;
    if (!path || !from || !to || !grant) {
      close(rootfd);
      return fail("usage");
    }
    if (!valid_hash(from) || !valid_hash(to)) {
      close(rootfd);
      return fail("usage");
    }
    rc = op_apply(rootfd, path, from, to, grant, dest, catalog_id);
    close(rootfd);
    return rc;
  }
  if (strcmp(op, "resolve") == 0) {
    int rc;
    if (!path || !from || !to || !grant) {
      close(rootfd);
      return fail("usage");
    }
    if (!valid_hash(from) || !valid_hash(to)) {
      close(rootfd);
      return fail("usage");
    }
    rc = op_resolve(rootfd, path, from, to, grant, dest, catalog_id);
    close(rootfd);
    return rc;
  }
  close(rootfd);
  return fail("usage");
}
