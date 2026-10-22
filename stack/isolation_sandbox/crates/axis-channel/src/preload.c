/* Copyright © Advanced Micro Devices, Inc., or its affiliates.
 *
 * SPDX-License-Identifier: MIT
 *
 * LD_PRELOAD connect(2): a connect to the gateway TCP address is replaced by
 * a socket the gateway minted (SCM_RIGHTS). Other destinations are unchanged.
 * This is possession of the channel, not a bearer and not SO_PEERCRED.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <fcntl.h>
#include <arpa/inet.h>

static int (*real_connect)(int, const struct sockaddr *, socklen_t);

__attribute__((constructor)) static void init_real(void) {
  if (!real_connect) {
    real_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "connect");
  }
}

static int gateway_port(void) {
  const char *p = getenv("AXIS_CHANNEL_PORT");
  if (!p || !*p)
    return 13400;
  int n = atoi(p);
  return n > 0 ? n : 13400;
}

static int is_gateway(const struct sockaddr *addr, socklen_t len) {
  int port = gateway_port();
  if (addr->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
    return ntohs(in->sin_port) == (uint16_t)port && in->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
  }
  if (addr->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
    if (ntohs(in6->sin6_port) != (uint16_t)port)
      return 0;
    if (IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr))
      return 1;
    if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
      const unsigned char *p = in6->sin6_addr.s6_addr;
      return p[12] == 127 && p[13] == 0 && p[14] == 0 && p[15] == 1;
    }
    return 0;
  }
  return 0;
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

static int parse_cookie(const char *hex, unsigned char out[32]) {
  if (!hex || strlen(hex) < 64)
    return -1;
  for (int i = 0; i < 32; i++) {
    int hi = hex_nibble(hex[i * 2]);
    int lo = hex_nibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0)
      return -1;
    out[i] = (unsigned char)((hi << 4) | lo);
  }
  return 0;
}

static int mint_fd(void) {
  const char *sock_path = getenv("AXIS_CHANNEL_SOCK");
  const char *cookie_hex = getenv("AXIS_CHANNEL_COOKIE");
  unsigned char cookie[32];
  if (!sock_path || !*sock_path || parse_cookie(cookie_hex, cookie) != 0) {
    errno = ECONNREFUSED;
    return -1;
  }
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (s < 0)
    return -1;
  struct sockaddr_un un;
  memset(&un, 0, sizeof(un));
  un.sun_family = AF_UNIX;
  if (strlen(sock_path) >= sizeof(un.sun_path)) {
    close(s);
    errno = ENAMETOOLONG;
    return -1;
  }
  memcpy(un.sun_path, sock_path, strlen(sock_path) + 1);
  if (real_connect(s, (struct sockaddr *)&un, sizeof(un)) != 0) {
    close(s);
    return -1;
  }
  unsigned char req[5 + 32];
  memcpy(req, "AXCH1", 5);
  memcpy(req + 5, cookie, 32);
  if (write(s, req, sizeof(req)) != (ssize_t)sizeof(req)) {
    close(s);
    errno = ECONNREFUSED;
    return -1;
  }
  char iovbuf = 0;
  struct iovec iov = {.iov_base = &iovbuf, .iov_len = 1};
  union {
    char buf[CMSG_SPACE(sizeof(int))];
    struct cmsghdr align;
  } u;
  memset(&u, 0, sizeof(u));
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = u.buf;
  msg.msg_controllen = sizeof(u.buf);
  if (recvmsg(s, &msg, 0) < 0) {
    close(s);
    return -1;
  }
  close(s);
  if (iovbuf != 'Y') {
    errno = ECONNREFUSED;
    return -1;
  }
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) {
    errno = ECONNREFUSED;
    return -1;
  }
  int fd = -1;
  memcpy(&fd, CMSG_DATA(c), sizeof(fd));
  if (fd >= 0)
    fcntl(fd, F_SETFD, FD_CLOEXEC);
  return fd;
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t len) {
  init_real();
  if (addr && is_gateway(addr, len)) {
    int minted = mint_fd();
    if (minted < 0)
      return -1;
    if (dup2(minted, sockfd) < 0) {
      close(minted);
      return -1;
    }
    close(minted);
    return 0;
  }
  return real_connect(sockfd, addr, len);
}
