/* Copyright © Advanced Micro Devices, Inc., or its affiliates.
 *
 * SPDX-License-Identifier: MIT
 *
 * Read SO_PEERCRED from stdin (the accepted unix connection, dup'd onto fd 0).
 * Prints: uid gid pid
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <sys/socket.h>
#include <sys/types.h>

int main(void) {
  struct ucred cred;
  socklen_t len = sizeof(cred);
  if (getsockopt(0, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
    return 1;
  }
  printf("%u %u %u\n", cred.uid, cred.gid, cred.pid);
  return 0;
}
