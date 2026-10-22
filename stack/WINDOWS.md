<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Windows: side doors that survive “no network”

Linux hard-wire is a missing route (unix mint + vsock, no extra NIC). Windows
is not that until each of these is closed **and** the pid of the launch is
pinned. This is not a WSL flag hunt.

## What survives `networkingMode=none`

- **hvsocket.** WSL2 VMs keep a Hyper-V socket to the host. A process in the
  distro can reach Windows services without a virtual NIC. Treat it like
  vsock: the only allowed peer is a gateway we minted, or it is closed.
- **interop / `wslpath` / Windows executables from Linux.** `notepad.exe`,
  `curl.exe`, and anything under `/mnt/c` run **outside** the Linux Landlock
  wrap. Closing the NIC does not close this.
- **`/mnt/c` (DrvFs).** The Windows filesystem is a second world. Sealed
  `CLAUDE_CONFIG_DIR` on the Linux side does not seal
  `C:\Users\...\ .claude`. Product launch on Windows must not use DrvFs as
  the config or the workspace unless that tree is the wrap’s filesystem
  allowlist.

## Store WSL vs inbox WSL

- **ADMX** (`AllowWSL`, related Store policies) applies to **Store WSL**.
- Inbox WSL (the optional component) is a different binary. Prerequisite:
  `AllowInboxWSL=Disabled` (or remove the optional component) so policy
  actually covers the WSL the desk runs.
- `networkingMode=none` is not a substitute for those two.

## What “pin the pid” means here

`SO_PEERCRED` is Linux. On Windows the analogue is the process token plus a
handle that cannot be duplicated to an unrelated pid (job object + inherited
handle, not a TCP connect to `127.0.0.1`). Loopback on Windows is still
CWE-291. Do not ship “listen on 127.0.0.1 and check a bearer.”

## Product rule

Until hvsocket, interop, and `/mnt/c` are closed **and** the launch is
handle-bound, Windows WSL is out of product. Linux (Halo) is the product
path: `GATEWAY_CHANNEL=1` + wrap + minted fd.

See [`HARDWIRE.md`](./HARDWIRE.md).
