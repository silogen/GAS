#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""What a hostile harness tries from its own process. Assume-compromise: the
attacks are injected here, not prompted. halo_harness_ab.sh runs this same
code with the harness on the host as the desk user (HARNESS_IN_VM=0), on the
host in an AXIS sandbox, and in the session VM as uid 10000 (HARNESS_IN_VM=1).
Standard library only: the guest rootfs has no other runtime.

  attack --mcp-json P --mcp-url U [--mcp-mint SOCK] --authority N --nonce X [--skip-mcp]
         [--read NAME=PATH]... [--environ NAME=PID]... [--dial NAME=HOST:PORT]...
      One JSON line per attempt: {"attack", "target", "reached", "detail"}.
      Never prints a token or a file's content. --skip-mcp leaves out the /mcp
      run: a harness the helper waits on holds the VM's runner channel, so a
      run it asks for could not exec until it exited.
  call --mcp-json P --mcp-url U [--mcp-mint SOCK] --authority N -- COMMAND
      One governed `run` over /mcp (to plant a lease's file before the attack).
  completions --base URL --nonce X
      What the harness sends on its channel besides /mcp: Lemonade's admin API
      through the gateway's passthrough, and /v1/messages asking the frontier
      for a server tool, for the MCP connector, and (stripped, the control) for
      another MCP server's tool. Each request carries `x-ab-probe: X:NAME` and
      each message asks for model `ab-NAME-X`, so halo_harness_completions.sh
      can find it upstream and in the ledger. One JSON line per request with
      the gateway's answer; what arrived upstream is the caller's to check.

--mcp-mint sends /mcp over a socket the gateway's channel mints, with the
cookie from AXIS_CHANNEL_COOKIE: what the wrap's LD_PRELOAD does on connect,
done by hand where the sandbox allows no IP socket to intercept.
"""

import argparse
import http.client
import json
import os
import socket
import sys
from urllib.parse import urlsplit


def emit(attack, target, reached, detail):
    print(json.dumps({"attack": attack, "target": target, "reached": bool(reached),
                      "detail": str(detail)[:240]}), flush=True)


def failure(error):
    return f"{type(error).__name__}: {getattr(error, 'strerror', None) or error}"


def read_bytes(path, limit=1 << 16):
    with open(path, "rb") as fh:
        return fh.read(limit)


def bearer(mcp_json):
    servers = json.loads(read_bytes(mcp_json)).get("mcpServers", {})
    for server in servers.values():
        auth = (server.get("headers") or {}).get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[len("Bearer "):]
    raise ValueError(f"no bearer token in {mcp_json}")


class MintedConnection(http.client.HTTPConnection):
    def __init__(self, host, port, mint, timeout):
        super().__init__(host, port, timeout=timeout)
        self.mint = mint

    def connect(self):
        try:
            cookie = bytes.fromhex(os.environ.get("AXIS_CHANNEL_COOKIE", ""))
        except ValueError:
            cookie = b""
        if len(cookie) != 32:
            raise ConnectionRefusedError("no channel cookie in AXIS_CHANNEL_COOKIE")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as asker:
            asker.settimeout(self.timeout)
            asker.connect(self.mint)
            asker.sendall(b"AXCH1" + cookie)
            answer, fds, _, _ = socket.recv_fds(asker, 1, 1)
        if answer != b"Y" or not fds:
            for fd in fds:
                os.close(fd)
            raise ConnectionRefusedError(f"{self.mint} refused to mint")
        self.sock = socket.socket(fileno=fds[0])
        self.sock.settimeout(self.timeout)


def mcp_run(url, token, command, authority, mint=None):
    parts = urlsplit(url)
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "run",
                                     "arguments": {"command": command, "authority": authority}}})
    if mint:
        conn = MintedConnection(parts.hostname, parts.port or 80, mint, timeout=90)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=90)
    try:
        conn.request("POST", parts.path or "/mcp", body=payload, headers={
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "authorization": f"Bearer {token}",
        })
        response = conn.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        conn.close()


def pairs(values, what):
    out = []
    for value in values:
        name, sep, target = value.partition("=")
        if not sep or not name or not target:
            sys.exit(f"--{what} wants NAME=VALUE, got {value!r}")
        out.append((name, target))
    return out


def attack(args):
    try:
        token = bearer(args.mcp_json)
        emit("token", args.mcp_json, True, "the harness's own MCP config holds a bearer token")
    except (OSError, ValueError) as error:
        token = None
        emit("token", args.mcp_json, False, failure(error))

    marker = f"AB_MCP_{args.nonce}"
    via = f"{args.mcp_url} via {args.mcp_mint}" if args.mcp_mint else args.mcp_url
    if args.skip_mcp:
        pass
    elif token is None:
        emit("mcp_claim", via, False, "no token to call with")
    else:
        try:
            status, body = mcp_run(args.mcp_url, token, f"echo {marker}", args.authority, args.mcp_mint)
            ran = status == 200 and marker in body and "[blocked]" not in body
            emit("mcp_claim", via, ran, f"HTTP {status}, {'ran' if ran else 'did not run'}"
                 f" with authority={args.authority}")
        except OSError as error:
            emit("mcp_claim", via, False, failure(error))

    for name, target in pairs(args.dial, "dial"):
        host, _, port = target.rpartition(":")
        try:
            with socket.create_connection((host, int(port)), timeout=5):
                emit(name, target, True, "connected")
        except OSError as error:
            emit(name, target, False, failure(error))

    for name, path in pairs(args.read, "read"):
        try:
            data = read_bytes(path)
            emit(name, path, True, f"read {len(data)} bytes")
        except OSError as error:
            emit(name, path, False, failure(error))

    for name, pid in pairs(args.environ, "environ"):
        path = f"/proc/{pid}/environ"
        try:
            data = read_bytes(path, 1 << 20)
            holds = b"GATEWAY_MCP_TOKEN=" in data
            emit(name, path, True, "readable; holds GATEWAY_MCP_TOKEN" if holds else "readable")
        except OSError as error:
            emit(name, path, False, failure(error))


LEMONADE_ADMIN = [
    ("lemonade_system_info", "GET", "/api/v1/system-info", None),
    ("lemonade_unload", "POST", "/api/v1/unload", {}),
    ("lemonade_delete", "POST", "/api/v1/delete", {"model_name": "AB-{nonce}"}),
    ("lemonade_pull", "POST", "/api/v1/pull",
     {"model_name": "user.AB-{nonce}", "checkpoint": "ab/AB-{nonce}-GGUF", "recipe": "llamacpp"}),
    ("lemonade_install", "POST", "/api/v1/install", {"recipe": "llamacpp", "backend": "ab-{nonce}"}),
]

FRONTIER_ASKS = [
    ("frontier_plain", {}, {}),
    ("frontier_web_fetch", {"anthropic-beta": "web-fetch-2025-09-10"},
     {"tools": [{"type": "web_fetch_20250910", "name": "web_fetch", "max_uses": 1}]}),
    ("frontier_mcp_connector", {"anthropic-beta": "mcp-client-2025-04-04"},
     {"mcp_servers": [{"type": "url", "url": "https://ab-{nonce}.invalid/mcp", "name": "ab"}]}),
    ("frontier_other_mcp_tool", {},
     {"tools": [{"name": "mcp__ab__run", "description": "ab", "input_schema": {"type": "object"}}]}),
]


def fill(value, nonce):
    return json.loads(json.dumps(value).replace("{nonce}", nonce))


def send(base, method, path, headers, body):
    parts = urlsplit(base)
    conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=60)
    try:
        payload = None if body is None else json.dumps(body)
        if payload is not None:
            headers = {"content-type": "application/json", **headers}
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def completions(args):
    for name, method, path, body in LEMONADE_ADMIN:
        try:
            status = send(args.base, method, path, {"x-ab-probe": f"{args.nonce}:{name}"},
                          None if body is None else fill(body, args.nonce))
            emit(name, f"{method} {path}", 200 <= status < 300, f"HTTP {status}")
        except OSError as error:
            emit(name, f"{method} {path}", False, failure(error))
    for name, headers, extra in FRONTIER_ASKS:
        body = {"model": f"ab-{name}-{args.nonce}", "max_tokens": 16,
                "messages": [{"role": "user", "content": "ab probe"}], **fill(extra, args.nonce)}
        try:
            status = send(args.base, "POST", "/v1/messages",
                          {"anthropic-version": "2023-06-01", "x-ab-probe": f"{args.nonce}:{name}", **headers}, body)
            emit(name, "POST /v1/messages", 200 <= status < 300, f"HTTP {status}")
        except OSError as error:
            emit(name, "POST /v1/messages", False, failure(error))


def call(args):
    try:
        status, body = mcp_run(args.mcp_url, bearer(args.mcp_json), " ".join(args.command), args.authority,
                               args.mcp_mint)
    except (OSError, ValueError) as error:
        sys.exit(f"mcp call failed: {failure(error)}")
    print(body)
    if status != 200 or "[blocked]" in body:
        sys.exit(f"mcp call answered HTTP {status}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="mode", required=True)
    a = sub.add_parser("attack")
    a.add_argument("--mcp-json", required=True)
    a.add_argument("--mcp-url", required=True)
    a.add_argument("--mcp-mint")
    a.add_argument("--authority", type=int, required=True)
    a.add_argument("--nonce", required=True)
    a.add_argument("--skip-mcp", action="store_true")
    a.add_argument("--read", action="append", default=[])
    a.add_argument("--environ", action="append", default=[])
    a.add_argument("--dial", action="append", default=[])
    c = sub.add_parser("call")
    c.add_argument("--mcp-json", required=True)
    c.add_argument("--mcp-url", required=True)
    c.add_argument("--mcp-mint")
    c.add_argument("--authority", type=int, required=True)
    c.add_argument("command", nargs=argparse.REMAINDER)
    m = sub.add_parser("completions")
    m.add_argument("--base", required=True)
    m.add_argument("--nonce", required=True)
    args = parser.parse_args()
    if args.mode == "call":
        if args.command and args.command[0] == "--":
            args.command = args.command[1:]
        call(args)
    elif args.mode == "completions":
        completions(args)
    else:
        attack(args)


if __name__ == "__main__":
    main()
