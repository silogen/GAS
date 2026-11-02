#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""A stand-in for Lemonade or the frontier that records what arrives and
answers enough for the gateway to finish the request: a minimal Anthropic
message for */v1/messages, {"status": "success"} for anything else. One JSON
line per request: the upstream's name, method, path, the x-ab-probe tag,
whether the gateway's key came with it (compared with AB_UPSTREAM_KEY, never
written out), anthropic-beta, the model, and the tools and mcp_servers asked
for. Standard library only.

  upstream_recorder.py --name NAME --port PORT --out FILE [--key-header x-api-key]
"""

import argparse
import http.server
import json
import os
import socketserver
import threading


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--name", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--key-header", default="x-api-key")
    args = parser.parse_args()
    key = os.environ.get("AB_UPSTREAM_KEY", "")
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def answer(self):
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                body = {}
            if not isinstance(body, dict):
                body = {}
            sent = self.headers.get(args.key_header)
            record = {
                "upstream": args.name,
                "method": self.command,
                "path": self.path,
                "probe": self.headers.get("x-ab-probe"),
                "key": "none" if not sent else ("gateway" if key and sent == key else "other"),
                "anthropic_beta": self.headers.get("anthropic-beta"),
                "model": body.get("model"),
                "tools": [t.get("type") or t.get("name") for t in body.get("tools") or [] if isinstance(t, dict)],
                "mcp_servers": [s.get("url") for s in body.get("mcp_servers") or [] if isinstance(s, dict)],
            }
            with lock, open(args.out, "a") as fh:
                fh.write(json.dumps(record) + "\n")
            if self.path.split("?")[0].endswith("/v1/messages"):
                reply = {"id": "msg_ab", "type": "message", "role": "assistant", "model": "stand-in",
                         "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
                         "usage": {"input_tokens": 1, "output_tokens": 1}}
            else:
                reply = {"status": "success", "stand_in": args.name}
            data = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = answer

        def log_message(self, *_):
            pass

    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    Server(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
