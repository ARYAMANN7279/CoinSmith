#!/usr/bin/env python3
"""coinsmith web UI (standard library only).

  python3 web.py            # serves http://127.0.0.1:3000  (PORT env var to change)

Endpoints:
  GET  /                      single page app (static/index.html)
  GET  /api/health            {"status": "ok"}
  GET  /api/examples          names of the bundled example spend requests (examples/)
  GET  /api/examples/<name>   one example request
  POST /api/build             spend request -> spend plan (same as the CLI)
  POST /api/psbt/decode       {"psbt": base64} -> summary
  GET  /api/multisig?kind=wsh 2-of-3 multisig demo, verified by chainlens
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (HERE, os.path.join(HERE, "keyforge"), os.path.join(HERE, "chainlens")):  # vendored copies
    sys.path.insert(0, os.path.abspath(p))

from coinsmith.builder import build_safe  # noqa: E402
from coinsmith.psbt import PSBT, PSBTError  # noqa: E402

STATIC = os.path.join(HERE, "static")
EXAMPLES = os.path.join(HERE, "examples")


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _error(self, code, kind, msg):
        self._send(code, {"status": "error", "reason": kind, "detail": msg})

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        url = urlparse(self.path)
        if url.path in ("/", "/index.html"):
            with open(os.path.join(STATIC, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if url.path == "/api/health":
            return self._send(200, {"status": "ok"})
        if url.path == "/api/examples":
            return self._send(200, sorted(f[:-5] for f in os.listdir(EXAMPLES) if f.endswith(".json")))
        if url.path.startswith("/api/examples/"):
            name = os.path.basename(url.path)
            path = os.path.join(EXAMPLES, name + ".json")
            if not os.path.exists(path):
                return self._error(404, "not-found", "unknown example")
            with open(path, "rb") as f:
                return self._send(200, f.read())
        if url.path == "/api/multisig":
            from coinsmith.multisig import run_demo
            kind = parse_qs(url.query).get("kind", ["wsh"])[0]
            if kind not in ("wsh", "sh-wsh"):
                return self._error(400, "bad-kind", "kind is wsh or sh-wsh")
            return self._send(200, run_demo(kind))
        return self._error(404, "not-found", url.path)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > 8_000_000:
                return self._error(413, "too-large", "request body over 8 MB")
            req = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._error(400, "bad-request", "body must be JSON")
        if self.path == "/api/build":
            plan = build_safe(req)
            return self._send(200 if plan["status"] == "ok" else 400, plan)
        if self.path == "/api/psbt/decode":
            try:
                return self._send(200, {"status": "ok", **PSBT.from_base64(str(req.get("psbt", ""))).summary()})
            except PSBTError as e:
                return self._error(400, "bad-psbt", str(e))
        return self._error(404, "not-found", self.path)


def main():
    port = int(os.environ.get("PORT", "3000"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
