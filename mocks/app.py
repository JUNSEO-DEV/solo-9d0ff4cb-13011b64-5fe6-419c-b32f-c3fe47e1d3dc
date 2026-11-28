"""Tiny preset upstream used by docker compose and the self-tests.

Role is chosen by container hostname (mock-normal / mock-slow /
mock-unreachable) or by the MOCK_MODE environment variable.

Setting TLS_CERT / TLS_KEY makes it serve HTTPS instead of HTTP, which is how
the compose demo runs the same upstream under an old-CA certificate and a
new-CA certificate.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import time
from http import server

MODE = os.environ.get("MOCK_MODE") or socket.gethostname().split(".")[0]
TLS_CERT = os.environ.get("TLS_CERT") or ""
TLS_KEY = os.environ.get("TLS_KEY") or ""
# Any mode can be made slow, which is how the TLS demo upstream reproduces a
# request that is still in flight while the operator saves a new config.
SLOW_SECONDS = float(
    os.environ.get("MOCK_SLOW_SECONDS") or ("5" if MODE == "mock-slow" else "0")
)


class Handler(server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self, status: int, payload: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Mock-Mode", MODE)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _handle(self) -> None:
        body = b""
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            body = self.rfile.read(length)
        if MODE == "mock-unreachable":
            # Name resolves, nothing listens on that port.
            self._respond(502, b'{"mock":"unreachable"}', "application/json")
            return
        if SLOW_SECONDS > 0:
            time.sleep(SLOW_SECONDS)
        payload = json.dumps(
            {
                "mock": MODE,
                "method": self.command,
                "path": self.path,
                "body": body.decode("utf-8", errors="replace"),
                "ts": time.time(),
            },
            ensure_ascii=False,
        ).encode()
        self._respond(200, payload, "application/json")

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_HEAD = _handle

    def log_message(self, fmt, *args):  # quieter compose logs
        sys.stderr.write(f"{MODE} - {fmt % args}\n")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    httpd = server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    if TLS_CERT and TLS_KEY:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(TLS_CERT, TLS_KEY)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        sys.stderr.write(f"{MODE} - serving HTTPS on :{port} with {TLS_CERT}\n")
    httpd.serve_forever()
