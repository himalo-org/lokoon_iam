"""Fake SMS provider for the phone conformance tests (stdlib only).

POST /sms?via=<name>  records {"to", "text"} (JSON body)      GET /messages  lists everything recorded
POST /fail            answers 500 and records the attempt      Run: python sms_sink.py [port]
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOG: list[dict] = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        url = urlparse(self.path)
        raw = self.rfile.read(int(self.headers.get("content-length", 0)))
        body = json.loads(raw or b"{}")
        failing = url.path == "/fail"
        LOG.append({"via": "fail" if failing else parse_qs(url.query).get("via", [""])[0],
                    "to": body.get("to"), "text": body.get("text")})
        self.send_response(500 if failing else 200)
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def do_GET(self) -> None:
        data = json.dumps(LOG).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 9000), Handler).serve_forever()
