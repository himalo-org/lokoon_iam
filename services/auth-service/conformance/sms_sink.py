"""Fake SMS provider and fake social sign-in providers for the conformance tests (stdlib only).

SMS:     POST /sms?via=<name>  records {"to", "text"} (JSON body)    GET /messages  lists everything recorded
         POST /fail            answers 500 and records the attempt
Social:  POST /jwks            stores the JWKS the tests sign ID tokens with    GET /jwks  serves it
         POST /github-user     stores {"user", "emails"} for the next GitHub sign-ins
         POST /github/login/oauth/access_token   code "good..." -> an access token, else an error
         GET  /github-api/user, /github-api/user/emails
Run: python sms_sink.py [port]
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOG: list[dict] = []
STATE: dict = {"jwks": {"keys": []}, "github": {"user": {}, "emails": []}}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: object) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        url = urlparse(self.path)
        raw = self.rfile.read(int(self.headers.get("content-length", 0)))
        if url.path == "/jwks":
            STATE["jwks"] = json.loads(raw)
            return self.reply(200, {"ok": True})
        if url.path == "/github-user":
            STATE["github"] = json.loads(raw)
            return self.reply(200, {"ok": True})
        if url.path == "/github/login/oauth/access_token":
            code = parse_qs(raw.decode()).get("code", [""])[0]
            if code.startswith("good"):
                return self.reply(200, {"access_token": "gh-" + code, "token_type": "bearer"})
            return self.reply(200, {"error": "bad_verification_code"})
        body = json.loads(raw or b"{}")
        failing = url.path == "/fail"
        LOG.append({"via": "fail" if failing else parse_qs(url.query).get("via", [""])[0],
                    "to": body.get("to"), "text": body.get("text")})
        self.reply(500 if failing else 200, {"ok": True})

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/jwks":
            return self.reply(200, STATE["jwks"])
        if path.startswith("/github-api/"):
            if not self.headers.get("authorization", "").startswith("Bearer gh-good"):
                return self.reply(401, {"message": "Bad credentials"})
            key = "emails" if path.endswith("/emails") else "user"
            return self.reply(200, STATE["github"][key])
        self.reply(200, LOG)

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 9000), Handler).serve_forever()
