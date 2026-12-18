"""The kbx52 shop: a tiny HTTPS app with a login, a page, a script and an API, in three versions.

APP_MODE=legacy   cookie without flags, the session token also in the login response body,
                  CORS that trusts any Origin, X-Frame-Options as the only browser protection
APP_MODE=partial  cookie and CORS fixed; security headers added by the page helper, so error
                  responses miss them, and HSTS lasts one day
APP_MODE=fixed    security headers added in one place, end_headers(), so every response has them
"""
import http.server
import json
import os
import secrets
import ssl
from urllib.parse import parse_qs

MODE = os.environ.get("APP_MODE", "legacy")
ALLOWED_ORIGINS = {"https://admin.kbx52.test"}
HTML = b"""<!doctype html><html><head><title>kbx52 shop</title><script src="/static/app.js"></script></head>
<body><h1>kbx52 shop</h1><form method="post" action="/login"><input name="user"><button>Sign in</button></form></body></html>"""
SCRIPT = b"fetch('/api/me', {credentials: 'same-origin'}).then(r => r.json()).then(console.log);"
SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


class Shop(http.server.BaseHTTPRequestHandler):
    server_version = "kbx52-shop/1.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def end_headers(self):
        if MODE == "fixed":
            for name, value in SECURITY_HEADERS.items():
                self.send_header(name, value)
        super().end_headers()

    def send_page(self, body, content_type, extra=None):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if MODE == "legacy" and content_type.startswith("text/html"):
            self.send_header("X-Frame-Options", "DENY")
        if MODE == "partial":
            for name, value in SECURITY_HEADERS.items():
                if name == "Strict-Transport-Security":
                    value = "max-age=86400"
                self.send_header(name, value)
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def cors(self):
        origin = self.headers.get("Origin")
        if not origin:
            return {}
        if MODE == "legacy" or origin in ALLOWED_ORIGINS:
            return {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true", "Vary": "Origin"}
        return {"Vary": "Origin"}

    def do_GET(self):
        if self.path == "/":
            self.send_page(HTML, "text/html; charset=utf-8")
        elif self.path == "/static/app.js":
            self.send_page(SCRIPT, "text/javascript")
        elif self.path == "/api/me":
            self.send_page(json.dumps({"user": "alice", "orders": 3}).encode(), "application/json", self.cors())
        else:
            self.send_error(404, "Not Found")

    def do_POST(self):
        if self.path != "/login":
            self.send_error(404, "Not Found")
            return
        length = int(self.headers.get("Content-Length", 0))
        user = parse_qs(self.rfile.read(length).decode()).get("user", ["guest"])[0]
        token = secrets.token_urlsafe(24)
        if MODE == "legacy":
            cookie, body = f"session={token}; Path=/", {"ok": True, "user": user, "token": token}
        else:
            cookie, body = f"__Host-session={token}; Path=/; Secure; HttpOnly; SameSite=Lax", {"ok": True, "user": user}
        self.send_page(json.dumps(body).encode(), "application/json", {"Set-Cookie": cookie})


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/tls/cert.pem", "/tls/key.pem")
server = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), Shop)
server.socket = context.wrap_socket(server.socket, server_side=True)
print(f"kbx52 shop ({MODE}) on https://shop:8443", flush=True)
server.serve_forever()
