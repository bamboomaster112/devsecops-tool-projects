"""Three small services for the Nuclei lab, from one file. SERVICE names it; VARIANT picks its behaviour:
  vulnerable  the debug endpoint /internal/debug/config returns the config, SECRET_KEY included
  fixed       the debug endpoint is gone (404)
  spa         a single-page app: every unknown path returns index.html with 200, and there is no debug endpoint
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = os.environ.get("SERVICE", "orders")
VARIANT = os.environ.get("VARIANT", "vulnerable")
CONFIG = {"service": SERVICE, "version": "2.4.1", "debug": True,
          "SECRET_KEY": os.environ.get("SECRET_KEY", ""),
          "DATABASE_URL": f"postgresql://{SERVICE}:{os.environ.get('DB_PASSWORD', '')}@db:5432/{SERVICE}"}
INDEX = f"<!doctype html><title>{SERVICE}</title><div id=app>Loading...</div>"


class Handler(BaseHTTPRequestHandler):
    def send(self, status, body, ctype):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self.send(200, json.dumps({"status": "ok"}), "application/json")
        elif self.path == "/internal/debug/config" and VARIANT == "vulnerable":
            self.send(200, json.dumps(CONFIG, indent=2), "application/json")
        elif VARIANT == "spa":
            self.send(200, INDEX, "text/html")
        else:
            self.send(404, json.dumps({"error": "not found"}), "application/json")

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
