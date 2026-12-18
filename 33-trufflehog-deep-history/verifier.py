"""A stand-in for the company's token service, so TruffleHog can verify the custom kbx_live_ tokens.

TruffleHog POSTs the matched token as JSON; we answer 200 if the token is live, 403 otherwise.
Usage: python3 verifier.py <port> <file with live tokens, one per line>
The file is read on every request, so revoking a token is just removing its line.
"""
import http.server
import json
import sys

PORT, LIVE_FILE = int(sys.argv[1]), sys.argv[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        tokens = [t for detector in body.values() for values in detector.values()
                  for t in (values if isinstance(values, list) else [values])]
        live = set(open(LIVE_FILE).read().split())
        self.send_response(200 if live.intersection(tokens) else 403)
        self.end_headers()

    def log_message(self, *args):
        pass


http.server.HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
