"""A small shop for the Katana and Nuclei lab. The HTML links to a few pages; the JavaScript calls two
API endpoints that no page links to. VARIANT=vulnerable has a reflected XSS in /api/v2/search and a SQL
injection in /api/v2/orders; VARIANT=fixed escapes the output and binds the query parameter.
"""
import html
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VULNERABLE = os.environ.get("VARIANT", "vulnerable") == "vulnerable"
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE orders (id INTEGER PRIMARY KEY, customer TEXT, total REAL);
INSERT INTO orders VALUES (1, 'asha', 42.50), (2, 'ben', 19.99), (3, 'chen', 7.25);
""")

INDEX = """<!doctype html><title>Shop</title>
<nav><a href="/">Home</a> <a href="/about">About</a> <a href="/products?page=1">Products</a></nav>
<input id="q" placeholder="Search"><div id="results"></div>
<script src="/static/app.js"></script>"""

APP_JS = """// Search box and order lookup. These endpoints are only called from here, never linked from a page.
const api = '/api/v2';
document.getElementById('q').addEventListener('input', async (e) => {
  const r = await fetch(api + '/search?q=' + encodeURIComponent(e.target.value));
  document.getElementById('results').innerHTML = await r.text();
});
async function loadOrder(id) {
  const r = await fetch('/api/v2/orders?id=' + id);
  return r.json();
}
"""


class Handler(BaseHTTPRequestHandler):
    def send(self, status, body, ctype="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/":
            self.send(200, INDEX)
        elif url.path == "/about":
            self.send(200, "<h1>About the shop</h1><a href='/'>Home</a>")
        elif url.path == "/products":
            page = int(q.get("page", "1")) if q.get("page", "1").isdigit() else 1
            self.send(200, f"<h1>Products, page {page}</h1><a href='/products?page={page + 1}'>Next</a>")
        elif url.path == "/static/app.js":
            self.send(200, APP_JS, "application/javascript")
        elif url.path == "/api/v2/search":
            term = q.get("q", "")
            shown = term if VULNERABLE else html.escape(term)
            self.send(200, f"<p>Results for <b>{shown}</b>: none</p>")
        elif url.path == "/api/v2/orders":
            oid = q.get("id", "1")
            try:
                if VULNERABLE:
                    row = DB.execute(f"SELECT id, customer, total FROM orders WHERE id = {oid}").fetchone()
                else:
                    row = DB.execute("SELECT id, customer, total FROM orders WHERE id = ?", (oid,)).fetchone()
            except sqlite3.Error as e:
                return self.send(500, json.dumps({"error": f"sqlite3.OperationalError: {e}"}), "application/json")
            self.send(200, json.dumps(dict(zip(["id", "customer", "total"], row)) if row else {}), "application/json")
        else:
            self.send(404, "<h1>Not found</h1>")

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
