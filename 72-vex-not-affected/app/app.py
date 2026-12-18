"""status-report: renders a status page from a health endpoint.

How it uses its dependencies (this is what the VEX statements rely on):
  * Jinja2: one Environment with autoescape, loading templates shipped inside the image from /app/templates.
    No SandboxedEnvironment, no templates or template names from users, no |xmlattr filter.
  * requests: one requests.get() per call, certificate verification left on, no Session, no proxies.
"""
import json, os, sys
import jinja2
import requests

ENV = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(os.path.dirname(__file__), "templates")),
                         autoescape=True)

def fetch(url):
    return requests.get(url, timeout=5).json()

def render(status):
    return ENV.get_template("status.html").render(status=status)

if __name__ == "__main__":
    status = fetch(sys.argv[1]) if len(sys.argv) > 1 else {"service": "payments", "ok": True, "checks": 12}
    print(render(status))
