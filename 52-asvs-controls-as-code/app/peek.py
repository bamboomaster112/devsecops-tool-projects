"""Print the status and the security-relevant headers of one request: peek.py METHOD URL [Origin]."""
import ssl
import sys
import urllib.error
import urllib.request

method, url = sys.argv[1], sys.argv[2]
headers = {"Origin": sys.argv[3]} if len(sys.argv) > 3 else {}
data = b"user=alice" if method == "POST" else None
request = urllib.request.Request(url, data=data, method=method, headers=headers)
context = ssl.create_default_context(cafile="/tls/cert.pem")
try:
    response = urllib.request.urlopen(request, context=context)
except urllib.error.HTTPError as error:
    response = error
print(f"{method} {url.split(':8443')[1]} -> {response.status}")
names = ("Set-Cookie", "Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
         "Referrer-Policy", "X-Frame-Options", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials")
for name in names:
    value = response.headers.get(name)
    if value:
        if name == "Set-Cookie":
            value = value.split("=", 1)[0] + "=<token>" + (";" + value.split(";", 1)[1] if ";" in value else "")
        print(f"  {name}: {value}")
body = response.read().decode(errors="replace")
if '"token"' in body:
    print("  body: " + body.split('"token"')[0] + '"token": "<token>"}')
