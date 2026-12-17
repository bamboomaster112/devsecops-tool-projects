import requests

# ruleid: kbx-requests-no-tls-verify
requests.get("https://example.com", verify=False, timeout=5)
# ruleid: kbx-requests-no-tls-verify
requests.post("https://example.com", json={}, verify=False)
# ok: kbx-requests-no-tls-verify
requests.get("https://example.com", timeout=5)
# ok: kbx-requests-no-tls-verify
requests.get("https://example.com", verify="/etc/ssl/certs/ca-certificates.crt")
