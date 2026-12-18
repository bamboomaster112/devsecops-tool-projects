"""Write the secrets zoo: 13 real-looking secrets and 8 decoys, one case per folder (see cases.tsv).

Every value is generated here at run time from a fixed seed, so each run produces the same fake
secrets without any of them being stored in the repository. Usage: python3 make_zoo.py <folder>
"""
import base64
import json
import pathlib
import random
import subprocess
import sys
import uuid

rng = random.Random(36)
ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
UPPER32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def rand(n, alphabet=ALNUM):
    return "".join(rng.choice(alphabet) for _ in range(n))


def ghp():
    return "ghp_" + rand(36)


root = pathlib.Path(sys.argv[1])
files = {}

# --- real secrets -------------------------------------------------------------------------
files["c01/.env"] = f"APP_ENV=production\nAWS_ACCESS_KEY_ID=AKIA{rand(16, UPPER32)}\nAWS_SECRET_ACCESS_KEY={rand(40)}\n"
files["c02/deploy.sh"] = f'#!/bin/sh\ncurl -s -H "Authorization: token {ghp()}" https://api.github.com/repos/acme/app/releases\n'
files["c03/release.yml"] = f"jobs:\n  release:\n    env:\n      GH_TOKEN: github_pat_11{rand(20, UPPER32 + '0189')}_{rand(59)}\n"
files["c04/notify.py"] = f'SLACK_TOKEN = "xoxb-{rand(12, "0123456789")}-{rand(13, "0123456789")}-{rand(24)}"\n'
files["c05/billing.js"] = f'const stripe = require("stripe")("sk_live_{rand(99)}");\n'
key = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                     capture_output=True, text=True, check=True).stdout
files["c06/server.key"] = key
files["c07/config.yaml"] = f"database:\n  host: db.internal\n  user: billing\n  password: {rand(18)}\n"
files["c08/maps.html"] = f'<script src="https://maps.googleapis.com/maps/api/js?key=AIza{rand(35, ALNUM + "_-")}"></script>\n'
files["c09/.npmrc"] = f"//registry.npmjs.org/:_authToken=npm_{rand(36)}\n"
files["c10/mailer.py"] = f'SENDGRID_API_KEY = "SG.{rand(22, ALNUM + "_-")}.{rand(43, ALNUM + "_-")}"\n'
token64 = base64.b64encode(ghp().encode()).decode()
files["c11/secret.yaml"] = f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: ci-token\ndata:\n  token: {token64}\n"
files["c12/docker-compose.yml"] = f"services:\n  orders:\n    image: orders:1.4\n    environment:\n      DATABASE_URL: postgresql://orders:{rand(16)}@db:5432/orders\n"
t = ghp()
files["c13/client.py"] = f'PREFIX = "{t[:8]}"\nTOKEN = PREFIX + "{t[8:]}"\n'

# --- decoys ---------------------------------------------------------------------------------
files["d01/README.md"] = ("Configure the CLI with your own keys. Example from the AWS docs:\n\n"
                          "    aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
                          "    aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")
lock = {"name": "web", "lockfileVersion": 3, "packages": {
    f"node_modules/pkg-{i}": {"version": f"1.{i}.0",
                              "integrity": "sha512-" + base64.b64encode(rng.randbytes(64)).decode()}
    for i in range(3)}}
files["d02/package-lock.json"] = json.dumps(lock, indent=2) + "\n"
files["d03/settings.py"] = ('import os\n\nDB_PASSWORD = os.environ["DB_PASSWORD"]\n'
                            'API_KEY = "${API_KEY}"\nSECRET_TOKEN = "<your-token-here>"\npassword = "changeme"\n')
files["d04/id_ed25519.pub"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + rand(43) + " deploy@ci\n"
files["d05/build.json"] = json.dumps({"commit": rng.randbytes(20).hex(),
                                      "image": "registry.internal/web@sha256:" + rng.randbytes(32).hex()}, indent=2) + "\n"
files["d06/users.csv"] = "id,name\n" + "".join(f"{uuid.UUID(int=rng.getrandbits(128), version=4)},user{i}\n" for i in range(3))
files["d07/test_client.py"] = f'FAKE_TOKEN = "{ghp()}"  # not a real token: the client is mocked\n\n\ndef test_auth_header():\n    assert FAKE_TOKEN.startswith("ghp_")\n'
files["d08/fonts.css"] = ('@font-face {\n  font-family: "Icons";\n  src: url("data:font/woff2;base64,'
                          + base64.b64encode(rng.randbytes(180)).decode() + '") format("woff2");\n}\n')

for name, text in files.items():
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
print(f"{len(files)} cases written to {root}")
