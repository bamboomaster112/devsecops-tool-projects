"""An internal "ops helper" service with Python's classic sharp edges. Scan target only."""
import hashlib
import pickle
import random
import subprocess

import requests
import yaml

ADMIN_PASSWORD = "Summer2024!"                       # B105 hard-coded password


def load_session(blob: bytes):
    return pickle.loads(blob)                         # B301 unpickling untrusted data runs code


def load_config(text: str):
    return yaml.load(text, Loader=yaml.Loader)         # B506 full YAML loader builds any object


def check_host(host: str) -> str:
    # B602 shell=True with user input: "x; anything" runs "anything"
    return subprocess.run(f"echo checking {host}", shell=True, capture_output=True, text=True).stdout


def calculate(expression: str):
    return eval(expression)                           # B307 eval runs any Python expression


def new_reset_token() -> str:
    return "%08x" % random.getrandbits(32)            # B311 predictable random for a secret


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()  # B324 fast, broken hash for passwords


def delete_user(user: dict, name: str) -> str:
    assert user.get("is_admin"), "admins only"        # B101 asserts vanish under python -O
    return f"deleted {name}"


def fetch_status(url: str) -> int:
    return requests.get(url, verify=False).status_code   # B501 TLS off, B113 no timeout
