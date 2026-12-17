"""The same helper with every sharp edge removed."""
import hashlib
import hmac
import json
import os
import secrets
import subprocess  # nosec B404 - only used with fixed argument lists below

import requests
import yaml

ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "")   # from a secret store, never in code


def load_session(blob: bytes):
    return json.loads(blob)                            # data formats carry data, not code


def load_config(text: str):
    return yaml.safe_load(text)                        # plain types only


def check_host(host: str) -> str:
    # a list of arguments: the host is one argument, never shell syntax
    return subprocess.run(  # nosec B603 B607 - argument list, no shell, fixed program name
        ["echo", "checking", host], capture_output=True, text=True, check=False
    ).stdout


def calculate(expression: str) -> int:
    left, op, right = expression.split()                 # parse what you accept, reject the rest
    ops = {"+": int.__add__, "-": int.__sub__, "*": int.__mul__}
    return ops[op](int(left), int(right))


def new_reset_token() -> str:
    return secrets.token_hex(16)                       # CSPRNG from the OS


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + ":" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split(":")
    candidate = hash_password(password, bytes.fromhex(salt_hex)).split(":")[1]
    return hmac.compare_digest(candidate, digest_hex)


def delete_user(user: dict, name: str) -> str:
    if not user.get("is_admin"):                       # a real check survives python -O
        raise PermissionError("admins only")
    return f"deleted {name}"


def fetch_status(url: str) -> int:
    return requests.get(url, timeout=5).status_code    # TLS verified by default, bounded wait
