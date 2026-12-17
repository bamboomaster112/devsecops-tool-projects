"""B324: MD5 is fast, and fast is exactly what a password cracker wants."""
import hashlib
import time

import _common  # noqa: F401
from app.service import ADMIN_PASSWORD, hash_password
from app_fixed.service import hash_password as slow_hash

leaked = hash_password(ADMIN_PASSWORD)      # what a database dump would contain
words = ["123456", "password", "qwerty", "letmein", "Welcome1", "Winter2023!", "Spring2024!",
         "Summer2024!", "Autumn2024!", "admin@123"]
cracked = next((w for w in words if hashlib.md5(w.encode()).hexdigest() == leaked), None)
print(f"    leaked MD5 {leaked[:12]}... cracked with a 10-word list: {cracked}")

n, t0 = 0, time.perf_counter()
while time.perf_counter() - t0 < 0.5:
    hashlib.md5(b"guess%d" % n).hexdigest()
    n += 1
md5_rate = n / 0.5
t0 = time.perf_counter()
slow_hash("guess")
scrypt_rate = 1 / (time.perf_counter() - t0)
print(f"    guesses per second on this box, one CPU core: MD5 {md5_rate:,.0f}  scrypt {scrypt_rate:,.1f}")
print(f"    [proof] scrypt makes each guess about {md5_rate / scrypt_rate:,.0f}x more expensive")
