"""B101: assert is a debugging aid. Run Python with -O and every assert disappears."""
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
code = ("import sys; sys.path.insert(0, %r)\n"
        "from app.service import delete_user\n"
        "try:\n"
        "    print('    ' + delete_user({'is_admin': False}, 'bob'))\n"
        "except AssertionError as e:\n"
        "    print('    blocked: ' + str(e))\n") % str(root)
normal = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout.strip()
optimised = subprocess.run([sys.executable, "-O", "-c", code], capture_output=True, text=True).stdout.strip()
print(f"    python    -> {normal.strip()}")
print(f"    python -O -> {optimised.strip()}")
if "deleted bob" in optimised and "blocked" in normal:
    print("    [proof] the admin check vanished under -O")
