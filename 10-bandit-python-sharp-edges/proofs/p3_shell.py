"""B602: shell=True turns data into commands."""
import _common  # noqa: F401
from app.service import check_host
from app_fixed.service import check_host as safe_check_host

evil = "example.com; echo INJECTED-COMMAND-RAN"
print("    vulnerable: " + check_host(evil).replace("\n", " | "))
print("    fixed:      " + safe_check_host(evil).strip())
