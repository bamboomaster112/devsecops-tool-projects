import subprocess
from flask import request


def handler():
    host = request.args.get("host")
    # ruleid: kbx-shell-injection-taint
    subprocess.run(f"ping -c 1 {host}", shell=True)
    # ok: kbx-shell-injection-taint
    subprocess.run(["ping", "-c", "1", host])
    # ok: kbx-shell-injection-taint
    subprocess.run("uptime", shell=True)
