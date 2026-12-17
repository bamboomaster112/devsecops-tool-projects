import sqlite3
from flask import request

cur = sqlite3.connect(":memory:").cursor()


def tainted():
    name = request.args.get("name")
    # ruleid: kbx-sqli-taint
    cur.execute(f"SELECT * FROM t WHERE name = '{name}'")
    # ruleid: kbx-sqli-taint
    cur.execute("SELECT * FROM t WHERE name = '%s'" % request.form["name"])


def safe():
    name = request.args.get("name")
    # ok: kbx-sqli-taint
    cur.execute("SELECT * FROM t WHERE name = ?", (name,))
    table = "t"
    # ok: kbx-sqli-taint
    cur.execute(f"SELECT COUNT(*) FROM {table}")
    # ok: kbx-sqli-taint
    cur.execute("SELECT * FROM t WHERE id = %d" % int(request.args.get("id")))
