"""billing-api 1.1: after the security pipeline's first run (project 81)."""
import ipaddress
import os
import sqlite3
import subprocess

import yaml
from flask import Flask, abort, request

app = Flask(__name__)
DB = os.environ.get("DB_PATH", "/tmp/billing.db")


def db():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS invoices (id TEXT, customer TEXT, total REAL)")
    return conn


@app.route("/")
def index():
    return {"service": "billing-api", "version": "1.1"}


@app.route("/invoice")
def invoice():
    invoice_id = request.args.get("id", "")
    rows = db().execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    try:
        host = str(ipaddress.ip_address(request.args.get("host", "127.0.0.1")))
    except ValueError:
        abort(400)
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, check=False).stdout


@app.route("/import", methods=["POST"])
def import_rates():
    return {"rates": yaml.safe_load(request.data)}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
