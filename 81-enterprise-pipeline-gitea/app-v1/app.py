"""billing-api 1.0: the service as it was first written (project 81)."""
import os
import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)
DB = os.environ.get("DB_PATH", "/tmp/billing.db")


def db():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS invoices (id TEXT, customer TEXT, total REAL)")
    return conn


@app.route("/")
def index():
    return {"service": "billing-api", "version": "1.0"}


@app.route("/invoice")
def invoice():
    invoice_id = request.args.get("id", "")
    rows = db().execute("SELECT * FROM invoices WHERE id = '%s'" % invoice_id).fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/import", methods=["POST"])
def import_rates():
    return {"rates": yaml.load(request.data, Loader=yaml.Loader)}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
