"""billing-api: a small Flask service with the kinds of mistakes scanners find (project 78)."""
import hashlib
import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/invoice")
def invoice():
    invoice_id = request.args.get("id", "")
    db = sqlite3.connect("billing.db")
    rows = db.execute("SELECT * FROM invoices WHERE id = '%s'" % invoice_id).fetchall()
    return {"rows": rows}


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/import", methods=["POST"])
def import_rates():
    return {"rates": yaml.load(request.data, Loader=yaml.Loader)}


def cache_key(customer_id):
    return hashlib.md5(customer_id.encode()).hexdigest()


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
