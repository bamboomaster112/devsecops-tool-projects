"""A small inventory service with a few classic mistakes in it. Scan target only."""
import sqlite3
import subprocess

import jwt
import requests
from flask import Flask, request

app = Flask(__name__)
DB = sqlite3.connect("inventory.db", check_same_thread=False)
SECRET = "change-me"


@app.get("/items")
def items():
    name = request.args.get("name", "")
    cur = DB.cursor()
    # 1. user input glued into SQL: injectable
    cur.execute(f"SELECT id, name FROM items WHERE name = '{name}'")
    return {"items": cur.fetchall()}


@app.get("/items/count")
def count():
    table = "items"
    cur = DB.cursor()
    # 2. an f-string too, but only constants go in: not injectable
    cur.execute(f"SELECT COUNT(*) FROM {table}")
    return {"count": cur.fetchone()[0]}


@app.get("/items/search")
def search():
    q = request.args.get("q", "")
    cur = DB.cursor()
    # 3. parameterised query: the right way, even with user input
    cur.execute("SELECT id, name FROM items WHERE name LIKE ?", (f"%{q}%",))
    return {"items": cur.fetchall()}


@app.get("/items/<int:item_id>")
def item(item_id):
    cur = DB.cursor()
    # 4. string formatting again, but Flask already converted the value to int
    cur.execute("SELECT id, name FROM items WHERE id = %d" % int(item_id))
    return {"item": cur.fetchone()}


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # 5. user input in a shell command
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return {"output": out.stdout}


@app.get("/rates")
def rates():
    # 6. TLS verification switched off
    return requests.get("https://rates.example.com/today", verify=False, timeout=5).json()


@app.get("/me")
def me():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    # 7. JWT accepted without checking its signature
    claims = jwt.decode(token, SECRET, algorithms=["HS256"], options={"verify_signature": False})
    return {"user": claims.get("sub")}


if __name__ == "__main__":
    # 8. the interactive debugger exposed on all interfaces
    app.run(host="0.0.0.0", port=5000, debug=True)
