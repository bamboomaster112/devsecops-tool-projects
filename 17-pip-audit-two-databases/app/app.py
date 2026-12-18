"""The order service whose dependencies this lab audits. It is never run by the lab."""
import requests
import yaml
from flask import Flask, jsonify

app = Flask(__name__)


@app.get("/rates")
def rates():
    config = yaml.safe_load(open("config.yaml"))
    return jsonify(requests.get(config["rates_url"], timeout=5).json())
