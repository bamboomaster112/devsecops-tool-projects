"""A tiny "notes" API. It is the scan target for this project, not a production app."""
import yaml
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/notes/import")
def import_notes():
    # The API answers with JSON only; it never renders a Jinja2 template. That is why
    # the VEX statement in run.sh can say Jinja2's xmlattr bug is not reachable here.
    notes = yaml.safe_load(request.data or b"[]")
    return jsonify(count=len(notes or []))


@app.get("/health")
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
