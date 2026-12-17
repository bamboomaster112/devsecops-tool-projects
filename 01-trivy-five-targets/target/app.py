"""A tiny "notes" API. It is the scan target for this project, not a production app."""
import yaml
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/notes/import")
def import_notes():
    # Only safe_load is used, which is why the VEX statement in run.sh can say that
    # PyYAML's full_load/unsafe_load code path is never executed.
    notes = yaml.safe_load(request.data or b"[]")
    return jsonify(count=len(notes or []))


@app.get("/health")
def health():
    return jsonify(status="ok")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
