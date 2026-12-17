from flask import Flask

app = Flask(__name__)
# ruleid: kbx-flask-debug
app.run(host="0.0.0.0", debug=False)
# ok: kbx-flask-debug
app.run(host="127.0.0.1")
