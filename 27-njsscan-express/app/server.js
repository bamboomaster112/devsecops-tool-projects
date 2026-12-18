// CI dashboard. Every handler here has a well-known Node.js or Express pitfall.
const express = require("express");
const session = require("express-session");
const jwt = require("jsonwebtoken");
const { exec } = require("child_process");
const crypto = require("crypto");
const path = require("path");

const app = express();
app.use(express.json());
app.use(session({
  secret: "keyboard cat",
  resave: false,
  saveUninitialized: true,
  cookie: { secure: false, httpOnly: false },
}));

// GET /hello?name=Asha
app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

// GET /repo-check?url=https://github.com/kbx/app.git  -> lists the branches
app.get("/repo-check", (req, res) => {
  exec("git ls-remote --heads " + req.query.url, (err, stdout, stderr) => {
    res.type("text/plain").send(stdout + stderr);
  });
});

// GET /reports/:name  -> a build report from the reports folder
app.get("/reports/:name", (req, res) => {
  res.sendFile(path.join(__dirname, "files", req.params.name));
});

// GET /calc?expr=6*7  -> used by the build-time estimator
app.get("/calc", (req, res) => {
  res.type("text/plain").send(String(eval(req.query.expr)));
});

// GET /login/done?next=/builds
app.get("/login/done", (req, res) => {
  res.redirect(req.query.next);
});

// POST /token {"user": "asha"}
app.post("/token", (req, res) => {
  res.json({ token: jwt.sign({ sub: req.body.user }, "s3cr3t-jwt-key") });
});

// Stored with every account.
function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex");
}

module.exports = { app, hashPassword };
if (require.main === module) app.listen(3000, "0.0.0.0");
