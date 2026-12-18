// CI dashboard, fixed. Each handler keeps its job; user input is treated as data, never as code or paths.
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const { execFile } = require("child_process");
const crypto = require("crypto");
const path = require("path");

const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");
const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(rateLimit({ windowMs: 60_000, limit: 100 }));
app.use(express.json());
app.use(session({
  name: "kbx.sid",
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"),
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: "strict", domain: "ci.kbx.local", path: "/", maxAge: 3_600_000 },
}));

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// GET /hello?name=Asha
app.get("/hello", (req, res) => {
  res.type("text/plain").send(`Hello ${escapeHtml(req.query.name || "")}`);
});

// GET /repo-check?url=https://github.com/kbx/app.git  -> lists the branches
app.get("/repo-check", (req, res) => {
  const url = String(req.query.url || "");
  if (!/^https:\/\/[\w.-]+\/[\w./-]+$/.test(url)) return res.status(400).send("https URL required");
  execFile("git", ["ls-remote", "--heads", "--", url], { timeout: 10_000 }, (err, stdout, stderr) => {
    res.type("text/plain").send(stdout + stderr);
  });
});

// GET /reports/:name  -> a build report from the reports folder only
app.get("/reports/:name", (req, res) => {
  res.sendFile(req.params.name, { root: path.resolve(__dirname, "files") }, (err) => {
    if (err) res.status(404).send("not found");
  });
});

// GET /calc?a=6&op=*&b=7  -> arithmetic without evaluating code
app.get("/calc", (req, res) => {
  const ops = { "+": (x, y) => x + y, "-": (x, y) => x - y, "*": (x, y) => x * y, "/": (x, y) => x / y };
  const a = Number(req.query.a), b = Number(req.query.b), op = ops[req.query.op];
  if (!op || Number.isNaN(a) || Number.isNaN(b)) return res.status(400).send("bad input");
  res.type("text/plain").send(String(op(a, b)));
});

// GET /login/done?next=/builds  -> only paths on this site
app.get("/login/done", (req, res) => {
  const next = String(req.query.next || "/");
  const local = next.startsWith("/") && !next.startsWith("//") && !next.includes("\\");
  // njsscan-ignore: express_open_redirect -- only same-site paths reach redirect(); others go to "/"
  res.redirect(local ? next : "/");
});

// POST /token {"user": "asha"}
app.post("/token", (req, res) => {
  res.json({ token: jwt.sign({ sub: String(req.body.user) }, JWT_SECRET, { expiresIn: "1h" }) });
});

// Stored with every account: scrypt with a random salt.
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  return `${salt.toString("hex")}:${crypto.scryptSync(password, salt, 32).toString("hex")}`;
}

module.exports = { app, hashPassword };
if (require.main === module) app.listen(3000, "0.0.0.0");
