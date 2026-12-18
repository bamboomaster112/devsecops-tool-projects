// Badge service: GET /badge?name=Asha returns a QR code that encodes the attendee's name.
const express = require("express");
const helmet = require("helmet");
const QRCode = require("qrcode");

const app = express();
app.use(helmet());
app.get("/badge", async (req, res) => {
  const name = String(req.query.name || "").slice(0, 64);
  res.type("image/svg+xml").send(await QRCode.toString(`KBX-CONF:${name}`, { type: "svg" }));
});
app.listen(8080, "0.0.0.0");
