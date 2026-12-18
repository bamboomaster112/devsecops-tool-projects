// Booking API, fixed. Patient data stays in the booking; everything else gets an id or a pseudonym.
const crypto = require("crypto");
const express = require("express");
const helmet = require("helmet");
const jwt = require("jsonwebtoken");
const winston = require("winston");
const Sentry = require("@sentry/node");
const { Analytics } = require("@segment/analytics-node");
const { Patient } = require("./patients");

const logger = winston.createLogger({ transports: [new winston.transports.Console()] });
const analytics = new Analytics({ writeKey: process.env.SEGMENT_WRITE_KEY });
Sentry.init({ dsn: process.env.SENTRY_DSN, sendDefaultPii: false });

// A stable pseudonym for analytics: an HMAC with a key that never leaves our servers.
const pseudonym = (value) => crypto.createHmac("sha256", process.env.ANALYTICS_HMAC_KEY).update(value).digest("hex");

const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(express.json());

// POST /appointments  {fullName, email, phone, dateOfBirth, allergies, slot}
app.post("/appointments", (req, res) => {
  const patient = new Patient(req.body);
  const appointmentId = crypto.randomUUID();
  logger.info("New booking", { appointmentId });

  analytics.track({ userId: pseudonym(patient.email), event: "Appointment Booked", properties: { slot: req.body.slot } });

  Sentry.setUser({ id: appointmentId });

  const token = jwt.sign({ sub: appointmentId }, process.env.JWT_SECRET, { expiresIn: "1d" });
  res.json({ token, manageUrl: `/appointments/${appointmentId}/manage` });
});

app.listen(8080, "127.0.0.1");
