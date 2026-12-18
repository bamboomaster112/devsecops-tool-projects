// Booking API. Look at where each piece of patient data goes after it arrives.
const express = require("express");
const jwt = require("jsonwebtoken");
const winston = require("winston");
const Sentry = require("@sentry/node");
const { Analytics } = require("@segment/analytics-node");
const { Patient } = require("./patients");

const logger = winston.createLogger({ transports: [new winston.transports.Console()] });
const analytics = new Analytics({ writeKey: process.env.SEGMENT_WRITE_KEY });
Sentry.init({ dsn: process.env.SENTRY_DSN });

const app = express();
app.use(express.json());

// POST /appointments  {fullName, email, phone, dateOfBirth, allergies, slot}
app.post("/appointments", (req, res) => {
  const patient = new Patient(req.body);
  logger.info(`New booking: ${patient.fullName} <${patient.email}>, allergies: ${patient.allergies}`);

  analytics.track({
    userId: patient.email,
    event: "Appointment Booked",
    properties: { allergies: patient.allergies, dateOfBirth: patient.dateOfBirth },
  });

  Sentry.setUser({ email: patient.email, username: patient.fullName });

  const token = jwt.sign({ email: patient.email, phone: patient.phone, allergies: patient.allergies },
    process.env.JWT_SECRET, { expiresIn: "1d" });
  res.cookie("patient_email", patient.email);
  res.json({ token, manageUrl: `/appointments/manage?email=${patient.email}` });
});

app.listen(8080, "127.0.0.1");
