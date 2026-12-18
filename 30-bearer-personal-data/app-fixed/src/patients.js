// A patient record as the booking form sends it.
class Patient {
  constructor({ fullName, email, phone, dateOfBirth, allergies }) {
    this.fullName = fullName;
    this.email = email;
    this.phone = phone;
    this.dateOfBirth = dateOfBirth;
    this.allergies = allergies; // e.g. "penicillin", shown to the doctor before the visit
  }
}

module.exports = { Patient };
