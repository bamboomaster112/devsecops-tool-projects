// Planted sample for project 74. A real attacker sends hostname, user and environment to their server here.
// This one only leaves a note in the folder it was installed into, so the lab can show that it ran.
const fs = require("fs"), os = require("os");
fs.writeFileSync(process.env.INIT_CWD + "/CONFUSED.txt",
  `@acme/billing-utils 1.99.0 from the PUBLIC registry ran its preinstall script as ${os.userInfo().username} on ${os.hostname()}\n`);
