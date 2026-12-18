// The shop's server: npm knows about express and lodash because they are in package.json.
const express = require("express");
const _ = require("lodash");

const app = express();
app.use(express.static("static"));
app.get("/api/basket", (req, res) => res.json(_.pick({ items: 3, total: 42.5, owner: "asha" }, ["items", "total"])));
app.listen(8080);
