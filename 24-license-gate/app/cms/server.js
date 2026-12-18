// Serves the product-page editor. The rich text editor is loaded from node_modules.
const express = require("express");
const path = require("path");

const app = express();
app.use("/editor", express.static(path.join(__dirname, "node_modules", "tinymce")));
app.use(express.static(path.join(__dirname, "public")));
app.listen(8080, "127.0.0.1");
