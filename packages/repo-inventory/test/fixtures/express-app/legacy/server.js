const express = require("express");
const passport = require("passport");
const items = require("./items");

const app = express();

app.use(express.json());
app.use("/items", passport.authenticate("jwt", { session: false }), items);

// biome-ignore lint/complexity/useArrowFunction: the scanner has to read function expressions too
app.post("/session", passport.authenticate("local"), function (req, res) {
  res.json({ user: req.user });
});

module.exports = app;
