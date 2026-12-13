const express = require("express");
const { immune } = require("@immune/node");
const app = express();
app.get("/restricted", (_req, res) => res.send("handler"));
app.get("/ok", (_req, res) => {
  immune.setIdentity({ sessionId: "child" });
  res.json(immune.status());
});
const server = app.listen(0, "127.0.0.1", () => process.send(server.address().port));
