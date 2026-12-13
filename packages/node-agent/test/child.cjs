const express = require("express");
const { fence } = require("@fence/node");
const app = express();
app.get("/restricted", (_req, res) => res.send("handler"));
app.get("/ok", (_req, res) => {
  fence.setIdentity({ sessionId: "child" });
  res.json(fence.status());
});
const server = app.listen(0, "127.0.0.1", () => process.send(server.address().port));
