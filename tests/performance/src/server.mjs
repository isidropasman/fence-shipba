import express from "express";
const enabled = process.env.IMMUNE_BENCH === "1";
const agent = enabled ? (await import("@immune/node")).immune : undefined;
if (agent) {
  await agent.initialize();
  if (agent.status().policyCount !== 50) throw new Error("Benchmark requires 50 active policies");
}
const app = express();
app.disable("etag");
app.get("/users/:id", (req, res) => {
  agent?.setIdentity({ userId: req.params.id, sessionId: `bench-${req.params.id}`, role: "reader" });
  res.json({ id: req.params.id });
});
process.on("message", () =>
  process.send({
    cpu: process.cpuUsage(),
    rss: process.memoryUsage.rss(),
    dropped: agent?.status().droppedEventsTotal ?? 0,
  }),
);
const server = app.listen(0, "127.0.0.1", () => process.send(server.address().port));
