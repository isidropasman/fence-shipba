import { Router } from "express";

export const webhooks = Router();

const provider = process.env.WEBHOOK_PROVIDER ?? "stripe";

webhooks.post(`/${provider}`, (_req, res) => {
  res.end();
});

webhooks.post("/github", (req, res) => {
  res.json({ action: req.body.action });
});

export const orphan = Router();

orphan.get("/orphan", (_req, res) => {
  res.end();
});
