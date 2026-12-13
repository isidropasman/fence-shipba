import type { Express } from "express";

export function registerHealth(app: Express): void {
  // @immune-public
  app.get("/healthz", (_req, res) => {
    res.json({ status: "ok" });
  });
}
