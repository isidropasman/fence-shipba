import { Router } from "express";
import { sessionGuard } from "../middleware/auth";

export function createAdminRouter(): Router {
  const router = Router();
  router.use(sessionGuard);
  router.get("/stats", (_req, res) => {
    res.json({ users: 0 });
  });
  router.put("/flags/:name", (req, res) => {
    forward(req);
    res.end();
  });
  return router;
}

function forward(_req: unknown): void {}
