import { Router } from "express";

const router = Router();

router.get("/reports", (_req, res) => {
  res.json([]);
});

export default router;
