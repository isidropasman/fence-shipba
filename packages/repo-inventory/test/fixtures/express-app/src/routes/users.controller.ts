import type { Request, Response } from "express";

export function list(req: Request, res: Response): void {
  const limit = req.query.limit;
  res.json({ items: [], limit, cursor: req.query.cursor });
}
