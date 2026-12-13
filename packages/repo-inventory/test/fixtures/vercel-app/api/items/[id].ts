import type { VercelRequest, VercelResponse } from "@vercel/node";

export default function handler(req: VercelRequest, res: VercelResponse) {
  if (req.method === "DELETE") {
    res.status(204).end();
    return;
  }
  res.status(200).json({ id: req.query.id });
}
