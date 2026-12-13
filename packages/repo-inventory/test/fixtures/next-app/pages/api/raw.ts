import type { NextApiRequest, NextApiResponse } from "next";

export const config = { api: { bodyParser: false } };

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  switch (req.method) {
    case "PUT":
      res.json({ received: Boolean(req.body) });
      return;
    default:
      res.status(405).end();
  }
}
