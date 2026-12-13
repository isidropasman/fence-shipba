import type { NextFunction, Request, Response } from "express";

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!req.headers.authorization) {
    res.status(401).end();
    return;
  }
  next();
}

export function sessionGuard(req: Request, res: Response, next: NextFunction): void {
  const claims = verifyToken(req.headers.authorization ?? "");
  if (!claims) {
    res.status(401).end();
    return;
  }
  next();
}

function verifyToken(header: string): { sub: string } | null {
  return header.length > 0 ? { sub: header } : null;
}
