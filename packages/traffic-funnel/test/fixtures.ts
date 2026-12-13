import type { FunnelRequest } from "../src/request";

export const T0 = Date.UTC(2026, 11, 1, 12, 0, 0);
export const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export function request(overrides: Partial<FunnelRequest> = {}): FunnelRequest {
  return {
    timestamp: T0,
    ip: "190.0.0.1",
    method: "GET",
    path: "/",
    status: 200,
    userAgent: CHROME,
    ...overrides,
  };
}

/** A small shop: 40 visitors, each browsing the catalogue, opening a product and logging in. */
export function shopTraffic(): FunnelRequest[] {
  const out: FunnelRequest[] = [];
  for (let visitor = 0; visitor < 40; visitor++) {
    const ip = `190.0.${visitor}.10`;
    const at = T0 + visitor * 1000;
    out.push(request({ ip, timestamp: at, path: "/" }));
    out.push(request({ ip, timestamp: at + 100, path: "/api/products", query: "page=1" }));
    out.push(request({ ip, timestamp: at + 200, path: `/api/products/${visitor + 1}` }));
    out.push(request({ ip, timestamp: at + 300, path: `/assets/app.${visitor.toString(16)}f3a9.js` }));
    out.push(
      request({
        ip,
        timestamp: at + 400,
        method: "POST",
        path: "/api/login",
        contentType: "application/json; charset=utf-8",
        bodySize: 60 + visitor,
      }),
    );
  }
  out.push(request({ ip: "190.0.1.10", timestamp: T0 + 50_000, path: "/api/export" }));
  return out;
}
