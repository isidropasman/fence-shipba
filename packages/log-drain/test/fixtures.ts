import type { NormalizedLogEntry } from "../src/vercel";

export const WINDOW_MS = 5 * 60 * 1000;
export const T0 = Date.UTC(2026, 10, 1, 12, 0, 0);

export const CHROME =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
export const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";

export function entry(
  windowIndex: number,
  offset: number,
  overrides: Partial<NormalizedLogEntry>,
): NormalizedLogEntry {
  return {
    timestamp: T0 + windowIndex * WINDOW_MS + (offset % 290) * 1000,
    ip: "190.0.0.1",
    country: "AR",
    userAgent: CHROME,
    method: "GET",
    path: "/",
    status: 200,
    ...overrides,
  };
}

/** 300 requests: 291 from AR spread over 30 /24 networks, 9 from UY. */
export function normalWindow(windowIndex: number): NormalizedLogEntry[] {
  const entries: NormalizedLogEntry[] = [];
  for (let i = 0; i < 291; i++) {
    entries.push(
      entry(windowIndex, i, {
        ip: `190.0.${i % 30}.${(i % 200) + 1}`,
        userAgent: i % 3 === 0 ? FIREFOX : CHROME,
        path: i % 10 === 0 ? "/login" : `/productos/${i % 7}`,
        status: i % 50 === 0 ? 404 : 200,
      }),
    );
  }
  for (let i = 0; i < 9; i++) {
    entries.push(entry(windowIndex, 291 + i, { ip: `200.40.1.${i + 1}`, country: "UY" }));
  }
  return entries;
}
