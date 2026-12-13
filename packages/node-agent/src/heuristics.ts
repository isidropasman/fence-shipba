import { createHash } from "node:crypto";

/**
 * In-process origin identifier for apps that never call setIdentity: without it every request
 * arrives session-less and the whole behavioral pipeline (sessions, baseline cohorts, session
 * risk, behavioral incidents) stays blind. The raw address only ever feeds this hash.
 */
export function originSessionId(ip: string | undefined, userAgent: string | undefined): string {
  const digest = createHash("sha256").update(`${ip ?? "?"}\n${userAgent ?? "?"}`).digest("hex");
  return `origin:${digest.slice(0, 32)}`;
}

/** Routes that authenticate a principal: failures here are credential guesses, not page misses. */
const AUTH_ROUTE = /(?:^|\/)(?:login|logon|signin|sign-in|auth|session|token|password|credential)s?(?:\/|$)/i;
export const AUTH_WINDOW_MS = 60_000;
export const AUTH_FAILURE_THRESHOLD = 10;
const MAX_TRACKED_SESSIONS = 4096;

export interface AuthFailureRead {
  sessionId: string;
  route: string;
  statusCode?: number;
  authenticationOutcome?: "success" | "failure";
  now: number;
}
export interface AuthFailureState {
  failures: number;
  tripped: boolean;
}

/**
 * Rolling per-session window of authentication failures. A success never clears the window:
 * a streak of failures followed by a success is the credential-stuffing-then-bypass shape.
 */
export function authFailureTracker(windowMs = AUTH_WINDOW_MS, threshold = AUTH_FAILURE_THRESHOLD) {
  const windows = new Map<string, number[]>();
  return (read: AuthFailureRead): AuthFailureState => {
    const failure =
      read.authenticationOutcome === "failure" ||
      ((read.statusCode === 401 || read.statusCode === 403) && AUTH_ROUTE.test(read.route));
    let stamps = windows.get(read.sessionId)?.filter((t) => read.now - t < windowMs);
    if (!failure) {
      if (stamps?.length) windows.set(read.sessionId, stamps);
      else windows.delete(read.sessionId);
      return { failures: stamps?.length ?? 0, tripped: false };
    }
    if (!stamps) {
      if (windows.size >= MAX_TRACKED_SESSIONS) {
        const oldest = windows.keys().next().value;
        if (oldest !== undefined) windows.delete(oldest);
      }
      stamps = [];
    }
    stamps.push(read.now);
    windows.set(read.sessionId, stamps);
    return { failures: stamps.length, tripped: stamps.length >= threshold };
  };
}

const SIGNATURES = [
  { code: "sqli-union-select", re: /union\s+(?:all\s+)?select/i },
  { code: "sqli-tautology", re: /'\s*(?:or|and)\s+\S+\s*=|\bor\s+1\s*=\s*1/i },
  { code: "sqli-quote-comment", re: /'\s*--|;\s*--/ },
  { code: "xss-script-tag", re: /<\s*script/i },
  { code: "xss-event-handler", re: /\bon(?:error|load|click|mouseover|focus)\s*=/i },
  { code: "xss-js-uri", re: /javascript\s*:/i },
  { code: "path-traversal", re: /(?:^|[/\\])\.\.(?:$|[/\\])|%2e%2e/i },
] as const;
const MAX_PARAMS = 32;
const MAX_VALUE_BYTES = 512;
const MAX_CODES = 4;

/**
 * Codes only: the matched value never leaves the customer process, so the control plane and
 * its tenants learn that an origin probed, not what it sent.
 */
export function suspiciousQuerySignatures(query: Record<string, unknown>): string[] {
  const codes: string[] = [];
  let scanned = 0;
  for (const value of Object.values(query)) {
    if (scanned++ >= MAX_PARAMS || codes.length >= MAX_CODES) break;
    if (typeof value !== "string" || !value) continue;
    const slice = value.slice(0, MAX_VALUE_BYTES);
    for (const { code, re } of SIGNATURES) {
      if (codes.length >= MAX_CODES) break;
      if (!codes.includes(code) && re.test(slice)) codes.push(code);
    }
  }
  return codes;
}
