import { percentDecode } from "@fence/traffic-funnel/canonical";
import { matchSignatures } from "@fence/traffic-funnel/signatures";
import { networkOf } from "./window";
import type { AlarmConfig, AlarmEntry } from "./types";

/** Parameter names whose value is a credential or personal data whatever it looks like. */
const SENSITIVE_KEY = /pass|pwd|secret|token|auth|session|sid|key|code|otp|mfa|jwt|bearer|sig|credential|cookie|email|mail|phone|tel|ssn|card|cc|iban|account|user|login|name|address|dob|birth/i;
const JWT = /eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?/g;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const LONG_DIGITS = /\d[\d -]{7,}\d/g;
/** Opaque high-entropy runs: API keys, reset tokens, session ids. */
const OPAQUE = /[A-Za-z0-9_+/=-]{24,}/g;
const MAX_KEPT_VALUE = 200;

/** Masks credentials and personal data inside free text, keeping the rest (an attack payload stays readable). */
export function maskSecrets(text: string): string {
  return text.replace(JWT, "[jwt]").replace(EMAIL, "[email]").replace(LONG_DIGITS, "[digits]").replace(OPAQUE, (m) => (/[0-9]/.test(m) && /[A-Za-z]/.test(m) ? "[opaque]" : m));
}

/**
 * Query values are dropped by default (`[redacted:N]`, N = original length). A value is shown only when it is what
 * made a stage-1 signature match, i.e. the attack payload itself, and even then with credentials masked. Parameter
 * names stay: they are what a content rule would be written against.
 */
export function redactQuery(query: string | undefined): string | undefined {
  if (query === undefined || query.length === 0) return query;
  return query
    .split("&")
    .map((pair) => {
      const eq = pair.indexOf("=");
      if (eq === -1) return maskSecrets(pair).slice(0, 64);
      const key = pair.slice(0, eq);
      const value = pair.slice(eq + 1);
      const shownKey = maskSecrets(percentDecode(key)).slice(0, 64);
      if (value.length === 0) return `${shownKey}=`;
      if (SENSITIVE_KEY.test(key)) return `${shownKey}=[redacted:${value.length}]`;
      const payload = matchSignatures({ path: "/", query: `${key}=${value}` }) !== undefined;
      if (!payload) return `${shownKey}=[redacted:${value.length}]`;
      return `${shownKey}=${maskSecrets(percentDecode(value)).slice(0, MAX_KEPT_VALUE)}`;
    })
    .join("&");
}

/** What the agent and the API see of one entry: the actor as its network, no raw address, no secrets. */
export interface RedactedEntry {
  at: number;
  network: string;
  country?: string;
  asn?: number;
  method: string;
  path: string;
  query?: string;
  status: number;
  userAgent?: string;
  wafAction?: string;
  wafRuleId?: string;
  funnel?: { stage: number; verdict: string; reason: string; ruleId?: string };
}

export function redactEntry(e: AlarmEntry, config: Pick<AlarmConfig, "ipv4PrefixBits" | "ipv6PrefixBits">): RedactedEntry {
  const out: RedactedEntry = { at: e.timestamp, network: networkOf(e.ip, config), method: e.method, path: maskSecrets(e.path).slice(0, 512), status: e.status };
  const query = redactQuery(e.query);
  if (query !== undefined && query.length > 0) out.query = query.slice(0, 1024);
  if (e.country !== undefined) out.country = e.country;
  if (e.asn !== undefined) out.asn = e.asn;
  if (e.userAgent !== undefined) out.userAgent = maskSecrets(e.userAgent).slice(0, 256);
  if (e.wafAction !== undefined) out.wafAction = e.wafAction;
  if (e.wafRuleId !== undefined) out.wafRuleId = e.wafRuleId;
  if (e.funnel !== undefined) out.funnel = e.funnel;
  return out;
}
