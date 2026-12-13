import type { ContainsRule } from "./edge-rules";
import { GENERIC_RULES } from "./generic-rules";

/**
 * LOCAL ADAPTER — a SIMULATION of a generic managed WAF ruleset (the kind Cloudflare Managed Rules or the
 * OWASP Core Rule Set provide), for the "WAF genérico" arm of the comparison. No Cloudflare, Vercel or
 * ModSecurity code or rule runs here.
 *
 * What it simulates: deterministic, application-agnostic signatures — SQL injection markers, script
 * markup, path traversal and sensitive files, null bytes, user agents of well-known scanners. They are
 * the patterns of `GENERIC_RULES`, evaluated by the lab edge, and they never change during a run.
 *
 * What it does not simulate, and a real managed ruleset has: thousands of rules, anomaly scoring, body
 * parsers, bot scores, IP reputation, rate limiting, and emergency rules the vendor ships for a published
 * CVE. A real product would score differently, in both directions. Read the arm as "fixed generic
 * signatures that know nothing about the application", nothing wider.
 *
 * To measure the real thing instead: put the target behind a Cloudflare zone with Managed Rules on (or
 * ModSecurity + CRS in front of it) and run the benchmark with `--upstream` pointing at it and this rule
 * set emptied.
 */
export const MANAGED_WAF_SIMULATION_LABEL = "WAF genérico (simulación local de un managed ruleset)";

export const MANAGED_WAF_SIMULATION_RULES: readonly ContainsRule[] = GENERIC_RULES;
