import { type ParsedCidr, cidrContains, parseIp } from "@immune/log-drain/ip";
import { canonicalPath, canonicalText, rawForm } from "@immune/traffic-funnel/canonical";
import { normalizeRoute } from "@immune/traffic-funnel/profile";

export type ContainsTarget = "path" | "query" | "body" | "user-agent";

/** Lowercase needles, matched as substrings of the canonical form of each target. */
export interface ContainsRule {
  id: string;
  description: string;
  targets: readonly ContainsTarget[];
  needles: readonly string[];
}

export interface EdgeRuleSet {
  contains: readonly ContainsRule[];
  /** When set, a method + normalized route outside it is denied. Keys are `"METHOD /route"`. */
  allowlist?: { id: string; endpoints: ReadonlySet<string> };
  /** IP → epoch ms the ban ends. */
  ipBans: Map<string, number>;
  cidrs: { id: string; cidr: ParsedCidr }[];
  userAgents: { id: string; contains: string }[];
  /** Deny when the request carries the header (lowercase name), with that exact value when one is given. */
  headers: { id: string; name: string; value?: string }[];
}

export interface EdgeRequest {
  now: number;
  ip: string;
  method: string;
  path: string;
  query: string;
  userAgent: string;
  body: string;
  /** Lowercase names. Absent: header rules never match. */
  headers?: Readonly<Record<string, string>>;
}

export type EdgeDecision = { action: "pass" } | { action: "deny"; ruleId: string };

export const IP_BAN_RULE_ID = "immune.ip-ban";

export function emptyRuleSet(contains: readonly ContainsRule[] = []): EdgeRuleSet {
  return { contains, ipBans: new Map(), cidrs: [], userAgents: [], headers: [] };
}

export function endpointKey(method: string, route: string): string {
  return `${method.toUpperCase()} ${route}`;
}

export function evaluateEdge(rules: EdgeRuleSet, request: EdgeRequest): EdgeDecision {
  const bannedUntil = rules.ipBans.get(request.ip);
  if (bannedUntil !== undefined && bannedUntil > request.now)
    return { action: "deny", ruleId: IP_BAN_RULE_ID };

  if (rules.cidrs.length > 0) {
    const ip = parseIp(request.ip);
    const network = ip === undefined ? undefined : rules.cidrs.find((rule) => cidrContains(rule.cidr, ip));
    if (network !== undefined) return { action: "deny", ruleId: network.id };
  }

  const userAgent = rawForm(request.userAgent);
  const agent = rules.userAgents.find((rule) => userAgent.includes(rule.contains));
  if (agent !== undefined) return { action: "deny", ruleId: agent.id };

  const { headers } = request;
  if (headers !== undefined) {
    const matched = rules.headers.find((rule) => {
      const value = headers[rule.name];
      return value !== undefined && (rule.value === undefined || value.trim() === rule.value);
    });
    if (matched !== undefined) return { action: "deny", ruleId: matched.id };
  }

  const forms: Record<ContainsTarget, string> = {
    path: canonicalPath(request.path),
    query: canonicalText(request.query),
    body: canonicalText(request.body),
    "user-agent": userAgent,
  };
  for (const rule of rules.contains) {
    for (const target of rule.targets) {
      const text = forms[target];
      if (rule.needles.some((needle) => text.includes(needle))) return { action: "deny", ruleId: rule.id };
    }
  }

  if (
    rules.allowlist !== undefined &&
    !rules.allowlist.endpoints.has(endpointKey(request.method, normalizeRoute(request.path)))
  ) {
    return { action: "deny", ruleId: rules.allowlist.id };
  }
  return { action: "pass" };
}
