import type {
  SecurityEnforcer,
  EnforcementCapabilities,
  ValidationResult,
  DeploymentReceipt,
  PolicyDeploymentStatus,
  RollbackReceipt,
  SecurityPolicy,
} from "@immune/enforcer-sdk";
import { validatePolicyStatic } from "@immune/policy-engine";
import { type ConditionLeaf, parseIp } from "@immune/policy-schema";
import { createHash } from "node:crypto";
import { z } from "zod";

const rule = z.object({
  id: z.string().min(1),
  name: z.string(),
  description: z.string().nullish(),
  active: z.boolean(),
  valid: z.boolean().optional(),
  conditionGroup: z.unknown(),
  action: z.unknown(),
});
type Rule = z.infer<typeof rule>;
const config = z.object({ firewallEnabled: z.boolean(), rules: z.array(rule) });
/**
 * Vercel rejects ":" in rule names, so the readable part is lossy; the hash of the full policy id keeps the
 * mapping injective, otherwise "a.b" and "a:b" would claim ownership of each other's rule.
 */
export const ruleName = (id: string) =>
  `immune-${id.replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 40)}-${createHash("sha256").update(id).digest("hex").slice(0, 12)}`;
const name = ruleName;
const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const EDGE_SCOPE = new Set(["methods", "routes"]);
const SAFE_ROUTE = /^\/[A-Za-z0-9\-._~/:%]*\*?$/;

const CONDITION_TYPES = ["path", "method", "ip_address", "geo_country", "geo_as_number", "user_agent", "header", "query"] as const;
const CONDITION_OPS = ["re", "eq", "neq", "inc", "ninc", "sub", "ex"] as const;
interface Condition {
  type: (typeof CONDITION_TYPES)[number];
  op: (typeof CONDITION_OPS)[number];
  /** Header name (lower-case) or query-parameter name; only present on `header` and `query` conditions. */
  key?: string;
  /** Absent on `ex`, which tests presence only. */
  value?: string | string[];
}
type Group = { conditions: Condition[] };

/**
 * Two strict shapes rather than one with an optional key: on the other condition types a `key` is something
 * Immune never wrote, so it has to read as drift.
 */
const storedCondition = z.union([
  z
    .object({
      type: z.enum(CONDITION_TYPES).exclude(["header", "query"]),
      op: z.enum(CONDITION_OPS).exclude(["ex"]),
      value: z.union([z.string(), z.array(z.string())]),
      neg: z.literal(false).optional(),
    })
    .strict(),
  z
    .object({
      type: z.enum(["header", "query"]),
      op: z.enum(["eq", "sub", "ex"]),
      key: z.string().min(1),
      value: z.string().nullish(),
      neg: z.literal(false).optional(),
    })
    .strict(),
]);
const storedGroups = z.array(z.object({ conditions: z.array(storedCondition).min(1) }).strict()).min(1);

/**
 * The digest binds the marker to the exact conditions, so any edit made outside Immune shows up as drift.
 * Conditions without a key keep the original three-element shape: rules deployed before header conditions
 * existed must hash to the marker they already carry. The value of `ex` is left out because the provider is
 * free to store a presence test with an empty value.
 */
const digest = (groups: readonly Group[]) =>
  createHash("sha256")
    .update(
      JSON.stringify(
        groups.map((g) =>
          g.conditions.map((c) => (c.key === undefined ? [c.type, c.op, c.value] : [c.type, c.op, c.op === "ex" ? null : c.value, c.key])),
        ),
      ),
    )
    .digest("hex")
    .slice(0, 24);
const description = (revision: number, groups: readonly Group[]) => `immune-${revision}-${digest(groups)}`;

function inspect(r: Rule, id: string) {
  const parts = r.description?.match(/^immune-(\d+)-([a-f0-9]{24})$/);
  if (!parts || r.name !== name(id)) return undefined;
  const groups = storedGroups.safeParse(r.conditionGroup);
  const action = z
    .object({
      mitigate: z
        .object({
          action: z.literal("deny"),
          actionDuration: z.null().optional(),
          rateLimit: z.null().optional(),
          redirect: z.null().optional(),
          bypassSystem: z.null().optional(),
        })
        .strict(),
    })
    .strict();
  return {
    revision: Number(parts[1]),
    active:
      r.active &&
      r.valid !== false &&
      groups.success &&
      digest(
        groups.data.map((g) => ({
          conditions: g.conditions.map((c) => ("key" in c ? { type: c.type, op: c.op, key: c.key, value: c.value ?? undefined } : { type: c.type, op: c.op, value: c.value })),
        })),
      ) === parts[2] &&
      action.safeParse(r.action).success,
  };
}

/**
 * Case-insensitive, trailing-slash tolerant, like the origin's router. `:param` is one path segment; a
 * trailing `*` is a prefix. Anything the pattern cannot say exactly is refused rather than approximated.
 */
function routeRegex(route: string): string | undefined {
  if (!SAFE_ROUTE.test(route)) return undefined;
  const prefix = route.endsWith("*");
  // Vercel rejects the (?i) flag on active rules, so case-insensitivity is spelled out per letter.
  const literal = (seg: string) =>
    seg.replace(/[A-Za-z]|[.\-~%]/g, (c) => (/[A-Za-z]/.test(c) ? `[${c.toLowerCase()}${c.toUpperCase()}]` : `\\${c}`));
  const body = (prefix ? route.slice(0, -1) : route.replace(/\/+$/, ""))
    .split("/")
    .map((seg) => (seg.startsWith(":") ? "[^/]+" : literal(seg)))
    .join("/");
  return `^${body}${prefix ? ".*" : "/?"}$`;
}

const ORIGIN_TYPES = {
  "request.ip": "ip_address",
  "request.country": "geo_country",
  "request.asn": "geo_as_number",
  "request.userAgent": "user_agent",
} as const;
const isOriginField = (field: string): field is keyof typeof ORIGIN_TYPES => field in ORIGIN_TYPES;

/**
 * Vercel compares case-insensitively and by address, the local engine by exact string, so the positive
 * operators can only block a superset of what the engine would. A negated user-agent match would block a
 * subset instead, which is why it is refused.
 */
const HEADER_PREFIX = "request.headers.";
const HEADER_VALUE = /^[\x20-\x7e]{1,256}$/;

/**
 * Only the positive operators: a missing header is "unknown" to the local engine, so a negated match would
 * block requests the engine lets through. The engine reads header names lower-cased, hence the lower-case key.
 */
function headerCondition(leaf: ConditionLeaf): Condition | undefined {
  const { field, operator, value } = leaf;
  const key = field.slice(HEADER_PREFIX.length).toLowerCase();
  if (operator === "exists") return { type: "header", key, op: "ex" };
  if (typeof value !== "string" || !HEADER_VALUE.test(value)) return undefined;
  if (operator === "equals") return { type: "header", key, op: "eq", value };
  if (operator === "contains") return { type: "header", key, op: "sub", value };
  return undefined;
}

const QUERY_PREFIX = "request.query.";

/**
 * Vercel query conditions match by parameter name; `exists` needs no value. The engine reads query names as
 * sent, so the key is not normalized, and only the positive operators: a missing parameter is "unknown"
 * locally, so a negated match would block requests the engine lets through.
 */
function queryCondition(leaf: ConditionLeaf): Condition | undefined {
  const { field, operator, value } = leaf;
  const key = field.slice(QUERY_PREFIX.length);
  if (operator === "exists") return { type: "query", key, op: "ex" };
  if (typeof value !== "string") return undefined;
  if (operator === "equals") return { type: "query", key, op: "eq", value };
  if (operator === "contains") return { type: "query", key, op: "sub", value };
  return undefined;
}

function originCondition(leaf: ConditionLeaf): Condition | undefined {
  const { field, operator, value } = leaf;
  if (field.startsWith(HEADER_PREFIX)) return headerCondition(leaf);
  if (field.startsWith(QUERY_PREFIX)) return queryCondition(leaf);
  if (!isOriginField(field)) return undefined;
  const type = ORIGIN_TYPES[field];
  if (field === "request.userAgent") {
    if (typeof value !== "string" || (operator !== "contains" && operator !== "equals")) return undefined;
    return { type, op: operator === "contains" ? "sub" : "eq", value };
  }
  if (operator === "in-cidr") return Array.isArray(value) ? { type, op: "inc", value: value.map((v) => v.toLowerCase()) } : undefined;
  const literals = typeof value === "string" ? [value] : Array.isArray(value) ? value : [];
  if (!literals.length || (field === "request.ip" && !literals.every((v) => parseIp(v)))) return undefined;
  const normalized = field === "request.ip" ? literals.map((v) => v.toLowerCase()) : literals;
  const single = normalized[0];
  if (operator === "equals" && single !== undefined) return { type, op: "eq", value: single };
  if (operator === "not-equals" && single !== undefined) return { type, op: "neq", value: single };
  if (operator === "in") return { type, op: "inc", value: normalized };
  if (operator === "not-in") return { type, op: "ninc", value: normalized };
  return undefined;
}

export function translateVercel(
  p: SecurityPolicy,
): Exclude<ValidationResult, { status: "supported" }> | { status: "translated"; groups: Group[] } {
  const validation = validatePolicyStatic(p);
  if (!validation.ok)
    return { status: "invalid", reasons: [validation.issues.map((i) => i.message).join(", ")] };
  if (!validation.edgeRepresentable) return { status: "unsupported", reasons: ["Runtime context required"] };
  const blocks = p.action.type === "deny" || p.action.type === "quarantine";
  if (p.mode !== "enforce" || !blocks || p.expiresAt !== undefined)
    return { status: "unsupported", reasons: ["Requires an enforced deny or quarantine without expiry"] };
  for (const [dimension, values] of Object.entries(p.scope))
    if (values?.length && !EDGE_SCOPE.has(dimension))
      return { status: "unsupported", reasons: [`Scope "${dimension}" needs application context the edge does not have`] };

  const methods = new Set(p.scope.methods ?? []);
  const root = p.conditions;
  const leaves = !root ? [] : "field" in root ? [root] : "all" in root ? root.all : undefined;
  if (!leaves) return { status: "unsupported", reasons: ["Only a single condition or one all-of list can be expressed exactly"] };
  const origin: Condition[] = [];
  for (const leaf of leaves) {
    if (!("field" in leaf)) return { status: "unsupported", reasons: ["Nested condition groups cannot be expressed exactly"] };
    if (leaf.field === "request.method" && leaf.operator === "equals" && typeof leaf.value === "string") {
      if (methods.size && !methods.has(leaf.value))
        return { status: "unsupported", reasons: ["Method condition contradicts the method scope"] };
      methods.clear();
      methods.add(leaf.value);
      continue;
    }
    const condition = originCondition(leaf);
    if (!condition)
      return { status: "unsupported", reasons: [`Condition "${leaf.field} ${leaf.operator}" cannot be expressed exactly`] };
    origin.push(condition);
  }
  for (const m of methods) if (!METHODS.has(m)) return { status: "unsupported", reasons: [`Method "${m}" is not supported`] };
  // Origin routers answer HEAD from GET handlers.
  if (methods.has("GET")) methods.add("HEAD");
  const method: Condition[] = methods.size ? [{ type: "method", op: "inc", value: [...methods].sort() }] : [];
  const shared = [...method, ...origin];

  const routes = p.scope.routes ?? [];
  if (!routes.length) {
    // Without a route the rule is project-wide on purpose, but only when something narrows who it applies to.
    if (!shared.length) return { status: "unsupported", reasons: ["Refusing a rule that would block the whole project"] };
    return { status: "translated", groups: [{ conditions: shared }] };
  }
  const groups: Group[] = [];
  for (const route of routes) {
    const regex = routeRegex(route);
    if (!regex) return { status: "unsupported", reasons: [`Route "${route}" cannot be expressed safely`] };
    groups.push({ conditions: [{ type: "path", op: "re", value: regex }, ...shared] });
  }
  return { status: "translated", groups };
}
export interface VercelOptions {
  projectId: string;
  teamId?: string;
  token: string;
  fetch?: typeof fetch;
}
export class VercelEnforcer implements SecurityEnforcer {
  private write = false;
  private pending = new Set<string>();
  private expected = new Map<string, string>();
  constructor(private options: VercelOptions) {}
  private async request(path: string, body?: unknown): Promise<unknown> {
    const res = await (this.options.fetch ?? fetch)(`https://api.vercel.com${path}`, {
      method: body ? "PATCH" : "GET",
      redirect: "error",
      signal: AbortSignal.timeout(10000),
      headers: { Authorization: `Bearer ${this.options.token}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      if (res.status === 403) this.write = false;
      // A project that never had a firewall rule has no config document; the first insert creates it.
      if (res.status === 404 && !body && path.includes("/firewall/config/")) return { firewallEnabled: true, rules: [] };
      throw new Error(`Vercel HTTP ${res.status}`);
    }
    if (body) this.write = true;
    return res.json();
  }
  private path(active = false) {
    const { projectId, teamId } = this.options;
    return `/v1/security/firewall/config${active ? "/active" : ""}?${new URLSearchParams({ projectId, ...(teamId ? { teamId } : {}) })}`;
  }
  private async read(id: string) {
    const data = config.parse(await this.request(this.path(true)));
    const owned = data.rules.filter((r) => r.name === name(id));
    if (owned.length > 1 || (owned[0] && !inspect(owned[0], id))) throw new Error("Ownership conflict");
    return { enabled: data.firewallEnabled, current: owned[0] };
  }
  async capabilities(): Promise<EnforcementCapabilities & { plan: string }> {
    const plan = this.options.teamId
      ? await this.request(`/v2/teams/${encodeURIComponent(this.options.teamId)}`)
          .then((v) => z.object({ billing: z.object({ plan: z.string() }) }).parse(v).billing.plan)
          .catch(() => "unknown")
      : "unknown";
    const readable = await this.request(this.path(true))
      .then((v) => config.safeParse(v).success)
      .catch(() => false);
    return {
      provider: "vercel",
      plan,
      fields: ["request.method", "request.path", "request.ip", "request.country", "request.asn", "request.userAgent", "request.headers.*", "request.query.<name>"],
      actions: ["deny", "quarantine"],
      ruleLimit: plan === "enterprise" ? 1000 : plan === "pro" ? 40 : plan === "hobby" ? 3 : null,
      limitations: [
        "Existing active firewall required",
        "Only method and route scope plus client IP, country, AS number, user-agent, header and named query-parameter conditions; no expiry, identity, session, body or operation context",
        "Request headers match on equals, contains and exists only",
        "Query parameters match by name on exists, equals and contains only",
        "Path matching happens on the path Vercel routes; the in-process agent remains the exact enforcement point",
        "Origin conditions are resolved by Vercel and compared case-insensitively; a negated user-agent match is not supported",
        "Deny only: the policy language has no challenge action",
        "Rollback required before replacement",
        ...(this.write ? [] : ["Write access unverified"]),
      ],
      permissions: [...(readable ? ["firewall:read"] : []), ...(this.write ? ["firewall:write"] : [])],
      propagation: "eventual",
      rollback: true,
      ownership: "immune-",
    };
  }
  async validatePolicy(p: SecurityPolicy): Promise<ValidationResult> {
    const t = translateVercel(p);
    return t.status === "translated" ? { status: "supported" } : t;
  }
  async deployPolicy(p: SecurityPolicy): Promise<DeploymentReceipt> {
    const t = translateVercel(p);
    if (t.status !== "translated") return { ok: false, error: t.reasons.join(", ") };
    try {
      const before = await this.read(p.id);
      if (!before.enabled) return { ok: false, error: "Firewall disabled" };
      const marker = description(p.revision, t.groups);
      if (before.current && (before.current.description !== marker || !inspect(before.current, p.id)?.active))
        return { ok: false, error: "Existing rule differs. Explicit rollback required before replacement." };
      if (!before.current) {
        if (this.pending.has(p.id))
          return { ok: false, error: "Previous insertion not visible. Reconcile before retrying." };
        const value = {
          name: name(p.id),
          description: marker,
          active: true,
          conditionGroup: t.groups,
          action: { mitigate: { action: "deny" } },
        };
        this.pending.add(p.id);
        try {
          await this.request(this.path(), { action: "rules.insert", id: null, value });
        } catch (e) {
          if (e instanceof Error && /^Vercel HTTP 4/.test(e.message)) this.pending.delete(p.id);
          throw e;
        }
      }
      this.expected.set(p.id, marker);
      const after = before.current ? before : await this.read(p.id);
      if (
        !after.enabled ||
        !after.current ||
        after.current.description !== marker ||
        !inspect(after.current, p.id)?.active
      )
        return { ok: false, error: "Deployment not confirmed" };
      this.pending.delete(p.id);
      return {
        ok: true,
        policyId: p.id,
        revision: p.revision,
        resourceId: after.current.id,
        status: "active",
      };
    } catch (e) {
      return { ok: false, error: failure(e) };
    }
  }
  async getPolicyStatus(policyId: string): Promise<PolicyDeploymentStatus> {
    try {
      const { current, enabled } = await this.read(policyId);
      const expected = this.expected.get(policyId);
      if (!current)
        return { policyId, status: this.pending.has(policyId) ? "pending" : expected ? "drifted" : "absent" };
      this.pending.delete(policyId);
      const state = inspect(current, policyId);
      return {
        policyId,
        resourceId: current.id,
        revision: state?.revision,
        status:
          enabled && state?.active && (!expected || expected === current.description) ? "active" : "drifted",
      };
    } catch (e) {
      return { policyId, status: "unknown", error: failure(e) };
    }
  }
  async reconcile(p: SecurityPolicy): Promise<PolicyDeploymentStatus> {
    const t = translateVercel(p);
    if (t.status !== "translated") return { policyId: p.id, status: "unknown", error: "Unsupported policy" };
    this.expected.set(p.id, description(p.revision, t.groups));
    return this.getPolicyStatus(p.id);
  }
  async rollbackPolicy(policyId: string): Promise<RollbackReceipt> {
    try {
      const { current } = await this.read(policyId);
      if (current) await this.request(this.path(), { action: "rules.remove", id: current.id, value: null });
      if (!current && this.pending.has(policyId))
        return { ok: false, error: "Pending insertion. Reconcile before rollback." };
      this.pending.delete(policyId);
      this.expected.delete(policyId);
      return { ok: true, policyId };
    } catch (e) {
      return { ok: false, error: failure(e) };
    }
  }
}
function failure(e: unknown) {
  return e instanceof Error && /^(Vercel HTTP|Ownership)/.test(e.message)
    ? e.message
    : "Vercel unavailable or invalid response";
}
