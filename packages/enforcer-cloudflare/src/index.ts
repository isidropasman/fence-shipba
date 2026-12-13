import { createHash } from "node:crypto";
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
import { z } from "zod";

const rule = z.object({
  id: z.string().min(1),
  ref: z.string().optional(),
  description: z.string().optional(),
  enabled: z.boolean().optional(),
  expression: z.string().optional(),
  action: z.string().optional(),
  action_parameters: z.unknown().optional(),
});
type Rule = z.infer<typeof rule>;
const ruleset = z.object({ id: z.string().min(1), rules: z.array(rule).default([]) });
const phase = "/rulesets/phases/http_request_firewall_custom/entrypoint";
const ref = (id: string) => `immune:${id}`;
const digest = (expression: string) => createHash("sha256").update(expression).digest("hex").slice(0, 24);
function inspect(r: Rule, id: string) {
  const parts = r.description?.match(/^immune:(\d+):([a-f0-9]{24})$/);
  if (!parts || r.ref !== ref(id)) return undefined;
  return {
    revision: Number(parts[1]),
    active:
      r.enabled !== false &&
      r.action === "block" &&
      r.action_parameters === undefined &&
      !!r.expression &&
      digest(r.expression) === parts[2],
  };
}
const EDGE_SCOPE = new Set(["methods", "routes"]);
const SAFE_ROUTE = /^\/[A-Za-z0-9\-._~!$&'()+,;=:@/%]*\*?$/;
/** Backslash and double quote are the only characters with meaning inside a quoted Rules-language string. */
const quote = (v: string) => `"${v.replace(/[\\"]/g, "\\$&")}"`;

const ORIGIN_FIELDS = {
  "request.ip": "ip.src",
  "request.country": "ip.src.country",
  "request.asn": "ip.src.asnum",
  "request.userAgent": "http.user_agent",
} as const;
const isOriginField = (field: string): field is keyof typeof ORIGIN_FIELDS => field in ORIGIN_FIELDS;

/**
 * IP and AS-number literals are bare tokens in the expression, so they are only emitted after matching their
 * own grammar. Negated user-agent matches are refused: a missing header is "unknown" to the local engine but
 * an empty string to Cloudflare.
 */
function originClause(leaf: ConditionLeaf): string | undefined {
  const { field, operator, value } = leaf;
  if (!isOriginField(field)) return undefined;
  const name = ORIGIN_FIELDS[field];
  if (field === "request.userAgent") {
    if (typeof value !== "string" || (operator !== "contains" && operator !== "equals")) return undefined;
    return `${name} ${operator === "contains" ? "contains" : "eq"} ${quote(value)}`;
  }
  const literals = typeof value === "string" ? [value] : Array.isArray(value) ? value : [];
  if (!literals.length) return undefined;
  const bare = operator === "in-cidr" || (field === "request.ip" && literals.every((v) => parseIp(v)));
  if (field === "request.ip" && !bare) return undefined;
  const tokens = field === "request.country" ? literals.map(quote) : literals.map((v) => v.toLowerCase());
  const single = tokens[0];
  const list = `{${tokens.join(" ")}}`;
  if (operator === "equals" && single !== undefined) return `${name} eq ${single}`;
  if (operator === "not-equals" && single !== undefined) return `${name} ne ${single}`;
  if (operator === "in" || operator === "in-cidr") return `${name} in ${list}`;
  if (operator === "not-in") return `not ${name} in ${list}`;
  return undefined;
}

/**
 * A route becomes an exact, case-insensitive path match with and without trailing slash. `:param` segments
 * and a trailing `*` use Cloudflare's `wildcard` operator, whose `*` also crosses "/" — so the edge rule can
 * block more paths than the local engine would, never fewer.
 */
function routeExpression(route: string): string | undefined {
  if (!SAFE_ROUTE.test(route)) return undefined;
  const prefix = route.endsWith("*");
  const base = (prefix ? route.slice(0, -1) : route.replace(/\/+$/, "")).toLowerCase();
  const segments = base.split("/");
  const dynamic = segments.some((s) => s.startsWith(":"));
  const path = "lower(http.request.uri.path)";
  if (!dynamic && !prefix) return `${path} in {${quote(base || "/")} ${quote(`${base}/`)}}`;
  const pattern = segments.map((s) => (s.startsWith(":") ? "*" : s)).join("/");
  if (prefix) return `${path} wildcard ${quote(`${pattern}*`)}`;
  return `(${path} wildcard ${quote(pattern)} or ${path} wildcard ${quote(`${pattern}/`)})`;
}

export function translateCloudflare(
  p: SecurityPolicy,
): Exclude<ValidationResult, { status: "supported" }> | { status: "translated"; expression: string } {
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
  const origin: string[] = [];
  for (const leaf of leaves) {
    if (!("field" in leaf)) return { status: "unsupported", reasons: ["Nested condition groups cannot be expressed exactly"] };
    if (leaf.field === "request.method" && leaf.operator === "equals" && typeof leaf.value === "string" && /^[A-Z]+$/.test(leaf.value)) {
      if (methods.size && !methods.has(leaf.value))
        return { status: "unsupported", reasons: ["Method condition contradicts the method scope"] };
      methods.clear();
      methods.add(leaf.value);
      continue;
    }
    const clause = originClause(leaf);
    if (!clause)
      return { status: "unsupported", reasons: [`Condition "${leaf.field} ${leaf.operator}" cannot be expressed exactly`] };
    origin.push(clause);
  }
  // Origin routers answer HEAD from GET handlers.
  if (methods.has("GET")) methods.add("HEAD");

  const clauses: string[] = [];
  if (methods.size) clauses.push(`http.request.method in {${[...methods].sort().map(quote).join(" ")}}`);
  if (p.scope.routes?.length) {
    const routes: string[] = [];
    for (const route of p.scope.routes) {
      const expression = routeExpression(route);
      if (!expression) return { status: "unsupported", reasons: [`Route "${route}" cannot be expressed safely`] };
      routes.push(expression);
    }
    clauses.push(routes.length === 1 ? routes[0]! : `(${routes.join(" or ")})`);
  }
  clauses.push(...origin);
  // Without a route the rule is zone-wide on purpose, but only when something narrows who it applies to.
  if (!clauses.length) return { status: "unsupported", reasons: ["Refusing a rule that would block the whole zone"] };
  return { status: "translated", expression: clauses.join(" and ") };
}
const HOSTNAME = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
export interface CloudflareOptions {
  zoneId: string;
  token: string;
  /** A zone usually serves more than one application: without this every rule applies to all of its hostnames. */
  hostnames?: string[];
  fetch?: typeof fetch;
}
export class CloudflareEnforcer implements SecurityEnforcer {
  private write = false;
  private expected = new Map<string, string>();
  constructor(private options: CloudflareOptions) {}
  private translate(p: SecurityPolicy): ReturnType<typeof translateCloudflare> {
    const t = translateCloudflare(p);
    const hosts = this.options.hostnames;
    if (t.status !== "translated" || hosts === undefined) return t;
    const names = hosts.map((h) => h.toLowerCase());
    if (!names.length || !names.every((h) => HOSTNAME.test(h)))
      return { status: "unsupported", reasons: ["Configured hostnames are not valid host names"] };
    return { status: "translated", expression: `http.host in {${names.map(quote).join(" ")}} and (${t.expression})` };
  }
  private async request(path: string, method = "GET", body?: unknown) {
    const res = await (this.options.fetch ?? fetch)(
      `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(this.options.zoneId)}${path}`,
      {
        method,
        redirect: "error",
        signal: AbortSignal.timeout(10000),
        headers: { Authorization: `Bearer ${this.options.token}`, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
    );
    if (!res.ok) {
      if (res.status === 403) this.write = false;
      throw new Error(`Cloudflare HTTP ${res.status}`);
    }
    const parsed = z.object({ success: z.literal(true), result: z.unknown() }).parse(await res.json());
    if (method !== "GET") this.write = true;
    return parsed.result;
  }
  private async read(id: string) {
    const set = ruleset.parse(await this.request(phase));
    const owned = set.rules.filter((r) => r.ref === ref(id));
    if (owned.length > 1 || (owned[0] && !inspect(owned[0], id))) throw new Error("Ownership conflict");
    return { path: `/rulesets/${encodeURIComponent(set.id)}/rules`, current: owned[0] };
  }
  async capabilities(): Promise<EnforcementCapabilities & { plan: string }> {
    const zone = await this.request("")
      .then((value) => z.object({ plan: z.object({ name: z.string() }) }).parse(value).plan.name)
      .catch(() => "unknown");
    const readable = await this.request(phase)
      .then((value) => ruleset.safeParse(value).success)
      .catch(() => false);
    const ruleLimit = /enterprise/i.test(zone)
      ? 1000
      : /business/i.test(zone)
        ? 100
        : /^pro\b/i.test(zone)
          ? 20
          : /free/i.test(zone)
            ? 5
            : null;
    return {
      provider: "cloudflare",
      plan: zone,
      fields: ["request.method", "request.path", "request.ip", "request.country", "request.asn", "request.userAgent"],
      actions: ["deny", "quarantine"],
      ruleLimit,
      limitations: [
        "Existing zone custom ruleset required",
        "Only method and route scope plus client IP, country, AS number and user-agent conditions; no expiry, identity, session, body or operation context",
        "Origin conditions are resolved by Cloudflare; a negated user-agent match is not supported",
        "Deny only: the policy language has no challenge action",
        "Route parameters and trailing wildcards may block more paths than the in-process agent",
        "Path matching relies on Cloudflare URL normalization; the in-process agent remains the exact enforcement point",
        ...(this.write ? [] : ["Write access unverified"]),
      ],
      permissions: [...(readable ? ["rulesets:read"] : []), ...(this.write ? ["rulesets:write"] : [])],
      propagation: "eventual",
      rollback: true,
      ownership: "immune:",
    };
  }
  async validatePolicy(p: SecurityPolicy): Promise<ValidationResult> {
    const t = this.translate(p);
    return t.status === "translated" ? { status: "supported" } : t;
  }
  async deployPolicy(p: SecurityPolicy): Promise<DeploymentReceipt> {
    const t = this.translate(p);
    if (t.status !== "translated") return { ok: false, error: t.reasons.join(", ") };
    try {
      const { path, current } = await this.read(p.id);
      const description = `immune:${p.revision}:${digest(t.expression)}`;
      const state = current && inspect(current, p.id);
      if (
        state &&
        (state.revision > p.revision ||
          (state.revision === p.revision && current?.description !== description))
      )
        return { ok: false, error: "Revision conflict" };
      let deployed = current;
      if (!current || !state?.active || current.description !== description) {
        const data = {
          ref: ref(p.id),
          description,
          expression: t.expression,
          action: "block",
          enabled: true,
        };
        const result = ruleset.parse(
          await this.request(
            current ? `${path}/${encodeURIComponent(current.id)}` : path,
            current ? "PATCH" : "POST",
            data,
          ),
        );
        deployed = result.rules.find((r) => r.ref === data.ref);
      }
      if (!deployed || deployed.description !== description || !inspect(deployed, p.id)?.active)
        return { ok: false, error: "Deployment not confirmed" };
      this.expected.set(p.id, description);
      return { ok: true, policyId: p.id, revision: p.revision, resourceId: deployed.id, status: "active" };
    } catch (e) {
      return { ok: false, error: failure(e) };
    }
  }
  async getPolicyStatus(policyId: string): Promise<PolicyDeploymentStatus> {
    try {
      const { current } = await this.read(policyId);
      const expected = this.expected.get(policyId);
      if (!current) return { policyId, status: expected ? "drifted" : "absent" };
      const state = inspect(current, policyId);
      return {
        policyId,
        resourceId: current.id,
        revision: state?.revision,
        status: state?.active && (!expected || expected === current.description) ? "active" : "drifted",
      };
    } catch (e) {
      return { policyId, status: "unknown", error: failure(e) };
    }
  }
  async reconcile(p: SecurityPolicy): Promise<PolicyDeploymentStatus> {
    const t = this.translate(p);
    if (t.status !== "translated") return { policyId: p.id, status: "unknown", error: "Unsupported policy" };
    this.expected.set(p.id, `immune:${p.revision}:${digest(t.expression)}`);
    return this.getPolicyStatus(p.id);
  }
  async rollbackPolicy(policyId: string): Promise<RollbackReceipt> {
    try {
      const { path, current } = await this.read(policyId);
      if (current) await this.request(`${path}/${encodeURIComponent(current.id)}`, "DELETE");
      this.expected.delete(policyId);
      return { ok: true, policyId };
    } catch (e) {
      return { ok: false, error: failure(e) };
    }
  }
}
function failure(e: unknown) {
  return e instanceof Error && /^(Cloudflare HTTP|Ownership)/.test(e.message)
    ? e.message
    : "Cloudflare unavailable or invalid response";
}
