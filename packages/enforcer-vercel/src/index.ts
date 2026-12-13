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

interface Condition {
  type: "path" | "method";
  op: "re" | "eq" | "inc";
  value: string | string[];
}
type Group = { conditions: Condition[] };

const storedCondition = z
  .object({
    type: z.enum(["path", "method"]),
    op: z.enum(["re", "eq", "inc"]),
    value: z.union([z.string(), z.array(z.string())]),
    neg: z.literal(false).optional(),
  })
  .strict();
const storedGroups = z.array(z.object({ conditions: z.array(storedCondition).min(1) }).strict()).min(1);

/** The digest binds the marker to the exact conditions, so any edit made outside Immune shows up as drift. */
const digest = (groups: readonly Group[]) =>
  createHash("sha256")
    .update(JSON.stringify(groups.map((g) => g.conditions.map((c) => [c.type, c.op, c.value]))))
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
      digest(groups.data.map((g) => ({ conditions: g.conditions.map(({ type, op, value }) => ({ type, op, value })) }))) === parts[2] &&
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
  const leaf = p.conditions;
  if (leaf) {
    if (!("field" in leaf) || leaf.field !== "request.method" || leaf.operator !== "equals" || typeof leaf.value !== "string")
      return { status: "unsupported", reasons: ["Only a literal request.method equality condition can be expressed exactly"] };
    if (methods.size && !methods.has(leaf.value))
      return { status: "unsupported", reasons: ["Method condition contradicts the method scope"] };
    methods.clear();
    methods.add(leaf.value);
  }
  for (const m of methods) if (!METHODS.has(m)) return { status: "unsupported", reasons: [`Method "${m}" is not supported`] };
  // Origin routers answer HEAD from GET handlers.
  if (methods.has("GET")) methods.add("HEAD");
  const method: Condition | undefined = methods.size ? { type: "method", op: "inc", value: [...methods].sort() } : undefined;

  const routes = p.scope.routes ?? [];
  if (!routes.length) {
    if (!method) return { status: "unsupported", reasons: ["Refusing a rule that would block the whole project"] };
    return { status: "translated", groups: [{ conditions: [method] }] };
  }
  const groups: Group[] = [];
  for (const route of routes) {
    const regex = routeRegex(route);
    if (!regex) return { status: "unsupported", reasons: [`Route "${route}" cannot be expressed safely`] };
    groups.push({ conditions: [{ type: "path", op: "re", value: regex }, ...(method ? [method] : [])] });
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
      fields: ["request.method", "request.path"],
      actions: ["deny", "quarantine"],
      ruleLimit: plan === "enterprise" ? 1000 : plan === "pro" ? 40 : plan === "hobby" ? 3 : null,
      limitations: [
        "Existing active firewall required",
        "Only method and route scope; no expiry, identity, session, body or operation context",
        "Path matching happens on the path Vercel routes; the in-process agent remains the exact enforcement point",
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
