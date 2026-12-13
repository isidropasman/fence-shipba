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
const name = (id: string) => `immune:${id}`;
const description = (revision: number, method: string) => `immune:${revision}:${method}`;
function inspect(r: Rule, id: string) {
  const parts = r.description?.match(/^immune:(\d+):([A-Z]+)$/);
  if (!parts || r.name !== name(id)) return undefined;
  const conditions = z
    .array(
      z
        .object({
          conditions: z
            .array(
              z
                .object({
                  type: z.literal("method"),
                  op: z.literal("eq"),
                  value: z.literal(parts[2] ?? ""),
                  neg: z.literal(false).optional(),
                })
                .strict(),
            )
            .length(1),
        })
        .strict(),
    )
    .length(1);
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
      conditions.safeParse(r.conditionGroup).success &&
      action.safeParse(r.action).success,
  };
}
export function translateVercel(
  p: SecurityPolicy,
): Exclude<ValidationResult, { status: "supported" }> | { status: "translated"; method: string } {
  const validation = validatePolicyStatic(p);
  if (!validation.ok)
    return { status: "invalid", reasons: [validation.issues.map((i) => i.message).join(", ")] };
  if (!validation.edgeRepresentable) return { status: "unsupported", reasons: ["Runtime context required"] };
  if (
    p.mode !== "enforce" ||
    p.action.type !== "deny" ||
    p.expiresAt !== undefined ||
    Object.values(p.scope).some((s) => s?.length)
  )
    return {
      status: "unsupported",
      reasons: ["Only permanent deny without router or effective-method scope is supported"],
    };
  const leaf = p.conditions;
  if (
    !leaf ||
    !("field" in leaf) ||
    leaf.field !== "request.method" ||
    leaf.operator !== "equals" ||
    typeof leaf.value !== "string" ||
    !/^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/.test(leaf.value)
  )
    return { status: "unsupported", reasons: ["Only literal request.method equality is supported"] };
  return { status: "translated", method: leaf.value };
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
      fields: ["request.method"],
      actions: ["deny"],
      ruleLimit: plan === "enterprise" ? 1000 : plan === "pro" ? 40 : plan === "hobby" ? 3 : null,
      limitations: [
        "Existing active firewall required",
        "Only method equality without routing scope or expiry",
        "Rollback required before replacement",
        ...(this.write ? [] : ["Write access unverified"]),
      ],
      permissions: [...(readable ? ["firewall:read"] : []), ...(this.write ? ["firewall:write"] : [])],
      propagation: "eventual",
      rollback: true,
      ownership: "immune:",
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
      const marker = description(p.revision, t.method);
      if (before.current && (before.current.description !== marker || !inspect(before.current, p.id)?.active))
        return { ok: false, error: "Existing rule differs. Explicit rollback required before replacement." };
      if (!before.current) {
        if (this.pending.has(p.id))
          return { ok: false, error: "Previous insertion not visible. Reconcile before retrying." };
        const value = {
          name: name(p.id),
          description: marker,
          active: true,
          conditionGroup: [{ conditions: [{ type: "method", op: "eq", value: t.method }] }],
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
    this.expected.set(p.id, description(p.revision, t.method));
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
