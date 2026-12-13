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
export function translateCloudflare(
  p: SecurityPolicy,
): Exclude<ValidationResult, { status: "supported" }> | { status: "translated"; expression: string } {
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
      reasons: ["Requires an unexpired permanent deny with no router or effective-method scope"],
    };
  const leaf = p.conditions;
  if (
    !leaf ||
    !("field" in leaf) ||
    leaf.field !== "request.method" ||
    leaf.operator !== "equals" ||
    typeof leaf.value !== "string" ||
    !/^[A-Z]+$/.test(leaf.value)
  )
    return {
      status: "unsupported",
      reasons: ["Only literal request.method equality preserves local matching semantics"],
    };
  return { status: "translated", expression: `http.request.method eq "${leaf.value}"` };
}
export interface CloudflareOptions {
  zoneId: string;
  token: string;
  fetch?: typeof fetch;
}
export class CloudflareEnforcer implements SecurityEnforcer {
  private write = false;
  private expected = new Map<string, string>();
  constructor(private options: CloudflareOptions) {}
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
      fields: ["request.method"],
      actions: ["deny"],
      ruleLimit,
      limitations: [
        "Existing zone custom ruleset required",
        "Only method equality, without scope or expiry",
        ...(this.write ? [] : ["Write access unverified"]),
      ],
      permissions: [...(readable ? ["rulesets:read"] : []), ...(this.write ? ["rulesets:write"] : [])],
      propagation: "eventual",
      rollback: true,
      ownership: "immune:",
    };
  }
  async validatePolicy(p: SecurityPolicy): Promise<ValidationResult> {
    const t = translateCloudflare(p);
    return t.status === "translated" ? { status: "supported" } : t;
  }
  async deployPolicy(p: SecurityPolicy): Promise<DeploymentReceipt> {
    const t = translateCloudflare(p);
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
    const t = translateCloudflare(p);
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
