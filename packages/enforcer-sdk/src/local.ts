import { isDeepStrictEqual } from "node:util";
import { compilePolicies, createRateLimiter, evaluate, validatePolicyStatic } from "@immune/policy-engine";
import {
  ACTION_TYPES,
  type BundledPolicy,
  type Decision,
  type EvaluationContext,
  FIELD_CATALOG,
  type Hook,
} from "@immune/policy-schema";
import type {
  DeploymentReceipt,
  EnforcementCapabilities,
  PolicyDeploymentStatus,
  RollbackReceipt,
  SecurityEnforcer,
  ValidationResult,
} from "./index";

export class LocalNodeEnforcer implements SecurityEnforcer {
  private policies = new Map<string, BundledPolicy>();
  private compiled = compilePolicies([]);
  private readonly limiter = createRateLimiter();
  private readonly restricted = new Map<string, { until: number; policyId: string; revision: number }>();
  private inspectUntil = 0;
  errors = 0;
  get size() {
    return this.compiled.size;
  }
  get inspectBody() {
    return Date.now() < this.inspectUntil;
  }

  async capabilities(): Promise<EnforcementCapabilities> {
    return {
      provider: "node",
      fields: [...Object.keys(FIELD_CATALOG), "request.query.*", "request.headers.*"],
      actions: ACTION_TYPES,
      ruleLimit: 2000,
      limitations: [
        "Verified identity and operation hooks require application integration",
        "JSON body keys only within inspection limit",
        "Process-local session and rate limits",
      ],
      permissions: [],
      propagation: "immediate",
      rollback: true,
      ownership: "in-process",
    };
  }
  async validatePolicy(policy: BundledPolicy): Promise<ValidationResult> {
    try {
      const v = validatePolicyStatic(policy);
      if (!v.ok)
        return {
          status: "invalid",
          reasons: [v.issues[0]?.message ?? "Invalid policy", ...v.issues.slice(1).map((i) => i.message)],
        };
      if (v.requiredFields.some((f) => f.startsWith("session.counters.")))
        return { status: "unsupported", reasons: ["No counter source"] };
      return { status: "supported" };
    } catch {
      return { status: "invalid", reasons: ["Invalid policy"] };
    }
  }
  replace(policies: BundledPolicy[]) {
    try {
      if (policies.length > 2000) return false;
      const next = compilePolicies(policies);
      if (next.rejected.length) return false;
      const byId = new Map<string, BundledPolicy>();
      let until = 0;
      for (const p of policies) {
        if (byId.has(p.id)) return false;
        byId.set(p.id, p);
        const fields = validatePolicyStatic(p).requiredFields;
        if (fields.some((f) => f.startsWith("session.counters."))) return false;
        if (fields.includes("request.bodyKeys"))
          until = Math.max(until, p.expiresAt ?? Number.POSITIVE_INFINITY);
      }
      this.policies = byId;
      this.compiled = next;
      this.inspectUntil = until;
      return true;
    } catch {
      return false;
    }
  }
  async deployPolicy(policy: BundledPolicy): Promise<DeploymentReceipt> {
    const result = await this.validatePolicy(policy);
    if (result.status !== "supported") return { ok: false, error: result.reasons.join(", ") };
    const existing = this.policies.get(policy.id);
    if (existing && existing.revision > policy.revision) return { ok: false, error: "older-revision" };
    if (existing && existing.revision === policy.revision && !isDeepStrictEqual(existing, policy))
      return { ok: false, error: "revision-conflict" };
    const next = new Map(this.policies);
    next.set(policy.id, structuredClone(policy));
    if (!this.replace([...next.values()])) return { ok: false, error: "invalid-policy-set" };
    return {
      ok: true,
      policyId: policy.id,
      resourceId: policy.id,
      revision: policy.revision,
      status: "active",
    };
  }
  async rollbackPolicy(policyId: string): Promise<RollbackReceipt> {
    if (!this.replace([...this.policies.values()].filter((p) => p.id !== policyId)))
      return { ok: false, error: "invalid-policy-set" };
    return { ok: true, policyId };
  }
  async getPolicyStatus(policyId: string): Promise<PolicyDeploymentStatus> {
    const p = this.policies.get(policyId);
    return p && (p.expiresAt ?? Number.POSITIVE_INFINITY) > Date.now()
      ? { policyId, status: "active", revision: p.revision, resourceId: p.id }
      : { policyId, status: "absent" };
  }
  evaluate(ctx: EvaluationContext, hook: Hook, failClosed = true): Decision {
    try {
      const decision = evaluate(this.compiled, ctx, hook, {
        rateLimiter: this.limiter,
        supportsStepUp: true,
      });
      const id = ctx.identity?.sessionId;
      if (id && decision.action === "restrict-session" && decision.policyId && decision.policyRevision) {
        this.restricted.delete(id);
        if (this.restricted.size >= 10000) this.restricted.delete(this.restricted.keys().next().value!);
        this.restricted.set(id, {
          until: ctx.now + (decision.restrictSessionSeconds ?? 900) * 1000,
          policyId: decision.policyId,
          revision: decision.policyRevision,
        });
      } else if (id && hook === "identity") {
        const entry = this.restricted.get(id);
        const p = entry && this.policies.get(entry.policyId);
        if (
          entry &&
          p &&
          p.mode === "enforce" &&
          p.revision === entry.revision &&
          entry.until > ctx.now &&
          (p.expiresAt ?? Number.POSITIVE_INFINITY) > ctx.now
        ) {
          if (!["deny", "quarantine", "require-step-up-auth"].includes(decision.action))
            return {
              action: "restrict-session",
              policyId: p.id,
              policyRevision: p.revision,
              matches: [
                ...decision.matches,
                {
                  policyId: p.id,
                  revision: p.revision,
                  category: p.category,
                  mode: p.mode,
                  action: "restrict-session",
                  incidentId: p.incidentId,
                },
              ],
            };
        } else this.restricted.delete(id);
      }
      return decision;
    } catch {
      this.errors++;
      if (failClosed) {
        const index = this.compiled.index[hook];
        for (const key of [ctx.request.method, "*"]) {
          for (const c of index.get(key) ?? []) {
            const p = c.policy;
            if (
              p.mode !== "enforce" ||
              (p.expiresAt ?? Number.POSITIVE_INFINITY) <= ctx.now ||
              !["endpoint-quarantine", "incident-containment"].includes(p.category)
            )
              continue;
            if (c.routes && !c.routes.some((r) => r.test(ctx.request.path))) continue;
            if (c.deploymentIds && !c.deploymentIds.has(ctx.deployment?.id ?? "")) continue;
            if (c.roles && !c.roles.has(ctx.identity?.role ?? "")) continue;
            if (c.sessionIds && !c.sessionIds.has(ctx.identity?.sessionId ?? "")) continue;
            if (c.tenantIds && !c.tenantIds.has(ctx.identity?.tenantId ?? "")) continue;
            if (c.operations && !c.operations.has(ctx.operation?.action ?? "")) continue;
            const action = p.category === "endpoint-quarantine" ? "quarantine" : "deny";
            return {
              action,
              policyId: p.id,
              policyRevision: p.revision,
              matches: [
                {
                  policyId: p.id,
                  revision: p.revision,
                  category: p.category,
                  action,
                  mode: p.mode,
                  incidentId: p.incidentId,
                },
              ],
            };
          }
        }
      }
      return { action: "allow", matches: [] };
    }
  }
}
