import { validatePolicyStatic } from "@immune/policy-engine";
import { type PolicyProposal, PolicyProposalSchema } from "@immune/policy-schema";
import type { BehaviorProfile } from "@immune/policy-schema";
import { operationKey } from "@immune/shared-types";
import { peakMinute } from "./baseline";
import type { ImportedEvent } from "./ingestion";
import { type WorkflowModel, group, sessions, stats } from "./workflows";

export function proposePolicies(
  model: WorkflowModel,
  profile: BehaviorProfile,
  events: readonly ImportedEvent[],
): PolicyProposal[] {
  const proposals: PolicyProposal[] = [];
  function propose(
    data: Pick<PolicyProposal, "title" | "scope" | "action" | "conditions" | "explanation">,
    summary: string,
    n: number,
    limitation: string,
    category: PolicyProposal["category"] = "behavioral",
  ) {
    const result = PolicyProposalSchema.safeParse({
      ...data,
      category,
      suggestedMode: "shadow",
      onMissingContext: "no-match",
      priority: 500,
      evidence: [{ kind: "historical-data", summary }],
      confidence: n / (n + Math.max(1, profile.minSessionsForConfidence)),
      limitations: [limitation],
      requiredVerification: ["Replay historical events and review shadow matches before approval."],
    });
    if (!result.success) return;
    const { title, scope, conditions, action, onMissingContext, priority } = result.data;
    if (
      validatePolicyStatic({
        id: "candidate",
        revision: 1,
        title,
        category,
        scope,
        conditions,
        action,
        onMissingContext,
        priority,
        mode: "shadow",
      }).ok
    )
      proposals.push(result.data);
  }
  const roles = group(events, (e) => e.role);
  const operations = group(events, operationKey);
  const sensitive = new Set(model.sensitiveOperations);
  for (const [op, xs] of operations) {
    const first = xs[0]!;
    const scope = first.businessAction
      ? { operations: [op] }
      : { methods: [first.method], routes: [first.normalizedRoute] };
    const isSensitive = sensitive.has(op);
    if (isSensitive && model.sessions) {
      const n = sessions(xs).length;
      if (n)
        propose(
          {
            title: `Step up elevated sessions before ${op}`,
            scope,
            conditions: { field: "session.riskLevel", operator: "in", value: ["elevated", "high"] },
            action: { type: "require-step-up-auth", fallback: "deny" },
            explanation:
              "Require additional authentication when session risk is elevated at a sensitive operation.",
          },
          `${xs.length} events in ${n} of ${model.sessions} sessions. Sensitive operations per session p99 = ${profile.application.sensitiveOpsPerSession.p99}.`,
          n,
          "Risk is probabilistic. Verify step-up support and the deny fallback.",
        );
    }
    if (!isSensitive && !/export|download|bulk/i.test(op)) continue;
    for (const [role, subset] of roles) {
      const samples = sessions(subset);
      if (!samples.length) continue;
      const counts = samples.map((session) => session.filter((e) => operationKey(e) === op));
      const count = counts.reduce((sum, x) => sum + x.length, 0);
      const stat = stats(counts.map(peakMinute));
      const evidence = `${role}: ${count} occurrences of ${op} across ${stat.n} sessions. Peak requests per minute p99 = ${stat.p99}.`;
      if (!count && !xs.some((e) => e.role === role)) {
        propose(
          {
            title: `Review ${op} by ${role}`,
            scope: { ...scope, roles: [role] },
            action: { type: "alert" },
            explanation: "No use by this role was observed in the sample.",
          },
          evidence,
          stat.n,
          "Absence of historical use does not establish a permissions boundary.",
        );
      } else if (count && /export|download|bulk/i.test(op)) {
        propose(
          {
            title: `Limit ${op} by ${role}`,
            scope: { ...scope, roles: [role] },
            action: {
              type: "rate-limit",
              rateLimit: { key: "session", windowSeconds: 60, limit: Math.max(1, stat.p99) },
            },
            explanation: "Use the observed p99 of per-session peak minute counts, with a minimum of one.",
          },
          evidence,
          stat.n,
          "Fixed windows approximate rolling peaks. Check seasonal and scheduled workloads.",
        );
      }
    }
  }
  const tenants = new Map<string, ImportedEvent[]>();
  for (const e of events) {
    if (!e.appTenantId || !e.resourceTenantId || !e.businessAction) continue;
    const xs = tenants.get(e.appTenantId) ?? [];
    xs.push(e);
    tenants.set(e.appTenantId, xs);
  }
  for (const [id, xs] of tenants) {
    const same = xs.filter((e) => e.resourceTenantId === id);
    if (!same.length) continue;
    propose(
      {
        title: `Check resource ownership for ${id}`,
        scope: { tenantIds: [id], operations: [...new Set(same.map(operationKey))] },
        conditions: { field: "operation.resourceTenantId", operator: "not-equals", value: id },
        action: { type: "deny" },
        explanation: "Compare the resource tenant with the tenant in verified identity context.",
      },
      `${same.length} of ${xs.length} ownership observations matched tenant ${id}.`,
      xs.length,
      "Only covers observed tenants and operations with resource context. Confirm cross-tenant sharing rules.",
      "business-invariant",
    );
  }
  return proposals;
}
