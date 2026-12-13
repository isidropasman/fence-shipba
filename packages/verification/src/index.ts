import type { ImportedEvent } from "@immune/behavioral-engine";
import { createSessionRiskScorer } from "@immune/behavioral-engine/runtime";
import { compilePolicies, createRateLimiter, evaluate, validatePolicyStatic } from "@immune/policy-engine";
import {
  type BacktestReport,
  type BehaviorProfile,
  type BundledPolicy,
  DISRUPTIVE_ACTIONS,
  type EvaluationContext,
} from "@immune/policy-schema";
import type { EnforcementRecord } from "@immune/shared-types";

export type Label = "legitimate" | "malicious" | "unknown";
export type Labels = ReadonlyMap<string, Label> | Readonly<Record<string, Label>>;
function labelFor(labels: Labels, key?: string): Label | undefined {
  if (!key) return;
  if ("get" in labels && typeof labels.get === "function") return labels.get(key);
  if (Object.hasOwn(labels, key)) return (labels as Readonly<Record<string, Label>>)[key];
}
function missing(context: EvaluationContext, path: string) {
  let value: unknown = context;
  for (const part of path.split(".")) {
    if (typeof value !== "object" || !value || !Object.hasOwn(value, part)) return true;
    value = (value as Record<string, unknown>)[part];
  }
  return value === undefined;
}
export function backtest(
  policy: BundledPolicy,
  events: readonly ImportedEvent[],
  profile: BehaviorProfile,
  labels: Labels = {},
): BacktestReport {
  const {
    id,
    revision,
    category,
    title,
    scope,
    conditions,
    onMissingContext,
    action,
    mode,
    priority,
    expiresAt,
    incidentId,
  } = policy;
  const bundled = {
    id,
    revision,
    category,
    title,
    scope,
    conditions,
    onMissingContext,
    action,
    mode,
    priority,
    expiresAt,
    incidentId,
  };
  const validation = validatePolicyStatic(bundled);
  const set = compilePolicies([bundled]);
  const rateLimiter = createRateLimiter(Math.max(1, events.length));
  const scorer = createSessionRiskScorer(profile, { maxSessions: Math.max(1, events.length) });
  const ordered = [...events].sort((a, b) => a.timestamp - b.timestamp);
  const report: BacktestReport = {
    eventsEvaluated: 0,
    matchedEvents: 0,
    affectedSessions: 0,
    affectedUsers: 0,
    potentialInterventions: 0,
    confirmedLegitimateMatches: 0,
    confirmedMaliciousMatches: 0,
    unknownMatches: 0,
    missingDataRate: 0,
    windowStart: ordered[0]?.timestamp,
    windowEnd: ordered.at(-1)?.timestamp,
    limitations: [
      "Replay cannot predict behavior after a hypothetical intervention. Normalized paths omit raw parameters.",
    ],
  };
  if (!validation.ok) {
    report.limitations.push(...validation.issues.map((i) => i.message));
    return report;
  }
  const fields = new Set(validation.requiredFields);
  if (scope.roles?.length) fields.add("identity.role");
  if (scope.tenantIds?.length) fields.add("identity.tenantId");
  if (scope.sessionIds?.length) fields.add("identity.sessionId");
  if (scope.operations?.length) fields.add("operation.action");
  if (scope.deploymentIds?.length) fields.add("deployment.id");
  const key = action.rateLimit?.key;
  if (key && key !== "global")
    fields.add(key === "ip" ? "request.ip" : key === "user" ? "identity.userId" : "identity.sessionId");
  let absent = 0;
  const sessions = new Set<string>();
  const users = new Set<string>();
  for (const e of ordered) {
    const risk = e.sessionId ? scorer.observe(e) : undefined;
    const ctx: EvaluationContext = {
      now: e.timestamp,
      request: {
        method: e.method,
        path: e.normalizedRoute,
        route: e.normalizedRoute,
        bodySize: e.requestSize,
      },
      identity: {
        userId: e.userId,
        sessionId: e.sessionId,
        role: e.role,
        actorType: e.actorType,
        tenantId: e.appTenantId,
        authenticated:
          e.authenticationOutcome === undefined ? undefined : e.authenticationOutcome === "success",
      },
      deployment: { id: e.deploymentId },
      operation: e.businessAction
        ? {
            action: e.businessAction,
            resourceType: e.resourceType,
            sensitivity: e.sensitivity,
            resourceTenantId: e.resourceTenantId,
          }
        : undefined,
      session: risk ? { riskLevel: risk.level, riskScore: risk.score } : undefined,
    };
    report.eventsEvaluated++;
    if ([...fields].some((f) => missing(ctx, f))) absent++;
    const decision = evaluate(set, ctx, validation.hook, { rateLimiter, supportsStepUp: true });
    const match = decision.matches[0];
    if (!match) continue;
    report.matchedEvents++;
    if (DISRUPTIVE_ACTIONS.has(match.action)) report.potentialInterventions++;
    if (e.sessionId) sessions.add(e.sessionId);
    if (e.userId) users.add(e.userId);
    const label = labelFor(labels, e.requestId) ?? labelFor(labels, e.sessionId);
    if (label === "malicious") report.confirmedMaliciousMatches++;
    else if (label === "legitimate") report.confirmedLegitimateMatches++;
    else report.unknownMatches++;
  }
  report.affectedSessions = sessions.size;
  report.affectedUsers = users.size;
  report.missingDataRate = events.length ? absent / events.length : 0;
  if (absent)
    report.limitations.push(
      `${absent} events lack policy context. Missing data follows the policy's configured behavior.`,
    );
  if (report.unknownMatches) report.limitations.push("Unreviewed matches are unclassified.");
  if (!events.length) report.limitations.push("No historical events available.");
  return report;
}
export function summarizeShadow(records: readonly EnforcementRecord[], evaluations?: number) {
  const shadow = records.filter((r) => r.mode === "shadow");
  const actions = new Map<string, number>();
  const sessions = new Set<string>();
  const users = new Set<string>();
  let since = Number.POSITIVE_INFINITY;
  let at = Number.NEGATIVE_INFINITY;
  let missingIdentity = 0;
  for (const r of shadow) {
    actions.set(r.action, (actions.get(r.action) ?? 0) + 1);
    if (r.sessionId) sessions.add(r.sessionId);
    if (r.userId) users.add(r.userId);
    else missingIdentity++;
    since = Math.min(since, r.timestamp);
    at = Math.max(at, r.timestamp);
  }
  return {
    matches: shadow.length,
    evaluations,
    matchRate: evaluations && evaluations >= shadow.length ? shadow.length / evaluations : undefined,
    affectedSessions: sessions.size,
    affectedUsers: users.size,
    actions: Object.fromEntries(actions),
    unknownMatches: shadow.length,
    missingIdentity,
    since: shadow.length ? since : undefined,
    at: shadow.length ? at : undefined,
    limitations: [
      "Match records alone cannot establish false positives or legitimate impact.",
      ...(!evaluations ? ["Total evaluations unavailable."] : []),
    ],
  };
}

export type ShadowReport = ReturnType<typeof summarizeShadow>;
