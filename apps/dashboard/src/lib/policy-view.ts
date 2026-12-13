import { type ConditionNode, DISRUPTIVE_ACTIONS, type Policy, type PolicyAction, type PolicyProposal } from "@immune/policy-schema";
import type { AuthorityAction } from "@immune/shared-types";

export function describeCondition(node: ConditionNode | undefined): string {
  if (!node) return "always (no condition beyond scope)";
  if ("all" in node) return node.all.map((n) => wrap(n)).join(" AND ");
  if ("any" in node) return node.any.map((n) => wrap(n)).join(" OR ");
  if ("not" in node) return `NOT ${wrap(node.not)}`;
  const value = node.value === undefined ? "" : Array.isArray(node.value) ? ` [${node.value.join(", ")}]` : ` ${JSON.stringify(node.value)}`;
  return `${node.field} ${node.operator}${value}`;
}

function wrap(node: ConditionNode): string {
  const text = describeCondition(node);
  return "all" in node || "any" in node ? `(${text})` : text;
}

export function describeAction(action: PolicyAction): string {
  if (action.type === "rate-limit" && action.rateLimit) {
    return `rate-limit to ${action.rateLimit.limit} per ${action.rateLimit.windowSeconds}s, keyed by ${action.rateLimit.key}`;
  }
  if (action.type === "restrict-session" && action.durationSeconds) return `restrict-session for ${action.durationSeconds}s`;
  if (action.type === "allow" && action.exempts?.length) return `allow (exempts ${action.exempts.join(", ")})`;
  return action.type;
}

export function isDisruptive(policy: Pick<Policy, "action">): boolean {
  return DISRUPTIVE_ACTIONS.has(policy.action.type);
}

export function requiredAuthority(policy: Pick<Policy, "action" | "category">): AuthorityAction | null {
  switch (policy.action.type) {
    case "allow":
      return null;
    case "observe":
    case "alert":
      return "increase-monitoring";
    case "collect-telemetry":
      return "collect-additional-telemetry";
    case "rate-limit":
      return "rate-limit-sessions";
    case "require-step-up-auth":
      return "request-additional-authentication";
    case "restrict-session":
      return "restrict-sensitive-operations";
    case "deny":
      return policy.category === "global-vulnerability" ? "apply-verified-global-rules" : "block-endpoints";
    case "quarantine":
      return "block-endpoints";
  }
}

export function toProposal(policy: Policy): PolicyProposal {
  return {
    category: policy.category,
    title: policy.title,
    explanation: policy.explanation,
    scope: policy.scope,
    conditions: policy.conditions,
    onMissingContext: policy.onMissingContext,
    action: policy.action,
    priority: policy.priority,
    evidence: policy.evidence,
    confidence: policy.confidence,
    expiresAt: policy.expiresAt,
    suggestedMode: policy.mode,
    limitations: [],
    requiredVerification: [],
  };
}
