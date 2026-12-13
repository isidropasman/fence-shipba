import type { Queryable } from "@immune/db";
import { newId } from "@immune/db";
import { ruleFeedback } from "@immune/db/schema";
import type { ConditionNode, Policy } from "@immune/policy-schema";
import { and, eq, sql } from "drizzle-orm";
import type { Actor, Ctx } from "../core";

export type FeedbackOutcome = "false_positive" | "rollback" | "true_positive";

export interface FeedbackCounts {
  falsePositive: number;
  rollback: number;
  truePositive: number;
}

export interface LearnedConfidence {
  ruleClass: string;
  baseConfidence: number;
  learnedConfidence: number;
  feedback: FeedbackCounts;
  /** `recommend-only`: the rule may be drafted, reviewed and shadowed, but never approved or enforced without a human decision. */
  disposition: "eligible" | "recommend-only";
}

export const RECOMMEND_ONLY_BELOW = 0.5;
const NEGATIVE_WEIGHT = 2;
const PRIOR = 4;

type RuleShape = Pick<Policy, "category" | "action" | "scope" | "conditions">;

function valueKind(value: unknown): string {
  if (value === undefined) return "none";
  if (Array.isArray(value)) return "list";
  return typeof value;
}

function leaves(node: ConditionNode | undefined, out: string[] = []): string[] {
  if (!node) return out;
  if ("all" in node) for (const n of node.all) leaves(n, out);
  else if ("any" in node) for (const n of node.any) leaves(n, out);
  else if ("not" in node) leaves(node.not, out);
  else out.push(`${node.field}:${node.operator}:${valueKind(node.value)}`);
  return out;
}

/**
 * Identifies the kind of rule, never its content: field + operator + value kind per condition, plus which scope
 * dimensions are used. Literal values (routes, ids, patterns) stay out so the class can be compared and stored safely.
 */
export function ruleClassOf(rule: RuleShape): string {
  const scope = Object.entries(rule.scope)
    .filter(([, v]) => Array.isArray(v) && v.length > 0)
    .map(([k]) => k)
    .sort();
  const conditions = [...new Set(leaves(rule.conditions))].sort();
  return [rule.category, rule.action.type, `scope(${scope.join(",")})`, `when(${conditions.join(",")})`].join("|");
}

/** Laplace-style shrinkage: no feedback leaves the proposer's confidence untouched; each false positive or rollback weighs twice a confirmed block. With a 0.9 base, two reverts are what it takes to fall under the recommend-only line. */
export function adjustConfidence(base: number, counts: FeedbackCounts): number {
  const negative = counts.falsePositive + counts.rollback;
  const learned = (base * (counts.truePositive + PRIOR)) / (counts.truePositive + PRIOR + NEGATIVE_WEIGHT * negative);
  return Math.round(learned * 1000) / 1000;
}

export async function feedbackCounts(q: Queryable, tenantId: string, ruleClass: string): Promise<FeedbackCounts> {
  const rows = await q
    .select({ outcome: ruleFeedback.outcome, n: sql<number>`count(*)::int` })
    .from(ruleFeedback)
    .where(and(eq(ruleFeedback.tenantId, tenantId), eq(ruleFeedback.ruleClass, ruleClass)))
    .groupBy(ruleFeedback.outcome);
  const of = (o: FeedbackOutcome) => rows.find((r) => r.outcome === o)?.n ?? 0;
  return { falsePositive: of("false_positive"), rollback: of("rollback"), truePositive: of("true_positive") };
}

export async function learnedConfidence(q: Queryable, tenantId: string, rule: RuleShape & { confidence: number }): Promise<LearnedConfidence> {
  const ruleClass = ruleClassOf(rule);
  const feedback = await feedbackCounts(q, tenantId, ruleClass);
  const learned = adjustConfidence(rule.confidence, feedback);
  // Only history can demote a rule: a proposer's own low confidence is already handled by the authority thresholds.
  const demoted = feedback.falsePositive + feedback.rollback > 0 && learned < RECOMMEND_ONLY_BELOW;
  return { ruleClass, baseConfidence: rule.confidence, learnedConfidence: learned, feedback, disposition: demoted ? "recommend-only" : "eligible" };
}

export interface FeedbackInput {
  policy: Policy;
  outcome: FeedbackOutcome;
  source: "policy-rollback" | "policy-revoke" | "operator-mark" | "exposure-reopened";
  actor: Actor;
}

export async function recordFeedback(ctx: Ctx, q: Queryable, input: FeedbackInput): Promise<{ id: string; ruleClass: string }> {
  const id = newId("rfb");
  const ruleClass = ruleClassOf(input.policy);
  await q.insert(ruleFeedback).values({ id, tenantId: input.policy.tenantId, applicationId: input.policy.applicationId, ruleClass, outcome: input.outcome, policyId: input.policy.id, source: input.source, createdBy: `${input.actor.type}:${input.actor.id}`, createdAt: ctx.now() });
  return { id, ruleClass };
}

export async function negativeFeedbackForPolicy(q: Queryable, tenantId: string, policyId: string): Promise<number> {
  const [row] = await q
    .select({ n: sql<number>`count(*)::int` })
    .from(ruleFeedback)
    .where(and(eq(ruleFeedback.tenantId, tenantId), eq(ruleFeedback.policyId, policyId), sql`${ruleFeedback.outcome} in ('false_positive','rollback')`));
  return row?.n ?? 0;
}
