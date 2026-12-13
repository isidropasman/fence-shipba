import { integrations, logDrainProposals } from "@immune/db/schema";
import type { Policy } from "@immune/policy-schema";
import { ok } from "@immune/shared-types";
import { and, eq, inArray } from "drizzle-orm";
import { z } from "zod";
import { type Actor, type Ctx, fail, lockApp, notFound, txResult } from "../core";
import { afterPolicyChange, EXTERNAL_PROVIDERS, type ExternalState, externalOf } from "./external-enforcement";
import { activatePolicy, type ApprovalRow, loadPolicy, submitPolicy, validatePolicy } from "./policies";

export const SLACK_APPROVE = "immune.approval.approve";
/** Approving with this button also moves the policy to the mode it was proposed in; the plain one stops at APPROVED. */
export const SLACK_APPROVE_ACTIVATE = "immune.approval.approve-activate";
export const SLACK_REJECT = "immune.approval.reject";

export const mrkdwn = (text: string): string => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
export const inlineCode = (text: string, max = 200): string => `\`${mrkdwn(text.replace(/`/g, "'").replace(/\s+/g, " ").slice(0, max))}\``;
const percent = (ratio: number): string => `${(ratio * 100).toFixed(1)}%`;

export function approvalButtons(tenantId: string, approval: Pick<ApprovalRow, "id" | "actionHash">, approveLabel: string, activate: boolean): unknown {
  const value = JSON.stringify({ tenantId, approvalId: approval.id, actionHash: approval.actionHash });
  return {
    type: "actions",
    elements: [
      { type: "button", style: "primary", action_id: activate ? SLACK_APPROVE_ACTIVATE : SLACK_APPROVE, text: { type: "plain_text", text: approveLabel.slice(0, 75) }, value },
      { type: "button", style: "danger", action_id: SLACK_REJECT, text: { type: "plain_text", text: "Reject" }, value },
    ],
  };
}

export async function connectedFirewalls(ctx: Ctx, tenantId: string, applicationId: string): Promise<string[]> {
  const rows = await ctx.db.select({ provider: integrations.provider, config: integrations.config }).from(integrations).where(and(eq(integrations.tenantId, tenantId), eq(integrations.connected, true), inArray(integrations.provider, [...EXTERNAL_PROVIDERS])));
  return rows.filter((r) => !r.config.applicationId || r.config.applicationId === applicationId).map((r) => r.provider).sort();
}

export function firewallLine(state: ExternalState): string {
  if (state.status === "active") return `*${state.provider}*: rule active${state.resourceId ? ` (${inlineCode(state.resourceId, 80)})` : ""}`;
  const reason = state.reasons?.[0];
  return `*${state.provider}*: ${state.status}${reason ? ` — ${mrkdwn(reason.slice(0, 200))}` : ""}`;
}

const EvidenceSchema = z.object({
  windowStart: z.number(),
  windowEnd: z.number(),
  observed: z.object({ requests: z.number(), total: z.number(), share: z.number(), errorRatio: z.number(), sensitiveRatio: z.number() }),
  baseline: z.object({ windows: z.number(), share: z.number() }),
});

interface DrainRef {
  id: string;
  tenantId: string;
  applicationId: string;
}
interface NewProposal {
  proposalId: string;
  policyId: string;
  deduplicated: boolean;
}

/**
 * For drains registered with `autoSubmit`: a proposal the detector just created is validated and submitted right
 * away, so the person deciding gets one message with the evidence instead of a DRAFT to find in the dashboard.
 * Nothing here decides: authority and the bound approval are the same ones the manual path goes through.
 */
export async function requestDrainProposalReviews(ctx: Ctx, drain: DrainRef, outcomes: readonly NewProposal[]): Promise<void> {
  for (const outcome of outcomes) {
    if (outcome.deduplicated) continue;
    try {
      await requestReview(ctx, drain, outcome);
    } catch (e) {
      ctx.log.warn({ err: e, drainId: drain.id, policyId: outcome.policyId }, "log drain proposal could not be submitted for review");
    }
  }
}

async function requestReview(ctx: Ctx, drain: DrainRef, outcome: NewProposal): Promise<void> {
  const actor: Actor = { type: "system", id: `log-drain:${drain.id}` };
  const submitted = await txResult<{ policy: Policy; approval: ApprovalRow | null; activated: boolean }>(ctx, async (tx) => {
    if (!(await lockApp(tx, drain.tenantId, drain.applicationId))) return notFound("application");
    const policy = await loadPolicy(tx, drain.tenantId, outcome.policyId, true);
    if (!policy || policy.status !== "DRAFT") return fail(409, "conflict", "proposal is no longer a draft");
    const validated = await validatePolicy(ctx, tx, policy, actor);
    if (!validated.ok) return validated;
    if (validated.value.policy.status !== "VALIDATED") return ok({ policy: validated.value.policy, approval: null, activated: false });
    const sent = await submitPolicy(ctx, tx, validated.value.policy, actor);
    if (!sent.ok) return sent;
    if (sent.value.approval || sent.value.policy.status !== "APPROVED") return ok({ policy: sent.value.policy, approval: sent.value.approval, activated: false });
    const active = await activatePolicy(ctx, tx, sent.value.policy, sent.value.policy.mode === "enforce" ? "ENFORCING" : "SHADOW", actor);
    if (!active.ok) return active;
    return ok({ policy: active.value.policy, approval: null, activated: true });
  });
  if (!submitted.ok) {
    ctx.log.warn({ drainId: drain.id, policyId: outcome.policyId, code: submitted.error.code }, "log drain proposal was not submitted for review");
    return;
  }
  const { policy, approval, activated } = submitted.value;
  if (!approval && !activated) return;
  if (activated) await afterPolicyChange(ctx, drain.tenantId, drain.applicationId, actor);

  const [row] = await ctx.db.select().from(logDrainProposals).where(and(eq(logDrainProposals.id, outcome.proposalId), eq(logDrainProposals.tenantId, drain.tenantId))).limit(1);
  const evidence = EvidenceSchema.safeParse(row?.evidence);
  const firewalls = await connectedFirewalls(ctx, drain.tenantId, drain.applicationId);
  const routes = policy.scope.routes ?? [];
  const target = firewalls.length > 0 ? firewalls.join(", ") : "Immune agents only (no firewall connected)";
  const blocks: unknown[] = [
    { type: "header", text: { type: "plain_text", text: `${policy.title}${approval ? "?" : ""}`.slice(0, 150) } },
    ...(row ? [{ type: "section", text: { type: "mrkdwn", text: mrkdwn(row.rationale).slice(0, 2800) } }] : []),
    ...(evidence.success
      ? [
          {
            type: "section",
            fields: [
              { type: "mrkdwn", text: `*Observed*\n${evidence.data.observed.requests} of ${evidence.data.observed.total} requests (${percent(evidence.data.observed.share)})` },
              { type: "mrkdwn", text: `*Baseline*\n${percent(evidence.data.baseline.share)} over ${evidence.data.baseline.windows} windows` },
              { type: "mrkdwn", text: `*Errors*\n${percent(evidence.data.observed.errorRatio)}` },
              { type: "mrkdwn", text: `*Sensitive paths*\n${percent(evidence.data.observed.sensitiveRatio)}` },
            ],
          },
        ]
      : []),
    { type: "section", text: { type: "mrkdwn", text: `*${approval ? "If approved" : "Applied automatically under standing authority"}*\n${policy.mode === "enforce" ? "Deny" : "Shadow (log only)"} at ${mrkdwn(target)}${routes.length ? ` on ${routes.slice(0, 5).map((r) => inlineCode(r, 80)).join(", ")}` : ""}` } },
    ...(row?.requiresReview ? [{ type: "context", elements: [{ type: "mrkdwn", text: `The detector suggested *${row.suggestedAction}*, which Immune cannot express at the edge; this is proposed as a deny. Review before approving.` }] }] : []),
  ];
  if (approval) blocks.push(approvalButtons(drain.tenantId, approval, policy.mode === "enforce" ? "Approve and enforce" : "Approve shadow mode", true));
  else for (const state of await externalOf(ctx.db, drain.tenantId, policy.id)) blocks.push({ type: "section", text: { type: "mrkdwn", text: firewallLine(state) } });
  blocks.push({ type: "context", elements: [{ type: "mrkdwn", text: `Policy ${inlineCode(policy.id, 80)} · log source ${inlineCode(drain.id, 80)}` }] });
  const sent = await ctx.slack.postMessage(drain.tenantId, { text: `${approval ? "Approval needed" : "Applied"}: ${policy.title}`, blocks, ...(approval ? { approvalId: approval.id } : {}) });
  if (!sent.ok) ctx.log.warn({ drainId: drain.id, policyId: policy.id, code: sent.error.code }, "review request could not be posted to Slack");
}

export interface DecisionNotice {
  tenantId: string;
  approval: ApprovalRow;
  policyId: string | null;
  verdict: "approved" | "rejected";
  actor: Actor;
  responseUrl: string | null;
  /** Blocks of the message the decision was taken on; its buttons are dropped and the outcome appended. */
  originalBlocks: readonly unknown[];
}

const isActions = (block: unknown): boolean => typeof block === "object" && block !== null && "type" in block && block.type === "actions";

/** Replaces the review message with what actually happened, read back after the firewall answered. */
export async function reportDecision(ctx: Ctx, notice: DecisionNotice): Promise<void> {
  const who = notice.actor.type === "slack-user" && /^[A-Z0-9]{2,20}$/.test(notice.actor.id) ? `<@${notice.actor.id}>` : inlineCode(`${notice.actor.type}:${notice.actor.id}`, 80);
  const lines = [`${notice.verdict === "approved" ? "Approved" : "Rejected"} by ${who}.`];
  if (notice.policyId) {
    const policy = await loadPolicy(ctx.db, notice.tenantId, notice.policyId);
    if (policy) lines.push(`Policy ${inlineCode(policy.id, 80)} is ${policy.status}.`);
    if (notice.verdict === "approved") {
      const external = await externalOf(ctx.db, notice.tenantId, notice.policyId);
      lines.push(...(external.length > 0 ? external.map(firewallLine) : ["No firewall connected: the rule exists only in Immune."]));
    }
  }
  const blocks = [...notice.originalBlocks.filter((b) => !isActions(b)).slice(0, 40), { type: "section", text: { type: "mrkdwn", text: lines.join("\n") } }];
  const sent = await ctx.slack.respond(notice.tenantId, notice.responseUrl, { text: lines[0] ?? "Decision recorded.", blocks, approvalId: notice.approval.id });
  if (!sent.ok) ctx.log.warn({ approvalId: notice.approval.id, code: sent.error.code }, "decision could not be reported to Slack");
}
