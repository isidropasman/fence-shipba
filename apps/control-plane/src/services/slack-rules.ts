import { approvals, auditEvents, enforcementRecords } from "@immune/db/schema";
import type { Policy } from "@immune/policy-schema";
import { and, eq, gte, lt, sql } from "drizzle-orm";
import { type Actor, audit, type Ctx, fail, lockApp, notFound, type R, SYSTEM, txResult } from "../core";
import { afterPolicyChange, externalOf } from "./external-enforcement";
import { activatePolicy, type ApprovalRow, loadPolicy, revokePolicy } from "./policies";
import { decideApproval } from "./quarantines";

type Tx = Parameters<Parameters<Ctx["db"]["transaction"]>[0]>[0];

/** Buttons of the rule proposal flow. The interactions route refuses any action id that is not listed here or generic. */
export const RULE_ACTIONS = {
  approve: "immune.rule.approve",
  simulate: "immune.rule.simulate",
  reject: "immune.rule.reject",
  rejectExpected: "immune.rule.reject.expected",
  rejectWrong: "immune.rule.reject.wrong",
  rejectLater: "immune.rule.reject.later",
  activate: "immune.rule.activate",
  discard: "immune.rule.discard",
} as const;
/** Slack sends an interaction for URL buttons too; the route acknowledges these and does nothing. */
export const RULE_LINK_ACTIONS: ReadonlySet<string> = new Set(["immune.rule.exception", "immune.rule.view"]);
const GENERIC = { approve: "immune.approval.approve", reject: "immune.approval.reject" } as const;
const RULE_ACTION_IDS: ReadonlySet<string> = new Set(Object.values(RULE_ACTIONS));
export const isRuleAction = (actionId: string): boolean => RULE_ACTION_IDS.has(actionId);

export const SIMULATION_MS = 48 * 3_600_000;
/** Stored as the approval comment: it is how the report job tells a simulation from an ordinary shadow policy. */
const SIMULATE_COMMENT = "simulate via Slack";
const REPORT_ACTION = "policy.shadow-report";

const esc = (value: string): string => value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const cut = (value: string, max: number): string => (value.length <= max ? value : `${value.slice(0, max - 3)}...`);
const section = (mrkdwn: string) => ({ type: "section", text: { type: "mrkdwn", text: cut(mrkdwn, 3000) } });
const context = (mrkdwn: string) => ({ type: "context", elements: [{ type: "mrkdwn", text: cut(mrkdwn, 2000) }] });
const slackDate = (ms: number): string => `<!date^${Math.floor(ms / 1000)}^{date_short_pretty} {time}|${new Date(ms).toISOString()}>`;

interface Button {
  text: string;
  actionId: string;
  url?: string;
  style?: "primary" | "danger";
}

/** The value is what the interactions route parses: the tenant selects the signing secret, the hash binds the decision. */
function buttons(approval: ApprovalRow, list: Button[]) {
  const value = JSON.stringify({ approvalId: approval.id, actionHash: approval.actionHash, tenantId: approval.tenantId });
  return {
    type: "actions",
    block_id: `immune.rule:${approval.id}`,
    elements: list.map((b) => ({
      type: "button",
      text: { type: "plain_text", text: b.text },
      action_id: b.actionId,
      value,
      ...(b.url ? { url: b.url } : {}),
      ...(b.style ? { style: b.style } : {}),
    })),
  };
}

async function post(ctx: Ctx, approval: ApprovalRow, text: string, blocks: unknown[] = [section(text)]): Promise<void> {
  const sent = await ctx.slack.postMessage(approval.tenantId, { text, blocks, approvalId: approval.id });
  if (!sent.ok) ctx.log.warn({ approvalId: approval.id, code: sent.error.code }, "slack rule message failed");
}

function scopeLine(policy: Policy): string {
  const methods = policy.scope.methods?.join(", ") ?? "any method";
  const routes = policy.scope.routes?.length ? policy.scope.routes.join(", ") : "all routes";
  return `${policy.action.type} on ${methods} ${routes}`;
}

/**
 * Posts the proposal with its decision buttons. Call after the submitting transaction committed.
 * ponytail: not threaded and awaited inline (bounded by the adapter's 5 s timeout); store the message ts when replies should thread.
 */
export async function postRuleProposal(ctx: Ctx, approval: ApprovalRow): Promise<void> {
  if (approval.kind !== "policy-activation" || !approval.policyId) return;
  const policy = await loadPolicy(ctx.db, approval.tenantId, approval.policyId);
  if (!policy) return;
  const bt = policy.validation.backtest;
  const backtest = bt
    ? `Over ${bt.eventsEvaluated} stored events it would have matched ${bt.matchedEvents} (${bt.affectedSessions} sessions, ${bt.affectedUsers} users, ${bt.confirmedLegitimateMatches} known legitimate).`
    : "No backtest is available for this rule. Simulate it before enforcing.";
  const evidence = policy.evidence.slice(0, 2).map((e) => `- ${esc(cut(e.summary, 400))}`);
  const viewUrl = `${ctx.config.dashboardUrl}/policies/${policy.id}`;
  const text = `Rule proposed: ${policy.title}`;
  await post(ctx, approval, text, [
    section(`*Rule proposed: ${esc(policy.title)}*\n${esc(cut(policy.explanation, 800))}`),
    section(`*What it does*\n${esc(scopeLine(policy))}`),
    ...(evidence.length ? [section(`*Evidence*\n${evidence.join("\n")}`)] : []),
    section(`*If it had been active*\n${backtest}`),
    buttons(approval, [
      { text: "Approve and enforce", actionId: RULE_ACTIONS.approve, style: "primary" },
      { text: "Simulate 48 h", actionId: RULE_ACTIONS.simulate },
      { text: "Reject", actionId: RULE_ACTIONS.reject, style: "danger" },
      // ponytail: free-text exceptions need a Slack modal; until then the dashboard's exception translator handles them.
      { text: "Add exception", actionId: "immune.rule.exception", url: viewUrl },
      { text: "View evidence", actionId: "immune.rule.view", url: viewUrl },
    ]),
    context(`Bound to policy \`${policy.id}\` revision ${approval.policyRevision}. Without a decision nothing is applied; the request expires ${slackDate(approval.expiresAt)}.`),
  ]);
}

/**
 * Enforcing locally is not the same as a rule in the customer's firewall: under ask-first authority the edge deployment
 * waits for its own approval. This says which of the two happened and carries that second decision into Slack.
 */
async function edgeFollowUp(ctx: Ctx, approval: ApprovalRow, policy: Policy): Promise<string> {
  const lines: string[] = [];
  for (const state of await externalOf(ctx.db, policy.tenantId, policy.id)) {
    if (state.status !== "pending-approval" || !state.approvalId) {
      lines.push(`${state.provider} firewall: ${state.status}${state.reasons?.length ? ` (${esc(cut(state.reasons.join("; "), 200))})` : ""}.`);
      continue;
    }
    const [edge] = await ctx.db.select().from(approvals).where(and(eq(approvals.id, state.approvalId), eq(approvals.tenantId, policy.tenantId))).limit(1);
    if (!edge) continue;
    const text = `Deploying "${policy.title}" to the ${state.provider} firewall needs its own approval`;
    await post(ctx, edge, text, [
      section(`*${esc(text)}*\nUntil it is approved the rule is enforced by the in-process agent only and nothing changes in ${state.provider}.`),
      buttons(edge, [
        { text: `Deploy to ${state.provider}`, actionId: GENERIC.approve, style: "primary" },
        { text: "Do not deploy", actionId: GENERIC.reject, style: "danger" },
      ]),
    ]);
    lines.push(`${state.provider} firewall: waiting for its own approval, see the next message.`);
  }
  return lines.join(" ");
}

export interface RuleAction {
  tenantId: string;
  approvalId: string;
  actionHash: string | null;
  actionId: string;
  actor: Actor;
  requestId: string;
}

/** Runs one button of the proposal flow. The caller has verified the Slack signature and the approver list. */
export async function handleRuleAction(ctx: Ctx, a: RuleAction): Promise<{ ok: boolean; text: string }> {
  const [approval] = await ctx.db.select().from(approvals).where(and(eq(approvals.id, a.approvalId), eq(approvals.tenantId, a.tenantId))).limit(1);
  if (!approval || approval.kind !== "policy-activation" || !approval.policyId) return { ok: false, text: "Approval not found." };
  const policyId = approval.policyId;
  const who = `<@${a.actor.id}>`;
  const refused = (r: { error: { code: string } }) => ({ ok: false, text: `Not applied: ${r.error.code}` });
  const say = async (text: string, blocks?: unknown[]) => {
    await post(ctx, approval, text, blocks);
    return { ok: true, text };
  };
  const locked = <T>(fn: (tx: Tx) => Promise<R<T>>) =>
    txResult<T>(ctx, async (tx) => {
      await lockApp(tx, a.tenantId, approval.applicationId);
      return fn(tx);
    });
  // Bounded by externalSyncWaitMs; a slower provider finishes in the background and shows up in the dashboard.
  const sync = async (policy: Policy): Promise<string> => {
    await afterPolicyChange(ctx, a.tenantId, approval.applicationId, a.actor, a.requestId);
    return policy.status === "ENFORCING" ? edgeFollowUp(ctx, approval, policy) : "";
  };

  switch (a.actionId) {
    case RULE_ACTIONS.approve:
    case RULE_ACTIONS.simulate: {
      const simulate = a.actionId === RULE_ACTIONS.simulate;
      const r = await locked(async (tx) => {
        const decided = await decideApproval(ctx, tx, a.tenantId, a.approvalId, "approved", a.actionHash, a.actor, simulate ? SIMULATE_COMMENT : "via Slack", a.requestId);
        if (!decided.ok) return decided;
        if (!decided.value.policy) return notFound("policy");
        return activatePolicy(ctx, tx, decided.value.policy, simulate ? "SHADOW" : "ENFORCING", a.actor, a.requestId);
      });
      if (!r.ok) return refused(r);
      const edge = await sync(r.value.policy);
      const title = esc(r.value.policy.title);
      return say(
        simulate
          ? `Simulating "${title}" for 48 h, started by ${who}. Nothing is blocked and no rule is sent to the edge firewall while it simulates. The report arrives ${slackDate(ctx.now() + SIMULATION_MS)}.`
          : `Approved by ${who}. "${title}" is enforcing. ${edge}`.trim(),
      );
    }
    case RULE_ACTIONS.reject: {
      const text = "Why are you rejecting this rule?";
      return say(text, [
        section(text),
        buttons(approval, [
          { text: "Expected traffic", actionId: RULE_ACTIONS.rejectExpected },
          { text: "The rule is wrong", actionId: RULE_ACTIONS.rejectWrong },
          { text: "Not now", actionId: RULE_ACTIONS.rejectLater },
        ]),
      ]);
    }
    case RULE_ACTIONS.rejectLater:
      return say(`Left pending by ${who}. Nothing is applied; the request expires ${slackDate(approval.expiresAt)}.`);
    case RULE_ACTIONS.rejectExpected:
    case RULE_ACTIONS.rejectWrong: {
      const expected = a.actionId === RULE_ACTIONS.rejectExpected;
      const r = await locked((tx) => decideApproval(ctx, tx, a.tenantId, a.approvalId, "rejected", null, a.actor, expected ? "expected-traffic" : "rule-is-wrong", a.requestId));
      if (!r.ok) return refused(r);
      return say(`Rejected by ${who}: ${expected ? "this is expected traffic" : "the rule is wrong"}.`);
    }
    case RULE_ACTIONS.activate:
    case RULE_ACTIONS.discard: {
      const activate = a.actionId === RULE_ACTIONS.activate;
      const r = await locked(async (tx) => {
        const policy = await loadPolicy(tx, a.tenantId, policyId, true);
        if (!policy) return notFound("policy");
        if (policy.status !== "SHADOW") return fail(409, "not_simulating", `policy is ${policy.status}, not simulating`);
        // The approval that started the simulation is bound to this revision and content, so it also covers enforcing it.
        return activate ? activatePolicy(ctx, tx, policy, "ENFORCING", a.actor, a.requestId) : revokePolicy(ctx, tx, policy, a.actor, "discarded after simulation", a.requestId);
      });
      if (!r.ok) return refused(r);
      const edge = await sync(r.value.policy);
      const title = esc(r.value.policy.title);
      return say(activate ? `Activated by ${who}. "${title}" is enforcing. ${edge}`.trim() : `Discarded by ${who}. "${title}" is revoked.`);
    }
    default:
      return { ok: false, text: "Unsupported action." };
  }
}

/**
 * One report per simulation that has run its 48 h and is still in shadow. Safe to run twice: the audit row is the
 * once-only marker and is written before the message.
 * ponytail: unordered scan capped at 200 approvals, and the marker lives as long as audit retention; give approvals a
 * reported_at column if simulations pile up or stay in shadow past that.
 */
export async function postShadowReports(ctx: Ctx, afterMs = SIMULATION_MS): Promise<number> {
  const due = await ctx.db
    .select()
    .from(approvals)
    .where(and(eq(approvals.kind, "policy-activation"), eq(approvals.status, "approved"), eq(approvals.comment, SIMULATE_COMMENT), lt(approvals.decidedAt, ctx.now() - afterMs)))
    .limit(200);
  let posted = 0;
  for (const approval of due) {
    if (!approval.policyId || approval.decidedAt === null) continue;
    const policy = await loadPolicy(ctx.db, approval.tenantId, approval.policyId);
    if (policy?.status !== "SHADOW") continue;
    const [done] = await ctx.db.select({ id: auditEvents.id }).from(auditEvents).where(and(eq(auditEvents.tenantId, approval.tenantId), eq(auditEvents.action, REPORT_ACTION), eq(auditEvents.resourceId, approval.id))).limit(1);
    if (done) continue;
    await audit(ctx, ctx.db, { tenantId: approval.tenantId, actor: SYSTEM, action: REPORT_ACTION, resourceType: "approval", resourceId: approval.id, applicationId: approval.applicationId });
    const [seen] = await ctx.db
      .select({ matches: sql<number>`count(*)::int`, sessions: sql<number>`count(distinct ${enforcementRecords.sessionId})::int` })
      .from(enforcementRecords)
      .where(and(eq(enforcementRecords.tenantId, approval.tenantId), eq(enforcementRecords.applicationId, approval.applicationId), eq(enforcementRecords.policyId, policy.id), eq(enforcementRecords.mode, "shadow"), gte(enforcementRecords.ts, approval.decidedAt)));
    const matches = seen?.matches ?? 0;
    const hours = Math.round((ctx.now() - approval.decidedAt) / 3_600_000);
    const text = `Simulation finished: "${policy.title}" would have matched ${matches} requests in ${hours} h`;
    await post(ctx, approval, text, [
      section(`*Simulation finished: ${esc(policy.title)}*\nIn ${hours} h it would have matched ${matches} requests across ${seen?.sessions ?? 0} sessions.`),
      ...(matches === 0 ? [context("Matches are reported by the in-process agent only. On an application with no agent, zero means no data, not no traffic.")] : []),
      buttons(approval, [
        { text: "Activate", actionId: RULE_ACTIONS.activate, style: "primary" },
        { text: "Discard", actionId: RULE_ACTIONS.discard, style: "danger" },
        { text: "View evidence", actionId: "immune.rule.view", url: `${ctx.config.dashboardUrl}/policies/${policy.id}` },
      ]),
    ]);
    posted++;
  }
  return posted;
}
