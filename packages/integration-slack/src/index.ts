import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import type { Integration, IntegrationStatus, RequestedPermission, SecretValue } from "@immune/integration-sdk";
import { type Incident, type ProtectionStatus, type Result, type Severity, err, ok } from "@immune/shared-types";
import { WebClient } from "@slack/web-api";
import { z } from "zod";

/* ───────────── Request signing (v0) ───────────── */

export const SLACK_SIGNATURE_HEADER = "x-slack-signature";
export const SLACK_TIMESTAMP_HEADER = "x-slack-request-timestamp";
export const SLACK_REPLAY_WINDOW_SECONDS = 60 * 5;

export type SignatureError = { code: "missing-headers" } | { code: "malformed-timestamp" } | { code: "stale-timestamp"; skewSeconds: number } | { code: "signature-mismatch" };

export function computeSlackSignature(rawBody: string, timestamp: string, secret: string): string {
  return `v0=${createHmac("sha256", secret).update(`v0:${timestamp}:${rawBody}`).digest("hex")}`;
}

/**
 * `rawBody` must be the bytes Slack sent, before any JSON / form parsing.
 * `timestamp` is the X-Slack-Request-Timestamp header (epoch seconds); `nowMs` is epoch milliseconds.
 */
export function verifySlackSignature(
  rawBody: string,
  timestamp: string | undefined,
  signature: string | undefined,
  secret: string,
  nowMs: number = Date.now(),
): Result<true, SignatureError> {
  if (!timestamp || !signature) return err({ code: "missing-headers" });
  if (!/^\d{1,12}$/.test(timestamp)) return err({ code: "malformed-timestamp" });
  const skewSeconds = Math.abs(Math.floor(nowMs / 1000) - Number(timestamp));
  if (skewSeconds > SLACK_REPLAY_WINDOW_SECONDS) return err({ code: "stale-timestamp", skewSeconds });
  const expected = Buffer.from(computeSlackSignature(rawBody, timestamp, secret));
  const received = Buffer.from(signature);
  // Compare fixed-length digests so neither length nor content of the expected value leaks through timing.
  const a = createHash("sha256").update(expected).digest();
  const b = createHash("sha256").update(received).digest();
  return timingSafeEqual(a, b) && expected.length === received.length ? ok(true) : err({ code: "signature-mismatch" });
}

/* ───────────── Block Kit primitives ───────────── */

export interface SlackBlock {
  type: string;
  [key: string]: unknown;
}

export interface SlackMessageContent {
  /** Notification / accessibility fallback. Always set. */
  text: string;
  blocks: SlackBlock[];
}

const LIMITS = { header: 150, sectionText: 3000, field: 2000, buttonText: 75, buttonValue: 2000, contextElements: 10, fields: 10, actions: 25, blocks: 50 } as const;

const truncate = (value: string, max: number): string => (value.length <= max ? value : `${value.slice(0, max - 1)}…`);

/** Customer- and attacker-influenced strings (route names, titles) must not become mentions, links or formatting. */
export const escapeMrkdwn = (value: string): string => value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/[*_~`]/g, (c) => `​${c}`);

const header = (text: string): SlackBlock => ({ type: "header", text: { type: "plain_text", text: truncate(text, LIMITS.header), emoji: true } });
const section = (mrkdwn: string): SlackBlock => ({ type: "section", text: { type: "mrkdwn", text: truncate(mrkdwn, LIMITS.sectionText) } });
const fields = (pairs: [label: string, value: string][]): SlackBlock => ({
  type: "section",
  fields: pairs.slice(0, LIMITS.fields).map(([label, value]) => ({ type: "mrkdwn", text: truncate(`*${label}*\n${escapeMrkdwn(value)}`, LIMITS.field) })),
});
const context = (lines: string[]): SlackBlock => ({ type: "context", elements: lines.slice(0, LIMITS.contextElements).map((text) => ({ type: "mrkdwn", text: truncate(text, LIMITS.field) })) });
const divider = (): SlackBlock => ({ type: "divider" });

interface ButtonSpec {
  text: string;
  actionId: string;
  value?: string;
  url?: string;
  style?: "primary" | "danger";
}
const button = (spec: ButtonSpec): Record<string, unknown> => ({
  type: "button",
  text: { type: "plain_text", text: truncate(spec.text, LIMITS.buttonText), emoji: true },
  action_id: spec.actionId,
  ...(spec.value !== undefined ? { value: spec.value } : {}),
  ...(spec.url ? { url: spec.url } : {}),
  ...(spec.style ? { style: spec.style } : {}),
});
const actions = (blockId: string, buttons: ButtonSpec[]): SlackBlock => ({ type: "actions", block_id: blockId, elements: buttons.slice(0, LIMITS.actions).map(button) });

const SEVERITY_LABEL: Record<Severity, string> = { critical: "🔴 Critical", high: "🟠 High", medium: "🟡 Medium", low: "🔵 Low" };

const CONTAINMENT_LABEL: Record<Incident["containmentStatus"], string> = {
  none: "Not contained",
  requested: "Containment in progress",
  partial: "Partially contained",
  contained: "Temporarily quarantined",
  failed: "Containment failed",
  restored: "Restored",
};

/* ───────────── Action ids and approval binding ───────────── */

export const SLACK_ACTIONS = {
  approvalApprove: "immune.approval.approve",
  approvalReject: "immune.approval.reject",
  approvalSimulate: "immune.approval.simulate",
  approvalView: "immune.approval.view",
  ruleApprove: "immune.rule.approve",
  ruleReject: "immune.rule.reject",
  ruleSimulate: "immune.rule.simulate",
  ruleAddException: "immune.rule.add-exception",
  incidentView: "immune.incident.view",
  remediationView: "immune.incident.remediation",
  restorationRequest: "immune.restoration.request",
  digestView: "immune.digest.view",
} as const;
export type SlackActionId = (typeof SLACK_ACTIONS)[keyof typeof SLACK_ACTIONS];

/**
 * Carried in every decision button. The control plane must compare all four fields with the stored approval
 * and the policy's *current* revision + action hash, and refuse on any difference.
 */
export const ApprovalBindingSchema = z
  .object({
    approvalId: z.string().min(1).max(128),
    policyId: z.string().min(1).max(128),
    policyRevision: z.number().int().min(0),
    actionHash: z.string().regex(/^[a-f0-9]{16,128}$/),
  })
  .strict();
export type ApprovalBinding = z.infer<typeof ApprovalBindingSchema>;

const RestorationBindingSchema = z.object({ quarantineId: z.string().min(1).max(128), incidentId: z.string().min(1).max(128) }).strict();
export type RestorationBinding = z.infer<typeof RestorationBindingSchema>;

const encodeBinding = (binding: ApprovalBinding): string => JSON.stringify({ v: 1, a: binding.approvalId, p: binding.policyId, r: binding.policyRevision, h: binding.actionHash });

const WireBindingSchema = z.object({ v: z.literal(1), a: z.string(), p: z.string(), r: z.number(), h: z.string() }).strict();

/* ───────────── Message builders ───────────── */

export interface IncidentNotificationInput {
  incident: Pick<Incident, "id" | "title" | "severity" | "state" | "containmentStatus" | "affectedEndpoints" | "signalCount">;
  applicationName: string;
  /** Business operation name when known; otherwise the affected endpoints are listed. */
  operation?: string;
  /** One sentence an on-call engineer can act on. No payloads, identifiers of end users, or rule internals. */
  detectionReason: string;
  operationalImpact: string;
  nextAction: string;
  incidentUrl: string;
  remediationUrl: string;
}

const affectedSurface = (input: Pick<IncidentNotificationInput, "operation" | "incident">): string => {
  if (input.operation) return input.operation;
  const endpoints = input.incident.affectedEndpoints;
  if (endpoints.length === 0) return "Whole application";
  const shown = endpoints.slice(0, 3).map((e) => `${e.method} ${e.route}`);
  return endpoints.length > 3 ? `${shown.join(", ")} (+${endpoints.length - 3} more)` : shown.join(", ");
};

export function buildIncidentNotification(input: IncidentNotificationInput): SlackMessageContent {
  const { incident } = input;
  const severity = SEVERITY_LABEL[incident.severity];
  const surface = affectedSurface(input);
  const status = CONTAINMENT_LABEL[incident.containmentStatus];
  return {
    text: `IMMUNE — ${incident.severity} incident on ${input.applicationName}: ${surface} — ${status}`,
    blocks: [
      header(`IMMUNE — ${severity} incident`),
      fields([
        ["Affected application", input.applicationName],
        ["Affected operation", surface],
        ["Status", status],
        ["Incident state", incident.state.replace(/_/g, " ").toLowerCase()],
      ]),
      section(`*Detection reason*\n${escapeMrkdwn(input.detectionReason)}`),
      section(`*Operational impact*\n${escapeMrkdwn(input.operationalImpact)}`),
      section(`*Next step*\n${escapeMrkdwn(input.nextAction)}`),
      actions(`immune.incident:${incident.id}`, [
        { text: "View incident", actionId: SLACK_ACTIONS.incidentView, url: input.incidentUrl, value: incident.id },
        { text: "Remediation context", actionId: SLACK_ACTIONS.remediationView, url: input.remediationUrl, value: incident.id },
      ]),
      context([`Incident \`${incident.id}\` · ${incident.signalCount} related signal${incident.signalCount === 1 ? "" : "s"} grouped into this incident`]),
    ],
  };
}

/** Thread reply posted when a grouped incident changes; the root message is edited in place. */
export function buildIncidentUpdate(input: { incident: Pick<Incident, "id" | "severity" | "state" | "containmentStatus" | "signalCount">; change: string }): SlackMessageContent {
  const line = `${escapeMrkdwn(input.change)} — now ${CONTAINMENT_LABEL[input.incident.containmentStatus].toLowerCase()}, ${input.incident.severity} severity`;
  return { text: `Incident update: ${input.change}`, blocks: [section(line), context([`Incident \`${input.incident.id}\` · ${input.incident.signalCount} related signals`])] };
}

export interface ApprovalRequestInput {
  binding: ApprovalBinding;
  applicationName: string;
  /** What will happen if approved, in plain language ("Block POST /files/process for all sessions"). */
  proposedAction: string;
  scopeSummary: string;
  reason: string;
  operationalImpact: string;
  severity?: Severity;
  expiresAt: number;
  viewUrl: string;
  requestedBy: string;
}

export function buildApprovalRequest(input: ApprovalRequestInput): SlackMessageContent {
  const value = encodeBinding(input.binding);
  return {
    text: `IMMUNE — approval needed on ${input.applicationName}: ${input.proposedAction}`,
    blocks: [
      header("IMMUNE — approval needed"),
      section(`*Proposed action*\n${escapeMrkdwn(input.proposedAction)}`),
      fields([
        ["Application", input.applicationName],
        ["Scope", input.scopeSummary],
        ...(input.severity ? [["Severity", SEVERITY_LABEL[input.severity]] as [string, string]] : []),
        ["Requested by", input.requestedBy],
      ]),
      section(`*Why*\n${escapeMrkdwn(input.reason)}`),
      section(`*Operational impact if approved*\n${escapeMrkdwn(input.operationalImpact)}`),
      actions(`immune.approval:${input.binding.approvalId}`, [
        { text: "Approve", actionId: SLACK_ACTIONS.approvalApprove, value, style: "primary" },
        { text: "Reject", actionId: SLACK_ACTIONS.approvalReject, value, style: "danger" },
        { text: "Simulate", actionId: SLACK_ACTIONS.approvalSimulate, value },
        { text: "View", actionId: SLACK_ACTIONS.approvalView, value, url: input.viewUrl },
      ]),
      context([
        `Approves exactly policy revision ${input.binding.policyRevision} (action \`${input.binding.actionHash.slice(0, 12)}\`). If the policy changes, this request stops working.`,
        `Expires <!date^${Math.floor(input.expiresAt / 1000)}^{date_short_pretty} {time}|${new Date(input.expiresAt).toISOString()}>`,
      ]),
    ],
  };
}

export interface BehavioralRuleReviewInput {
  binding: ApprovalBinding;
  applicationName: string;
  ruleTitle: string;
  /** Plain-language statement of the learned behavior and what the rule would do. */
  learnedBehavior: string;
  proposedEffect: string;
  /** Backtest facts, already computed by the verification package. Omit when no backtest ran. */
  backtest?: { windowDays: number; evaluatedEvents: number; wouldMatch: number; wouldBlock: number };
  viewUrl: string;
}

export function buildBehavioralRuleReview(input: BehavioralRuleReviewInput): SlackMessageContent {
  const value = encodeBinding(input.binding);
  const backtest = input.backtest
    ? `Over the last ${input.backtest.windowDays} days: ${input.backtest.wouldMatch} of ${input.backtest.evaluatedEvents} events would have matched, ${input.backtest.wouldBlock} would have been blocked.`
    : "No backtest has been run for this rule yet. Use Simulate before approving.";
  return {
    text: `IMMUNE — behavioral rule to review on ${input.applicationName}: ${input.ruleTitle}`,
    blocks: [
      header("IMMUNE — behavioral rule review"),
      section(`*${escapeMrkdwn(input.ruleTitle)}*  ·  ${escapeMrkdwn(input.applicationName)}`),
      section(`*What Immune learned*\n${escapeMrkdwn(input.learnedBehavior)}`),
      section(`*What the rule would do*\n${escapeMrkdwn(input.proposedEffect)}`),
      section(`*Historical check*\n${backtest}`),
      actions(`immune.rule:${input.binding.approvalId}`, [
        { text: "Approve rule", actionId: SLACK_ACTIONS.ruleApprove, value, style: "primary" },
        { text: "Reject", actionId: SLACK_ACTIONS.ruleReject, value, style: "danger" },
        { text: "Simulate", actionId: SLACK_ACTIONS.ruleSimulate, value },
        { text: "Add business exception", actionId: SLACK_ACTIONS.ruleAddException, value },
        { text: "View", actionId: SLACK_ACTIONS.approvalView, value, url: input.viewUrl },
      ]),
      context([`Applies to policy revision ${input.binding.policyRevision} only.`]),
    ],
  };
}

export const RESTORATION_ITEM_LABELS = {
  fixImplemented: "Fix implemented",
  securityTestsPass: "Security tests pass",
  regressionTestsPass: "Regression tests pass",
  fixedVersionDeployed: "Fixed version deployed",
  vulnerableInstancesDrained: "Vulnerable instances no longer serving",
  restorationAuthorized: "Restoration authorized",
} as const;

export interface RestorationRequestInput {
  quarantineId: string;
  incidentId: string;
  applicationName: string;
  scopeSummary: string;
  checklist: Record<keyof typeof RESTORATION_ITEM_LABELS, boolean>;
  reviewAt: number;
  reviewOverdue: boolean;
  viewUrl: string;
}

export function buildRestorationRequest(input: RestorationRequestInput): SlackMessageContent {
  const keys = Object.keys(RESTORATION_ITEM_LABELS) as (keyof typeof RESTORATION_ITEM_LABELS)[];
  const missing = keys.filter((k) => !input.checklist[k]);
  const checklist = keys.map((k) => `${input.checklist[k] ? "✅" : "⬜"} ${RESTORATION_ITEM_LABELS[k]}`).join("\n");
  const verificationMissing = missing.filter((k) => k !== "restorationAuthorized");
  const value = JSON.stringify({ v: 1, q: input.quarantineId, i: input.incidentId });
  const blocks: SlackBlock[] = [
    header("IMMUNE — restoration review"),
    fields([
      ["Application", input.applicationName],
      ["Quarantined scope", input.scopeSummary],
    ]),
    section(`*Restoration checklist*\n${checklist}`),
  ];
  if (verificationMissing.length === 0) {
    blocks.push(
      actions(`immune.restoration:${input.quarantineId}`, [
        { text: "Request restoration", actionId: SLACK_ACTIONS.restorationRequest, value, style: "primary" },
        { text: "View", actionId: SLACK_ACTIONS.incidentView, value: input.incidentId, url: input.viewUrl },
      ]),
    );
  } else {
    blocks.push(section(`Restoration cannot be requested yet: ${verificationMissing.length} verification item${verificationMissing.length === 1 ? "" : "s"} outstanding.`));
    blocks.push(actions(`immune.restoration:${input.quarantineId}`, [{ text: "View", actionId: SLACK_ACTIONS.incidentView, value: input.incidentId, url: input.viewUrl }]));
  }
  blocks.push(
    context([
      input.reviewOverdue
        ? "⚠️ The review deadline has passed. The quarantine stays in place until every item above is satisfied — a deadline never reopens an endpoint."
        : `Review due <!date^${Math.floor(input.reviewAt / 1000)}^{date_short_pretty} {time}|${new Date(input.reviewAt).toISOString()}>. The deadline is for review, not automatic restoration.`,
    ]),
  );
  return { text: `IMMUNE — restoration review for ${input.applicationName}: ${missing.length === 0 ? "ready" : `${missing.length} item(s) outstanding`}`, blocks };
}

export interface LearningDigestInput {
  applicationName: string;
  periodLabel: string;
  newWorkflows: string[];
  behavioralChanges: string[];
  newVulnerabilities: { id: string; summary: string; severity?: Severity }[];
  candidatePolicyChanges: string[];
  rulesRequiringReview: { title: string; url: string }[];
  protection: Pick<ProtectionStatus, "installed" | "observing" | "learning" | "globalRulesActive" | "behavioralRulesApproved" | "behavioralEnforcementActive" | "externalEnforcementConnected" | "degraded">;
  dashboardUrl: string;
}

const DIGEST_ITEMS = 5;
const bullets = (items: string[]): string => {
  if (items.length === 0) return "_Nothing new._";
  const shown = items.slice(0, DIGEST_ITEMS).map((i) => `• ${i}`);
  return items.length > DIGEST_ITEMS ? `${shown.join("\n")}\n_…and ${items.length - DIGEST_ITEMS} more in the dashboard._` : shown.join("\n");
};

/** One message per period per application. Sections with nothing new stay in, so silence is never mistaken for coverage. */
export function buildLearningDigest(input: LearningDigestInput): SlackMessageContent {
  const p = input.protection;
  const flag = (on: boolean, label: string): string => `${on ? "✅" : "⬜"} ${label}`;
  const protection = [
    flag(p.installed, "Agent installed"),
    flag(p.observing, "Observing"),
    flag(p.learning, "Learning"),
    flag(p.globalRulesActive, "Global rules active"),
    flag(p.behavioralRulesApproved, "Behavioral rules approved"),
    flag(p.behavioralEnforcementActive, "Behavioral enforcement active"),
    flag(p.externalEnforcementConnected, "External enforcement connected"),
  ].join("\n");
  const blocks: SlackBlock[] = [
    header(`IMMUNE — learning digest · ${input.applicationName}`),
    context([escapeMrkdwn(input.periodLabel)]),
    section(`*New learned workflows*\n${bullets(input.newWorkflows.map(escapeMrkdwn))}`),
    section(`*Behavioral changes*\n${bullets(input.behavioralChanges.map(escapeMrkdwn))}`),
    section(`*Newly relevant vulnerabilities*\n${bullets(input.newVulnerabilities.map((v) => `${v.severity ? `${SEVERITY_LABEL[v.severity]} ` : ""}${escapeMrkdwn(v.id)} — ${escapeMrkdwn(v.summary)}`))}`),
    section(`*Candidate policy changes*\n${bullets(input.candidatePolicyChanges.map(escapeMrkdwn))}`),
    section(`*Rules requiring review*\n${bullets(input.rulesRequiringReview.map((r) => `<${r.url}|${escapeMrkdwn(r.title)}>`))}`),
    divider(),
    section(`*Current protection status*\n${protection}`),
  ];
  if (p.degraded.length > 0) blocks.push(section(`*Degraded*\n${bullets(p.degraded.map(escapeMrkdwn))}`));
  blocks.push(actions("immune.digest", [{ text: "Open dashboard", actionId: SLACK_ACTIONS.digestView, url: input.dashboardUrl }]));
  return {
    text: `IMMUNE learning digest for ${input.applicationName} (${input.periodLabel}): ${input.rulesRequiringReview.length} rule(s) to review, ${input.newVulnerabilities.length} new relevant vulnerabilit${input.newVulnerabilities.length === 1 ? "y" : "ies"}`,
    blocks: blocks.slice(0, LIMITS.blocks),
  };
}

/* ───────────── Interactivity ───────────── */

const BlockActionsPayloadSchema = z.object({
  type: z.literal("block_actions"),
  user: z.object({ id: z.string().min(1), team_id: z.string().optional() }),
  team: z.object({ id: z.string().min(1) }).nullable().optional(),
  api_app_id: z.string().optional(),
  trigger_id: z.string().optional(),
  response_url: z.string().url().optional(),
  container: z.object({ type: z.string(), message_ts: z.string().optional(), channel_id: z.string().optional() }).optional(),
  channel: z.object({ id: z.string() }).optional(),
  message: z.object({ ts: z.string() }).optional(),
  actions: z.array(z.object({ action_id: z.string(), block_id: z.string().optional(), type: z.string(), value: z.string().max(LIMITS.buttonValue).optional(), action_ts: z.string() })).min(1),
});

interface InteractionOrigin {
  slackUserId: string;
  slackTeamId: string;
  channelId: string | null;
  messageTs: string | null;
  actionTs: string;
  triggerId: string | null;
  responseUrl: string | null;
  /**
   * Stable for one physical click (Slack retries deliver the same value). Store it with a TTL ≥ the replay window
   * and drop repeats; the single-use approval remains the authoritative guard.
   */
  interactionId: string;
}

export type SlackInteraction = InteractionOrigin &
  (
    | { type: "approval-decision"; decision: "approve" | "reject"; subject: "policy" | "behavioral-rule"; binding: ApprovalBinding }
    | { type: "simulate"; binding: ApprovalBinding }
    | { type: "add-exception"; binding: ApprovalBinding }
    | { type: "view"; target: "approval" | "incident" | "remediation" | "digest"; ref: string | null }
    | { type: "restoration-request"; binding: RestorationBinding }
  );

export type InteractionError =
  | { code: "invalid-json" }
  | { code: "unsupported-payload"; detail: string }
  | { code: "unknown-action"; actionId: string }
  | { code: "invalid-binding"; actionId: string };

const parseApprovalBinding = (value: string | undefined): ApprovalBinding | null => {
  if (!value) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(value);
  } catch {
    return null;
  }
  const wire = WireBindingSchema.safeParse(raw);
  if (!wire.success) return null;
  const binding = ApprovalBindingSchema.safeParse({ approvalId: wire.data.a, policyId: wire.data.p, policyRevision: wire.data.r, actionHash: wire.data.h });
  return binding.success ? binding.data : null;
};

const parseRestorationBinding = (value: string | undefined): RestorationBinding | null => {
  if (!value) return null;
  try {
    const raw: unknown = JSON.parse(value);
    const wire = z.object({ v: z.literal(1), q: z.string(), i: z.string() }).strict().safeParse(raw);
    if (!wire.success) return null;
    const binding = RestorationBindingSchema.safeParse({ quarantineId: wire.data.q, incidentId: wire.data.i });
    return binding.success ? binding.data : null;
  } catch {
    return null;
  }
};

/** Extracts the `payload` field from the `application/x-www-form-urlencoded` body Slack posts to the interactivity URL. */
export function extractInteractionPayload(rawBody: string): string | null {
  return new URLSearchParams(rawBody).get("payload");
}

/**
 * Only call after `verifySlackSignature` succeeded on the same raw body. The result names what was clicked and by
 * which Slack user; it grants nothing. The control plane still has to map the user, check tenant membership and
 * scopes, and match the binding against the stored approval.
 */
export function parseInteraction(payload: string | unknown): Result<SlackInteraction, InteractionError> {
  let raw: unknown = payload;
  if (typeof payload === "string") {
    try {
      raw = JSON.parse(payload);
    } catch {
      return err({ code: "invalid-json" });
    }
  }
  const parsed = BlockActionsPayloadSchema.safeParse(raw);
  if (!parsed.success) return err({ code: "unsupported-payload", detail: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ") });
  const p = parsed.data;
  const action = p.actions[0];
  if (!action) return err({ code: "unsupported-payload", detail: "no actions" });
  const teamId = p.team?.id ?? p.user.team_id;
  if (!teamId) return err({ code: "unsupported-payload", detail: "no team id" });
  const messageTs = p.container?.message_ts ?? p.message?.ts ?? null;
  const origin: InteractionOrigin = {
    slackUserId: p.user.id,
    slackTeamId: teamId,
    channelId: p.container?.channel_id ?? p.channel?.id ?? null,
    messageTs,
    actionTs: action.action_ts,
    triggerId: p.trigger_id ?? null,
    responseUrl: p.response_url ?? null,
    interactionId: createHash("sha256").update([teamId, p.user.id, messageTs ?? "", action.action_id, action.action_ts, action.value ?? ""].join("\u0000")).digest("hex"),
  };

  const id = action.action_id;
  const withBinding = <T>(build: (binding: ApprovalBinding) => T): Result<T, InteractionError> => {
    const binding = parseApprovalBinding(action.value);
    return binding ? ok(build(binding)) : err({ code: "invalid-binding", actionId: id });
  };

  switch (id) {
    case SLACK_ACTIONS.approvalApprove:
      return withBinding((binding) => ({ ...origin, type: "approval-decision", decision: "approve", subject: "policy", binding }));
    case SLACK_ACTIONS.approvalReject:
      return withBinding((binding) => ({ ...origin, type: "approval-decision", decision: "reject", subject: "policy", binding }));
    case SLACK_ACTIONS.ruleApprove:
      return withBinding((binding) => ({ ...origin, type: "approval-decision", decision: "approve", subject: "behavioral-rule", binding }));
    case SLACK_ACTIONS.ruleReject:
      return withBinding((binding) => ({ ...origin, type: "approval-decision", decision: "reject", subject: "behavioral-rule", binding }));
    case SLACK_ACTIONS.approvalSimulate:
    case SLACK_ACTIONS.ruleSimulate:
      return withBinding((binding) => ({ ...origin, type: "simulate", binding }));
    case SLACK_ACTIONS.ruleAddException:
      return withBinding((binding) => ({ ...origin, type: "add-exception", binding }));
    case SLACK_ACTIONS.restorationRequest: {
      const binding = parseRestorationBinding(action.value);
      return binding ? ok({ ...origin, type: "restoration-request", binding }) : err({ code: "invalid-binding", actionId: id });
    }
    case SLACK_ACTIONS.approvalView:
      return ok({ ...origin, type: "view", target: "approval", ref: parseApprovalBinding(action.value)?.approvalId ?? null });
    case SLACK_ACTIONS.incidentView:
      return ok({ ...origin, type: "view", target: "incident", ref: action.value ?? null });
    case SLACK_ACTIONS.remediationView:
      return ok({ ...origin, type: "view", target: "remediation", ref: action.value ?? null });
    case SLACK_ACTIONS.digestView:
      return ok({ ...origin, type: "view", target: "digest", ref: null });
    default:
      return err({ code: "unknown-action", actionId: id });
  }
}

/* ───────────── Slack user → Immune user ───────────── */

export interface MappedSlackUser {
  tenantId: string;
  userId: string;
}

/**
 * Implemented by the control plane over its own tables. A Slack user that is not explicitly linked resolves to
 * null and can do nothing; role and scopes are then read from the Immune user, never from Slack.
 */
export interface SlackUserDirectory {
  resolve(slackTeamId: string, slackUserId: string): Promise<MappedSlackUser | null>;
}

export class InMemorySlackUserDirectory implements SlackUserDirectory {
  private readonly links = new Map<string, MappedSlackUser>();

  link(slackTeamId: string, slackUserId: string, user: MappedSlackUser): void {
    this.links.set(`${slackTeamId}\u0000${slackUserId}`, user);
  }

  async resolve(slackTeamId: string, slackUserId: string): Promise<MappedSlackUser | null> {
    return this.links.get(`${slackTeamId}\u0000${slackUserId}`) ?? null;
  }
}

/* ───────────── Clients ───────────── */

export interface SlackOutgoingMessage extends SlackMessageContent {
  channel: string;
  threadTs?: string;
  /** Correlation only; never sent to Slack as visible content. */
  incidentId?: string;
  approvalId?: string;
}

export interface SlackMessageRef {
  channel: string;
  ts: string;
}

export type SlackClientError = { code: "slack-api-error"; slackError: string } | { code: "transport-error"; message: string } | { code: "message-not-found" };

export interface SlackClient {
  readonly mode: "web-api" | "local-outbox";
  postMessage(message: SlackOutgoingMessage): Promise<Result<SlackMessageRef, SlackClientError>>;
  updateMessage(ref: SlackMessageRef, content: SlackMessageContent): Promise<Result<SlackMessageRef, SlackClientError>>;
  checkConnection(): Promise<Result<{ teamId: string | null }, SlackClientError>>;
}

const toClientError = (cause: unknown): SlackClientError => {
  if (typeof cause === "object" && cause !== null && "data" in cause) {
    const data = (cause as { data?: { error?: unknown } }).data;
    if (data && typeof data.error === "string") return { code: "slack-api-error", slackError: data.error };
  }
  return { code: "transport-error", message: cause instanceof Error ? cause.message : "unknown error" };
};

/** Real Slack, via the official SDK. Needs a bot token with `chat:write`. */
export class WebApiSlackClient implements SlackClient {
  readonly mode = "web-api" as const;
  private readonly web: WebClient;

  constructor(botToken: SecretValue, options: { slackApiUrl?: string } = {}) {
    this.web = new WebClient(botToken.reveal(), options.slackApiUrl ? { slackApiUrl: options.slackApiUrl } : {});
  }

  async postMessage(message: SlackOutgoingMessage): Promise<Result<SlackMessageRef, SlackClientError>> {
    try {
      const res: Record<string, unknown> = { ...(await this.web.apiCall("chat.postMessage", {
        channel: message.channel,
        text: message.text,
        blocks: message.blocks,
        unfurl_links: false,
        ...(message.threadTs ? { thread_ts: message.threadTs } : {}),
      })) };
      const channel = typeof res.channel === "string" ? res.channel : message.channel;
      return typeof res.ts === "string" ? ok({ channel, ts: res.ts }) : err({ code: "slack-api-error", slackError: "missing_ts" });
    } catch (cause) {
      return err(toClientError(cause));
    }
  }

  async updateMessage(ref: SlackMessageRef, content: SlackMessageContent): Promise<Result<SlackMessageRef, SlackClientError>> {
    try {
      await this.web.apiCall("chat.update", { channel: ref.channel, ts: ref.ts, text: content.text, blocks: content.blocks });
      return ok(ref);
    } catch (cause) {
      return err(toClientError(cause));
    }
  }

  async checkConnection(): Promise<Result<{ teamId: string | null }, SlackClientError>> {
    try {
      const res: Record<string, unknown> = { ...(await this.web.apiCall("auth.test")) };
      return ok({ teamId: typeof res.team_id === "string" ? res.team_id : null });
    } catch (cause) {
      return err(toClientError(cause));
    }
  }
}

export interface LocalOutboxItem {
  id: string;
  at: number;
  kind: "post" | "update";
  channel: string;
  ts: string;
  threadTs: string | null;
  text: string;
  blocks: SlackBlock[];
  incidentId: string | null;
  approvalId: string | null;
}

/**
 * LOCAL TEST ADAPTER — not Slack. Nothing leaves the process: messages are recorded in memory so tests and the
 * local demo can inspect what *would* have been sent. Used when no Slack bot token is configured.
 */
export class LocalOutboxSlackClient implements SlackClient {
  readonly mode = "local-outbox" as const;
  private readonly items: LocalOutboxItem[] = [];
  private seq = 0;

  constructor(private readonly options: { now?: () => number; maxItems?: number } = {}) {}

  private record(item: Omit<LocalOutboxItem, "id" | "at">): LocalOutboxItem {
    const stored: LocalOutboxItem = { ...item, id: `lo_${++this.seq}`, at: (this.options.now ?? Date.now)() };
    this.items.push(stored);
    const max = this.options.maxItems ?? 1000;
    if (this.items.length > max) this.items.splice(0, this.items.length - max);
    return stored;
  }

  async postMessage(message: SlackOutgoingMessage): Promise<Result<SlackMessageRef, SlackClientError>> {
    const ts = `${Math.floor((this.options.now ?? Date.now)() / 1000)}.${String(this.seq + 1).padStart(6, "0")}`;
    this.record({ kind: "post", channel: message.channel, ts, threadTs: message.threadTs ?? null, text: message.text, blocks: message.blocks, incidentId: message.incidentId ?? null, approvalId: message.approvalId ?? null });
    return ok({ channel: message.channel, ts });
  }

  async updateMessage(ref: SlackMessageRef, content: SlackMessageContent): Promise<Result<SlackMessageRef, SlackClientError>> {
    const original = this.items.find((i) => i.kind === "post" && i.channel === ref.channel && i.ts === ref.ts);
    if (!original) return err({ code: "message-not-found" });
    this.record({ kind: "update", channel: ref.channel, ts: ref.ts, threadTs: original.threadTs, text: content.text, blocks: content.blocks, incidentId: original.incidentId, approvalId: original.approvalId });
    return ok(ref);
  }

  async checkConnection(): Promise<Result<{ teamId: string | null }, SlackClientError>> {
    return ok({ teamId: null });
  }

  /** Newest first. */
  outbox(limit = 100): LocalOutboxItem[] {
    return this.items.slice(-limit).reverse();
  }

  /** What a channel would currently show for a message: the latest version of its content. */
  current(ref: SlackMessageRef): LocalOutboxItem | null {
    for (let i = this.items.length - 1; i >= 0; i--) {
      const item = this.items[i];
      if (item && item.channel === ref.channel && item.ts === ref.ts) return item;
    }
    return null;
  }

  clear(): void {
    this.items.length = 0;
  }
}

/* ───────────── Alert grouping: one message per incident ───────────── */

export interface SlackThreadStore {
  get(tenantId: string, incidentId: string): Promise<SlackMessageRef | null>;
  set(tenantId: string, incidentId: string, ref: SlackMessageRef): Promise<void>;
}

export class InMemorySlackThreadStore implements SlackThreadStore {
  private readonly refs = new Map<string, SlackMessageRef>();

  async get(tenantId: string, incidentId: string): Promise<SlackMessageRef | null> {
    return this.refs.get(`${tenantId}\u0000${incidentId}`) ?? null;
  }

  async set(tenantId: string, incidentId: string, ref: SlackMessageRef): Promise<void> {
    this.refs.set(`${tenantId}\u0000${incidentId}`, ref);
  }
}

export interface IncidentAnnouncement {
  ref: SlackMessageRef;
  /** `posted` = first message for this incident; `updated` = root edited in place (+ optional thread reply). */
  outcome: "posted" | "updated";
}

/**
 * First call for an incident posts the root message. Every later call edits that root so the channel shows current
 * state once, and — when `change` is given — adds one reply in the incident's thread. Signals never produce a new
 * top-level message.
 */
export class SlackIncidentAnnouncer {
  constructor(
    private readonly client: SlackClient,
    private readonly threads: SlackThreadStore,
    private readonly channel: string,
  ) {}

  async announce(tenantId: string, input: IncidentNotificationInput, change?: string): Promise<Result<IncidentAnnouncement, SlackClientError>> {
    const content = buildIncidentNotification(input);
    const existing = await this.threads.get(tenantId, input.incident.id);
    if (!existing) {
      const posted = await this.client.postMessage({ ...content, channel: this.channel, incidentId: input.incident.id });
      if (!posted.ok) return posted;
      await this.threads.set(tenantId, input.incident.id, posted.value);
      return ok({ ref: posted.value, outcome: "posted" });
    }
    const updated = await this.client.updateMessage(existing, content);
    if (!updated.ok) return updated;
    if (change) {
      const reply = await this.client.postMessage({ ...buildIncidentUpdate({ incident: input.incident, change }), channel: existing.channel, threadTs: existing.ts, incidentId: input.incident.id });
      if (!reply.ok) return reply;
    }
    return ok({ ref: existing, outcome: "updated" });
  }
}

/* ───────────── Integration descriptor ───────────── */

export const SLACK_REQUESTED_PERMISSIONS: readonly RequestedPermission[] = [
  { name: "chat:write", access: "write", reason: "Post incident notifications, approval requests and digests to the channel Immune is invited to, and edit its own messages." },
];

export class SlackIntegration implements Integration {
  readonly kind = "slack" as const;
  readonly requestedPermissions = SLACK_REQUESTED_PERMISSIONS;

  constructor(
    private readonly client: SlackClient,
    private readonly now: () => number = Date.now,
  ) {}

  async status(): Promise<IntegrationStatus> {
    if (this.client.mode === "local-outbox") {
      return { kind: "slack", connected: false, mode: "local-adapter", detail: "Local outbox adapter: messages are recorded locally, not sent to Slack.", checkedAt: this.now() };
    }
    const check = await this.client.checkConnection();
    return check.ok
      ? { kind: "slack", connected: true, mode: "live", checkedAt: this.now() }
      : { kind: "slack", connected: false, mode: "live", detail: check.error.code === "slack-api-error" ? check.error.slackError : check.error.code, checkedAt: this.now() };
  }
}
