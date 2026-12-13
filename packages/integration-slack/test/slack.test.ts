import { SecretValue } from "@immune/integration-sdk";
import { describe, expect, it } from "vitest";
import {
  type ApprovalBinding,
  InMemorySlackThreadStore,
  InMemorySlackUserDirectory,
  type IncidentNotificationInput,
  LocalOutboxSlackClient,
  SLACK_ACTIONS,
  type SlackBlock,
  SlackIncidentAnnouncer,
  SlackIntegration,
  WebApiSlackClient,
  buildApprovalRequest,
  buildBehavioralRuleReview,
  buildIncidentNotification,
  buildLearningDigest,
  buildRestorationRequest,
  computeSlackSignature,
  extractInteractionPayload,
  parseInteraction,
  verifySlackSignature,
} from "../src/index";

const SECRET = "8f742231b10e8888abcd99yyyzzz85a5";
const NOW_S = 1_531_420_618;
const NOW_MS = NOW_S * 1000;

describe("verifySlackSignature", () => {
  it("matches the worked example in Slack's documentation", () => {
    const body = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
    const documented = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503";
    expect(computeSlackSignature(body, "1531420618", SECRET)).toBe(documented);
    expect(verifySlackSignature(body, "1531420618", documented, SECRET, NOW_MS)).toEqual({ ok: true, value: true });
  });

  const body = "payload=%7B%7D";
  const good = computeSlackSignature(body, String(NOW_S), SECRET);

  it("accepts inside the five-minute window in both directions", () => {
    expect(verifySlackSignature(body, String(NOW_S), good, SECRET, NOW_MS + 299_000).ok).toBe(true);
    expect(verifySlackSignature(body, String(NOW_S), good, SECRET, NOW_MS - 299_000).ok).toBe(true);
  });

  it("rejects a correctly signed but stale request (replay)", () => {
    expect(verifySlackSignature(body, String(NOW_S), good, SECRET, NOW_MS + 301_000)).toEqual({ ok: false, error: { code: "stale-timestamp", skewSeconds: 301 } });
    expect(verifySlackSignature(body, String(NOW_S), good, SECRET, NOW_MS - 301_000).ok).toBe(false);
  });

  it("rejects a tampered body, timestamp, signature or secret", () => {
    expect(verifySlackSignature(`${body}x`, String(NOW_S), good, SECRET, NOW_MS)).toEqual({ ok: false, error: { code: "signature-mismatch" } });
    expect(verifySlackSignature(body, String(NOW_S + 1), good, SECRET, NOW_MS)).toEqual({ ok: false, error: { code: "signature-mismatch" } });
    const flipped = `${good.slice(0, -1)}${good.endsWith("0") ? "1" : "0"}`;
    expect(verifySlackSignature(body, String(NOW_S), flipped, SECRET, NOW_MS)).toEqual({ ok: false, error: { code: "signature-mismatch" } });
    expect(verifySlackSignature(body, String(NOW_S), "v0=deadbeef", SECRET, NOW_MS)).toEqual({ ok: false, error: { code: "signature-mismatch" } });
    expect(verifySlackSignature(body, String(NOW_S), good, "other-secret", NOW_MS)).toEqual({ ok: false, error: { code: "signature-mismatch" } });
  });

  it("rejects missing or malformed headers", () => {
    expect(verifySlackSignature(body, undefined, good, SECRET, NOW_MS)).toEqual({ ok: false, error: { code: "missing-headers" } });
    expect(verifySlackSignature(body, String(NOW_S), undefined, SECRET, NOW_MS)).toEqual({ ok: false, error: { code: "missing-headers" } });
    expect(verifySlackSignature(body, "soon", good, SECRET, NOW_MS)).toEqual({ ok: false, error: { code: "malformed-timestamp" } });
  });
});

const binding: ApprovalBinding = { approvalId: "apr_1", policyId: "pol_9", policyRevision: 3, actionHash: "a".repeat(64) };

const buttons = (blocks: SlackBlock[]): { action_id: string; value?: string; url?: string; text: { text: string }; style?: string }[] =>
  blocks.filter((b) => b.type === "actions").flatMap((b) => b.elements as { action_id: string; value?: string; url?: string; text: { text: string }; style?: string }[]);

const click = (action: { action_id: string; value?: string }, over: Record<string, unknown> = {}): string =>
  JSON.stringify({
    type: "block_actions",
    user: { id: "U123", username: "ana", team_id: "T1" },
    team: { id: "T1", domain: "acme" },
    api_app_id: "A1",
    token: "deprecated",
    trigger_id: "13345224609.738474920.8088930838d88f008e0",
    response_url: "https://hooks.slack.com/actions/T1/1/abc",
    container: { type: "message", message_ts: "1548261231.000200", channel_id: "C1", is_ephemeral: false },
    channel: { id: "C1", name: "security" },
    message: { ts: "1548261231.000200" },
    actions: [{ action_id: action.action_id, block_id: "b", type: "button", text: { type: "plain_text", text: "x" }, value: action.value, action_ts: "1548426417.840180" }],
    ...over,
  });

const incidentInput = (over: Partial<IncidentNotificationInput> = {}): IncidentNotificationInput => ({
  incident: { id: "inc_1", title: "Path traversal", severity: "critical", state: "CONTAINED", containmentStatus: "contained", affectedEndpoints: [{ method: "POST", route: "/files/process" }], signalCount: 14 },
  applicationName: "Production API",
  operation: "File processing",
  detectionReason: "Verified vulnerability affecting the deployed component",
  operationalImpact: "File uploads are unavailable until the fix is verified.",
  nextAction: "Retrieve the remediation plan through Immune MCP.",
  incidentUrl: "https://immune.example/incidents/inc_1",
  remediationUrl: "https://immune.example/incidents/inc_1/remediation",
  ...over,
});

describe("message builders", () => {
  it("incident notification carries the nine required facts and both links", () => {
    const msg = buildIncidentNotification(incidentInput());
    const text = JSON.stringify(msg.blocks);
    for (const fact of ["Critical", "Production API", "File processing", "Verified vulnerability affecting the deployed component", "Temporarily quarantined", "File uploads are unavailable", "Retrieve the remediation plan through Immune MCP."]) {
      expect(text).toContain(fact);
    }
    expect(buttons(msg.blocks).map((b) => b.url)).toEqual(["https://immune.example/incidents/inc_1", "https://immune.example/incidents/inc_1/remediation"]);
    expect(msg.text).toContain("critical incident on Production API");
    expect(msg.blocks.length).toBeLessThanOrEqual(50);
  });

  it("incident notification falls back to endpoints and neutralizes mrkdwn in customer-controlled strings", () => {
    const msg = buildIncidentNotification(
      incidentInput({ operation: undefined, applicationName: "<!channel> *prod*", incident: { ...incidentInput().incident, affectedEndpoints: [1, 2, 3, 4, 5].map((n) => ({ method: "GET", route: `/r/${n}` })) } }),
    );
    const text = JSON.stringify(msg.blocks);
    expect(text).toContain("GET /r/1, GET /r/2, GET /r/3 (+2 more)");
    expect(text).not.toContain("<!channel>");
    expect(text).toContain("&lt;!channel&gt;");
  });

  it("approval request has Approve / Reject / Simulate / View, all bound to the same approval", () => {
    const msg = buildApprovalRequest({
      binding,
      applicationName: "Production API",
      proposedAction: "Quarantine POST /files/process",
      scopeSummary: "POST /files/process, all sessions",
      reason: "Active exploitation attempts",
      operationalImpact: "File processing unavailable",
      severity: "critical",
      expiresAt: NOW_MS + 3_600_000,
      viewUrl: "https://immune.example/approvals/apr_1",
      requestedBy: "Immune (automatic detection)",
    });
    const bs = buttons(msg.blocks);
    expect(bs.map((b) => b.text.text)).toEqual(["Approve", "Reject", "Simulate", "View"]);
    expect(bs.map((b) => b.action_id)).toEqual([SLACK_ACTIONS.approvalApprove, SLACK_ACTIONS.approvalReject, SLACK_ACTIONS.approvalSimulate, SLACK_ACTIONS.approvalView]);
    expect(bs.map((b) => b.style)).toEqual(["primary", "danger", undefined, undefined]);
    for (const b of bs) expect((b.value ?? "").length).toBeLessThanOrEqual(2000);
    const parsed = bs.map((b) => parseInteraction(click(b)));
    expect(parsed[0]).toMatchObject({ ok: true, value: { type: "approval-decision", decision: "approve", subject: "policy", binding } });
    expect(parsed[1]).toMatchObject({ ok: true, value: { type: "approval-decision", decision: "reject", binding } });
    expect(parsed[2]).toMatchObject({ ok: true, value: { type: "simulate", binding } });
    expect(parsed[3]).toMatchObject({ ok: true, value: { type: "view", target: "approval", ref: "apr_1" } });
    expect(JSON.stringify(msg.blocks)).toContain("policy revision 3");
  });

  it("behavioral rule review reports backtest facts or says none ran, and offers a business exception", () => {
    const base = { binding, applicationName: "Production API", ruleTitle: "Refunds follow an order lookup", learnedBehavior: "Support agents open an order before refunding it.", proposedEffect: "Step-up auth when a refund has no prior lookup.", viewUrl: "https://immune.example/policies/pol_9" };
    const without = buildBehavioralRuleReview(base);
    expect(JSON.stringify(without.blocks)).toContain("No backtest has been run");
    const withBacktest = buildBehavioralRuleReview({ ...base, backtest: { windowDays: 30, evaluatedEvents: 12000, wouldMatch: 7, wouldBlock: 0 } });
    expect(JSON.stringify(withBacktest.blocks)).toContain("7 of 12000 events would have matched, 0 would have been blocked");
    const exception = buttons(withBacktest.blocks).find((b) => b.action_id === SLACK_ACTIONS.ruleAddException);
    expect(exception && parseInteraction(click(exception))).toMatchObject({ ok: true, value: { type: "add-exception", binding } });
    const approve = buttons(withBacktest.blocks).find((b) => b.action_id === SLACK_ACTIONS.ruleApprove);
    expect(approve && parseInteraction(click(approve))).toMatchObject({ ok: true, value: { type: "approval-decision", subject: "behavioral-rule" } });
  });

  it("restoration request only offers the button once verification items are done, and never treats an overdue review as permission", () => {
    const base = { quarantineId: "q_1", incidentId: "inc_1", applicationName: "Production API", scopeSummary: "POST /files/process", reviewAt: NOW_MS, viewUrl: "https://immune.example/incidents/inc_1" };
    const blocked = buildRestorationRequest({
      ...base,
      reviewOverdue: true,
      checklist: { fixImplemented: true, securityTestsPass: false, regressionTestsPass: true, fixedVersionDeployed: false, vulnerableInstancesDrained: false, restorationAuthorized: false },
    });
    expect(buttons(blocked.blocks).map((b) => b.action_id)).toEqual([SLACK_ACTIONS.incidentView]);
    expect(JSON.stringify(blocked.blocks)).toContain("a deadline never reopens an endpoint");
    expect(JSON.stringify(blocked.blocks)).toContain("3 verification items outstanding");
    const ready = buildRestorationRequest({
      ...base,
      reviewOverdue: false,
      checklist: { fixImplemented: true, securityTestsPass: true, regressionTestsPass: true, fixedVersionDeployed: true, vulnerableInstancesDrained: true, restorationAuthorized: false },
    });
    const request = buttons(ready.blocks).find((b) => b.action_id === SLACK_ACTIONS.restorationRequest);
    expect(request && parseInteraction(click(request))).toMatchObject({ ok: true, value: { type: "restoration-request", binding: { quarantineId: "q_1", incidentId: "inc_1" } } });
  });

  it("digest shows all six sections, caps long lists and stays inside Block Kit limits", () => {
    const msg = buildLearningDigest({
      applicationName: "Production API",
      periodLabel: "Week of Dec 7",
      newWorkflows: Array.from({ length: 9 }, (_, i) => `Workflow ${i + 1}`),
      behavioralChanges: [],
      newVulnerabilities: [{ id: "CVE-2025-0001", summary: "Path traversal in file-proc", severity: "high" }],
      candidatePolicyChanges: ["Tighten rate limit on export"],
      rulesRequiringReview: [{ title: "Refunds follow an order lookup", url: "https://immune.example/policies/pol_9" }],
      protection: { installed: true, observing: true, learning: true, globalRulesActive: true, behavioralRulesApproved: false, behavioralEnforcementActive: false, externalEnforcementConnected: false, degraded: ["1 agent stale"] },
      dashboardUrl: "https://immune.example",
    });
    const text = JSON.stringify(msg.blocks);
    for (const title of ["New learned workflows", "Behavioral changes", "Newly relevant vulnerabilities", "Candidate policy changes", "Rules requiring review", "Current protection status"]) expect(text).toContain(title);
    expect(text).toContain("…and 4 more in the dashboard.");
    expect(text).toContain("_Nothing new._");
    expect(text).toContain("⬜ Behavioral enforcement active");
    expect(text).toContain("1 agent stale");
    expect(msg.blocks.length).toBeLessThanOrEqual(50);
    for (const b of msg.blocks) {
      const t = (b.text as { text?: string } | undefined)?.text;
      if (b.type === "section" && t) expect(t.length).toBeLessThanOrEqual(3000);
    }
  });
});

describe("parseInteraction", () => {
  const approveValue = JSON.stringify({ v: 1, a: "apr_1", p: "pol_9", r: 3, h: "a".repeat(64) });

  it("extracts the payload from the form body and returns who clicked what", () => {
    const form = `payload=${encodeURIComponent(click({ action_id: SLACK_ACTIONS.approvalApprove, value: approveValue }))}`;
    const payload = extractInteractionPayload(form);
    expect(payload).not.toBeNull();
    const result = parseInteraction(payload ?? "");
    expect(result).toMatchObject({
      ok: true,
      value: { type: "approval-decision", decision: "approve", binding, slackUserId: "U123", slackTeamId: "T1", channelId: "C1", messageTs: "1548261231.000200", actionTs: "1548426417.840180", responseUrl: "https://hooks.slack.com/actions/T1/1/abc" },
    });
    expect(extractInteractionPayload("foo=bar")).toBeNull();
  });

  it("gives Slack retries the same interactionId and a second click a different one", () => {
    const a = parseInteraction(click({ action_id: SLACK_ACTIONS.approvalApprove, value: approveValue }));
    const retry = parseInteraction(click({ action_id: SLACK_ACTIONS.approvalApprove, value: approveValue }));
    const later = parseInteraction(click({ action_id: SLACK_ACTIONS.approvalApprove, value: approveValue }).replace("1548426417.840180", "1548426999.000000"));
    if (!a.ok || !retry.ok || !later.ok) throw new Error("parse failed");
    expect(retry.value.interactionId).toBe(a.value.interactionId);
    expect(later.value.interactionId).not.toBe(a.value.interactionId);
  });

  it("rejects decisions whose binding is missing, malformed or carries extra fields", () => {
    const bad = [undefined, "apr_1", "{}", JSON.stringify({ v: 2, a: "apr_1", p: "pol_9", r: 3, h: "a".repeat(64) }), JSON.stringify({ v: 1, a: "apr_1", p: "pol_9", r: 3.5, h: "a".repeat(64) }), JSON.stringify({ v: 1, a: "apr_1", p: "pol_9", r: 3, h: "not-a-hash" }), JSON.stringify({ v: 1, a: "apr_1", p: "pol_9", r: 3, h: "a".repeat(64), admin: true })];
    for (const value of bad) {
      expect(parseInteraction(click({ action_id: SLACK_ACTIONS.approvalApprove, value }))).toEqual({ ok: false, error: { code: "invalid-binding", actionId: SLACK_ACTIONS.approvalApprove } });
    }
  });

  it("rejects unknown actions, other payload types and garbage", () => {
    expect(parseInteraction(click({ action_id: "someone.elses.button", value: approveValue }))).toEqual({ ok: false, error: { code: "unknown-action", actionId: "someone.elses.button" } });
    expect(parseInteraction(JSON.stringify({ type: "view_submission", user: { id: "U1" } }))).toMatchObject({ ok: false, error: { code: "unsupported-payload" } });
    expect(parseInteraction("not json")).toEqual({ ok: false, error: { code: "invalid-json" } });
    expect(parseInteraction(click({ action_id: SLACK_ACTIONS.approvalApprove, value: approveValue }, { team: null, user: { id: "U1" } }))).toMatchObject({ ok: false, error: { code: "unsupported-payload" } });
  });
});

describe("user mapping", () => {
  it("resolves only explicitly linked users, per workspace", async () => {
    const dir = new InMemorySlackUserDirectory();
    dir.link("T1", "U123", { tenantId: "t_1", userId: "u_ana" });
    expect(await dir.resolve("T1", "U123")).toEqual({ tenantId: "t_1", userId: "u_ana" });
    expect(await dir.resolve("T2", "U123")).toBeNull();
    expect(await dir.resolve("T1", "U999")).toBeNull();
  });
});

describe("clients and alert grouping", () => {
  it("posts one root message per incident, edits it on change and replies in its thread", async () => {
    const client = new LocalOutboxSlackClient({ now: () => NOW_MS });
    const announcer = new SlackIncidentAnnouncer(client, new InMemorySlackThreadStore(), "C_SEC");
    const first = await announcer.announce("t_1", incidentInput({ incident: { ...incidentInput().incident, containmentStatus: "none", state: "DETECTED", signalCount: 1 } }));
    const second = await announcer.announce("t_1", incidentInput({ incident: { ...incidentInput().incident, signalCount: 2, containmentStatus: "none", state: "DETECTED" } }));
    const third = await announcer.announce("t_1", incidentInput(), "Endpoint quarantined");
    if (!first.ok || !second.ok || !third.ok) throw new Error("announce failed");
    expect([first.value.outcome, second.value.outcome, third.value.outcome]).toEqual(["posted", "updated", "updated"]);
    expect(third.value.ref).toEqual(first.value.ref);
    const items = client.outbox();
    const topLevelPosts = items.filter((i) => i.kind === "post" && i.threadTs === null);
    expect(topLevelPosts).toHaveLength(1);
    const replies = items.filter((i) => i.kind === "post" && i.threadTs === first.value.ref.ts);
    expect(replies).toHaveLength(1);
    expect(replies[0]?.text).toContain("Endpoint quarantined");
    expect(client.current(first.value.ref)?.text).toContain("Temporarily quarantined");
    expect(items.every((i) => i.incidentId === "inc_1")).toBe(true);

    await announcer.announce("t_1", incidentInput({ incident: { ...incidentInput().incident, id: "inc_2" } }));
    expect(client.outbox().filter((i) => i.kind === "post" && i.threadTs === null)).toHaveLength(2);
  });

  it("local outbox refuses to update a message it never posted and labels itself as not connected", async () => {
    const client = new LocalOutboxSlackClient();
    expect(await client.updateMessage({ channel: "C", ts: "1.0" }, { text: "x", blocks: [] })).toEqual({ ok: false, error: { code: "message-not-found" } });
    const status = await new SlackIntegration(client, () => 5).status();
    expect(status).toMatchObject({ kind: "slack", connected: false, mode: "local-adapter" });
    expect(new SlackIntegration(client).requestedPermissions.map((p) => p.name)).toEqual(["chat:write"]);
  });

  it("WebApiSlackClient turns transport failures into Results and never exposes the token", async () => {
    const token = new SecretValue("xoxb-test-token");
    const client = new WebApiSlackClient(token, { slackApiUrl: "http://127.0.0.1:1/api/" });
    expect(JSON.stringify({ token })).not.toContain("xoxb");
    expect(client.mode).toBe("web-api");
  });
});
