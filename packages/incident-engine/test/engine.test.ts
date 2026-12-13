import {
  type AuditEvent,
  INCIDENT_STATES,
  INCIDENT_TRANSITIONS,
  type Incident,
  type IncidentState,
  QUARANTINE_STATES,
  QUARANTINE_TRANSITIONS,
  type Quarantine,
  type QuarantineState,
  type Vulnerability,
} from "@immune/shared-types";
import { describe, expect, it } from "vitest";
import {
  type Actor,
  type ContainmentExecutor,
  type ContainmentOutcome,
  EMPTY_RESTORATION_CHECKLIST,
  InMemoryIncidentStore,
  IncidentEngine,
  type IncidentEngineEvent,
  RESTORATION_CHECKLIST_ITEMS,
  type SecuritySignalInput,
  buildRemediationContext,
  canRestore,
  containmentKey,
  dedupKeyFor,
  escalateSeverity,
  isReviewOverdue,
  sanitizeEvidenceData,
  transitionIncident,
  transitionQuarantine,
} from "../src/index";

const USER: Actor = { type: "user", id: "u_1" };
const AI: Actor = { type: "ai-agent", id: "incident-investigation" };

const incident = (over: Partial<Incident> = {}): Incident => ({
  id: "inc_1",
  tenantId: "t_1",
  applicationId: "app_1",
  deploymentId: null,
  title: "t",
  state: "DETECTED",
  severity: "high",
  confidence: 0.7,
  detectionSource: "runtime-policy",
  dedupKey: "dk",
  vulnerabilityId: null,
  affectedEndpoints: [{ method: "POST", route: "/files/process" }],
  affectedSessions: [],
  behavioralDeviations: [],
  potentialImpact: "Remote code execution is possible.",
  observedImpact: null,
  containmentStatus: "none",
  activePolicyIds: [],
  remediationRecommendations: [],
  verificationRequirements: [],
  uncertainties: [],
  assignedOwner: null,
  signalCount: 1,
  createdAt: 1,
  updatedAt: 1,
  resolvedAt: null,
  ...over,
});

const ALL_TRUE = { fixImplemented: true, securityTestsPass: true, regressionTestsPass: true, fixedVersionDeployed: true, vulnerableInstancesDrained: true, restorationAuthorized: true };

const quarantine = (over: Partial<Quarantine> = {}): Quarantine => ({
  id: "q_1",
  tenantId: "t_1",
  applicationId: "app_1",
  incidentId: "inc_1",
  state: "QUARANTINED",
  scope: { routes: ["/files/process"] },
  reason: "r",
  policyId: "pol_1",
  authorizedBy: "u_1",
  owner: null,
  operationalImpact: "File processing unavailable",
  reviewAt: 1000,
  restorationConditions: [],
  checklist: { ...EMPTY_RESTORATION_CHECKLIST },
  createdAt: 1,
  updatedAt: 1,
  restoredAt: null,
  ...over,
});

describe("transitionIncident", () => {
  for (const from of INCIDENT_STATES) {
    for (const to of INCIDENT_STATES) {
      const legal = INCIDENT_TRANSITIONS[from].includes(to);
      it(`${from} → ${to} is ${legal ? "allowed" : "rejected"}`, () => {
        const result = transitionIncident(incident({ state: from }), to, USER, "because", 50);
        expect(result.ok).toBe(legal);
        if (result.ok) {
          expect(result.value.state).toBe(to);
          expect(result.value.updatedAt).toBe(50);
          expect(result.value.resolvedAt).toBe(to === "RESOLVED" ? 50 : null);
        } else {
          expect(result.error).toMatchObject({ code: "illegal-transition", from, to });
        }
      });
    }
  }

  it("keeps containmentStatus in step with containment states", () => {
    const containing = transitionIncident(incident(), "CONTAINING", USER, "r");
    expect(containing.ok && containing.value.containmentStatus).toBe("requested");
    const partial = transitionIncident(incident({ state: "CONTAINING" }), "PARTIALLY_CONTAINED", USER, "r");
    expect(partial.ok && partial.value.containmentStatus).toBe("partial");
    const failed = transitionIncident(incident({ state: "CONTAINING" }), "CONTAINMENT_FAILED", USER, "r");
    expect(failed.ok && failed.value.containmentStatus).toBe("failed");
  });

  it("refuses AI actors and empty reasons", () => {
    expect(transitionIncident(incident(), "INVESTIGATING", AI, "looks bad")).toEqual({ ok: false, error: { code: "actor-not-permitted", actorType: "ai-agent" } });
    expect(transitionIncident(incident(), "INVESTIGATING", USER, "  ")).toEqual({ ok: false, error: { code: "reason-required" } });
  });

  it("clears resolvedAt when a resolved incident is reopened", () => {
    const reopened = transitionIncident(incident({ state: "RESOLVED", resolvedAt: 10 }), "INVESTIGATING", USER, "recurred");
    expect(reopened.ok && reopened.value.resolvedAt).toBeNull();
  });
});

describe("transitionQuarantine", () => {
  for (const from of QUARANTINE_STATES) {
    for (const to of QUARANTINE_STATES) {
      const legal = QUARANTINE_TRANSITIONS[from].includes(to);
      it(`${from} → ${to} is ${legal ? "allowed" : "rejected"}`, () => {
        const result = transitionQuarantine(quarantine({ state: from, checklist: ALL_TRUE }), to, USER, "because", 50);
        expect(result.ok).toBe(legal);
        if (!result.ok) expect(result.error).toMatchObject({ code: "illegal-transition", from, to });
      });
    }
  }

  it("blocks RESTORED while any checklist item is missing, even long past the review deadline", () => {
    for (const missing of RESTORATION_CHECKLIST_ITEMS) {
      const q = quarantine({ state: "READY_FOR_RESTORATION", reviewAt: 1, checklist: { ...ALL_TRUE, [missing]: false } });
      expect(isReviewOverdue(q, 10_000_000)).toBe(true);
      expect(transitionQuarantine(q, "RESTORED", USER, "deadline passed", 10_000_000)).toEqual({ ok: false, error: { code: "restoration-blocked", missing: [missing] } });
    }
  });

  it("restores with a complete checklist and stamps restoredAt", () => {
    const result = transitionQuarantine(quarantine({ state: "READY_FOR_RESTORATION", checklist: ALL_TRUE }), "RESTORED", USER, "verified", 77);
    expect(result.ok && result.value.restoredAt).toBe(77);
  });

  it("re-quarantine wipes the checklist; falling back to QUARANTINED voids the authorization", () => {
    const again = transitionQuarantine(quarantine({ state: "RESTORED", checklist: ALL_TRUE, restoredAt: 5 }), "QUARANTINING", USER, "vulnerability reappeared");
    expect(again.ok && again.value.checklist).toEqual(EMPTY_RESTORATION_CHECKLIST);
    expect(again.ok && again.value.restoredAt).toBeNull();
    const back = transitionQuarantine(quarantine({ state: "READY_FOR_RESTORATION", checklist: ALL_TRUE }), "QUARANTINED", USER, "verification failed");
    expect(back.ok && back.value.checklist.restorationAuthorized).toBe(false);
    expect(back.ok && back.value.checklist.fixImplemented).toBe(true);
  });

  it("refuses AI actors", () => {
    expect(transitionQuarantine(quarantine({ state: "READY_FOR_RESTORATION", checklist: ALL_TRUE }), "RESTORED", AI, "fixed").ok).toBe(false);
  });
});

describe("canRestore", () => {
  it("requires all six items", () => {
    expect(canRestore(ALL_TRUE)).toEqual({ ok: true, value: true });
    expect(canRestore(EMPTY_RESTORATION_CHECKLIST)).toEqual({ ok: false, error: { code: "restoration-blocked", missing: [...RESTORATION_CHECKLIST_ITEMS] } });
    expect(canRestore({ ...ALL_TRUE, restorationAuthorized: false })).toEqual({ ok: false, error: { code: "restoration-blocked", missing: ["restorationAuthorized"] } });
  });
});

const signal = (over: Partial<SecuritySignalInput> = {}): SecuritySignalInput => ({
  tenantId: "t_1",
  applicationId: "app_1",
  source: "runtime-policy",
  cause: "pol_block_traversal",
  summary: "Blocked path traversal attempt",
  severity: "medium",
  confidence: 0.6,
  endpoints: [{ method: "post", route: "/files/process" }],
  sessions: ["s_1"],
  at: 100,
  ...over,
});

function harness(opts: { outcome?: ContainmentOutcome | (() => Promise<ContainmentOutcome>); decision?: "allowed" | "needs-approval" | "forbidden"; noExecutor?: boolean } = {}) {
  const store = new InMemoryIncidentStore();
  const audits: Omit<AuditEvent, "id">[] = [];
  const events: IncidentEngineEvent[] = [];
  let clock = 1000;
  let seq = 0;
  let executions = 0;
  const executor: ContainmentExecutor = {
    async execute() {
      executions++;
      const o = opts.outcome ?? { status: "contained", policyIds: ["pol_q1"], quarantineId: "q_1" };
      return typeof o === "function" ? o() : o;
    },
  };
  const engine = new IncidentEngine({
    store,
    audit: { record: async (e) => void audits.push(e) },
    authorizer: { authorize: async () => opts.decision ?? "allowed" },
    executor: opts.noExecutor ? undefined : executor,
    onEvent: (e) => void events.push(e),
    now: () => ++clock,
    newId: (p) => `${p}_${++seq}`,
  });
  return { engine, store, audits, events, executions: () => executions };
}

describe("dedup and correlation", () => {
  it("dedup key ignores session, time, method case and endpoint order; changes with app, endpoint or cause", () => {
    const base = dedupKeyFor({ applicationId: "a", cause: "c", endpoints: [{ method: "GET", route: "/x" }, { method: "POST", route: "/y" }], operation: undefined });
    expect(dedupKeyFor({ applicationId: "a", cause: "c", endpoints: [{ method: "post", route: "/y" }, { method: "get", route: "/x" }], operation: undefined })).toBe(base);
    expect(dedupKeyFor({ applicationId: "b", cause: "c", endpoints: [{ method: "GET", route: "/x" }, { method: "POST", route: "/y" }], operation: undefined })).not.toBe(base);
    expect(dedupKeyFor({ applicationId: "a", cause: "d", endpoints: [{ method: "GET", route: "/x" }, { method: "POST", route: "/y" }], operation: undefined })).not.toBe(base);
    expect(dedupKeyFor({ applicationId: "a", cause: "c", endpoints: [{ method: "GET", route: "/x" }], operation: undefined })).not.toBe(base);
  });

  it("folds repeated signals into one incident and counts them", async () => {
    const { engine, store } = harness();
    const first = await engine.ingestSignal(signal());
    const second = await engine.ingestSignal(signal({ sessions: ["s_2"], at: 200 }));
    const third = await engine.ingestSignal(signal({ sessions: ["s_2"], at: 300 }));
    expect(first.ok && first.value.created).toBe(true);
    expect(second.ok && second.value.created).toBe(false);
    if (!first.ok || !third.ok) throw new Error("ingest failed");
    expect(third.value.incident.id).toBe(first.value.incident.id);
    expect(third.value.incident.signalCount).toBe(3);
    expect(third.value.incident.affectedSessions).toEqual(["s_1", "s_2"]);
    expect((await store.list("t_1")).items).toHaveLength(1);
    const timeline = await store.listTimeline("t_1", first.value.incident.id);
    expect(timeline.filter((e) => e.kind === "signal")).toHaveLength(3);
  });

  it("opens separate incidents for a different endpoint, cause, application or tenant", async () => {
    const { engine, store } = harness();
    await engine.ingestSignal(signal());
    await engine.ingestSignal(signal({ endpoints: [{ method: "GET", route: "/admin" }] }));
    await engine.ingestSignal(signal({ cause: "CVE-2025-0001" }));
    await engine.ingestSignal(signal({ applicationId: "app_2" }));
    await engine.ingestSignal(signal({ tenantId: "t_2" }));
    expect((await store.list("t_1")).items).toHaveLength(4);
    expect((await store.list("t_2")).items).toHaveLength(1);
  });

  it("opens a new incident once the previous one is closed", async () => {
    const { engine, store } = harness();
    const first = await engine.ingestSignal(signal());
    if (!first.ok) throw new Error("ingest failed");
    await engine.transition("t_1", first.value.incident.id, "DISMISSED", USER, "false positive");
    const second = await engine.ingestSignal(signal());
    expect(second.ok && second.value.created).toBe(true);
    expect((await store.list("t_1")).items).toHaveLength(2);
    expect((await store.list("t_1", { openOnly: true })).items).toHaveLength(1);
  });

  it("escalates severity to the highest signal and never lowers it", async () => {
    const { engine, events } = harness();
    await engine.ingestSignal(signal());
    const up = await engine.ingestSignal(signal({ severity: "critical" }));
    expect(up.ok && up.value.severityEscalated).toBe(true);
    const down = await engine.ingestSignal(signal({ severity: "low", confidence: 0.1 }));
    expect(down.ok && down.value.incident.severity).toBe("critical");
    expect(down.ok && down.value.incident.confidence).toBe(0.6);
    expect(events.filter((e) => e.kind === "severity-escalated")).toHaveLength(1);
  });

  it("raises severity once when affected sessions cross the spread threshold", async () => {
    const { engine } = harness();
    let last: Incident | undefined;
    for (let i = 1; i <= 7; i++) {
      const r = await engine.ingestSignal(signal({ sessions: [`s_${i}`] }));
      if (r.ok) last = r.value.incident;
    }
    expect(last?.severity).toBe("high");
    expect(escalateSeverity({ severity: "critical", signalCount: 49, sessionCount: 4 }, { signalSeverity: "low", signalCount: 50, sessionCount: 5 }).severity).toBe("critical");
  });

  it("rejects malformed signals and keeps observed impact unset unless a signal establishes it", async () => {
    const { engine } = harness();
    const bad = await engine.ingestSignal({ ...signal(), confidence: 7 });
    expect(bad.ok).toBe(false);
    const good = await engine.ingestSignal(signal({ potentialImpact: "Arbitrary file read" }));
    expect(good.ok && good.value.incident.observedImpact).toBeNull();
    expect(good.ok && good.value.incident.potentialImpact).toBe("Arbitrary file read");
  });

  it("sanitizes signal evidence before it reaches the timeline", async () => {
    const { engine, store } = harness();
    const r = await engine.ingestSignal(signal({ evidence: { authorization: "Bearer abc", body: { card: "4111" }, note: "token immune_mcp_abcdefgh1234 seen from bob@example.com" } }));
    if (!r.ok) throw new Error("ingest failed");
    const text = JSON.stringify(await store.listTimeline("t_1", r.value.incident.id));
    expect(text).not.toContain("Bearer abc");
    expect(text).not.toContain("4111");
    expect(text).not.toContain("immune_mcp_abcdefgh1234");
    expect(text).not.toContain("bob@example.com");
  });
});

describe("engine transitions", () => {
  it("writes a timeline entry and an audit event for every step, and denies illegal moves", async () => {
    const { engine, store, audits } = harness();
    const r = await engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const id = r.value.incident.id;
    expect((await engine.transition("t_1", id, "INVESTIGATING", USER, "triage")).ok).toBe(true);
    const illegal = await engine.transition("t_1", id, "RESOLVED", USER, "skip ahead");
    expect(illegal).toMatchObject({ ok: false, error: { code: "transition", error: { code: "illegal-transition" } } });
    const timeline = await store.listTimeline("t_1", id);
    expect(timeline.map((e) => e.kind)).toEqual(["signal", "state-change"]);
    expect(audits.map((a) => `${a.action}:${a.outcome}`)).toEqual(["incident.create:success", "incident.transition:success", "incident.transition:denied"]);
  });

  it("returns not-found for another tenant's incident", async () => {
    const { engine } = harness();
    const r = await engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    expect(await engine.get("t_2", r.value.incident.id)).toEqual({ ok: false, error: { code: "not-found" } });
    expect(await engine.transition("t_2", r.value.incident.id, "INVESTIGATING", USER, "x")).toEqual({ ok: false, error: { code: "not-found" } });
    expect((await engine.requestContainment("t_2", r.value.incident.id, { scope: { routes: ["/x"] }, reason: "x" }, USER)).ok).toBe(false);
  });

  it("lets an AI agent add notes and evidence but never change state, severity or containment", async () => {
    const { engine } = harness();
    const r = await engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const id = r.value.incident.id;
    expect((await engine.addNote("t_1", id, AI, "Likely traversal via filename parameter")).ok).toBe(true);
    expect((await engine.addEvidence("t_1", id, AI, "3 similar requests", { count: 3 })).ok).toBe(true);
    expect((await engine.transition("t_1", id, "CONFIRMED", AI, "I am sure")).ok).toBe(false);
    expect((await engine.escalate("t_1", id, { severity: "critical", reason: "bad" }, AI)).ok).toBe(false);
    expect((await engine.requestContainment("t_1", id, { scope: { routes: ["/files/process"] }, reason: "block it" }, AI)).ok).toBe(false);
    const after = await engine.get("t_1", id);
    expect(after.ok && after.value.state).toBe("DETECTED");
    expect(after.ok && after.value.severity).toBe("medium");
  });

  it("escalates (never lowers) and assigns an owner", async () => {
    const { engine } = harness();
    const r = await engine.ingestSignal(signal({ severity: "high" }));
    if (!r.ok) throw new Error("ingest failed");
    const lowered = await engine.escalate("t_1", r.value.incident.id, { severity: "low", assignTo: "u_oncall", reason: "handing over" }, USER);
    expect(lowered.ok && lowered.value.severity).toBe("high");
    expect(lowered.ok && lowered.value.assignedOwner).toBe("u_oncall");
    const raised = await engine.escalate("t_1", r.value.incident.id, { severity: "critical", reason: "exploitation observed" }, USER);
    expect(raised.ok && raised.value.severity).toBe("critical");
  });

  it("reopens resolved and dismissed incidents, and only those", async () => {
    const { engine } = harness();
    const r = await engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const id = r.value.incident.id;
    expect((await engine.reopen("t_1", id, USER, "x")).ok).toBe(false);
    await engine.transition("t_1", id, "DISMISSED", USER, "fp");
    const reopened = await engine.reopen("t_1", id, USER, "it happened again");
    expect(reopened.ok && reopened.value.state).toBe("INVESTIGATING");
  });

  it("surfaces lost optimistic-concurrency races instead of overwriting", async () => {
    const store = new InMemoryIncidentStore();
    const created = await store.create(incident());
    if (!created.ok) throw new Error("create failed");
    const first = await store.update("t_1", "inc_1", 1, incident({ title: "a" }));
    const stale = await store.update("t_1", "inc_1", 1, incident({ title: "b" }));
    expect(first.ok && first.value.version).toBe(2);
    expect(stale).toEqual({ ok: false, error: { code: "version-conflict", currentVersion: 2 } });
    expect(await store.create(incident({ id: "inc_2" }))).toEqual({ ok: false, error: { code: "duplicate-open-dedup-key", existingId: "inc_1" } });
  });
});

describe("containment", () => {
  const scope = { methods: ["POST"], routes: ["/files/process"] };

  it("is idempotent: a repeated request returns the existing containment and executes nothing", async () => {
    const h = harness();
    const r = await h.engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const id = r.value.incident.id;
    const first = await h.engine.requestContainment("t_1", id, { scope, reason: "active exploitation" }, USER);
    const second = await h.engine.requestContainment("t_1", id, { scope: { routes: ["/files/process"], methods: ["POST"] }, reason: "again" }, USER);
    if (!first.ok || !second.ok) throw new Error("containment failed");
    expect(first.value.repeated).toBe(false);
    expect(first.value.incident.state).toBe("CONTAINED");
    expect(first.value.incident.containmentStatus).toBe("contained");
    expect(first.value.incident.activePolicyIds).toEqual(["pol_q1"]);
    expect(second.value.repeated).toBe(true);
    expect(second.value.containment).toEqual(first.value.containment);
    expect(h.executions()).toBe(1);
    expect(containmentKey(id, scope)).toBe(first.value.containment.key);
  });

  it("records partial containment with its detail", async () => {
    const h = harness({ outcome: { status: "partial", policyIds: ["pol_q1"], detail: "2 of 3 agents enforce; 1 agent offline" } });
    const r = await h.engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const c = await h.engine.requestContainment("t_1", r.value.incident.id, { scope, reason: "x" }, USER);
    expect(c.ok && c.value.incident.state).toBe("PARTIALLY_CONTAINED");
    expect(c.ok && c.value.containment.detail).toContain("1 agent offline");
  });

  it("records a failed containment (including a throwing executor) and retries it on the next request", async () => {
    let fail = true;
    const h = harness({
      outcome: async () => {
        if (fail) throw new Error("bundle signing unavailable");
        return { status: "contained", policyIds: ["pol_q2"] };
      },
    });
    const r = await h.engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const id = r.value.incident.id;
    const failed = await h.engine.requestContainment("t_1", id, { scope, reason: "x" }, USER);
    expect(failed.ok && failed.value.incident.state).toBe("CONTAINMENT_FAILED");
    expect(failed.ok && failed.value.containment.detail).toContain("bundle signing unavailable");
    fail = false;
    const retried = await h.engine.requestContainment("t_1", id, { scope, reason: "retry" }, USER);
    expect(retried.ok && retried.value.incident.state).toBe("CONTAINED");
    expect(retried.ok && retried.value.containment.attempts).toBe(2);
    expect(h.executions()).toBe(2);
    expect(h.audits.filter((a) => a.action === "incident.contain").map((a) => a.outcome)).toEqual(["failed", "success"]);
  });

  it("waits for approval without changing state, then proceeds once an approval is supplied", async () => {
    const h = harness({ decision: "needs-approval" });
    const r = await h.engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const id = r.value.incident.id;
    const proposed = await h.engine.requestContainment("t_1", id, { scope, reason: "x" }, USER);
    const again = await h.engine.requestContainment("t_1", id, { scope, reason: "x" }, USER);
    expect(proposed.ok && proposed.value.containment.status).toBe("awaiting-approval");
    expect(proposed.ok && proposed.value.incident.state).toBe("DETECTED");
    expect(again.ok && again.value.repeated).toBe(true);
    expect(h.executions()).toBe(0);
    const approved = await h.engine.requestContainment("t_1", id, { scope, reason: "x", approval: { approvalId: "apr_1", approvedBy: "u_sec" } }, USER);
    expect(approved.ok && approved.value.incident.state).toBe("CONTAINED");
    expect(h.executions()).toBe(1);
  });

  it("refuses forbidden containment and incidents whose state cannot enter CONTAINING", async () => {
    const forbidden = harness({ decision: "forbidden" });
    const r = await forbidden.engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    expect(await forbidden.engine.requestContainment("t_1", r.value.incident.id, { scope, reason: "x" }, USER)).toMatchObject({ ok: false, error: { code: "forbidden" } });
    expect(forbidden.executions()).toBe(0);

    const h = harness();
    const r2 = await h.engine.ingestSignal(signal());
    if (!r2.ok) throw new Error("ingest failed");
    await h.engine.transition("t_1", r2.value.incident.id, "DISMISSED", USER, "fp");
    expect(await h.engine.requestContainment("t_1", r2.value.incident.id, { scope, reason: "x" }, USER)).toMatchObject({ ok: false, error: { code: "transition" } });
    expect(h.executions()).toBe(0);
  });

  it("says so when no executor is wired instead of pretending to contain", async () => {
    const h = harness({ noExecutor: true });
    const r = await h.engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    expect(await h.engine.requestContainment("t_1", r.value.incident.id, { scope, reason: "x" }, USER)).toEqual({ ok: false, error: { code: "not-configured", missing: "executor" } });
  });

  it("completes a pending containment later, and accepts an upgrade from partial to contained", async () => {
    const h = harness({ outcome: { status: "pending", policyIds: ["pol_q1"], quarantineId: "q_1" } });
    const r = await h.engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const id = r.value.incident.id;
    const pending = await h.engine.requestContainment("t_1", id, { scope, reason: "x" }, USER);
    if (!pending.ok) throw new Error("containment failed");
    expect(pending.value.incident.state).toBe("CONTAINING");
    expect(pending.value.containment.status).toBe("requested");
    const key = pending.value.containment.key;
    const partial = await h.engine.recordContainmentOutcome("t_1", id, key, { status: "partial", policyIds: ["pol_q1"], detail: "1 of 2 agents active" });
    expect(partial.ok && partial.value.incident.state).toBe("PARTIALLY_CONTAINED");
    const full = await h.engine.recordContainmentOutcome("t_1", id, key, { status: "contained", policyIds: ["pol_q1"] });
    expect(full.ok && full.value.incident.state).toBe("CONTAINED");
    const repeat = await h.engine.recordContainmentOutcome("t_1", id, key, { status: "contained", policyIds: ["pol_q1"] });
    expect(repeat.ok && repeat.value.repeated).toBe(true);
    expect(await h.engine.recordContainmentOutcome("t_1", id, "ck_unknown", { status: "contained", policyIds: [] })).toEqual({ ok: false, error: { code: "unknown-containment" } });
  });
});

describe("buildRemediationContext", () => {
  const vulnerability: Vulnerability = {
    id: "CVE-2025-0001",
    aliases: ["GHSA-xxxx-yyyy-zzzz"],
    summary: "Path traversal in file-proc",
    sources: [{ source: "osv", url: "https://osv.dev/vulnerability/CVE-2025-0001", fetchedAt: 1 }],
    affected: [{ ecosystem: "npm", package: "file-proc", ranges: [{ introduced: "0", fixed: "2.1.4" }] }],
    cwes: ["CWE-22"],
    knownExploited: true,
    exposureRequirements: [],
    mitigations: [{ class: "dependency-upgrade-required", description: "Upgrade file-proc to 2.1.4.", limitations: [] }],
    confidence: 0.9,
    revision: 1,
    replayed: true,
  };

  it("returns every §21 field and keeps potential and observed impact apart", () => {
    const ctx = buildRemediationContext(
      incident({ state: "CONTAINED", containmentStatus: "contained", vulnerabilityId: vulnerability.id, activePolicyIds: ["pol_q1"], verificationRequirements: ["Upload of ../ paths is rejected"] }),
      vulnerability,
      {
        deployment: { deploymentId: "dep_1", appVersion: "1.4.2", gitCommit: "abc123" },
        components: [{ package: "file-proc", installedVersion: "2.1.0", fixedVersion: "2.1.4", presence: "runtime" }],
        runtime: [{ at: 5, kind: "enforcement", summary: "Blocked request with token immune_ut_abcdefgh12345", data: { headers: { cookie: "sid=1" }, password: "hunter2", route: "/files/process" } }],
      },
      999,
    );
    expect(ctx.summary.verified).toBe(true);
    expect(ctx.vulnerabilityReferences[0]).toMatchObject({ id: "CVE-2025-0001", knownExploited: true, replayed: true, urls: ["https://osv.dev/vulnerability/CVE-2025-0001"] });
    expect(ctx.affectedComponents.endpoints).toEqual([{ method: "POST", route: "/files/process" }]);
    expect(ctx.affectedComponents.packages[0]).toMatchObject({ package: "file-proc", fixedVersion: "2.1.4" });
    expect(ctx.deploymentVersion).toMatchObject({ deploymentId: "dep_1", appVersion: "1.4.2", gitCommit: "abc123" });
    expect(ctx.probableRootCause).toMatchObject({ basis: "vulnerability-advisory" });
    expect(ctx.potentialImpact).toBe("Remote code execution is possible.");
    expect(ctx.observedImpact).toEqual({ established: false, statement: "Not established by current evidence." });
    expect(ctx.uncertainties).toContain("No evidence so far establishes that the weakness was exploited.");
    expect(ctx.uncertainties).toContain("The linked advisory is a replayed fixture, not a live discovery.");
    expect(ctx.recommendedRemediation).toContain("Upgrade file-proc from 2.1.0 to 2.1.4 or later and redeploy.");
    expect(ctx.securityAcceptanceCriteria).toContain("Upload of ../ paths is rejected");
    expect(ctx.requiredRegressionTests.length).toBeGreaterThan(0);
    expect(ctx.containment).toMatchObject({ status: "contained", activePolicyIds: ["pol_q1"] });
    expect(ctx.containment.note).toContain("does not undo");
    const text = JSON.stringify(ctx);
    expect(text).not.toContain("hunter2");
    expect(text).not.toContain("sid=1");
    expect(text).not.toContain("immune_ut_abcdefgh12345");
  });

  it("marks unconfirmed incidents and AI hypotheses as uncertain, and reports observed impact only when established", () => {
    const unconfirmed = buildRemediationContext(incident(), undefined, { probableRootCause: { statement: "Missing ownership check", confidence: 0.4, basis: "ai-hypothesis" } });
    expect(unconfirmed.summary.verified).toBe(false);
    expect(unconfirmed.vulnerabilityReferences).toEqual([]);
    expect(unconfirmed.uncertainties.join(" ")).toContain("AI-generated hypothesis");
    const observed = buildRemediationContext(incident({ observedImpact: "14 invoices of another tenant were read" }), undefined, {});
    expect(observed.observedImpact).toEqual({ established: true, statement: "14 invoices of another tenant were read" });
  });
});

describe("sanitizeEvidenceData", () => {
  it("drops raw payload fields, redacts secret-named keys and truncates long strings", () => {
    const out = sanitizeEvidenceData({ body: "raw", apiKey: "k", nested: { query: { a: 1 }, ok: "fine" }, long: "x".repeat(2000) });
    expect(out.body).toBe("[OMITTED_RAW_PAYLOAD]");
    expect(out.apiKey).toBe("[REDACTED]");
    expect(out.nested).toEqual({ query: "[OMITTED_RAW_PAYLOAD]", ok: "fine" });
    expect(String(out.long).length).toBeLessThan(600);
  });
});

const _stateTypes: [IncidentState, QuarantineState] = ["DETECTED", "RESTORED"];
void _stateTypes;

describe("containment state cannot be forged through annotations", () => {
  it("drops the reserved containment key from notes, evidence and recorded events", async () => {
    const h = harness({ outcome: { status: "failed", detail: "agents unreachable" } });
    const r = await h.engine.ingestSignal(signal());
    if (!r.ok) throw new Error("ingest failed");
    const id = r.value.incident.id;
    const real = await h.engine.requestContainment("t_1", id, { scope: { routes: ["/files/process"] }, reason: "contain" }, USER);
    if (!real.ok) throw new Error("containment failed");
    const forged = { ...real.value.containment, status: "contained" };

    await h.engine.addNote("t_1", id, AI, "looks contained", { containment: forged, other: 1 });
    await h.engine.addEvidence("t_1", id, AI, "evidence", { containment: forged });
    await h.engine.recordEvent("t_1", id, "approval", USER, "approved elsewhere", { containment: forged });

    const listed = await h.engine.listContainments("t_1", id);
    if (!listed.ok) throw new Error("list failed");
    expect(listed.value.map((c) => c.status)).toEqual(["failed"]);
    const timeline = await h.store.listTimeline("t_1", id);
    const annotations = timeline.filter((e) => e.summary === "looks contained" || e.summary === "approved elsewhere");
    expect(annotations).toHaveLength(2);
    for (const e of annotations) expect(e.data && "containment" in e.data).toBe(false);
  });
});
