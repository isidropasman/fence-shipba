import { codeInventories, codeInventoryProposals, policies } from "@immune/db/schema";
import { codeInventoryPath, MAX_ENDPOINTS } from "@immune/repo-inventory/contract";
import { eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { SecurityEvent } from "../src/events";
import { type FakeVercel, startFakeVercel } from "./fake-vercel";
import { createHarness, type Harness } from "./harness";

const VERCEL_TOKEN = "vercel-secret-token";
const BODY_LIMIT = 1024 * 1024;

let h: Harness;
let vercel: FakeVercel;
let generated = Date.UTC(2026, 10, 1, 12, 0, 0);
let commitSeq = 0;
const events: SecurityEvent[] = [];

beforeAll(async () => {
  vercel = await startFakeVercel(VERCEL_TOKEN, "prj_demo");
  h = await createHarness({ externalFetch: vercel.fetch, config: { codeInventory: { maxBodyBytes: BODY_LIMIT, maxDraftsPerPublish: 200, historyKept: 3 } } });
  // The bus fans out through the shared Redis: other suites and a running stack publish on it too.
  h.cp.ctx.events.subscribe((e) => {
    if (e.tenantId === h.a.IMMUNE_TENANT_ID) events.push(e);
  });
});
afterAll(async () => {
  await h.close();
  await vercel.close();
});

const user = () => h.a.IMMUNE_USER_TOKEN;
const app = () => h.a.IMMUNE_APP_ID;
const key = () => h.a.IMMUNE_API_KEY;

interface EndpointOver {
  confidence?: "high" | "medium" | "low";
  auth?: "required" | "none" | "unknown";
  bodyKinds?: string[];
  file?: string;
}
const endpoint = (method: string, route: string, over: EndpointOver = {}) => ({
  method,
  route,
  source: { file: over.file ?? `api${route.replace(/^\/api/, "")}.js`, line: 4 },
  framework: "vercel-functions",
  bodyKinds: over.bodyKinds ?? ["none"],
  auth: over.auth ?? "unknown",
  confidence: over.confidence ?? "medium",
});
const manifest = (endpoints: unknown[], over: Record<string, unknown> = {}) => ({ schemaVersion: 1, endpoints, unresolved: [], stats: { filesScanned: endpoints.length, filesSkipped: 0, truncated: false }, ...over });
/** Each body is a later commit than the one before, as successive pushes are. */
const body = (m: unknown, over: Record<string, unknown> = {}) => {
  generated += 60_000;
  return { commit: (++commitSeq).toString(16).padStart(12, "a"), ref: "refs/heads/main", repository: "acme/shop", generatedAt: new Date(generated).toISOString(), manifest: m, ...over };
};
const publish = (payload: unknown, token: string | null = key(), applicationId = app()) => {
  h.clock.now += 1000;
  return h.call(token, "POST", codeInventoryPath(applicationId), payload);
};

interface ProposalItem {
  id: string;
  kind: string;
  route: string;
  variant: string;
  policyId: string | null;
  revisionPolicyId: string | null;
  reason: string | null;
  deployable: boolean;
  stale: boolean;
  staleReason: string | null;
  deniedMethods: string[];
  commit: string;
  edge: { vercel: boolean; cloudflare: boolean; reasons: string[] } | null;
  policy: { id: string; status: string; revision: number; scope: { routes?: string[]; methods?: string[] }; action: { type: string } } | null;
  revisionPolicy: { id: string; status: string; scope: { methods?: string[] } } | null;
  external: { provider: string; status: string; resourceId: string | null }[];
}
const proposals = async (token = user(), applicationId = app()): Promise<ProposalItem[]> => (await h.call(token, "GET", `${codeInventoryPath(applicationId)}/proposals`)).body.items;
const find = (items: ProposalItem[], kind: string, route: string) => items.find((p) => p.kind === kind && p.route === route);
const policyRows = async () => h.db.db.select({ id: policies.id, status: policies.status, data: policies.data }).from(policies).where(eq(policies.tenantId, h.a.IMMUNE_TENANT_ID));
const immuneRules = () => vercel.rules.filter((r) => String(r.name).startsWith("immune-")) as { id: string; action: unknown; conditionGroup: { conditions: { type: string; op: string; value: unknown }[] }[] }[];

async function enforce(policyId: string) {
  const validated = await h.call(user(), "POST", `/v1/policies/${policyId}/validate`);
  expect(validated.body.policy.status).toBe("VALIDATED");
  const submitted = await h.call(user(), "POST", `/v1/policies/${policyId}/submit`, {});
  const approval = submitted.body.approval;
  expect((await h.call(user(), "POST", `/v1/approvals/${approval.id}/approve`, { actionHash: approval.actionHash })).status).toBe(200);
  const enforced = await h.call(user(), "POST", `/v1/policies/${policyId}/enforce`);
  expect(enforced.status).toBe(200);
  return enforced.body;
}

const BASE = [
  endpoint("GET", "/api/health"),
  endpoint("GET", "/api/invoices"),
  endpoint("POST", "/api/invoices", { bodyKinds: ["json"] }),
  endpoint("GET", "/api/invoices/:id", { auth: "required" }),
  endpoint("GET", "/api/admin/users"),
];

describe("code inventory publish", () => {
  it("stores the manifest and turns method allowlists into DRAFT policies, never into anything active", async () => {
    events.length = 0;
    const payload = body(manifest(BASE));
    const res = await publish(payload);
    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({ applied: true, commit: payload.commit, endpoints: 5, unresolved: 0, diff: { counts: { added: 5, removed: 0, changed: 0 } }, proposals: { drafted: 4, revised: 0, unchanged: 0, recommendations: 2, deferred: 0, stale: 0, withdrawn: 0 } });
    expect(res.body.diff.added).toContainEqual({ method: "POST", route: "/api/invoices", file: "api/invoices.js", line: 4 });

    const view = await h.call(user(), "GET", codeInventoryPath(app()));
    expect(view.status).toBe(200);
    expect(view.body.current).toMatchObject({ publishId: res.body.publishId, commit: payload.commit, ref: "refs/heads/main", repository: "acme/shop", generatedAt: generated, receivedAt: h.clock.now });
    expect(view.body.current.manifest.endpoints).toHaveLength(5);
    expect(view.body.lastPublish).toMatchObject({ id: res.body.publishId, applied: true, endpoints: 5, diff: { counts: { added: 5 } } });
    expect(JSON.stringify(view.body)).not.toContain(h.a.IMMUNE_TENANT_ID);

    const items = await proposals();
    expect(items.filter((p) => p.kind === "method-allowlist").map((p) => p.route).sort()).toEqual(["/api/admin/users", "/api/health", "/api/invoices", "/api/invoices/:id"]);
    const invoices = find(items, "method-allowlist", "/api/invoices");
    expect(invoices).toMatchObject({ deployable: true, stale: false, reason: null, deniedMethods: ["PUT", "PATCH", "DELETE"], commit: payload.commit, edge: { vercel: true, cloudflare: true, reasons: [] }, policy: { status: "DRAFT", action: { type: "deny" }, scope: { routes: ["/api/invoices"], methods: ["PUT", "PATCH", "DELETE"] } }, external: [] });
    expect(find(items, "method-allowlist", "/api/health")?.deniedMethods).toEqual(["POST", "PUT", "PATCH", "DELETE"]);

    const policy = (await h.call(user(), "GET", `/v1/policies/${invoices?.policyId}`)).body;
    expect(policy).toMatchObject({ status: "DRAFT", mode: "enforce", category: "application", requiresApproval: true, confidence: 0.7, source: { kind: "system", generatedBy: "deterministic", ref: `code-inventory:${payload.commit}` } });
    expect(policy.evidence[0].summary).toContain("api/invoices.js:4 declares GET, HEAD, POST, OPTIONS for /api/invoices");

    // What the policy language or the edge cannot say exactly is kept as a recommendation with its reason, without a policy.
    const contentType = find(items, "content-type-allowlist", "/api/invoices");
    expect(contentType).toMatchObject({ deployable: false, policyId: null, policy: null, variant: "POST|application/json" });
    expect(contentType?.reason).toContain("Content-Type");
    const credentials = find(items, "require-credentials", "/api/invoices/:id");
    expect(credentials).toMatchObject({ deployable: false, policyId: null });
    expect(credentials?.reason).toContain("Cookie");

    expect((await policyRows()).every((p) => p.status === "DRAFT")).toBe(true);
    expect(immuneRules()).toHaveLength(0);
    await vi.waitFor(() => expect(events.filter((e) => e.type === "code-inventory.received")).toHaveLength(1));
    const received = events.filter((e) => e.type === "code-inventory.received");
    expect(received[0]).toMatchObject({ tenantId: h.a.IMMUNE_TENANT_ID, applicationId: app(), data: { publishId: res.body.publishId, applied: true, commit: payload.commit, repository: "acme/shop", diff: { counts: { added: 5 } }, proposals: { drafted: 4 } } });
    const trail = await h.call(user(), "GET", "/v1/audit?action=code-inventory.publish&limit=10");
    expect(trail.body.items[0]).toMatchObject({ actorType: "agent", resourceId: app(), detail: { commit: payload.commit, applied: true } });
  });

  it("answers 404 for a key of another application or tenant, and keeps reads inside the tenant", async () => {
    const created = await h.call(user(), "POST", "/v1/applications", { name: "second app" });
    expect(created.status).toBe(201);
    const payload = body(manifest(BASE));
    const before = (await policyRows()).length;
    // Same tenant, key bound to a different application.
    expect((await publish(payload, created.body.agentKey)).status).toBe(404);
    // Another tenant's key naming this application, and this tenant's key naming theirs.
    expect((await publish(payload, h.b.IMMUNE_API_KEY)).status).toBe(404);
    expect((await publish(payload, key(), h.b.IMMUNE_APP_ID)).status).toBe(404);
    expect((await publish(payload, key(), "app_missing")).status).toBe(404);
    // User and MCP tokens never reach the CI endpoint; no token is a 401.
    expect((await publish(payload, user())).status).toBe(404);
    expect((await publish(payload, h.a.IMMUNE_MCP_TOKEN)).status).toBe(404);
    expect((await publish(payload, null)).status).toBe(401);
    expect((await publish(payload, "immune_ak_not-a-real-key")).status).toBe(401);
    expect((await policyRows()).length).toBe(before);
    expect((await h.db.db.select().from(codeInventories).where(eq(codeInventories.applicationId, h.b.IMMUNE_APP_ID)))).toHaveLength(0);

    expect((await h.call(h.b.IMMUNE_USER_TOKEN, "GET", codeInventoryPath(app()))).status).toBe(404);
    expect((await h.call(h.b.IMMUNE_USER_TOKEN, "GET", `${codeInventoryPath(app())}/proposals`)).status).toBe(404);
    expect((await h.call(key(), "GET", codeInventoryPath(app()))).status).toBe(404);
    expect((await h.call(h.b.IMMUNE_USER_TOKEN, "GET", codeInventoryPath(h.b.IMMUNE_APP_ID))).body).toMatchObject({ current: null, lastPublish: null, history: [] });
    // The second application received nothing either.
    expect((await h.call(user(), "GET", codeInventoryPath(created.body.application.id))).body.current).toBeNull();
  });

  it("refuses an invalid or oversized manifest with a 4xx and stores nothing", async () => {
    const before = await h.call(user(), "GET", codeInventoryPath(app()));
    const valid = () => body(manifest(BASE));
    const invalid: unknown[] = [
      {},
      [],
      "not json",
      { ...valid(), commit: "HEAD" },
      { ...valid(), generatedAt: "yesterday" },
      { ...valid(), extra: true },
      { ...valid(), manifest: manifest(BASE, { schemaVersion: 2 }) },
      { ...valid(), manifest: manifest([endpoint("TRACE", "/api/x")]) },
      { ...valid(), manifest: manifest([{ ...endpoint("GET", "/api/x"), route: "" }]) },
      { ...valid(), manifest: manifest([{ ...endpoint("GET", "/api/x"), source: { file: "a.js", line: -1 } }]) },
      { ...valid(), manifest: manifest(Array.from({ length: MAX_ENDPOINTS + 1 }, (_, i) => ({ method: "GET", route: `/r/${i}`, source: { file: "a", line: 1 }, framework: "express", bodyKinds: ["none"], auth: "none", confidence: "high" }))) },
    ];
    for (const payload of invalid) {
      const res = await publish(payload);
      expect(res.status, JSON.stringify(payload).slice(0, 80)).toBe(400);
      expect(res.body.error.code).toBe("validation_failed");
    }
    const huge = await publish({ ...valid(), ref: "x".repeat(BODY_LIMIT + 1) });
    expect(huge.status).toBe(413);
    expect(huge.body.error.code).toBe("payload_too_large");
    expect((await h.call(user(), "GET", codeInventoryPath(app()))).body).toEqual(before.body);
  });

  it("treats hostile route text as data: stored as given, never a policy the schema would not accept", async () => {
    const hostile = "/api/x';DROP/**/TABLE/**/policies;--";
    const spaced = "/api/a b";
    const regex = "/api/files/(a|b)";
    const res = await publish(body(manifest([...BASE, endpoint("GET", hostile), endpoint("GET", spaced), endpoint("GET", regex)])));
    expect(res.status).toBe(201);
    const items = await proposals();
    // A route the policy schema refuses stays a recommendation.
    expect(find(items, "method-allowlist", spaced)).toMatchObject({ deployable: false, policyId: null });
    expect(find(items, "method-allowlist", spaced)?.reason).toContain("cannot be written as a policy scope");
    // A route the policy accepts but the edge translators cannot match safely is drafted, with the edge refusal in sight.
    const unsafe = find(items, "method-allowlist", regex);
    expect(unsafe).toMatchObject({ deployable: true, edge: { vercel: false, cloudflare: false }, policy: { status: "DRAFT", scope: { routes: [regex] } } });
    expect(unsafe?.edge?.reasons.join(" ")).toContain("cannot be expressed safely");
    const injected = find(items, "method-allowlist", hostile);
    expect(injected?.route).toBe(hostile);
    expect(injected?.deployable === false || injected?.edge?.vercel === false).toBe(true);
    expect((await policyRows()).length).toBeGreaterThan(0);
    // Back to the base manifest: the drafts of the routes that are gone are revoked and their rows removed.
    const back = await publish(body(manifest(BASE)));
    expect(back.body.proposals).toMatchObject({ withdrawn: 3, drafted: 0 });
    expect((await proposals()).some((p) => p.route === hostile || p.route === regex || p.route === spaced)).toBe(false);
  });

  it("never drafts a deny from a low-confidence endpoint, a truncated scan or a file with unresolved routes", async () => {
    const before = (await policyRows()).length;
    const res = await publish(body(manifest([...BASE, endpoint("GET", "/api/guess", { confidence: "low" }), endpoint("GET", "/api/partial", { file: "api/partial.js" })], { unresolved: [{ file: "api/partial.js", line: 9, reason: "dynamic route" }] })));
    expect(res.status).toBe(201);
    expect(res.body.proposals).toMatchObject({ drafted: 0, recommendations: 4 });
    const items = await proposals();
    for (const route of ["/api/guess", "/api/partial"]) {
      const row = find(items, "method-allowlist", route);
      expect(row).toMatchObject({ deployable: false, policyId: null, policy: null, deniedMethods: ["POST", "PUT", "PATCH", "DELETE"] });
      expect(row?.reason).toContain("Not proposed as a block");
    }
    expect((await policyRows()).length).toBe(before);
    expect((await policyRows()).some((p) => JSON.stringify(p.data).includes("/api/guess"))).toBe(false);

    const open = find(items, "method-allowlist", "/api/invoices");
    const truncated = await publish(body(manifest([...BASE, endpoint("GET", "/api/late")], { stats: { filesScanned: 6, filesSkipped: 40, truncated: true } })));
    expect(truncated.body.proposals.drafted).toBe(0);
    expect(find(await proposals(), "method-allowlist", "/api/late")).toMatchObject({ deployable: false, policyId: null });
    // A scan that did not read the whole repository cannot back a block: the open drafts are withdrawn until a full scan arrives.
    expect(find(await proposals(), "method-allowlist", "/api/invoices")).toMatchObject({ deployable: false, policyId: null });
    expect((await h.call(user(), "GET", `/v1/policies/${open?.policyId}`)).body.status).toBe("REVOKED");
  });

  it("drafts again once the scan is sure, and records an older manifest without applying it", async () => {
    const res = await publish(body(manifest(BASE)));
    expect(res.body.proposals).toMatchObject({ drafted: 4 });
    const current = (await h.call(user(), "GET", codeInventoryPath(app()))).body.current;

    const stale = body(manifest([endpoint("GET", "/api/old")]), { generatedAt: new Date(generated - 3_600_000).toISOString() });
    const late = await publish(stale);
    expect(late.status).toBe(201);
    expect(late.body).toMatchObject({ applied: false, proposals: { drafted: 0, withdrawn: 0 } });
    const view = (await h.call(user(), "GET", codeInventoryPath(app()))).body;
    expect(view.current).toEqual(current);
    expect(view.lastPublish).toMatchObject({ commit: stale.commit, applied: false });
    // historyKept is 3 in this harness.
    expect(view.history).toHaveLength(3);
    expect(find(await proposals(), "method-allowlist", "/api/old")).toBeUndefined();
  });
});

describe("code inventory republish", () => {
  it("deduplicates by (kind, route): the same manifest adds nothing, a changed method list revises the open draft", async () => {
    const before = await policyRows();
    const same = await publish(body(manifest(BASE)));
    expect(same.body).toMatchObject({ applied: true, diff: { counts: { added: 0, removed: 0, changed: 0 } }, proposals: { drafted: 0, revised: 0, unchanged: 4, recommendations: 2 } });
    expect((await policyRows()).length).toBe(before.length);
    const draft = find(await proposals(), "method-allowlist", "/api/health");
    expect(draft).toMatchObject({ commit: same.body.commit, policy: { status: "DRAFT", revision: 1 } });

    const changed = await publish(body(manifest([...BASE, endpoint("POST", "/api/health")])));
    expect(changed.body).toMatchObject({ diff: { counts: { changed: 1 } }, proposals: { drafted: 0, revised: 1, unchanged: 3 } });
    expect(changed.body.diff.changed[0]).toMatchObject({ method: "POST", route: "/api/health" });
    expect((await policyRows()).length).toBe(before.length);
    const revised = find(await proposals(), "method-allowlist", "/api/health");
    expect(revised).toMatchObject({ id: draft?.id, policyId: draft?.policyId, deniedMethods: ["PUT", "PATCH", "DELETE"], policy: { status: "DRAFT", revision: 2, scope: { methods: ["PUT", "PATCH", "DELETE"] } } });
    await publish(body(manifest(BASE)));
  });

  it("deploys an approved method rule to Vercel, then flags it as stale instead of changing it when the code moves on", async () => {
    expect((await h.call(user(), "POST", "/v1/integrations/vercel/connect", { config: { token: VERCEL_TOKEN, projectId: "prj_demo", applicationId: app() } })).status).toBe(200);
    expect((await h.call(user(), "PUT", "/v1/authority", { applicationId: app(), matrix: { "apply-external-waf-policies": { mode: "automatic" } } })).status).toBe(200);
    const admin = find(await proposals(), "method-allowlist", "/api/admin/users");
    if (!admin?.policyId) throw new Error("expected a draft for /api/admin/users");
    expect(immuneRules()).toHaveLength(0);

    const enforced = await enforce(admin.policyId);
    expect(enforced.policy.status).toBe("ENFORCING");
    expect(enforced.external).toEqual([expect.objectContaining({ provider: "vercel", status: "active", resourceId: expect.any(String) })]);
    expect(immuneRules()).toHaveLength(1);
    const [rule] = immuneRules();
    expect(rule?.id).toBe(enforced.external[0].resourceId);
    // GET (and HEAD, OPTIONS) stay open; the rule denies exactly the methods the code does not declare, on that path only.
    expect(rule?.conditionGroup).toEqual([{ conditions: [{ type: "path", op: "re", value: "^/[aA][pP][iI]/[aA][dD][mM][iI][nN]/[uU][sS][eE][rR][sS]/?$" }, { type: "method", op: "inc", value: ["DELETE", "PATCH", "POST", "PUT"] }] }]);
    expect(JSON.stringify(rule?.action)).toContain("deny");
    expect(find(await proposals(), "method-allowlist", "/api/admin/users")).toMatchObject({ stale: false, policy: { status: "ENFORCING" }, external: [{ provider: "vercel", status: "active", resourceId: rule?.id }] });

    // An unrelated push leaves the enforcing rule alone.
    const quiet = await publish(body(manifest([...BASE, endpoint("GET", "/api/products")])));
    expect(quiet.body.proposals).toMatchObject({ drafted: 1, stale: 0 });
    expect(find(await proposals(), "method-allowlist", "/api/admin/users")).toMatchObject({ stale: false, revisionPolicyId: null });

    // The developer adds POST to the endpoint. The active rule would break it: it is flagged, not edited.
    const writesBefore = vercel.writes;
    const moved = await publish(body(manifest([...BASE, endpoint("POST", "/api/admin/users", { bodyKinds: ["json"] })])));
    expect(moved.body.proposals).toMatchObject({ stale: 1, drafted: 1 });
    const flagged = find(await proposals(), "method-allowlist", "/api/admin/users");
    expect(flagged).toMatchObject({ stale: true, policyId: admin.policyId, deniedMethods: ["PUT", "PATCH", "DELETE"], policy: { status: "ENFORCING", revision: 1, scope: { methods: ["POST", "PUT", "PATCH", "DELETE"] } }, revisionPolicy: { status: "DRAFT", scope: { methods: ["PUT", "PATCH", "DELETE"] } } });
    expect(flagged?.staleReason).toContain("POST is declared in code now and is still blocked by the active rule");
    expect(vercel.writes).toBe(writesBefore);
    expect(immuneRules().map((r) => r.id)).toEqual([rule?.id]);
    const [row] = await h.db.db.select({ supersedes: policies.supersedes }).from(policies).where(eq(policies.id, flagged?.revisionPolicyId ?? ""));
    expect(row?.supersedes).toBe(admin.policyId);

    // Publishing the same code again keeps one flag and one replacement draft.
    const again = await publish(body(manifest([...BASE, endpoint("POST", "/api/admin/users", { bodyKinds: ["json"] })])));
    expect(again.body.proposals).toMatchObject({ stale: 1, drafted: 0 });
    const still = find(await proposals(), "method-allowlist", "/api/admin/users");
    expect(still).toMatchObject({ stale: true, revisionPolicyId: flagged?.revisionPolicyId });
    const [stored] = await h.db.db.select().from(codeInventoryProposals).where(eq(codeInventoryProposals.id, flagged?.id ?? ""));
    expect(stored?.staleSince).not.toBeNull();

    // Approving the replacement goes through the ordinary lifecycle: it supersedes the old rule locally and at the firewall.
    const replaced = await enforce(flagged?.revisionPolicyId ?? "");
    expect(replaced.policy.status).toBe("ENFORCING");
    expect((await h.call(user(), "GET", `/v1/policies/${admin.policyId}`)).body.status).toBe("SUPERSEDED");
    expect(immuneRules()).toHaveLength(1);
    expect(immuneRules()[0]?.conditionGroup[0]?.conditions).toContainEqual({ type: "method", op: "inc", value: ["DELETE", "PATCH", "PUT"] });
    const settledRow = find(await proposals(), "method-allowlist", "/api/admin/users");
    expect(settledRow).toMatchObject({ stale: false, policyId: flagged?.revisionPolicyId, revisionPolicyId: null, policy: { status: "ENFORCING" } });

    // The endpoint disappears from the code: the active rule is flagged again and still not touched.
    const removed = await publish(body(manifest(BASE.filter((e) => e.route !== "/api/admin/users"))));
    expect(removed.body.proposals).toMatchObject({ stale: 1 });
    const orphan = find(await proposals(), "method-allowlist", "/api/admin/users");
    expect(orphan).toMatchObject({ stale: true, policyId: flagged?.revisionPolicyId, policy: { status: "ENFORCING" }, revisionPolicy: null });
    expect(orphan?.staleReason).toContain("removed from the code");
    expect(immuneRules()).toHaveLength(1);
  });

  it("stops drafting at the per-publish limit and drafts the rest on the next publish", async () => {
    const limited = await createHarness({ config: { codeInventory: { maxBodyBytes: BODY_LIMIT, maxDraftsPerPublish: 2, historyKept: 3 } } });
    try {
      const send = (payload: unknown) => limited.call(limited.a.IMMUNE_API_KEY, "POST", codeInventoryPath(limited.a.IMMUNE_APP_ID), payload);
      const first = await send(body(manifest(BASE)));
      expect(first.body.proposals).toMatchObject({ drafted: 2, deferred: 2 });
      const second = await send(body(manifest(BASE)));
      expect(second.body.proposals).toMatchObject({ drafted: 2, deferred: 0, unchanged: 2 });
      const items: ProposalItem[] = (await limited.call(limited.a.IMMUNE_USER_TOKEN, "GET", `${codeInventoryPath(limited.a.IMMUNE_APP_ID)}/proposals`)).body.items;
      expect(items.filter((p) => p.kind === "method-allowlist").every((p) => p.policy?.status === "DRAFT")).toBe(true);
    } finally {
      await limited.close();
    }
  });
});
