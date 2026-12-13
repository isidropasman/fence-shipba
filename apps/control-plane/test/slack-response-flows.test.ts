import { createHmac } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { auditEvents, slackOutbox } from "@immune/db/schema";
import { and, asc, eq } from "drizzle-orm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type FakeVercel, startFakeVercel } from "./fake-vercel";
import { createHarness, type Harness } from "./harness";

const VERCEL_TOKEN = "vercel-secret-token";
const GITHUB_TOKEN = "github-secret-token";
const SIGNING_SECRET = "slack-signing-secret";
const APPROVER = "U0APPROVER";
const WINDOW_MS = 5 * 60 * 1000;
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const APP_SOURCE = `import express from "express";
import lodash from "lodash";

const app = express();
const settings = {};
app.get("/health", (_req, res) => {
  res.json({ ok: true });
});
app.put("/settings", (req, res) => {
  res.json(lodash.defaultsDeep({}, req.body, settings));
});
`;
const SETTINGS_LINE = APP_SOURCE.split("\n").findIndex((l) => l.includes('app.put("/settings"')) + 1;
const PACKAGE_JSON = `${JSON.stringify({ name: "ledgerly", version: "2.3.0", dependencies: { express: "^5.1.0", lodash: "4.17.11" } }, null, 2)}\n`;
const PACKAGE_LOCK = `${JSON.stringify(
  {
    name: "ledgerly",
    version: "2.3.0",
    lockfileVersion: 3,
    requires: true,
    packages: {
      "": { name: "ledgerly", version: "2.3.0", dependencies: { lodash: "4.17.11" } },
      "node_modules/lodash": { version: "4.17.11", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.11.tgz", integrity: "sha512-cQKh8igo5QUhZ7lg38DYWAxMvjSAKG0A8wGSVimP07SIUEK2UO+arSRKbRZWtelMtN5V0Hkwh5ryOto/SshYIg==" },
    },
  },
  null,
  2,
)}\n`;
const FIXED_INTEGRITY = "sha512-vfixedvfixedvfixedvfixedvfixedvfixedvfixedvfixedvfixedvfixedvfixedvfixedvfixedvfixedvfixed==";
const ADVISORY = {
  id: "GHSA-jf85-cpcp-j695",
  aliases: ["CVE-2019-10744"],
  summary: "Prototype Pollution in lodash",
  modified: "2024-01-01T00:00:00Z",
  published: "2019-07-10T00:00:00Z",
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.12" }] }] }],
  database_specific: { severity: "CRITICAL", cwe_ids: ["CWE-1321"] },
};

interface FakeForge {
  url: string;
  branches: Map<string, Map<string, string>>;
  pulls: { number: number; head: string; base: string; title: string; body: string; draft: boolean }[];
  close(): Promise<void>;
}

/** The slice of the GitHub REST API and of the npm registry that the fix pull request needs, on one local server. */
async function startFakeForge(): Promise<FakeForge> {
  const branches = new Map<string, Map<string, string>>([["main", new Map([["package.json", PACKAGE_JSON], ["package-lock.json", PACKAGE_LOCK], ["src/app.ts", APP_SOURCE]])]]);
  const pulls: FakeForge["pulls"] = [];
  const shaOf = (text: string) => createHmac("sha1", "blob").update(text).digest("hex");
  const repo = "/repos/acme/ledgerly";
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://forge");
    let raw = "";
    for await (const chunk of req) raw += String(chunk);
    const body: Record<string, unknown> = raw ? JSON.parse(raw) : {};
    const send = (status: number, value: unknown) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
    if (url.pathname === "/lodash/4.17.12") return send(200, { name: "lodash", version: "4.17.12", license: "MIT", dist: { tarball: "https://registry.npmjs.org/lodash/-/lodash-4.17.12.tgz", integrity: FIXED_INTEGRITY } });
    if (!url.pathname.startsWith(repo)) return send(404, { message: "Not Found" });
    if (req.headers.authorization !== `Bearer ${GITHUB_TOKEN}`) return send(401, { message: "Bad credentials" });
    const rest = url.pathname.slice(repo.length);
    if (rest === "" && req.method === "GET") return send(200, { name: "ledgerly", owner: { login: "acme" }, default_branch: "main", private: true, html_url: "https://github.example/acme/ledgerly", archived: false, permissions: { push: true, pull: true } });
    if (rest.startsWith("/git/ref/heads/") && req.method === "GET") {
      const name = decodeURIComponent(rest.slice("/git/ref/heads/".length));
      return branches.has(name) ? send(200, { ref: `refs/heads/${name}`, object: { sha: "a".repeat(40), type: "commit" } }) : send(404, { message: "Not Found" });
    }
    if (rest === "/git/refs" && req.method === "POST") {
      const name = String(body.ref).replace("refs/heads/", "");
      if (branches.has(name)) return send(422, { message: "Reference already exists" });
      branches.set(name, new Map(branches.get("main")));
      return send(201, { ref: body.ref, object: { sha: body.sha } });
    }
    if (rest.startsWith("/contents/")) {
      const path = decodeURIComponent(rest.slice("/contents/".length));
      // A commit sha (the published inventory's) reads the default branch: the fake keeps no history.
      const ref = req.method === "GET" ? (url.searchParams.get("ref") ?? "main") : String(body.branch);
      const files = branches.get(ref) ?? branches.get("main");
      const text = files?.get(path);
      if (req.method === "GET") return text === undefined ? send(404, { message: "Not Found" }) : send(200, { type: "file", name: path.split("/").pop(), path, sha: shaOf(text), size: Buffer.byteLength(text), encoding: "base64", content: Buffer.from(text).toString("base64") });
      if (req.method === "PUT" && files) {
        if (text !== undefined && body.sha !== shaOf(text)) return send(409, { message: "sha does not match" });
        const next = Buffer.from(String(body.content), "base64").toString("utf8");
        files.set(path, next);
        return send(200, { content: { path, sha: shaOf(next) }, commit: { sha: "c".repeat(40) } });
      }
    }
    if (rest === "/pulls" && req.method === "GET") {
      const head = (url.searchParams.get("head") ?? "").replace("acme:", "");
      return send(200, pulls.filter((p) => p.head === head).map((p) => ({ number: p.number, html_url: `https://github.example/acme/ledgerly/pull/${p.number}`, state: "open" })));
    }
    if (rest === "/pulls" && req.method === "POST") {
      const pr = { number: pulls.length + 7, head: String(body.head), base: String(body.base), title: String(body.title), body: String(body.body), draft: body.draft === true };
      pulls.push(pr);
      return send(201, { number: pr.number, html_url: `https://github.example/acme/ledgerly/pull/${pr.number}`, state: "open" });
    }
    return send(404, { message: "Not Found" });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fake forge: no port");
  return {
    url: `http://127.0.0.1:${address.port}`,
    branches,
    pulls,
    async close() {
      server.closeAllConnections();
      server.close();
    },
  };
}

interface World {
  h: Harness;
  vercel: FakeVercel;
  forge: FakeForge;
}

async function createWorld(): Promise<World> {
  const vercel = await startFakeVercel(VERCEL_TOKEN, "prj_demo");
  const forge = await startFakeForge();
  const externalFetch: typeof fetch = (input, init) => (String(input).startsWith(forge.url) ? fetch(input, init) : vercel.fetch(input, init));
  const h = await createHarness({ externalFetch, config: { githubApiUrl: forge.url, npmRegistryUrl: forge.url, logDrain: { maxBodyBytes: 1024 * 1024, maxBatchesPerMinute: 600, idleCloseMs: 120_000, geoRanges: null, geoRangesFile: null } } });
  const user = h.a.IMMUNE_USER_TOKEN;
  const connect = async (provider: string, config: Record<string, string>) => {
    const res = await h.call(user, "POST", `/v1/integrations/${provider}/connect`, { config });
    if (res.status !== 200) throw new Error(`connect ${provider}: ${res.status} ${JSON.stringify(res.body)}`);
  };
  await connect("vercel", { token: VERCEL_TOKEN, projectId: "prj_demo", applicationId: h.a.IMMUNE_APP_ID });
  await connect("slack", { signingSecret: SIGNING_SECRET, approverSlackUserIds: APPROVER });
  await connect("github", { token: GITHUB_TOKEN, repository: "acme/ledgerly" });
  return { h, vercel, forge };
}

const closeWorld = async (w: World) => {
  await w.h.close();
  await w.vercel.close();
  await w.forge.close();
};

const authority = async (w: World, matrix: Record<string, { mode: string }>) => {
  const res = await w.h.call(w.h.a.IMMUNE_USER_TOKEN, "PUT", "/v1/authority", { applicationId: w.h.a.IMMUNE_APP_ID, matrix });
  if (res.status !== 200) throw new Error(`authority: ${res.status} ${JSON.stringify(res.body)}`);
};
const outbox = (w: World) => w.h.db.db.select().from(slackOutbox).where(eq(slackOutbox.tenantId, w.h.a.IMMUNE_TENANT_ID)).orderBy(asc(slackOutbox.at), asc(slackOutbox.id));
const immuneRules = (w: World) => w.vercel.rules.filter((r) => String(r.name).startsWith("immune-"));
const until = async (predicate: () => boolean | Promise<boolean>, ms = 5000) => {
  const deadline = Date.now() + ms;
  while (!(await predicate()) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 25));
};

interface Button {
  action_id: string;
  value: string;
}
function buttonsOf(blocks: unknown[]): Button[] {
  const text = JSON.stringify(blocks);
  const parsed: unknown = JSON.parse(text);
  const out: Button[] = [];
  if (!Array.isArray(parsed)) return out;
  for (const block of parsed) {
    if (typeof block !== "object" || block === null || block.type !== "actions" || !Array.isArray(block.elements)) continue;
    for (const element of block.elements) if (typeof element?.action_id === "string" && typeof element?.value === "string") out.push({ action_id: element.action_id, value: element.value });
  }
  return out;
}

async function click(w: World, button: Button, blocks: unknown[], slackUser = APPROVER) {
  const payload = JSON.stringify({ type: "block_actions", user: { id: slackUser }, actions: [button], response_url: "https://hooks.slack.com/actions/T0/1/abc", message: { blocks } });
  const raw = new URLSearchParams({ payload }).toString();
  const ts = String(Math.floor(w.h.clock.now / 1000));
  const signature = `v0=${createHmac("sha256", SIGNING_SECRET).update(`v0:${ts}:${raw}`).digest("hex")}`;
  return w.h.call(null, "POST", "/v1/integrations/slack/interactions", raw, { "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": ts, "x-slack-signature": signature });
}

async function publishInventory(w: World) {
  const endpoint = (method: string, route: string, line: number) => ({ method, route, source: { file: "src/app.ts", line }, framework: "express", bodyKinds: [method === "GET" ? "none" : "json"], auth: "unknown", confidence: "high" });
  const res = await w.h.call(w.h.a.IMMUNE_API_KEY, "POST", `/v1/applications/${w.h.a.IMMUNE_APP_ID}/code-inventory`, {
    commit: "0123456789abcdef0123456789abcdef01234567",
    ref: "refs/heads/main",
    repository: "acme/ledgerly",
    generatedAt: new Date(w.h.clock.now).toISOString(),
    manifest: { schemaVersion: 1, endpoints: [endpoint("GET", "/health", SETTINGS_LINE - 3), endpoint("PUT", "/settings", SETTINGS_LINE)], unresolved: [], stats: { filesScanned: 1, filesSkipped: 0, truncated: false } },
  });
  if (res.status >= 300) throw new Error(`publish inventory: ${res.status} ${JSON.stringify(res.body)}`);
}

async function discoverExposure(w: World) {
  const user = w.h.a.IMMUNE_USER_TOKEN;
  const ingested = await w.h.call(user, "POST", "/v1/vulnerabilities/ingest", { source: "osv", advisories: [ADVISORY] });
  if (ingested.status !== 200 || ingested.body.ingested !== 1) throw new Error(`ingest: ${ingested.status} ${JSON.stringify(ingested.body)}`);
  return w.h.call(user, "POST", "/v1/inventory/import", { applicationId: w.h.a.IMMUNE_APP_ID, format: "package-lock", data: PACKAGE_LOCK });
}

describe("exposure response with standing authority", () => {
  let w: World;
  beforeAll(async () => {
    w = await createWorld();
    await authority(w, { "block-endpoints": { mode: "automatic" }, "apply-external-waf-policies": { mode: "automatic" }, "create-pull-requests": { mode: "automatic" } });
    await publishInventory(w);
  });
  afterAll(() => closeWorld(w));

  it("quarantines the endpoint that calls the package at the firewall, opens the upgrade pull request and reports both in one message", async () => {
    const imported = await discoverExposure(w);
    expect(imported.status).toBe(201);
    expect(imported.body.exposuresCreated).toBe(1);

    expect(immuneRules(w)).toHaveLength(1);

    expect(w.forge.pulls).toHaveLength(1);
    const [pr] = w.forge.pulls;
    expect(pr).toMatchObject({ head: "immune/fix-lodash-4.17.12", base: "main", draft: true });
    expect(pr?.title).toContain("lodash");
    expect(pr?.body).toContain("PUT /settings");
    expect(pr?.body).toContain(`src/app.ts:${SETTINGS_LINE + 1}`);
    const branch = w.forge.branches.get("immune/fix-lodash-4.17.12");
    expect(JSON.parse(branch?.get("package.json") ?? "{}").dependencies.lodash).toBe("4.17.12");
    const lock = JSON.parse(branch?.get("package-lock.json") ?? "{}");
    expect(lock.packages["node_modules/lodash"]).toEqual({ version: "4.17.12", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.12.tgz", integrity: FIXED_INTEGRITY });
    expect(lock.packages[""].dependencies.lodash).toBe("4.17.12");
    expect(w.forge.branches.get("main")?.get("package.json")).toBe(PACKAGE_JSON);

    const messages = await outbox(w);
    expect(messages).toHaveLength(1);
    const text = JSON.stringify(messages[0]?.blocks);
    expect(text).toContain("PUT /settings");
    expect(text).toContain("lodash.defaultsDeep");
    expect(text).toContain("rule active");
    expect(text).toContain("https://github.example/acme/ledgerly/pull/7");
    expect(buttonsOf(messages[0]?.blocks ?? [])).toEqual([]);
    expect(messages[0]?.incidentId).toMatch(/^inc_/);

    const quarantines = await w.h.call(w.h.a.IMMUNE_USER_TOKEN, "GET", `/v1/quarantines?applicationId=${w.h.a.IMMUNE_APP_ID}`);
    expect(quarantines.body.items).toHaveLength(1);
    expect(quarantines.body.items[0].scope).toEqual({ routes: ["/settings"], methods: ["PUT"] });

    const trail = await w.h.db.db.select().from(auditEvents).where(and(eq(auditEvents.tenantId, w.h.a.IMMUNE_TENANT_ID), eq(auditEvents.action, "exposure.respond")));
    expect(trail).toHaveLength(1);
    expect(JSON.stringify([trail, messages, imported.body])).not.toContain(GITHUB_TOKEN);
  });

  it("does nothing the second time the same inventory is imported", async () => {
    const again = await w.h.call(w.h.a.IMMUNE_USER_TOKEN, "POST", "/v1/inventory/import", { applicationId: w.h.a.IMMUNE_APP_ID, format: "package-lock", data: PACKAGE_LOCK });
    expect(again.body.exposuresCreated).toBe(0);
    expect(w.forge.pulls).toHaveLength(1);
    expect(immuneRules(w)).toHaveLength(1);
    expect(await outbox(w)).toHaveLength(1);
  });
});

describe("exposure response with the default authority", () => {
  let w: World;
  beforeAll(async () => {
    w = await createWorld();
    await authority(w, { "apply-external-waf-policies": { mode: "automatic" } });
    await publishInventory(w);
  });
  afterAll(() => closeWorld(w));

  it("asks before blocking, opens no pull request, and blocks at the firewall once an allowed Slack user approves", async () => {
    expect((await discoverExposure(w)).body.exposuresCreated).toBe(1);
    expect(immuneRules(w)).toHaveLength(0);
    expect(w.forge.pulls).toHaveLength(0);

    const [request] = await outbox(w);
    const text = JSON.stringify(request?.blocks);
    expect(text).toContain("waiting for approval");
    expect(text).toContain("authority for create-pull-requests is never");
    const buttons = buttonsOf(request?.blocks ?? []);
    expect(buttons.map((b) => b.action_id)).toEqual(["immune.approval.approve", "immune.approval.reject"]);
    const approve = buttons[0];
    if (!approve) throw new Error("no approve button");

    const stranger = await click(w, approve, request?.blocks ?? [], "U0STRANGER");
    expect(stranger.body).toMatchObject({ ok: false });
    expect(immuneRules(w)).toHaveLength(0);

    const approved = await click(w, approve, request?.blocks ?? []);
    expect(approved.body).toEqual({ ok: true, text: "Approval approved." });
    await until(async () => (await outbox(w)).length === 2);
    expect(immuneRules(w)).toHaveLength(1);
    const [, outcome] = await outbox(w);
    const after = JSON.stringify(outcome?.blocks);
    expect(after).toContain(`Approved by <@${APPROVER}>`);
    expect(after).toContain("rule active");
    expect(after).toContain("PUT /settings");
    expect(buttonsOf(outcome?.blocks ?? [])).toEqual([]);

    const replay = await click(w, approve, request?.blocks ?? []);
    expect(replay.body).toMatchObject({ ok: false, text: "Not applied: approval_already_decided" });
  });
});

describe("log source proposals reviewed from Slack", () => {
  let w: World;
  let t0: number;
  let seq = 0;
  beforeAll(async () => {
    w = await createWorld();
    await authority(w, { "apply-external-waf-policies": { mode: "automatic" } });
    t0 = Math.floor(w.h.clock.now / WINDOW_MS) * WINDOW_MS - 100 * WINDOW_MS;
  });
  afterAll(() => closeWorld(w));

  const record = (window: number, offset: number, hit: { ip: string; path?: string; status?: number; userAgent?: string }) => ({ ts: t0 + window * WINDOW_MS + (offset % 290) * 1000, ip: hit.ip, method: "GET", path: hit.path ?? "/", status: hit.status ?? 200, userAgent: hit.userAgent ?? CHROME, country: "AR", requestId: `ray_${++seq}` });
  const normalWindow = (window: number) => Array.from({ length: 300 }, (_, i) => record(window, i, { ip: `190.0.${i % 30}.${(i % 200) + 1}`, path: i % 10 === 0 ? "/login" : `/productos/${i % 7}`, status: i % 50 === 0 ? 404 : 200 }));

  it("submits a new proposal on its own, and one click approves, enforces and deploys it", async () => {
    const created = await w.h.call(w.h.a.IMMUNE_USER_TOKEN, "POST", "/v1/integrations/origin/log-drains", { applicationId: w.h.a.IMMUNE_APP_ID, detector: { proposeKinds: ["user-agent"], autoSubmit: true } });
    expect(created.status).toBe(201);
    const path = new URL(created.body.ingestUrl).pathname;
    const post = (records: unknown[]) => {
      const body = records.map((r) => JSON.stringify(r)).join("\n");
      return w.h.call(null, "POST", path, body, { "content-type": "application/x-ndjson", "x-vercel-signature": createHmac("sha1", created.body.secret).update(body).digest("hex") });
    };
    for (let window = 0; window < 14; window++) expect((await post(normalWindow(window))).status).toBe(202);
    const scanner = Array.from({ length: 150 }, (_, i) => record(14, i, { ip: `190.0.${i % 30}.${(i % 200) + 1}`, userAgent: "immune-demo-scanner/1.0", path: i % 2 === 0 ? "/.env" : "/.git/config", status: 404 }));
    await post([...normalWindow(14), ...scanner]);
    const closing = await post(normalWindow(15));
    expect(closing.body.proposals).toHaveLength(1);
    const policyId: string = closing.body.proposals[0].policyId;

    const [request] = await outbox(w);
    expect(request?.approvalId).toMatch(/^apr_/);
    expect(JSON.stringify(request?.blocks)).toContain("immune-demo-scanner");
    expect((await w.h.call(w.h.a.IMMUNE_USER_TOKEN, "GET", `/v1/policies/${policyId}`)).body.status).toBe("PENDING_APPROVAL");
    const buttons = buttonsOf(request?.blocks ?? []);
    expect(buttons.map((b) => b.action_id)).toEqual(["immune.approval.approve-activate", "immune.approval.reject"]);
    const approve = buttons[0];
    if (!approve) throw new Error("no approve button");
    expect(immuneRules(w)).toHaveLength(0);

    expect((await click(w, approve, request?.blocks ?? [])).body).toEqual({ ok: true, text: "Approval approved." });
    await until(async () => (await outbox(w)).length === 2);
    expect((await w.h.call(w.h.a.IMMUNE_USER_TOKEN, "GET", `/v1/policies/${policyId}`)).body.status).toBe("ENFORCING");
    expect(immuneRules(w)).toHaveLength(1);
    expect(JSON.stringify(immuneRules(w)[0])).toContain("immune-demo-scanner");
    const [, outcome] = await outbox(w);
    expect(JSON.stringify(outcome?.blocks)).toContain("rule active");
    expect(JSON.stringify(outcome?.blocks)).toContain("ENFORCING");

    // A later burst of the same origin folds into the open proposal: no second message.
    await post([...normalWindow(16), ...Array.from({ length: 150 }, (_, i) => record(16, i, { ip: "190.0.1.1", userAgent: "immune-demo-scanner/1.0", path: "/.env", status: 404 }))]);
    await post(normalWindow(17));
    expect(await outbox(w)).toHaveLength(2);
  });
});
