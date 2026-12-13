import { fork } from "node:child_process";
import { channel } from "node:diagnostics_channel";
import { once } from "node:events";
import { readdir, writeFile } from "node:fs/promises";
import { type IncomingMessage, type Server, type ServerResponse, createServer, request } from "node:http";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import type { BundledPolicy } from "@immune/policy-schema";
import { generateSigningKey } from "@immune/security";
import express from "express";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { type FastifyInstanceLike, ImmuneBlockedError, immune } from "../src/index";
import { close, listen, plane, quarantine } from "./plane";
let cp: Awaited<ReturnType<typeof plane>>;
let app: Server | undefined;
const wait = (fn: () => void) => vi.waitFor(fn, { timeout: 4000, interval: 25 });
const deny: BundledPolicy = {
  ...quarantine,
  id: "deny",
  category: "application",
  action: { type: "deny" },
  scope: {},
};
beforeEach(async () => {
  cp = await plane();
});
afterEach(async () => {
  if (app) await close(app);
  app = undefined;
  await immune.shutdown();
  await cp.cleanup();
});
it.each([
  ["--require", "cjs", "commonjs"],
  ["--import", "mjs", "esm"],
] as const)(
  "preloads Express via %s",
  async (flag, ext, mode) => {
    const { options, state } = cp;
    state.publish(1, [quarantine]);
    const child = fork(`test/child.${ext}`, {
      execArgv: [flag, "@immune/node/register"],
      env: {
        ...process.env,
        IMMUNE_API_KEY: options.apiKey,
        IMMUNE_APP_ID: options.applicationId,
        IMMUNE_CACHE_DIR: options.cacheDir,
        IMMUNE_CONTROL_PLANE_URL: options.controlPlaneUrl,
      },
    });
    try {
      const [port] = await once(child, "message", { signal: AbortSignal.timeout(4000) });
      await wait(() => expect(state.acks.some((a) => a.status === "active")).toBe(true));
      expect(state.registrations[0]?.moduleSystem).toBe(mode);
      expect(state.registrations[0]?.frameworks.some((f) => f.name === "express")).toBe(true);
      expect(state.registrations[0]?.dependencies.some((d) => d.name === "express" && d.direct)).toBe(true);
      const url = `http://127.0.0.1:${port}`;
      expect((await fetch(`${url}/restricted`)).status).toBe(503);
      expect(await (await fetch(`${url}/ok`)).json()).toMatchObject({ activeBundleRevision: 1 });
      await wait(() =>
        expect(state.batches.flatMap((b) => b.events).some((e) => e.sessionId?.startsWith("p_"))).toBe(true),
      );
    } finally {
      child.kill();
    }
  },
  10000,
);
it("swaps atomically, pauses, rotates keys and reports bad signatures, replay and invalid policies", async () => {
  const { state, options } = cp;
  state.publish(1, []);
  await immune.initialize(options);
  let count = 0;
  app = createServer(
    immune.wrapListener((_, res) => {
      count++;
      res.end("ok");
    }),
  );
  const url = await listen(app);
  expect((await fetch(`${url}/restricted`)).status).toBe(200);
  const signed = state.publish(2, [quarantine], { expiresAt: Date.now() - 1 });
  await wait(() => expect(immune.status().activeBundleRevision).toBe(2));
  const blocked = await fetch(`${url}/restricted`);
  expect(blocked.status).toBe(503);
  expect(blocked.headers.get("retry-after")).toBeTruthy();
  expect(await blocked.json()).toEqual({ error: "request_blocked", requestId: expect.any(String) });
  expect(count).toBe(1);
  expect((await fetch(`${url}/other`)).status).toBe(200);
  expect(immune.status().bundleStale).toBe(true);
  await wait(() => expect(state.beats.some((b) => b.activeBundleRevision === 2 && b.bundleStale)).toBe(true));
  state.next = { ...signed, signature: "wrong" };
  await wait(() => expect(state.acks.at(-1)?.reason).toBe("bad-signature"));
  state.next = signed;
  await wait(() => expect(state.acks.at(-1)?.reason).toBe("replayed-or-stale-revision"));
  state.publish(3, [{ ...quarantine, scope: {} }]);
  await wait(() => expect(state.acks.at(-1)?.reason).toBe("invalid-policy"));
  state.next = { nonsense: true };
  await wait(() => expect(state.acks.at(-1)?.reason).toBe("malformed-envelope"));
  expect((await fetch(`${url}/restricted`)).status).toBe(503);
  expect(state.polls.at(-1)).toBe(2);
  state.key = generateSigningKey();
  state.publish(4, [quarantine], { protectionPaused: true });
  await wait(() => expect(immune.status().protectionPaused).toBe(true));
  expect((await fetch(`${url}/restricted`)).status).toBe(200);
  await wait(() =>
    expect(state.batches.flatMap((b) => b.enforcement).some((r) => r.mode === "shadow" && !r.enforced)).toBe(
      true,
    ),
  );
});
it("loads a verified cache offline and rejects tampered cache data", async () => {
  cp.state.publish(1, [quarantine]);
  await immune.initialize(cp.options);
  await immune.shutdown();
  await close(cp.server);
  await immune.initialize(cp.options);
  app = createServer(immune.wrapListener((_, res) => res.end("ok")));
  const url = await listen(app);
  expect((await fetch(`${url}/restricted`)).status).toBe(503);
  await immune.shutdown();
  const [file] = await readdir(cp.options.cacheDir);
  await writeFile(join(cp.options.cacheDir, file!), JSON.stringify({ data: "{}", mac: "forged" }));
  await immune.initialize(cp.options);
  expect(immune.status().activeBundleRevision).toBe(0);
  expect(immune.status().cacheError).toBe(true);
});
it("isolates concurrent verified identities through express middleware, keeps secrets local and protects operations", async () => {
  cp.state.publish(1, [
    { ...deny, scope: { roles: ["reader"], operations: ["export"] } },
    { ...deny, id: "step", scope: { roles: ["guest"] }, action: { type: "require-step-up-auth" } },
  ]);
  await immune.initialize(cp.options);
  const web = express();
  web.use(immune.expressMiddleware());
  web.get("/users/:id", async (req, res) => {
    const n = Number(req.params.id);
    immune.setIdentity({
      userId: `secret-user-${n}`,
      sessionId: `secret-session-${n}`,
      tenantId: "secret-tenant",
      role: n === 99 ? "guest" : n % 2 ? "reader" : "owner",
    });
    await delay((n * 3) % 7);
    if (n === 101) immune.recordBusinessEvent({ action: "export" });
    if (!immune.protect("export", { resourceId: "secret-resource" }).ok) return;
    res.end("success");
  });
  let throws = 0;
  web.use((error: unknown, _req: express.Request, _res: express.Response, next: express.NextFunction) => {
    if (error instanceof ImmuneBlockedError) throws++;
    else next(error);
  });
  app = createServer(web);
  const url = await listen(app);
  const codes = await Promise.all(
    Array.from({ length: 30 }, async (_, n) => (await fetch(`${url}/users/${n}`)).status),
  );
  expect(codes).toEqual(codes.map((_, n) => (n % 2 ? 403 : 200)));
  const step = await fetch(`${url}/users/99`);
  expect(step.status).toBe(401);
  expect(step.headers.get("www-authenticate")).toBe("StepUp");
  expect((await fetch(`${url}/users/101`)).status).toBe(403);
  expect(throws).toBe(2);
  await wait(() =>
    expect(
      cp.state.batches.flatMap((b) => b.events).filter((e) => e.businessAction === "export"),
    ).toHaveLength(31),
  );
  expect(JSON.stringify(cp.state.batches)).not.toContain("secret-");
  expect(cp.state.batches.flatMap((b) => b.events).every((e) => e.normalizedRoute === "/users/:id")).toBe(
    true,
  );
});
it("rate limits and drops old telemetry during an outage", async () => {
  cp.state.fail = true;
  cp.state.publish(1, [
    { ...deny, action: { type: "rate-limit", rateLimit: { key: "ip", windowSeconds: 30, limit: 1 } } },
  ]);
  await immune.initialize({ ...cp.options, queueCapacity: 5 });
  app = createServer(immune.wrapListener((_, res) => res.end()));
  const url = await listen(app);
  expect((await fetch(url)).status).toBe(200);
  for (let i = 0; i < 12; i++) expect((await fetch(url)).status).toBe(429);
  expect(immune.status().queueDepth).toBe(5);
  expect(immune.status().droppedEventsTotal).toBeGreaterThan(10);
});
it("delivers chunked, malformed, oversized, multipart, streamed and aborted bodies", async () => {
  cp.state.publish(1, [
    { ...deny, conditions: { field: "request.bodyKeys", operator: "contains", value: "forbidden" } },
  ]);
  await immune.initialize(cp.options);
  let aborted = false;
  app = createServer(
    immune.wrapListener((req, res) => {
      req.on("aborted", () => {
        aborted = true;
      });
      req.on("error", () => {});
      req.pipe(res);
    }),
  );
  const url = await listen(app);
  const json = "application/json";
  async function post(data: string, contentType = json, chunked = false) {
    const req = request(url, {
      method: "POST",
      headers: {
        "content-type": contentType,
        ...(chunked ? {} : { "content-length": Buffer.byteLength(data) }),
      },
    });
    const response = once(req, "response");
    for (let i = 0; i < data.length; i += 2048) req.write(data.slice(i, i + 2048));
    req.end();
    const [res] = await response;
    let body = "";
    for await (const part of res) body += part;
    return { status: res.statusCode, body };
  }
  expect((await post('{"forbidden":"secret"}', json, true)).status).toBe(403);
  for (const [type, data, chunked] of [
    [json, '{"ok":true}', true],
    [json, "{broken", false],
    [json, JSON.stringify({ data: "a".repeat(60000) }), true],
    [json, JSON.stringify({ forbidden: "a".repeat(200000) }), true],
    [json, "x".repeat(150000), false],
    ["multipart/form-data; boundary=foo", "--foo\r\nabc\r\n--foo--", false],
    ["application/octet-stream", "x".repeat(200000), true],
  ] as const) {
    expect(await post(data, type, chunked)).toEqual({ status: 200, body: data });
  }
  const partial = request(url, { method: "POST", headers: { "content-type": "application/octet-stream" } });
  partial.on("error", () => {});
  partial.write("partial");
  await once(partial, "response");
  partial.destroy();
  await wait(() => expect(aborted).toBe(true));
  expect((await post("{}")).status).toBe(200);
}, 10000);
it("contains blocked errors from asynchronous native HTTP listeners", async () => {
  cp.state.publish(1, [{ ...deny, scope: { operations: ["write"] } }]);
  await immune.initialize({ ...cp.options, autoInstrument: true });
  app = createServer(async (req, res) => {
    await delay(2);
    if (req.url === "/write") immune.recordBusinessEvent({ action: "write" });
    res.end("ok");
  });
  const url = await listen(app);
  expect((await fetch(`${url}/write`)).status).toBe(403);
  expect(await (await fetch(`${url}/read`)).text()).toBe("ok");
});
it("feeds the runtime scorer and removes risk context when the profile disappears", async () => {
  const policy: BundledPolicy = {
    ...deny,
    conditions: { field: "session.riskScore", operator: "gt", value: 0 },
  };
  const stat = { median: 1, mad: 1, p95: 5, p99: 10, n: 100 };
  const profile = {
    baselineId: "production",
    baselineRevision: 1,
    generatedAt: Date.now(),
    minSessionsForConfidence: 30,
    cohorts: {},
    sensitiveOperations: {},
    application: {
      sessions: 100,
      events: 100,
      knownOperations: ["GET /known"],
      transitions: {},
      eventsPerMinute: stat,
      eventsPerSession: stat,
      sensitiveOpsPerSession: stat,
      distinctResourcesPerSession: stat,
      responseBytesPerSession: stat,
      errorRate: stat,
      activeHoursUtc: Array(24).fill(10),
    },
  };
  cp.state.publish(1, [policy], { behaviorProfile: profile });
  await immune.initialize(cp.options);
  app = createServer(
    immune.wrapListener((_, res) => {
      immune.setIdentity({ sessionId: "s", userId: "u" });
      res.end("ok");
    }),
  );
  const url = await listen(app);
  expect((await fetch(`${url}/unexpected`)).status).toBe(403);
  await wait(() =>
    expect(cp.state.batches.flatMap((b) => b.enforcement).at(-1)?.riskSignals).toContain("unseen-operation"),
  );
  cp.state.publish(2, [policy]);
  await wait(() => expect(immune.status().activeBundleRevision).toBe(2));
  expect((await fetch(`${url}/unexpected`)).status).toBe(200);
});
it("inspects JSON before Express consumes it and retains context through body parser callbacks", async () => {
  cp.state.publish(1, [
    { ...deny, conditions: { field: "request.bodyKeys", operator: "contains", value: "reject" } },
    { ...deny, id: "operation", scope: { operations: ["write"] } },
  ]);
  await immune.initialize({ ...cp.options, autoInstrument: true });
  const web = express();
  web.use(express.json());
  let runs = 0;
  web.post("/json", (req, res) => {
    runs++;
    if (req.body.action && !immune.protect(req.body.action).ok) return;
    res.json(req.body);
  });
  app = createServer(web);
  const url = await listen(app);
  const post = (data: unknown) =>
    fetch(`${url}/json`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(data),
    });
  expect((await post({ reject: 1 })).status).toBe(403);
  expect(runs).toBe(0);
  expect((await post({ action: "write" })).status).toBe(403);
  expect(await (await post({ safe: "ok" })).json()).toEqual({ safe: "ok" });
  expect(runs).toBe(2);
});
it("delivers an aborted JSON stream to application abort listeners even during inspection", async () => {
  cp.state.publish(1, [
    { ...deny, conditions: { field: "request.bodyKeys", operator: "contains", value: "reject" } },
  ]);
  await immune.initialize(cp.options);
  let delivered = false;
  let aborted = false;
  app = createServer(
    immune.wrapListener((req) => {
      delivered = true;
      req.on("aborted", () => {
        aborted = true;
      });
      req.on("error", () => {});
    }),
  );
  const url = await listen(app);
  const partial = request(url, { method: "POST", headers: { "content-type": "application/json" } });
  partial.on("error", () => {});
  const incoming = once(app, "connection");
  partial.write('{"partial":');
  const [socket] = await incoming;
  await once(socket, "data");
  partial.destroy();
  await wait(() => expect(delivered).toBe(true));
  expect(aborted).toBe(true);
});
it("retries a lost active acknowledgement and reports a verified cached revision after re-registration", async () => {
  cp.state.failActiveAck = true;
  cp.state.publish(1, [quarantine]);
  await immune.initialize(cp.options);
  await wait(() => expect(cp.state.acks.map((a) => a.status)).toEqual(["received", "active", "active"]));
  await immune.shutdown();
  await immune.initialize(cp.options);
  expect(cp.state.polls.at(-1)).toBe(1);
  expect(cp.state.acks.at(-1)).toMatchObject({ revision: 1, status: "active" });
  expect(cp.state.acks).toHaveLength(4);
});
it("reports stream sizes without collecting payloads or query values", async () => {
  cp.state.publish(1, []);
  await immune.initialize(cp.options);
  app = createServer(immune.wrapListener((req, res) => req.pipe(res)));
  const url = await listen(app);
  const req = request(`${url}/users/123?token=secret-query`, { method: "POST" });
  const response = once(req, "response");
  req.write("secret-stream");
  req.end("!");
  const [res] = await response;
  res.resume();
  await once(res, "end");
  await wait(() =>
    expect(cp.state.batches.flatMap((b) => b.events)[0]).toMatchObject({
      normalizedRoute: "/users/:id",
      requestSize: 14,
      responseSize: 14,
    }),
  );
  expect(JSON.stringify(cp.state.batches)).not.toContain("secret-");
});

it("derives a stable origin pseudosession, surfaces brute force and payload signals, and never exports raw values", async () => {
  await immune.initialize(cp.options);
  app = createServer(
    immune.wrapListener((_, res) => {
      res.statusCode = 401;
      res.end("no");
    }),
  );
  const url = await listen(app);
  const events = () => cp.state.batches.flatMap((b) => b.events);

  // Same origin repeated failed logins: one stable pseudosession that reaches high risk.
  for (let i = 0; i < 12; i++) await fetch(`${url}/api/login?x=1`, { headers: { "user-agent": "brute/1.0" } });
  await wait(() => expect(events().filter((e) => e.riskLevel === "high")).not.toHaveLength(0));
  const originEvents = events().filter((e) => e.sessionId && e.normalizedRoute === "/api/login");
  expect(new Set(originEvents.map((e) => e.sessionId)).size).toBe(1);
  expect(events().some((e) => e.riskSignals?.includes("auth-failure-streak"))).toBe(true);

  // A different user agent is a different origin, and a non-auth route never trips the streak.
  await fetch(`${url}/api/login`, { headers: { "user-agent": "other/2.0" } });
  await fetch(`${url}/search?q=apple`, { headers: { "user-agent": "brute/1.0" } });
  await wait(() => expect(new Set(events().filter((e) => e.normalizedRoute === "/api/login").map((e) => e.sessionId)).size).toBe(2));

  // Payload signatures become codes on the event; the payload value itself never leaves.
  await fetch(`${url}/search?q=${encodeURIComponent("' or 1=1--")}`, { headers: { "user-agent": "brute/1.0" } });
  await wait(() => expect(events().some((e) => e.riskSignals?.some((s) => s.startsWith("sqli-")))).toBe(true));
  expect(JSON.stringify(cp.state.batches)).not.toContain("or 1=1");

  // Encoded traversal collapses to the canonical route before the event leaves the process.
  await fetch(`${url}/ftp/%2e%2e%2fetc/passwd`, { headers: { "user-agent": "brute/1.0" } });
  await wait(() => expect(events().some((e) => e.normalizedRoute === "/etc/passwd")).toBe(true));

  // The address only ever feeds the pseudonym hash.
  expect(JSON.stringify(cp.state.batches)).not.toContain("127.0.0.1");
});

it.each([
  ["auto-registered through fastify.initialization", true],
  ["registered explicitly as a plugin", false],
] as const)("reports the Fastify route template when the hook is %s", async (_name, auto) => {
  type OnRequest = Parameters<FastifyInstanceLike["addHook"]>[1];
  const hooks: OnRequest[] = [];
  const instance: FastifyInstanceLike = { addHook: (_event, hook) => hooks.push(hook) };
  cp.state.publish(1, []);
  await immune.initialize({ ...cp.options, autoInstrument: auto });
  if (auto) channel("fastify.initialization").publish({ fastify: instance });
  immune.fastifyPlugin()(instance, {}, () => {});
  expect(hooks).toHaveLength(1);
  const listener = (req: IncomingMessage, res: ServerResponse) => {
    const matched = req.url?.startsWith("/v1/accounts/");
    for (const hook of hooks)
      hook({ raw: req, routeOptions: { url: matched ? "/v1/accounts/:slug" : undefined } }, {}, () => {});
    res.statusCode = matched ? 200 : 404;
    res.end("ok");
  };
  app = createServer(auto ? listener : immune.wrapListener(listener));
  const url = await listen(app);
  await fetch(`${url}/v1/accounts/acme`);
  await fetch(`${url}/missing/42`);
  // With auto-instrumentation the in-process control plane is observed too, so the list is not exact.
  await wait(() => {
    const seen = cp.state.batches.flatMap((b) => b.events).map((e) => [e.normalizedRoute, e.statusCode]);
    expect(seen).toContainEqual(["/v1/accounts/:slug", 200]);
    expect(seen).toContainEqual(["/missing/:id", 404]);
    expect(seen).not.toContainEqual(["/v1/accounts/acme", 200]);
  });
});

/** fetch() resolves dot segments before sending; these requests must reach the server exactly as written. */
const rawGet = (url: string, path: string, headers: Record<string, string> = {}) =>
  new Promise<{ status: number; body: string }>((resolve, reject) => {
    const target = new URL(url);
    const req = request({ host: target.hostname, port: target.port, path, headers }, (res) => {
      let body = "";
      res.on("data", (chunk) => {
        body += chunk;
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
    req.end();
  });

it("blocks a route rule under both readings of a path with dot segments", async () => {
  cp.state.publish(1, [
    { ...deny, id: "deny-admin", scope: { routes: ["/admin/*"] } },
    { ...deny, id: "deny-secret", scope: { routes: ["/files/secret"] } },
  ]);
  await immune.initialize(cp.options);
  const web = express();
  web.use(immune.expressMiddleware());
  const admin = express.Router();
  admin.get("/users/:a/:b/:c", (_req, res) => res.send("admin handler"));
  web.use("/admin", admin);
  web.use((_req, res) => res.send("public"));
  app = createServer(immune.wrapListener(web));
  const url = await listen(app);

  // Express routes these to the admin router without resolving the dot segments.
  expect((await rawGet(url, "/admin/users/%2e%2e/%2e%2e/public")).status).toBe(403);
  expect((await rawGet(url, "/admin/users/../../public")).status).toBe(403);
  // A handler that resolves them (a static file server) would serve the protected file.
  expect((await rawGet(url, "/files/x/%2e%2e/secret")).status).toBe(403);
  expect((await rawGet(url, "/files/x/../secret")).status).toBe(403);
  expect(await rawGet(url, "/public")).toEqual({ status: 200, body: "public" });
});

it("keeps one origin session per client behind a proxy when trustProxy is set", async () => {
  cp.state.publish(1, []);
  await immune.initialize({ ...cp.options, trustProxy: true });
  app = createServer(immune.wrapListener((_req, res) => res.end("ok")));
  const url = await listen(app);
  await rawGet(url, "/a", { "x-forwarded-for": "203.0.113.7, 10.0.0.1", "user-agent": "same-agent" });
  await rawGet(url, "/b", { "x-forwarded-for": "203.0.113.7", "user-agent": "same-agent" });
  await rawGet(url, "/c", { "x-forwarded-for": "198.51.100.9", "user-agent": "same-agent" });
  const sessionOf = (route: string) => cp.state.batches.flatMap((b) => b.events).find((e) => e.normalizedRoute === route)?.sessionId;
  await wait(() => expect(sessionOf("/c")).toBeDefined());
  expect(sessionOf("/a")).toBe(sessionOf("/b"));
  expect(sessionOf("/c")).not.toBe(sessionOf("/a"));
  expect(JSON.stringify(cp.state.batches)).not.toContain("203.0.113.7");
});
