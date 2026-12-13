import { createServer } from "node:http";
import { once } from "node:events";
import { expect, it } from "vitest";
import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { CloudflareEnforcer, translateCloudflare } from "../src/index";

it("translates endpoint quarantines to path and method expressions without widening to the zone", () => {
  const quarantine: SecurityPolicy = {
    id: "q1",
    revision: 1,
    title: "Quarantine",
    mode: "enforce",
    category: "endpoint-quarantine",
    action: { type: "quarantine" },
    scope: { methods: ["GET"], routes: ["/Invoices/Export"] },
    priority: 500,
    onMissingContext: "no-match",
  };
  expect(translateCloudflare(quarantine)).toEqual({
    status: "translated",
    expression: 'http.request.method in {"GET" "HEAD"} and lower(http.request.uri.path) in {"/invoices/export" "/invoices/export/"}',
  });
  expect(translateCloudflare({ ...quarantine, scope: { routes: ["/invoices/:id/export", "/files/*"] } })).toEqual({
    status: "translated",
    expression:
      '((lower(http.request.uri.path) wildcard "/invoices/*/export" or lower(http.request.uri.path) wildcard "/invoices/*/export/") or lower(http.request.uri.path) wildcard "/files/*")',
  });
  expect(translateCloudflare({ ...quarantine, scope: { routes: ["/x"], sessionIds: ["s"] } }).status).toBe("unsupported");
  expect(translateCloudflare({ ...quarantine, scope: { routes: ['/users"or(true)'] } }).status).toBe("unsupported");
  expect(translateCloudflare({ ...quarantine, scope: {} }).status).not.toBe("translated");
});
const policy: SecurityPolicy = {
  id: "p1",
  revision: 1,
  title: "Test",
  conditions: { field: "request.method", operator: "equals", value: "POST" },
  mode: "enforce",
  category: "application",
  action: { type: "deny" },
  scope: {},
  priority: 500,
  onMissingContext: "no-match",
};
it("Cloudflare HTTP adapter only: deployment, idempotence, drift, rollback and foreign ownership", async () => {
  const foreign = { id: "customer", ref: "custom", name: "custom", active: true, action: "skip" };
  const rules: Record<string, unknown>[] = [foreign];
  let writes = 0;
  const server = createServer(async (req, res) => {
    res.setHeader("Content-Type", "application/json");
    const send = (value: unknown) => res.end(JSON.stringify(value));
    if (req.headers.authorization !== "Bearer test") return res.writeHead(403).end();
    const path = req.url;
    let raw = "";
    for await (const chunk of req) raw += String(chunk);
    const body: Record<string, unknown> = raw ? JSON.parse(raw) : {};
    const root = "/client/v4/zones/zone";
    if (path === root) return send({ success: true, result: { plan: { name: "Pro Plan" } } });
    const result = { id: "set", rules };
    if (path === `${root}/rulesets/phases/http_request_firewall_custom/entrypoint` && req.method === "GET")
      return send({ success: true, result });
    const endpoint = `${root}/rulesets/set/rules`;
    if (path === endpoint && req.method === "POST") {
      writes++;
      rules.push({ ...body, id: "owned" });
      return send({ success: true, result });
    }
    if (path === `${endpoint}/owned` && req.method === "PATCH") {
      writes++;
      rules[1] = { ...body, id: "owned" };
      return send({ success: true, result });
    }
    if (path === `${endpoint}/owned` && req.method === "DELETE") {
      writes++;
      rules.splice(1, 1);
      return send({ success: true, result });
    }
    res.writeHead(404).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    if (!address || typeof address === "string") throw Error();
    const adapter = new CloudflareEnforcer({
      zoneId: "zone",
      token: "test",
      fetch: async (url, opts) => {
        const u = new URL(String(url));
        return fetch(`http://127.0.0.1:${address.port}${u.pathname}${u.search}`, opts);
      },
    });
    expect(await adapter.capabilities()).toMatchObject({ ruleLimit: 20, permissions: ["rulesets:read"] });
    expect(await adapter.getPolicyStatus(policy.id)).toMatchObject({ status: "absent" });
    for (const change of [
      { conditions: { field: "request.bodyKeys", operator: "intersects" as const, value: ["x"] } },
      { scope: { routes: ["/users"], roles: ["admin"] } },
      { conditions: undefined },
      { expiresAt: 1 },
      { mode: "shadow" as const },
    ]) {
      expect((await adapter.validatePolicy({ ...policy, ...change })).status).toBe("unsupported");
      expect((await adapter.deployPolicy({ ...policy, ...change })).ok).toBe(false);
    }
    expect(writes).toBe(0);
    for (let i = 0; i < 2; i++)
      expect(await adapter.deployPolicy(policy)).toMatchObject({ ok: true, resourceId: "owned" });
    expect(writes).toBe(1);
    expect((await adapter.reconcile(policy)).status).toBe("active");
    const owned = rules[1];
    if (!owned) throw Error();
    owned.expression = "false";
    expect((await adapter.reconcile(policy)).status).toBe("drifted");
    expect((await adapter.deployPolicy({ ...policy, revision: 2 })).ok).toBe(true);
    expect((await adapter.rollbackPolicy("p1")).ok).toBe(true);
    expect((await adapter.rollbackPolicy("p1")).ok).toBe(true);
    expect(rules).toEqual([foreign]);
    expect((await adapter.getPolicyStatus("p1")).status).toBe("absent");
    rules.push({ ...foreign, ref: "immune:p1", name: "immune:p1" });
    expect((await adapter.rollbackPolicy("p1")).ok).toBe(false);
    expect(rules).toHaveLength(2);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
