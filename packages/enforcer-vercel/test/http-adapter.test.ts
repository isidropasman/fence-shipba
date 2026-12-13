import { createServer } from "node:http";
import { once } from "node:events";
import { expect, it } from "vitest";
import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { VercelEnforcer, ruleName, translateVercel } from "../src/index";

it("translates endpoint quarantines to path and method conditions without widening to the project", () => {
  const quarantine: SecurityPolicy = {
    id: "q1",
    revision: 1,
    title: "Quarantine",
    mode: "enforce",
    category: "endpoint-quarantine",
    action: { type: "quarantine" },
    scope: { methods: ["GET"], routes: ["/invoices/:id/export", "/files/*"] },
    priority: 500,
    onMissingContext: "no-match",
  };
  const method = { type: "method", op: "inc", value: ["GET", "HEAD"] };
  expect(translateVercel(quarantine)).toEqual({
    status: "translated",
    groups: [
      { conditions: [{ type: "path", op: "re", value: "^/[iI][nN][vV][oO][iI][cC][eE][sS]/[^/]+/[eE][xX][pP][oO][rR][tT]/?$" }, method] },
      { conditions: [{ type: "path", op: "re", value: "^/[fF][iI][lL][eE][sS]/.*$" }, method] },
    ],
  });
  expect(translateVercel({ ...quarantine, scope: { routes: ["/x"], sessionIds: ["s"] } }).status).toBe("unsupported");
  expect(ruleName("a.b")).not.toBe(ruleName("a:b"));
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
it("Vercel HTTP adapter only: deployment, idempotence, drift, rollback and foreign ownership", async () => {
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
    if (path === "/v2/teams/team") return send({ billing: { plan: "pro" } });
    const root = "/v1/security/firewall/config";
    const query = "?projectId=project&teamId=team";
    if (path === `${root}/active${query}` && req.method === "GET")
      return send({ firewallEnabled: true, rules });
    if (path === root + query && req.method === "PATCH") {
      writes++;
      if (body.action === "rules.insert" && body.id === null && typeof body.value === "object") {
        rules.push({ ...body.value, id: "owned", valid: true });
        return send({});
      }
      if (body.action === "rules.remove" && body.id === "owned" && body.value === null) {
        rules.splice(1, 1);
        return send({});
      }
    }
    res.writeHead(404).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    if (!address || typeof address === "string") throw Error();
    const adapter = new VercelEnforcer({
      teamId: "team",
      projectId: "project",
      token: "test",
      fetch: async (url, opts) => {
        const u = new URL(String(url));
        return fetch(`http://127.0.0.1:${address.port}${u.pathname}${u.search}`, opts);
      },
    });
    expect(await adapter.capabilities()).toMatchObject({ ruleLimit: 40, permissions: ["firewall:read"] });
    expect(await adapter.getPolicyStatus(policy.id)).toMatchObject({ status: "absent" });
    for (const change of [
      { conditions: { field: "request.bodyKeys", operator: "intersects" as const, value: ["x"] } },
      { scope: { routes: ["/users"], roles: ["admin"] } },
      { scope: { routes: ["/users(.*)"] } },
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
    owned.active = false;
    expect((await adapter.reconcile(policy)).status).toBe("drifted");
    expect((await adapter.deployPolicy({ ...policy, revision: 2 })).ok).toBe(false);
    expect((await adapter.rollbackPolicy("p1")).ok).toBe(true);
    expect((await adapter.rollbackPolicy("p1")).ok).toBe(true);
    expect(rules).toEqual([foreign]);
    expect((await adapter.getPolicyStatus("p1")).status).toBe("absent");
    rules.push({ ...foreign, ref: "immune-p1-f64551fcd6f0", name: "immune-p1-f64551fcd6f0" });
    expect((await adapter.rollbackPolicy("p1")).ok).toBe(false);
    expect(rules).toHaveLength(2);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
