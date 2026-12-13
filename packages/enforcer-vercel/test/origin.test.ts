import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { expect, it } from "vitest";
import { VercelEnforcer, translateVercel } from "../src/index";

const deny = (over: Partial<SecurityPolicy>): SecurityPolicy => ({
  id: "origin",
  revision: 1,
  title: "Origin",
  mode: "enforce",
  category: "application",
  action: { type: "deny" },
  scope: {},
  priority: 500,
  onMissingContext: "no-match",
  ...over,
});

it("translates named query-parameter conditions into Vercel query conditions", () => {
  expect(translateVercel(deny({ conditions: { field: "request.query.annotation", operator: "exists" } }))).toEqual({
    status: "translated",
    groups: [{ conditions: [{ type: "query", key: "annotation", op: "ex" }] }],
  });
  expect(
    translateVercel(
      deny({
        scope: { routes: ["/artifact"], methods: ["GET"] },
        conditions: { field: "request.query.annotation", operator: "exists" },
      }),
    ),
  ).toEqual({
    status: "translated",
    groups: [
      {
        conditions: [
          { type: "path", op: "re", value: "^/[aA][rR][tT][iI][fF][aA][cC][tT]/?$" },
          { type: "method", op: "inc", value: ["GET", "HEAD"] },
          { type: "query", key: "annotation", op: "ex" },
        ],
      },
    ],
  });
  const unsupported: Partial<SecurityPolicy>[] = [
    { conditions: { field: "request.query.annotation", operator: "starts-with", value: "a" } },
    { conditions: { field: "request.query.annotation", operator: "in", value: ["a"] } },
    { conditions: { field: "request.query.annotation", operator: "exists" }, action: { type: "alert" } },
    { conditions: { any: [{ field: "request.query.annotation", operator: "exists" }] } },
  ];
  for (const over of unsupported) expect(translateVercel(deny(over)).status, JSON.stringify(over)).toBe("unsupported");
});

it("translates country, IP, AS number and user-agent conditions into project-wide Vercel conditions", () => {
  expect(translateVercel(deny({ conditions: { field: "request.country", operator: "in", value: ["CN", "HK"] } }))).toEqual({
    status: "translated",
    groups: [{ conditions: [{ type: "geo_country", op: "inc", value: ["CN", "HK"] }] }],
  });
  expect(translateVercel(deny({ conditions: { field: "request.country", operator: "not-equals", value: "AR" } }))).toEqual({
    status: "translated",
    groups: [{ conditions: [{ type: "geo_country", op: "neq", value: "AR" }] }],
  });
  expect(
    translateVercel(
      deny({
        conditions: {
          all: [
            { field: "request.ip", operator: "in-cidr", value: ["203.0.113.0/24", "2001:DB8::/32"] },
            { field: "request.asn", operator: "not-in", value: ["7303"] },
            { field: "request.userAgent", operator: "contains", value: 'curl "x"\\' },
            { field: "request.ip", operator: "equals", value: "198.51.100.7" },
          ],
        },
      }),
    ),
  ).toEqual({
    status: "translated",
    groups: [
      {
        conditions: [
          { type: "ip_address", op: "inc", value: ["203.0.113.0/24", "2001:db8::/32"] },
          { type: "geo_as_number", op: "ninc", value: ["7303"] },
          { type: "user_agent", op: "sub", value: 'curl "x"\\' },
          { type: "ip_address", op: "eq", value: "198.51.100.7" },
        ],
      },
    ],
  });
});

it("combines origin conditions with every route and the method scope", () => {
  const method = { type: "method", op: "inc", value: ["POST"] };
  const country = { type: "geo_country", op: "eq", value: "CN" };
  expect(
    translateVercel(
      deny({
        scope: { routes: ["/login", "/api/*"] },
        conditions: {
          all: [
            { field: "request.method", operator: "equals", value: "POST" },
            { field: "request.country", operator: "equals", value: "CN" },
          ],
        },
      }),
    ),
  ).toEqual({
    status: "translated",
    groups: [
      { conditions: [{ type: "path", op: "re", value: "^/[lL][oO][gG][iI][nN]/?$" }, method, country] },
      { conditions: [{ type: "path", op: "re", value: "^/[aA][pP][iI]/.*$" }, method, country] },
    ],
  });
});

it("refuses rules with no condition at all and origin conditions it cannot express exactly", () => {
  const unsupported: Partial<SecurityPolicy>[] = [
    {},
    { conditions: { any: [{ field: "request.country", operator: "equals", value: "CN" }] } },
    { conditions: { not: { field: "request.country", operator: "equals", value: "CN" } } },
    { conditions: { all: [{ any: [{ field: "request.country", operator: "equals", value: "CN" }] }] } },
    { conditions: { field: "request.country", operator: "in", value: [] } },
    { conditions: { field: "request.country", operator: "exists" } },
    { conditions: { field: "request.country", operator: "starts-with", value: "CN" } },
    { conditions: { field: "request.userAgent", operator: "not-equals", value: "curl" } },
    { conditions: { field: "request.userAgent", operator: "in", value: ["curl"] } },
    { conditions: { field: "request.ip", operator: "equals", value: "not-an-address" } },
    { conditions: { field: "request.country", operator: "equals", value: "CN" }, action: { type: "alert" } },
    { conditions: { field: "request.country", operator: "equals", value: "CN" }, mode: "shadow" },
    { conditions: { all: [{ field: "request.country", operator: "equals", value: "CN" }, { field: "identity.role", operator: "equals", value: "admin" }] } },
  ];
  for (const over of unsupported) expect(translateVercel(deny(over)).status, JSON.stringify(over)).toBe("unsupported");
  expect(translateVercel(deny({ conditions: { field: "request.ip", operator: "in-cidr", value: ["10.0.0.1/8"] } })).status).toBe("invalid");
  expect(translateVercel(deny({ conditions: { field: "request.country", operator: "equals", value: "China" } })).status).toBe("invalid");
});

it("deploys an origin rule, recognises it as its own and reports edits made outside as drift", async () => {
  const rules: Record<string, unknown>[] = [];
  const edge = new VercelEnforcer({
    projectId: "prj",
    token: "test",
    fetch: async (_url, init) => {
      if (init?.method === "PATCH") {
        const body: { action?: string; value?: Record<string, unknown> } = JSON.parse(String(init.body));
        if (body.action === "rules.insert" && body.value) rules.push({ ...body.value, id: "r1" });
        if (body.action === "rules.remove") rules.length = 0;
        return Response.json({});
      }
      return Response.json({ firewallEnabled: true, rules });
    },
  });
  const policy = deny({
    conditions: {
      all: [
        { field: "request.country", operator: "not-in", value: ["AR"] },
        { field: "request.ip", operator: "in-cidr", value: ["203.0.113.0/24"] },
      ],
    },
  });
  expect(await edge.deployPolicy(policy)).toMatchObject({ ok: true, resourceId: "r1", status: "active" });
  expect(rules[0]).toMatchObject({
    action: { mitigate: { action: "deny" } },
    conditionGroup: [
      { conditions: [{ type: "geo_country", op: "ninc", value: ["AR"] }, { type: "ip_address", op: "inc", value: ["203.0.113.0/24"] }] },
    ],
  });
  expect((await edge.reconcile(policy)).status).toBe("active");
  const stored = rules[0];
  if (!stored) throw new Error("rule was not stored");
  stored.conditionGroup = [{ conditions: [{ type: "geo_country", op: "ninc", value: ["AR", "CN"] }] }];
  expect((await edge.reconcile(policy)).status).toBe("drifted");
  expect((await edge.rollbackPolicy(policy.id)).ok).toBe(true);
  expect(rules).toEqual([]);
});
