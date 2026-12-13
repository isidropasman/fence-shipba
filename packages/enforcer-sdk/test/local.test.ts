import type { BundledPolicy, EvaluationContext } from "@immune/policy-schema";
import { expect, it } from "vitest";
import { LocalNodeEnforcer } from "../src/local";
const policy: BundledPolicy = {
  id: "local",
  title: "local",
  revision: 1,
  priority: 1,
  mode: "enforce",
  category: "endpoint-quarantine",
  scope: { routes: ["/pay"] },
  action: { type: "quarantine" },
  onMissingContext: "no-match",
};
const ctx: EvaluationContext = { now: 0, request: { path: "/pay", method: "GET" } };
it("deploys and rolls back locally without accepting an invalid replacement", async () => {
  const node = new LocalNodeEnforcer();
  expect((await node.deployPolicy(policy)).ok).toBe(true);
  expect((await node.deployPolicy({ ...policy, scope: {} })).ok).toBe(false);
  expect((await node.getPolicyStatus("local")).status).toBe("active");
  expect(node.evaluate(ctx, "request").action).toBe("quarantine");
  await node.rollbackPolicy("local");
  expect(node.evaluate(ctx, "request").action).toBe("allow");
});
it("refuses fields without a data source", async () => {
  const node = new LocalNodeEnforcer();
  expect(
    await node.validatePolicy({
      ...policy,
      conditions: { field: "session.counters.count", operator: "gt", value: 3 },
    }),
  ).toMatchObject({ status: "unsupported", reasons: [expect.any(String)] });
});
it("closes only containment scopes on evaluation failure", () => {
  const node = new LocalNodeEnforcer();
  const bad: EvaluationContext = {
    ...ctx,
    request: {
      ...ctx.request,
      get query(): Record<string, string> {
        throw new Error("unavailable");
      },
    },
  };
  node.replace([
    policy,
    {
      ...policy,
      id: "normal",
      category: "application",
      scope: {},
      action: { type: "deny" },
      conditions: { field: "request.query.name", operator: "exists" },
    },
  ]);
  expect(node.evaluate(bad, "request").action).toBe("quarantine");
  bad.request.path = "/other";
  expect(node.evaluate(bad, "request").action).toBe("allow");
  expect(node.errors).toBe(2);
});
it("carries a session restriction across requests until its deadline without restricting other sessions", () => {
  const node = new LocalNodeEnforcer();
  node.replace([
    {
      ...policy,
      category: "incident-containment",
      action: { type: "restrict-session", durationSeconds: 1 },
      scope: { operations: ["write"] },
    },
  ]);
  const user = { ...ctx, identity: { sessionId: "one" } };
  expect(node.evaluate({ ...user, operation: { action: "write" } }, "operation").action).toBe(
    "restrict-session",
  );
  expect(node.evaluate({ ...user, now: 500 }, "identity").action).toBe("restrict-session");
  expect(node.evaluate({ ...user, now: 500, identity: { sessionId: "two" } }, "identity").action).toBe(
    "allow",
  );
  expect(node.evaluate({ ...user, now: 1000 }, "identity").action).toBe("allow");
});
it("does not change policy contents under an existing revision", async () => {
  const node = new LocalNodeEnforcer();
  expect((await node.deployPolicy(policy)).ok).toBe(true);
  expect((await node.deployPolicy({ ...policy })).ok).toBe(true);
  expect((await node.deployPolicy({ ...policy, mode: "shadow" })).ok).toBe(false);
  expect(node.evaluate(ctx, "request").action).toBe("quarantine");
});
