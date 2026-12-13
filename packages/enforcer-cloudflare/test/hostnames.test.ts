import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { expect, it } from "vitest";
import { CloudflareEnforcer } from "../src/index";

const policy: SecurityPolicy = {
  id: "host-scope",
  revision: 1,
  title: "Host scope",
  mode: "enforce",
  category: "application",
  action: { type: "deny" },
  scope: {},
  conditions: { field: "request.userAgent", operator: "contains", value: "sqlmap" },
  priority: 500,
  onMissingContext: "no-match",
};

function fakeZone() {
  const rules: Record<string, unknown>[] = [];
  const fetchImpl: typeof fetch = async (_url, init) => {
    if (init?.method === "POST") rules.push({ id: `r${rules.length + 1}`, ...JSON.parse(String(init.body)) });
    return new Response(JSON.stringify({ success: true, result: { id: "rs1", rules } }), { status: 200 });
  };
  return { rules, fetchImpl };
}

it("confines every rule to the configured hostnames of a shared zone", async () => {
  const zone = fakeZone();
  const edge = new CloudflareEnforcer({ zoneId: "z", token: "t", hostnames: ["Test.Example.com"], fetch: zone.fetchImpl });
  expect(await edge.deployPolicy(policy)).toMatchObject({ ok: true });
  expect(zone.rules[0]?.expression).toBe('http.host in {"test.example.com"} and (http.user_agent contains "sqlmap")');
});

it("refuses to deploy when a configured hostname could alter the expression", async () => {
  for (const hostnames of [[], ['a.com"} or (true', "b.com"], ["*.example.com"], ["nodot"]]) {
    const zone = fakeZone();
    const edge = new CloudflareEnforcer({ zoneId: "z", token: "t", hostnames, fetch: zone.fetchImpl });
    expect(await edge.deployPolicy(policy)).toMatchObject({ ok: false });
    expect(await edge.validatePolicy(policy)).toMatchObject({ status: "unsupported" });
    expect(zone.rules).toHaveLength(0);
  }
});
