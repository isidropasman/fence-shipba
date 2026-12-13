import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { expect, it } from "vitest";
import { VercelEnforcer, translateVercel } from "../src/index";

const deny = (over: Partial<SecurityPolicy>): SecurityPolicy => ({
  id: "cve-2026-27979",
  revision: 1,
  title: "Block the next-resume header",
  mode: "enforce",
  category: "global-vulnerability",
  action: { type: "deny" },
  scope: {},
  priority: 500,
  onMissingContext: "no-match",
  ...over,
});
const header = (operator: "exists" | "equals" | "contains", value?: string, name = "next-resume") =>
  deny({ conditions: { field: `request.headers.${name}`, operator, value } });

it("translates a header match into a Vercel header condition keyed by the lower-case name", () => {
  expect(translateVercel(header("exists"))).toEqual({
    status: "translated",
    groups: [{ conditions: [{ type: "header", key: "next-resume", op: "ex" }] }],
  });
  expect(translateVercel(header("equals", "1", "Next-Resume"))).toEqual({
    status: "translated",
    groups: [{ conditions: [{ type: "header", key: "next-resume", op: "eq", value: "1" }] }],
  });
  expect(translateVercel(header("contains", "evil", "x-forwarded-host"))).toEqual({
    status: "translated",
    groups: [{ conditions: [{ type: "header", key: "x-forwarded-host", op: "sub", value: "evil" }] }],
  });
});

it("combines a header match with the route and method scope", () => {
  expect(translateVercel({ ...header("exists"), scope: { methods: ["POST"], routes: ["/api/*"] } })).toEqual({
    status: "translated",
    groups: [
      {
        conditions: [
          { type: "path", op: "re", value: "^/[aA][pP][iI]/.*$" },
          { type: "method", op: "inc", value: ["POST"] },
          { type: "header", key: "next-resume", op: "ex" },
        ],
      },
    ],
  });
});

it("refuses header matches it cannot express exactly", () => {
  for (const operator of ["not-equals", "starts-with", "ends-with"] as const)
    expect(translateVercel(deny({ conditions: { field: "request.headers.next-resume", operator, value: "1" } })).status, operator).toBe("unsupported");
  expect(translateVercel(deny({ conditions: { field: "request.headers.next-resume", operator: "in", value: ["1"] } })).status).toBe("unsupported");
  expect(translateVercel(deny({ conditions: { not: { field: "request.headers.next-resume", operator: "exists" } } })).status).toBe("unsupported");
  for (const value of ["line\nbreak", "nul\u0000", "é", ""]) expect(translateVercel(header("equals", value)).status, value).toBe("unsupported");
  expect(translateVercel(header("equals", "x", "authorization")).status).toBe("invalid");
});

function fakeProject() {
  const rules: Record<string, unknown>[] = [];
  const fetchImpl: typeof fetch = async (_url, init) => {
    if (init?.method === "PATCH") {
      const body: { value: Record<string, unknown> } = JSON.parse(String(init.body));
      rules.push({ ...body.value, id: `r${rules.length + 1}`, valid: true });
      return new Response("{}", { status: 200 });
    }
    return new Response(JSON.stringify({ firewallEnabled: true, rules }), { status: 200 });
  };
  return { rules, fetchImpl };
}

it("deploys a header rule and recognises it afterwards, however the provider stores the presence test", async () => {
  for (const policy of [header("exists"), header("equals", "1")]) {
    const project = fakeProject();
    const edge = new VercelEnforcer({ projectId: "p", token: "t", fetch: project.fetchImpl });
    expect(await edge.deployPolicy(policy)).toMatchObject({ ok: true, status: "active" });
    expect(await edge.getPolicyStatus(policy.id)).toMatchObject({ status: "active" });
  }
  const project = fakeProject();
  const edge = new VercelEnforcer({ projectId: "p", token: "t", fetch: project.fetchImpl });
  expect(await edge.deployPolicy(header("exists"))).toMatchObject({ ok: true });
  const stored = project.rules[0]?.conditionGroup;
  expect(stored).toEqual([{ conditions: [{ type: "header", key: "next-resume", op: "ex" }] }]);
  project.rules[0] = { ...project.rules[0], conditionGroup: [{ conditions: [{ type: "header", key: "next-resume", op: "ex", value: "" }] }] };
  expect(await edge.getPolicyStatus("cve-2026-27979")).toMatchObject({ status: "active" });
  project.rules[0] = { ...project.rules[0], conditionGroup: [{ conditions: [{ type: "header", key: "other", op: "ex" }] }] };
  expect(await edge.getPolicyStatus("cve-2026-27979")).toMatchObject({ status: "drifted" });
});
