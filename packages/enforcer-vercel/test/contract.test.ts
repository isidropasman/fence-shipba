import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { VercelEnforcer } from "../src/index";
import { runVercelCanary } from "../contract/canary";
import { checkShape, deleteAt, formatReport, isBroken, setAt } from "../contract/shape";
import {
  VERCEL_CONFIG_FIELDS,
  VERCEL_OWNED_RULE_FIELDS,
  checkVercelActiveConfig,
  parseVercelActiveConfig,
  readVercelPolicyStatus,
} from "../contract/vercel-contract";

const fixture = (name: string): unknown =>
  JSON.parse(readFileSync(new URL(`../contract/fixtures/${name}.json`, import.meta.url), "utf8"));

const typical = fixture("active-config.typical");
const FIXTURE_POLICY: SecurityPolicy = {
  id: "contract-fixture",
  revision: 3,
  title: "Contract fixture",
  category: "endpoint-quarantine",
  scope: { methods: ["GET"], routes: ["/api/invoices/export"] },
  conditions: { field: "request.country", operator: "in", value: ["KP", "IR"] },
  action: { type: "quarantine" },
  mode: "enforce",
  priority: 500,
  onMissingContext: "no-match",
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function ownedRule(body: unknown): Record<string, unknown> {
  const rules = isRecord(body) && Array.isArray(body.rules) ? body.rules : [];
  const rule: unknown = rules[1];
  if (!isRecord(rule)) throw new Error("the fixture lost its Immune-owned rule");
  return rule;
}

const withOwnedRule = (edit: (rule: Record<string, unknown>) => unknown): unknown => {
  const copy = structuredClone(typical);
  const rule = ownedRule(copy);
  const edited = edit(rule);
  if (isRecord(copy) && Array.isArray(copy.rules)) copy.rules[1] = edited;
  return copy;
};

describe("Vercel active firewall configuration contract", () => {
  it("accepts the documented response and reads the rule Immune owns as active", async () => {
    expect(await parseVercelActiveConfig(typical)).toEqual({ ok: true });
    expect(formatReport(checkVercelActiveConfig(typical))).toEqual([]);
    expect(await readVercelPolicyStatus(typical, FIXTURE_POLICY.id)).toEqual({
      policyId: FIXTURE_POLICY.id,
      resourceId: "rule_immune_contract_fixture_d4e5f6",
      revision: 3,
      status: "active",
    });
  });

  it("keeps the owned rule of the fixture equal to what the adapter writes today", async () => {
    let inserted: unknown;
    const edge = new VercelEnforcer({
      projectId: "project",
      token: "token",
      fetch: async (_input, init) => {
        if (init?.method !== "PATCH") return new Response(JSON.stringify({ firewallEnabled: true, rules: [] }));
        const body: unknown = JSON.parse(String(init.body));
        inserted = isRecord(body) ? body.value : undefined;
        return new Response("{}");
      },
    });
    await edge.deployPolicy(FIXTURE_POLICY);
    const stored = ownedRule(typical);
    expect(inserted).toMatchObject({ name: stored.name, description: stored.description, active: true });
    expect(await readVercelPolicyStatus(withOwnedRule((rule) => ({ ...rule, ...(isRecord(inserted) ? inserted : {}) })), FIXTURE_POLICY.id)).toMatchObject({
      status: "active",
    });
  });

  it.each(VERCEL_CONFIG_FIELDS.filter((field) => field.use === "required"))(
    "rejects a response without $path and names the path",
    async (field) => {
      const broken = deleteAt(typical, field.path);
      expect(await parseVercelActiveConfig(broken)).toEqual({ ok: false, error: "Vercel unavailable or invalid response" });
      const report = checkVercelActiveConfig(broken);
      expect(isBroken(report)).toBe(true);
      expect(report.missing.map((issue) => issue.path.replace(/\[\d+\]/g, "[]"))).toContain(field.path);
    },
  );

  it.each(VERCEL_CONFIG_FIELDS.filter((field) => field.use !== "required"))(
    "still parses when the non-required field $path is absent",
    async (field) => {
      expect(await parseVercelActiveConfig(deleteAt(typical, field.path))).toEqual({ ok: true });
    },
  );

  it("rejects a required field of the wrong type", async () => {
    const broken = setAt(typical, "firewallEnabled", "false");
    expect(await parseVercelActiveConfig(broken)).toMatchObject({ ok: false });
    expect(checkVercelActiveConfig(broken).mistyped).toEqual([
      { path: "firewallEnabled", expected: "boolean", found: "string" },
    ]);
  });

  it("fails the stored missing-field fixture with a readable diff", async () => {
    const broken = fixture("active-config.missing-required");
    expect(await parseVercelActiveConfig(broken)).toMatchObject({ ok: false });
    expect(formatReport(checkVercelActiveConfig(broken))).toEqual([
      "- MISSING  firewallEnabled (expected boolean)",
      "- MISSING  rules[0].active (expected boolean)",
      "- MISSING  rules[1].active (expected boolean)",
    ]);
  });

  it("parses a response with fields we do not know and makes every one of them visible", async () => {
    const extra = fixture("active-config.unknown-fields");
    expect(await parseVercelActiveConfig(extra)).toEqual({ ok: true });
    const report = checkVercelActiveConfig(extra);
    expect(isBroken(report)).toBe(false);
    expect(report.unknown.map((issue) => issue.path).sort()).toEqual([
      "attackModeEnabled",
      "rules[1].action.mitigate.logHeaders",
      "rules[1].conditionGroup[0].conditions[0].key",
      "rules[1].priority",
    ]);
  });

  it("does not report customer rules for fields that only matter on rules Immune owns", () => {
    const customer = { conditionGroup: [{ conditions: [{ type: "header", op: "eq", key: "x-internal", value: "1" }] }] };
    expect(checkShape(VERCEL_OWNED_RULE_FIELDS, customer).unknown).toHaveLength(1);
    expect(checkVercelActiveConfig(typical).unknown).toEqual([]);
  });

  describe("strict reading of the rule Immune owns", () => {
    it.each([
      ["a new key inside a condition", (rule: Record<string, unknown>) => setAt(rule, "conditionGroup[].conditions[].key", null)],
      ["a new key inside mitigate", (rule: Record<string, unknown>) => setAt(rule, "action.mitigate.logHeaders", null)],
      ["a new key next to mitigate", (rule: Record<string, unknown>) => setAt(rule, "action.log", true)],
      ["a new key inside a group", (rule: Record<string, unknown>) => setAt(rule, "conditionGroup[].op", "and")],
    ])("reads the rule as drifted when Vercel adds %s, and the contract check flags it", async (_label, edit) => {
      const body = withOwnedRule(edit);
      expect(await parseVercelActiveConfig(body)).toEqual({ ok: true });
      expect(await readVercelPolicyStatus(body, FIXTURE_POLICY.id)).toMatchObject({ status: "drifted" });
      expect(checkVercelActiveConfig(body).unknown).not.toEqual([]);
    });

    it.each(VERCEL_OWNED_RULE_FIELDS.filter((field) => field.use === "required" && field.path !== "description"))(
      "reads the rule as drifted without $path",
      async (field) => {
        const body = withOwnedRule((rule) => deleteAt(rule, field.path));
        expect(await readVercelPolicyStatus(body, FIXTURE_POLICY.id)).toMatchObject({ status: "drifted" });
        expect(isBroken(checkVercelActiveConfig(body))).toBe(true);
      },
    );

    it("refuses to treat a rule as ours when the description marker is gone", async () => {
      const body = withOwnedRule((rule) => deleteAt(rule, "description"));
      expect(await readVercelPolicyStatus(body, FIXTURE_POLICY.id)).toEqual({
        policyId: FIXTURE_POLICY.id,
        status: "unknown",
        error: "Ownership conflict",
      });
      expect(checkVercelActiveConfig(body).missing).toEqual([
        { path: "rules[1].description", expected: "string", found: "undefined" },
      ]);
    });

    it.each(VERCEL_OWNED_RULE_FIELDS.filter((field) => field.use === "optional"))(
      "still reads the rule as active without the optional $path",
      async (field) => {
        const body = withOwnedRule((rule) => deleteAt(rule, field.path));
        expect(await readVercelPolicyStatus(body, FIXTURE_POLICY.id)).toMatchObject({ status: "active" });
      },
    );
  });
});

describe("Vercel contract canary", () => {
  const TOKEN = "vercel-secret-token-value";
  const env = { VERCEL_TOKEN: TOKEN, VERCEL_PROJECT_ID: "prj_x", VERCEL_TEAM_ID: "team_x" };
  const serving = (body: unknown, status = 200) => {
    const calls: { url: string; method: string }[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      calls.push({ url: String(input), method: init?.method ?? "GET" });
      return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
    };
    return { fetchImpl, calls };
  };

  it("makes one read-only request and exits 0 on the documented shape", async () => {
    const { fetchImpl, calls } = serving(typical);
    const outcome = await runVercelCanary(env, fetchImpl);
    expect(outcome.exitCode).toBe(0);
    expect(calls).toEqual([
      { url: "https://api.vercel.com/v1/security/firewall/config/active?projectId=prj_x&teamId=team_x", method: "GET" },
    ]);
    expect(outcome.lines.at(-1)).toBe("OK: the response matches the contract");
  });

  it("exits 1 with the diff when a field we depend on is gone", async () => {
    const outcome = await runVercelCanary(env, serving(fixture("active-config.missing-required")).fetchImpl);
    expect(outcome.exitCode).toBe(1);
    expect(outcome.lines).toContain("- MISSING  firewallEnabled (expected boolean)");
    expect(outcome.lines.some((line) => line.startsWith("parser: REJECTED"))).toBe(true);
  });

  it("exits 3 and lists the unknown fields while the parser still accepts", async () => {
    const outcome = await runVercelCanary(env, serving(fixture("active-config.unknown-fields")).fetchImpl);
    expect(outcome.exitCode).toBe(3);
    expect(outcome.lines).toContain("+ UNKNOWN  attackModeEnabled (boolean, not in contract)");
  });

  it.each([
    [401, 2],
    [404, 4],
    [500, 2],
  ])("maps HTTP %i to exit code %i", async (status, exitCode) => {
    expect((await runVercelCanary(env, serving({ error: { message: "x" } }, status).fetchImpl)).exitCode).toBe(exitCode);
  });

  it("exits 1 on a body that is not JSON and 2 without credentials or network", async () => {
    expect((await runVercelCanary(env, serving("<html>").fetchImpl)).exitCode).toBe(1);
    expect((await runVercelCanary({}, serving(typical).fetchImpl)).exitCode).toBe(2);
    const offline: typeof fetch = async () => {
      throw new Error(`connect failed for Bearer ${TOKEN}`);
    };
    expect((await runVercelCanary(env, offline)).exitCode).toBe(2);
  });

  it("never prints the token, even when the provider echoes it", async () => {
    const echo = setAt(fixture("active-config.unknown-fields"), TOKEN, TOKEN);
    const outcome = await runVercelCanary(env, serving(echo).fetchImpl);
    expect(outcome.lines.join("\n")).not.toContain(TOKEN);
    expect(outcome.lines.join("\n")).toContain("[redacted]");
  });

  it("lists each contract path once", () => {
    expect(new Set(VERCEL_CONFIG_FIELDS.map((field) => field.path)).size).toBe(VERCEL_CONFIG_FIELDS.length);
  });
});
