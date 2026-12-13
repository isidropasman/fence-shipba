import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { SecurityPolicy } from "@immune/enforcer-sdk";
import { CloudflareEnforcer } from "../src/index";
import { runCloudflareCanary } from "../contract/canary";
import {
  CLOUDFLARE_ENTRYPOINT_FIELDS,
  CLOUDFLARE_OWNED_RULE_FIELDS,
  checkCloudflareEntrypoint,
  ownedRules,
  parseCloudflareEntrypoint,
  readCloudflarePolicyStatus,
} from "../contract/cloudflare-contract";
import { deleteAt, formatReport, isBroken, setAt } from "../contract/shape";

const fixture = (name: string): unknown =>
  JSON.parse(readFileSync(new URL(`../contract/fixtures/${name}.json`, import.meta.url), "utf8"));

const typical = fixture("entrypoint.typical");
const REJECTED = { ok: false, error: "Cloudflare unavailable or invalid response" };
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
const OWNED = "result.rules[1]";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function withOwnedRule(edit: (rule: Record<string, unknown>) => unknown): unknown {
  const copy = structuredClone(typical);
  const owned = ownedRules(copy)[0];
  if (owned === undefined || owned.index !== 1) throw new Error("the fixture lost its Immune-owned rule");
  if (isRecord(copy) && isRecord(copy.result) && Array.isArray(copy.result.rules)) copy.result.rules[1] = edit(owned.rule);
  return copy;
}

describe("Cloudflare custom firewall entry point contract", () => {
  it("accepts the documented response and reads the rule Immune owns as active", async () => {
    expect(await parseCloudflareEntrypoint(typical)).toEqual({ ok: true });
    expect(formatReport(checkCloudflareEntrypoint(typical))).toEqual([]);
    expect(await readCloudflarePolicyStatus(typical, FIXTURE_POLICY.id)).toEqual({
      policyId: FIXTURE_POLICY.id,
      resourceId: "7c1d9e5b4a8f4c0e9b2d6a3f1e0c8b57",
      revision: 3,
      status: "active",
    });
  });

  it("keeps the owned rule of the fixture equal to what the adapter writes today", async () => {
    let created: unknown;
    const edge = new CloudflareEnforcer({
      zoneId: "zone",
      token: "token",
      hostnames: ["shop.example.com"],
      fetch: async (_input, init) => {
        if (init?.method === "POST") created = JSON.parse(String(init.body));
        return new Response(JSON.stringify({ success: true, result: { id: "set", rules: [] } }));
      },
    });
    await edge.deployPolicy(FIXTURE_POLICY);
    expect(isRecord(created)).toBe(true);
    expect(ownedRules(typical)[0]?.rule).toMatchObject(isRecord(created) ? created : {});
  });

  it.each(CLOUDFLARE_ENTRYPOINT_FIELDS.filter((field) => field.use === "required"))(
    "rejects a response without $path and names the path",
    async (field) => {
      const broken = deleteAt(typical, field.path);
      expect(await parseCloudflareEntrypoint(broken)).toEqual(REJECTED);
      const report = checkCloudflareEntrypoint(broken);
      expect(isBroken(report)).toBe(true);
      expect(report.missing.map((issue) => issue.path.replace(/\[\d+\]/g, "[]"))).toContain(field.path);
    },
  );

  it.each(CLOUDFLARE_ENTRYPOINT_FIELDS.filter((field) => field.use !== "required"))(
    "still parses when the non-required field $path is absent",
    async (field) => {
      expect(await parseCloudflareEntrypoint(deleteAt(typical, field.path))).toEqual({ ok: true });
    },
  );

  it("rejects success:false and a ruleset id of the wrong type", async () => {
    expect(await parseCloudflareEntrypoint(setAt(typical, "success", false))).toEqual(REJECTED);
    const broken = setAt(typical, "result.id", 42);
    expect(await parseCloudflareEntrypoint(broken)).toEqual(REJECTED);
    expect(checkCloudflareEntrypoint(broken).mistyped).toEqual([{ path: "result.id", expected: "string", found: "number" }]);
  });

  it("fails the stored missing-field fixture with a readable diff", async () => {
    const broken = fixture("entrypoint.missing-required");
    expect(await parseCloudflareEntrypoint(broken)).toEqual(REJECTED);
    expect(formatReport(checkCloudflareEntrypoint(broken))).toEqual([
      "- MISSING  result.id (expected string)",
      "- MISSING  result.rules[0].id (expected string)",
      "- MISSING  result.rules[1].id (expected string)",
    ]);
  });

  it("parses a response with fields we do not know and makes every one of them visible", async () => {
    const extra = fixture("entrypoint.unknown-fields");
    expect(await parseCloudflareEntrypoint(extra)).toEqual({ ok: true });
    const report = checkCloudflareEntrypoint(extra);
    expect(isBroken(report)).toBe(false);
    expect(report.unknown.map((issue) => issue.path).sort()).toEqual([
      "result.rules[1].action_parameters",
      "result.rules[1].position",
      "result.x_immune_canary_probe",
      "result_info",
    ]);
  });

  describe("reading of the rule Immune owns", () => {
    it("reads the rule as drifted when Cloudflare attaches action_parameters, and the contract check flags it", async () => {
      const body = withOwnedRule((rule) => setAt(rule, "action_parameters", { response: { status_code: 403 } }));
      expect(await parseCloudflareEntrypoint(body)).toEqual({ ok: true });
      expect(await readCloudflarePolicyStatus(body, FIXTURE_POLICY.id)).toMatchObject({ status: "drifted" });
      expect(checkCloudflareEntrypoint(body).unknown).toEqual([
        { path: `${OWNED}.action_parameters`, expected: "not in contract", found: "object" },
      ]);
    });

    it.each(CLOUDFLARE_OWNED_RULE_FIELDS.filter((field) => field.use === "required" && field.path !== "description"))(
      "reads the rule as drifted without $path",
      async (field) => {
        const body = withOwnedRule((rule) => deleteAt(rule, field.path));
        expect(await readCloudflarePolicyStatus(body, FIXTURE_POLICY.id)).toMatchObject({ status: "drifted" });
        expect(checkCloudflareEntrypoint(body).missing).toEqual([
          { path: `${OWNED}.${field.path}`, expected: "string", found: "undefined" },
        ]);
      },
    );

    it("refuses to treat a rule as ours when the description marker is gone", async () => {
      const body = withOwnedRule((rule) => deleteAt(rule, "description"));
      expect(await readCloudflarePolicyStatus(body, FIXTURE_POLICY.id)).toEqual({
        policyId: FIXTURE_POLICY.id,
        status: "unknown",
        error: "Ownership conflict",
      });
      expect(isBroken(checkCloudflareEntrypoint(body))).toBe(true);
    });

    it("still reads the rule as active when enabled is omitted", async () => {
      const body = withOwnedRule((rule) => deleteAt(rule, "enabled"));
      expect(await readCloudflarePolicyStatus(body, FIXTURE_POLICY.id)).toMatchObject({ status: "active" });
    });
  });

  it("lists each contract path once", () => {
    expect(new Set(CLOUDFLARE_ENTRYPOINT_FIELDS.map((field) => field.path)).size).toBe(CLOUDFLARE_ENTRYPOINT_FIELDS.length);
  });
});

describe("Cloudflare contract canary", () => {
  const TOKEN = "cloudflare-secret-token-value";
  const env = { CLOUDFLARE_TOKEN: TOKEN, CLOUDFLARE_ZONE_ID: "zone123" };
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
    const outcome = await runCloudflareCanary(env, fetchImpl);
    expect(outcome.exitCode).toBe(0);
    expect(calls).toEqual([
      {
        url: "https://api.cloudflare.com/client/v4/zones/zone123/rulesets/phases/http_request_firewall_custom/entrypoint",
        method: "GET",
      },
    ]);
    expect(outcome.lines).toContain("rules with ref immune:*: 1 active (replayed from the same response, no extra request)");
    expect(outcome.lines.at(-1)).toBe("OK: the response matches the contract");
  });

  it("accepts the token under the name the README uses", async () => {
    const outcome = await runCloudflareCanary({ CLOUDFLARE_API_TOKEN: TOKEN, CLOUDFLARE_ZONE_ID: "zone123" }, serving(typical).fetchImpl);
    expect(outcome.exitCode).toBe(0);
  });

  it("exits 1 with the diff when a field we depend on is gone", async () => {
    const outcome = await runCloudflareCanary(env, serving(fixture("entrypoint.missing-required")).fetchImpl);
    expect(outcome.exitCode).toBe(1);
    expect(outcome.lines).toContain("- MISSING  result.id (expected string)");
    expect(outcome.lines.some((line) => line.startsWith("parser: REJECTED"))).toBe(true);
  });

  it("exits 3 and lists the unknown fields while the parser still accepts", async () => {
    const outcome = await runCloudflareCanary(env, serving(fixture("entrypoint.unknown-fields")).fetchImpl);
    expect(outcome.exitCode).toBe(3);
    expect(outcome.lines).toContain("+ UNKNOWN  result.x_immune_canary_probe (string, not in contract)");
    expect(outcome.lines).toContain("rules with ref immune:*: 1 drifted (replayed from the same response, no extra request)");
  });

  it.each([
    [403, 2],
    [404, 4],
    [500, 2],
  ])("maps HTTP %i to exit code %i", async (status, exitCode) => {
    const body = { success: false, errors: [{ code: 10000, message: "x" }], messages: [], result: null };
    expect((await runCloudflareCanary(env, serving(body, status).fetchImpl)).exitCode).toBe(exitCode);
  });

  it("exits 1 on a body that is not JSON and 2 without credentials or network", async () => {
    expect((await runCloudflareCanary(env, serving("<html>").fetchImpl)).exitCode).toBe(1);
    expect((await runCloudflareCanary({}, serving(typical).fetchImpl)).exitCode).toBe(2);
    const offline: typeof fetch = async () => {
      throw new Error(`connect failed for Bearer ${TOKEN}`);
    };
    expect((await runCloudflareCanary(env, offline)).exitCode).toBe(2);
  });

  it("never prints the token, even when the provider echoes it", async () => {
    const echo = setAt(fixture("entrypoint.unknown-fields"), TOKEN, TOKEN);
    const outcome = await runCloudflareCanary(env, serving(echo).fetchImpl);
    expect(outcome.lines.join("\n")).not.toContain(TOKEN);
    expect(outcome.lines.join("\n")).toContain("[redacted]");
  });
});
