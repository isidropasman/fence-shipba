import type { BundledPolicy, EvaluationContext } from "@immune/policy-schema";
import { describe, expect, it } from "vitest";
import { compilePolicies, createRateLimiter, evaluate, findConflicts, validatePolicyStatic } from "../src/index";

const base = { revision: 1, title: "t", onMissingContext: "no-match", priority: 500, mode: "enforce" } as const;
const ctx = (over: Partial<EvaluationContext> = {}): EvaluationContext => ({
  now: 1_000_000,
  request: { method: "POST", path: "/api/invoices/42/export" },
  ...over,
});

const quarantine: BundledPolicy = {
  ...base,
  id: "q1",
  category: "endpoint-quarantine",
  scope: { methods: ["POST"], routes: ["/api/invoices/:id/export"] },
  action: { type: "quarantine" },
};
const behavioral: BundledPolicy = {
  ...base,
  id: "b1",
  category: "behavioral",
  scope: { operations: ["invoice.export"] },
  conditions: { all: [{ field: "session.riskLevel", operator: "equals", value: "high" }] },
  action: { type: "deny" },
};

describe("policy engine", () => {
  it("quarantines only the scoped route and method", () => {
    const set = compilePolicies([quarantine]);
    expect(evaluate(set, ctx(), "request").action).toBe("quarantine");
    expect(evaluate(set, ctx({ request: { method: "GET", path: "/api/invoices/42/export" } }), "request").action).toBe("allow");
    expect(evaluate(set, ctx({ request: { method: "POST", path: "/api/invoices" } }), "request").action).toBe("allow");
  });

  it("cannot be bypassed with path or method tricks the router would still dispatch", () => {
    const set = compilePolicies([quarantine, { ...quarantine, id: "q-get", scope: { methods: ["GET"], routes: ["/api/reports"] } }]);
    const post = (path: string) => evaluate(set, { now: 1, request: { method: "POST", path } }, "request").action;
    for (const p of [
      "/API/Invoices/42/Export",
      "/api/invoices/42/export/",
      "//api///invoices/42/export",
      "/api/./invoices/42/export",
      "/api/x/../invoices/42/export",
      "/api/invoices/42/%65xport",
      "/api/invoices/42/%2565xport",
      "/api/x/%2e%2e/invoices/42/export",
      "/api/invoices/42/export;jsessionid=1",
      "\\api\\invoices\\42\\export",
    ])
      expect(post(p), p).toBe("quarantine");
    expect(post("/api/invoices/42/exports")).toBe("allow");
    expect(post("/api/invoices/42/export/../view")).toBe("allow");

    const as = (method: string, extra: Partial<EvaluationContext["request"]> = {}) =>
      evaluate(set, { now: 1, request: { method, path: "/api/reports", ...extra } }, "request").action;
    expect(as("get")).toBe("quarantine");
    expect(as("HEAD")).toBe("quarantine");
    expect(as("POST")).toBe("allow");
    expect(as("POST", { headers: { "x-http-method-override": "GET" } })).toBe("quarantine");
    expect(as("POST", { query: { _method: "get" } })).toBe("quarantine");
    expect(
      evaluate(set, { now: 1, request: { method: "POST", path: "/internal/alias", route: "/api/invoices/:id/export" } }, "request").action,
    ).toBe("quarantine");
  });

  it("does not match when required context is missing unless the policy says so", () => {
    const set = compilePolicies([behavioral, { ...behavioral, id: "b2", onMissingContext: "match" }]);
    const d = evaluate(set, ctx({ operation: { action: "invoice.export" } }), "operation");
    expect(d.matches.map((m) => m.policyId)).toEqual(["b2"]);
  });

  it("evaluates a policy only at its earliest sufficient hook", () => {
    const set = compilePolicies([behavioral]);
    const full = ctx({ operation: { action: "invoice.export" }, session: { riskLevel: "high" } });
    expect(evaluate(set, full, "request").action).toBe("allow");
    expect(evaluate(set, full, "operation").action).toBe("deny");
  });

  it("shadow policies are reported but never enforced", () => {
    const set = compilePolicies([{ ...quarantine, mode: "shadow" }]);
    const d = evaluate(set, ctx(), "request");
    expect(d.action).toBe("allow");
    expect(d.matches).toHaveLength(1);
  });

  it("customer exceptions suppress listed behavioral policies but never mandatory ones", () => {
    const exception: BundledPolicy = {
      ...base,
      id: "ex1",
      category: "customer-exception",
      scope: { operations: ["invoice.export"], roles: ["accountant"] },
      action: { type: "allow", exempts: ["b1", "q1"] },
    };
    const opQuarantine: BundledPolicy = { ...quarantine, scope: { operations: ["invoice.export"] } };
    const full = ctx({ operation: { action: "invoice.export" }, session: { riskLevel: "high" }, identity: { role: "accountant" } });
    expect(evaluate(compilePolicies([behavioral, exception]), full, "operation").action).toBe("allow");
    expect(evaluate(compilePolicies([behavioral, exception, opQuarantine]), full, "operation").action).toBe("quarantine");
    expect(findConflicts(exception, [behavioral, quarantine]).map((i) => i.code)).toEqual(["exempt-mandatory"]);
  });

  it("rejects unsupported fields, operators and self-granted access without throwing", () => {
    const bad = [
      { ...behavioral, conditions: { field: "request.headers.authorization", operator: "equals", value: "x" } },
      { ...behavioral, conditions: { field: "session.riskScore", operator: "contains", value: "x" } },
      { ...behavioral, action: { type: "allow" } },
      { ...quarantine, scope: {} },
      { nonsense: true },
    ];
    const set = compilePolicies(bad);
    expect(set.size).toBe(0);
    expect(set.rejected).toHaveLength(5);
  });

  it("rate limits per session with a bounded limiter", () => {
    const rl: BundledPolicy = {
      ...base,
      id: "rl",
      category: "application",
      scope: { routes: ["/api/*"] },
      action: { type: "rate-limit", rateLimit: { limit: 2, windowSeconds: 60, key: "session" } },
    };
    const set = compilePolicies([rl]);
    const rateLimiter = createRateLimiter(2);
    const c = ctx({ identity: { sessionId: "s1" } });
    expect(evaluate(set, c, "identity", { rateLimiter }).action).toBe("allow");
    expect(evaluate(set, c, "identity", { rateLimiter }).action).toBe("allow");
    const d = evaluate(set, c, "identity", { rateLimiter });
    expect(d.action).toBe("rate-limit");
    expect(d.retryAfterSeconds).toBeGreaterThan(0);
    for (const s of ["a", "b", "c"]) evaluate(set, ctx({ identity: { sessionId: s } }), "identity", { rateLimiter });
    expect(rateLimiter.size()).toBeLessThanOrEqual(2);
  });

  it("virtual patch on body keys is edge-unrepresentable and says so", () => {
    const v = validatePolicyStatic({
      ...base,
      id: "vp",
      category: "global-vulnerability",
      scope: { methods: ["POST"] },
      conditions: { field: "request.bodyKeys", operator: "intersects", value: ["__proto__", "constructor"] },
      action: { type: "deny" },
    });
    expect(v.ok).toBe(true);
    expect(v.edgeRepresentable).toBe(false);
    expect(v.hook).toBe("request");
  });
});

describe("traffic origin conditions", () => {
  const origin = (id: string, conditions: BundledPolicy["conditions"], over: Partial<BundledPolicy> = {}): BundledPolicy => ({
    ...base,
    id,
    category: "application",
    scope: {},
    conditions,
    action: { type: "deny" },
    ...over,
  });
  const from = (request: Partial<EvaluationContext["request"]>) => ctx({ request: { method: "GET", path: "/", ...request } });
  const decide = (policy: BundledPolicy, request: Partial<EvaluationContext["request"]>) =>
    evaluate(compilePolicies([policy]), from(request), "request").action;

  it("matches country, AS number and user agent, and treats absent origin data as unknown", () => {
    const china = origin("cn", { field: "request.country", operator: "in", value: ["CN", "HK"] });
    expect(decide(china, { country: "CN" })).toBe("deny");
    expect(decide(china, { country: "cn" })).toBe("deny");
    expect(decide(china, { country: "AR" })).toBe("allow");
    expect(decide(china, {})).toBe("allow");
    expect(decide({ ...china, onMissingContext: "match" }, {})).toBe("deny");

    const onlyArgentina = origin("ar", { field: "request.country", operator: "not-equals", value: "AR" });
    expect(decide(onlyArgentina, { country: "CN" })).toBe("deny");
    expect(decide(onlyArgentina, { country: "AR" })).toBe("allow");
    expect(decide(onlyArgentina, {})).toBe("allow");

    const network = origin("asn", { field: "request.asn", operator: "in", value: ["4134", "4837"] });
    expect(decide(network, { asn: "4134" })).toBe("deny");
    expect(decide(network, { asn: "7303" })).toBe("allow");

    const scraper = origin("ua", { field: "request.userAgent", operator: "contains", value: "python-requests" });
    expect(decide(scraper, { userAgent: "python-requests/2.31" })).toBe("deny");
    expect(decide(scraper, { headers: { "user-agent": "python-requests/2.31" } })).toBe("deny");
    expect(decide(scraper, { userAgent: "Mozilla/5.0" })).toBe("allow");
    expect(decide(scraper, {})).toBe("allow");

    const combined = origin("combo", {
      all: [
        { field: "request.country", operator: "equals", value: "CN" },
        { field: "request.userAgent", operator: "contains", value: "curl" },
      ],
    });
    expect(decide(combined, { country: "CN", userAgent: "curl/8" })).toBe("deny");
    expect(decide(combined, { country: "CN", userAgent: "Mozilla/5.0" })).toBe("allow");
    expect(decide(combined, { userAgent: "curl/8" })).toBe("allow");
    expect(decide({ ...combined, onMissingContext: "match" }, { userAgent: "curl/8" })).toBe("deny");
  });

  it("matches client addresses against IPv4 and IPv6 ranges", () => {
    const ranges = origin("cidr", { field: "request.ip", operator: "in-cidr", value: ["203.0.113.0/24", "10.0.0.0/8", "2001:db8::/32", "198.51.100.7/32"] });
    const at = (ip: string | undefined) => decide(ranges, { ip });
    expect(at("203.0.113.0")).toBe("deny");
    expect(at("203.0.113.255")).toBe("deny");
    expect(at("203.0.114.1")).toBe("allow");
    expect(at("10.255.1.2")).toBe("deny");
    expect(at("11.0.0.1")).toBe("allow");
    expect(at("198.51.100.7")).toBe("deny");
    expect(at("198.51.100.8")).toBe("allow");
    expect(at("::ffff:203.0.113.9")).toBe("deny");
    expect(at("2001:db8:ffff::1")).toBe("deny");
    expect(at("2001:DB8::1")).toBe("deny");
    expect(at("2001:db9::1")).toBe("allow");
    expect(at("::1")).toBe("allow");
    expect(at(undefined)).toBe("allow");
    expect(at("not-an-address")).toBe("allow");
    expect(decide({ ...ranges, onMissingContext: "match" }, { ip: "not-an-address" })).toBe("deny");
    expect(decide({ ...ranges, onMissingContext: "match" }, { ip: "11.0.0.1" })).toBe("allow");

    const everything = origin("any", { field: "request.ip", operator: "in-cidr", value: ["0.0.0.0/0"] });
    expect(decide(everything, { ip: "8.8.8.8" })).toBe("deny");
    expect(decide(everything, { ip: "2001:db8::1" })).toBe("allow");
    expect(decide(origin("odd", { field: "request.ip", operator: "in-cidr", value: ["192.0.2.128/25"] }), { ip: "192.0.2.127" })).toBe("allow");
    expect(decide(origin("odd", { field: "request.ip", operator: "in-cidr", value: ["192.0.2.128/25"] }), { ip: "192.0.2.200" })).toBe("deny");
  });

  it("validates origin literals statically and keeps them edge-representable", () => {
    const check = (conditions: BundledPolicy["conditions"]) => validatePolicyStatic(origin("v", conditions));
    const ok = check({
      all: [
        { field: "request.country", operator: "in", value: ["CN"] },
        { field: "request.asn", operator: "equals", value: "4134" },
        { field: "request.ip", operator: "in-cidr", value: ["203.0.113.0/24", "2001:db8::/32"] },
        { field: "request.userAgent", operator: "contains", value: "curl" },
      ],
    });
    expect(ok).toMatchObject({ ok: true, hook: "request", edgeRepresentable: true });
    expect(ok.requiredFields).toEqual(["request.country", "request.asn", "request.ip", "request.userAgent"]);
    expect(
      check({ all: [{ field: "request.country", operator: "equals", value: "CN" }, { field: "identity.role", operator: "equals", value: "admin" }] }),
    ).toMatchObject({ ok: true, hook: "identity", edgeRepresentable: false });
    expect(check({ field: "request.ip", operator: "equals", value: "203.0.113.7" }).ok).toBe(true);

    const rejected: BundledPolicy["conditions"][] = [
      { field: "request.country", operator: "equals", value: "cn" },
      { field: "request.country", operator: "in", value: ["CN", "China"] },
      { field: "request.asn", operator: "equals", value: "AS4134" },
      { field: "request.asn", operator: "equals", value: "4294967296" },
      { field: "request.asn", operator: "equals", value: 4134 },
      { field: "request.userAgent", operator: "contains", value: "" },
      { field: "request.userAgent", operator: "contains", value: "a\nb" },
      { field: "request.userAgent", operator: "contains", value: "x".repeat(257) },
      { field: "request.userAgent", operator: "in-cidr", value: ["10.0.0.0/8"] },
      { field: "request.path", operator: "in-cidr", value: ["10.0.0.0/8"] },
      { field: "request.ip", operator: "in-cidr", value: "10.0.0.0/8" },
      { field: "request.ip", operator: "in-cidr", value: [] },
      ...["10.0.0.0", "10.0.0.1/8", "10.0.0.0/33", "010.0.0.0/8", "256.0.0.0/8", "10.0.0/8", "10.0.0.0/08", "2001:db8::/129", "2001:db8::1/32", "2001:db8:::/32", "::ffff:10.0.0.0/104", "10.0.0.0/8 or true", ".*"].map(
        (value): BundledPolicy["conditions"] => ({ field: "request.ip", operator: "in-cidr", value: [value] }),
      ),
    ];
    for (const conditions of rejected) expect(check(conditions).ok, JSON.stringify(conditions)).toBe(false);
  });
});
