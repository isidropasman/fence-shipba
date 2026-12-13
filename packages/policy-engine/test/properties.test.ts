import {
  ACTION_TYPES,
  type ActionType,
  type BundledPolicy,
  type ConditionLeaf,
  type ConditionNode,
  type Decision,
  type EvaluationContext,
  FIELD_CATALOG,
  HOOKS,
  OPERATORS,
  POLICY_CATEGORIES,
  type PolicyCategory,
} from "@immune/policy-schema";
import { describe, expect, it } from "vitest";
import { compilePolicies, createRateLimiter, evaluate, validatePolicyStatic } from "../src/index";

type Rng = () => number;

function mulberry32(seed: number): Rng {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const int = (rng: Rng, max: number): number => Math.floor(rng() * max);

function pick<T>(rng: Rng, items: readonly T[]): T {
  if (items.length === 0) throw new Error("pick from an empty list");
  return items[int(rng, items.length)] as T;
}

function shuffled<T>(rng: Rng, items: readonly T[]): T[] {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i--) {
    const j = int(rng, i + 1);
    const a = out[i] as T;
    out[i] = out[j] as T;
    out[j] = a;
  }
  return out;
}

type Truth = boolean | undefined;
interface Labeled {
  node: ConditionNode;
  truth: Truth;
}

/** No identity, session, operation or deployment, and no country, content type or ASN: those are the unknowns. */
const CTX: EvaluationContext = {
  now: 1000,
  request: {
    method: "POST",
    path: "/api/items/7",
    ip: "10.1.2.3",
    bodySize: 100,
    queryKeys: ["a", "b"],
    query: { a: "1" },
    headers: { "x-test": "yes" },
    userAgent: "curl/8",
  },
};

const TRUE_LEAVES: ConditionLeaf[] = [
  { field: "request.method", operator: "equals", value: "POST" },
  { field: "request.method", operator: "not-in", value: ["GET"] },
  { field: "request.path", operator: "starts-with", value: "/api" },
  { field: "request.bodySize", operator: "gte", value: 100 },
  { field: "request.queryKeys", operator: "contains", value: "a" },
  { field: "request.ip", operator: "in-cidr", value: ["192.168.0.0/16", "10.0.0.0/8"] },
  { field: "request.query.a", operator: "exists" },
  { field: "request.headers.X-Test", operator: "equals", value: "yes" },
];
const FALSE_LEAVES: ConditionLeaf[] = [
  { field: "request.method", operator: "equals", value: "GET" },
  { field: "request.method", operator: "in", value: ["GET", "PUT"] },
  { field: "request.path", operator: "ends-with", value: "/zzz" },
  { field: "request.bodySize", operator: "lt", value: 5 },
  { field: "request.queryKeys", operator: "intersects", value: ["x", "y"] },
  { field: "request.ip", operator: "in-cidr", value: ["192.168.0.0/16"] },
  { field: "request.country", operator: "exists" },
  { field: "request.query.constructor", operator: "exists" },
  { field: "request.headers.__proto__", operator: "exists" },
];
const UNKNOWN_LEAVES: ConditionLeaf[] = [
  { field: "request.country", operator: "equals", value: "CN" },
  { field: "request.contentType", operator: "contains", value: "json" },
  { field: "request.asn", operator: "not-in", value: ["64500"] },
  { field: "request.query.missing", operator: "equals", value: "1" },
  { field: "request.headers.x-absent", operator: "starts-with", value: "a" },
  { field: "request.query.toString", operator: "not-equals", value: "x" },
  { field: "session.riskScore", operator: "gt", value: 5 },
  { field: "session.counters.valueOf", operator: "gte", value: 0 },
  { field: "identity.role", operator: "not-equals", value: "admin" },
  { field: "operation.action", operator: "in", value: ["item.read"] },
];

function kleeneAll(parts: readonly Truth[]): Truth {
  if (parts.includes(false)) return false;
  return parts.includes(undefined) ? undefined : true;
}

function kleeneAny(parts: readonly Truth[]): Truth {
  if (parts.includes(true)) return true;
  return parts.includes(undefined) ? undefined : false;
}

const kleeneNot = (truth: Truth): Truth => (truth === undefined ? undefined : !truth);

function labeledLeaf(rng: Rng): Labeled {
  const kind = int(rng, 3);
  if (kind === 0) return { node: pick(rng, TRUE_LEAVES), truth: true };
  if (kind === 1) return { node: pick(rng, FALSE_LEAVES), truth: false };
  return { node: pick(rng, UNKNOWN_LEAVES), truth: undefined };
}

function labeledTree(rng: Rng, combinators: number): Labeled {
  if (combinators === 0 || rng() < 0.25) return labeledLeaf(rng);
  const shape = int(rng, 3);
  if (shape === 0) {
    const inner = labeledTree(rng, combinators - 1);
    return { node: { not: inner.node }, truth: kleeneNot(inner.truth) };
  }
  const parts = Array.from({ length: 1 + int(rng, 4) }, () => labeledTree(rng, combinators - 1));
  const truths = parts.map((part) => part.truth);
  const nodes = parts.map((part) => part.node);
  return shape === 1
    ? { node: { all: nodes }, truth: kleeneAll(truths) }
    : { node: { any: nodes }, truth: kleeneAny(truths) };
}

function denyWhen(conditions: ConditionNode, onMissingContext: "match" | "no-match"): BundledPolicy {
  return {
    id: "p",
    revision: 1,
    title: "t",
    category: "application",
    scope: {},
    conditions,
    onMissingContext,
    action: { type: "deny" },
    mode: "enforce",
    priority: 500,
  };
}

/** Evaluates at the hook static validation assigns, which is where the host would run the policy. */
function outcome(policy: BundledPolicy, ctx: EvaluationContext = CTX): ActionType {
  const validation = validatePolicyStatic(policy);
  expect(validation.issues, JSON.stringify(policy.conditions)).toEqual([]);
  return evaluate(compilePolicies([policy]), ctx, validation.hook).action;
}

const TREES = 3000;

describe("three-valued condition evaluation", () => {
  it(`agrees with Kleene logic and honours onMissingContext on ${TREES} random trees`, () => {
    const rng = mulberry32(1);
    const seen = { true: 0, false: 0, unknown: 0 };
    for (let index = 0; index < TREES; index++) {
      const { node, truth } = labeledTree(rng, 4);
      seen[truth === undefined ? "unknown" : truth ? "true" : "false"] += 1;
      const label = `tree ${index}: ${JSON.stringify(node)}`;
      expect(outcome(denyWhen(node, "no-match")), label).toBe(truth === true ? "deny" : "allow");
      expect(outcome(denyWhen(node, "match")), label).toBe(truth === false ? "allow" : "deny");
    }
    expect(Math.min(seen.true, seen.false, seen.unknown)).toBeGreaterThan(TREES / 10);
  });

  it("is invariant under De Morgan and double negation (500 trees)", () => {
    const rng = mulberry32(2);
    for (let index = 0; index < 500; index++) {
      const parts = Array.from({ length: 1 + int(rng, 4) }, () => labeledTree(rng, 2).node);
      const negated = parts.map((node) => ({ not: node }));
      const tree = labeledTree(rng, 2).node;
      for (const mode of ["match", "no-match"] as const) {
        expect(outcome(denyWhen({ not: { all: parts } }, mode))).toBe(outcome(denyWhen({ any: negated }, mode)));
        expect(outcome(denyWhen({ not: { any: parts } }, mode))).toBe(outcome(denyWhen({ all: negated }, mode)));
        expect(outcome(denyWhen({ not: { not: tree } }, mode))).toBe(outcome(denyWhen(tree, mode)));
      }
    }
  });

  it("a query, header or counter named like an Object.prototype member is absent, not present", () => {
    const fields = [
      "request.query.constructor",
      "request.query.toString",
      "request.query.__proto__",
      "request.headers.__proto__",
      "request.headers.hasOwnProperty",
    ];
    const ctx: EvaluationContext = { ...CTX, session: { counters: {} } };
    for (const field of fields) {
      expect(outcome(denyWhen({ field, operator: "exists" }, "match"), ctx), field).toBe("allow");
      const differs: ConditionNode = { field, operator: "not-equals", value: "x" };
      expect(outcome(denyWhen(differs, "no-match"), ctx), field).toBe("allow");
      expect(outcome(denyWhen(differs, "match"), ctx), field).toBe("deny");
    }
    const counter: ConditionNode = { field: "session.counters.valueOf", operator: "not-equals", value: 1 };
    expect(outcome(denyWhen({ field: "session.counters.valueOf", operator: "exists" }, "match"), ctx)).toBe("allow");
    expect(outcome(denyWhen(counter, "no-match"), ctx)).toBe("allow");
    const own: EvaluationContext = { ...CTX, request: { ...CTX.request, query: { constructor: "x" } } };
    expect(outcome(denyWhen({ field: "request.query.constructor", operator: "equals", value: "x" }, "no-match"), own)).toBe("deny");
  });
});

const flipBit = (bytes: readonly number[], bit: number): number[] =>
  bytes.map((byte, index) => (index === bit >> 3 ? byte ^ (0x80 >> (bit & 7)) : byte));

function inCidr(range: string, ip: string, onMissingContext: "match" | "no-match" = "no-match"): ActionType {
  const policy = denyWhen({ field: "request.ip", operator: "in-cidr", value: [range] }, onMissingContext);
  return outcome(policy, { now: 1, request: { method: "GET", path: "/", ip } });
}

describe("in-cidr at the boundaries", () => {
  it("contains exactly the addresses that share the prefix (2000 random IPv4 ranges)", () => {
    const rng = mulberry32(3);
    for (let index = 0; index < 2000; index++) {
      const bytes = Array.from({ length: 4 }, () => int(rng, 256));
      const prefix = pick(rng, [0, 1, 7, 8, 9, 16, 24, 31, 32, int(rng, 33)]);
      const network = bytes.map((byte, i) => byte & ((0xff << (8 - Math.min(8, Math.max(0, prefix - i * 8)))) & 0xff));
      const range = `${network.join(".")}/${prefix}`;
      const ip = bytes.join(".");
      expect(inCidr(range, ip), `${ip} in ${range}`).toBe("deny");
      expect(inCidr(range, `::ffff:${ip}`), `mapped ${ip} in ${range}`).toBe("deny");
      if (prefix > 0) {
        const outside = flipBit(bytes, int(rng, prefix)).join(".");
        expect(inCidr(range, outside), `${outside} in ${range}`).toBe("allow");
      }
      if (prefix < 32) {
        const inside = flipBit(bytes, prefix + int(rng, 32 - prefix)).join(".");
        expect(inCidr(range, inside), `${inside} in ${range}`).toBe("deny");
      }
    }
  });

  it("handles IPv6 limits and never mixes address families", () => {
    expect(inCidr("::/0", "2001:db8::1")).toBe("deny");
    expect(inCidr("::/0", "10.0.0.1")).toBe("allow");
    expect(inCidr("0.0.0.0/0", "2001:db8::1")).toBe("allow");
    expect(inCidr("2001:db8::1/128", "2001:db8::1")).toBe("deny");
    expect(inCidr("2001:db8::1/128", "2001:db8::2")).toBe("allow");
    expect(inCidr("fe80::/10", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff")).toBe("deny");
    expect(inCidr("fe80::/10", "fec0::")).toBe("allow");
  });

  it("an address that cannot be parsed is unknown, so onMissingContext decides", () => {
    const malformed = [
      "",
      " ",
      "999.1.1.1",
      "1.2.3",
      "1.2.3.4.5",
      "01.2.3.4",
      "1.2.3.4/32",
      " 10.0.0.1",
      "10.0.0.1\n",
      "fe80::1%eth0",
      ":::",
      "1::2::3",
      "__proto__",
      "10.0.0.1, 10.0.0.2",
      "١٠.٠.٠.١",
      "a".repeat(10_000),
    ];
    for (const ip of malformed) {
      expect(inCidr("0.0.0.0/0", ip, "no-match"), JSON.stringify(ip)).toBe("allow");
      expect(inCidr("0.0.0.0/0", ip, "match"), JSON.stringify(ip)).toBe("deny");
      expect(inCidr("::/0", ip, "no-match"), JSON.stringify(ip)).toBe("allow");
    }
  });
});

const ACTION_RANK: Record<ActionType, number> = {
  allow: 0,
  observe: 1,
  "collect-telemetry": 1,
  alert: 2,
  "rate-limit": 3,
  "restrict-session": 4,
  "require-step-up-auth": 5,
  deny: 6,
  quarantine: 7,
};
const categoryRank = (category: PolicyCategory): number => -POLICY_CATEGORIES.indexOf(category);
const RESTRICTING: readonly ActionType[] = [
  "observe",
  "collect-telemetry",
  "alert",
  "rate-limit",
  "restrict-session",
  "require-step-up-auth",
  "deny",
];

function validPolicy(rng: Rng, id: string, ids: readonly string[]): BundledPolicy {
  const category = pick(rng, POLICY_CATEGORIES);
  const scope: BundledPolicy["scope"] = {};
  if (rng() < 0.4) scope.methods = pick(rng, [["GET"], ["POST"], ["GET", "POST"], ["DELETE"]]);
  if (rng() < 0.4 || category === "endpoint-quarantine") {
    scope.routes = [pick(rng, ["/api/*", "/api/items/:id", "/other", "/*", "/API/Items/:x/"])];
  }
  if (rng() < 0.15) scope.roles = ["admin"];
  if (rng() < 0.15) scope.operations = ["item.read"];
  if (rng() < 0.1) scope.tenantIds = ["t1"];
  if (rng() < 0.1) scope.sessionIds = ["s1"];
  if (rng() < 0.1) scope.deploymentIds = ["d1"];

  let action: BundledPolicy["action"];
  if (category === "customer-exception") {
    action = { type: "allow", exempts: Array.from({ length: 1 + int(rng, 3) }, () => pick(rng, ids)) };
  } else if (category === "endpoint-quarantine") {
    action = { type: "quarantine" };
  } else {
    const type = pick(rng, RESTRICTING);
    action = { type };
    if (type === "rate-limit") {
      action.rateLimit = { limit: 1, windowSeconds: 60, key: pick(rng, ["ip", "global", "user", "session"]) };
    }
    if (type === "require-step-up-auth" && rng() < 0.6) action.fallback = pick(rng, ["deny", "observe"]);
    if (type === "restrict-session" && rng() < 0.5) action.durationSeconds = 60;
  }

  const policy: BundledPolicy = {
    id,
    revision: 1 + int(rng, 3),
    title: "t",
    category,
    scope,
    onMissingContext: pick(rng, ["match", "no-match"]),
    action,
    mode: rng() < 0.75 ? "enforce" : "shadow",
    priority: pick(rng, [0, 500, 500, 1000]),
  };
  if (rng() < 0.5) policy.conditions = labeledTree(rng, 2).node;
  if (rng() < 0.2) policy.expiresAt = pick(rng, [500, 1000, 5000]);
  return policy;
}

const CONTEXTS: readonly EvaluationContext[] = [
  CTX,
  { ...CTX, request: { ...CTX.request, method: "get", path: "/other" } },
  { ...CTX, request: { ...CTX.request, method: "HEAD", path: "/API//items/%37/", ip: "not-an-ip" } },
  { ...CTX, request: { method: "DELETE", path: "/api/items/7", headers: { "x-http-method-override": "post" } } },
  { ...CTX, identity: { authenticated: true, userId: "u1", sessionId: "s1", role: "admin", tenantId: "t1" } },
  {
    ...CTX,
    identity: { userId: "u2", sessionId: "s2", role: "viewer", tenantId: "t2" },
    session: { riskLevel: "high", riskScore: 9, counters: { exports: 3 } },
    operation: { action: "item.read", sensitivity: "high" },
    deployment: { id: "d1" },
  },
  { ...CTX, request: { ...CTX.request, country: "cn", contentType: "application/json", asn: "64500" } },
];

function evaluateTwice(
  policies: readonly BundledPolicy[],
  ctx: EvaluationContext,
  hook: (typeof HOOKS)[number],
  supportsStepUp: boolean,
): Decision {
  const set = compilePolicies(policies);
  expect(set.rejected).toEqual([]);
  // The first call uses up every limit of 1, so the second one is where rate-limit policies take part.
  const rateLimiter = createRateLimiter();
  evaluate(set, ctx, hook, { rateLimiter, supportsStepUp });
  return evaluate(set, ctx, hook, { rateLimiter, supportsStepUp });
}

const byPolicyId = (decision: Decision): Decision => ({
  ...decision,
  matches: [...decision.matches].sort((a, b) => a.policyId.localeCompare(b.policyId)),
});

const SETS = 200;

describe("precedence between policies", () => {
  it(`is deterministic, independent of bundle order and follows the documented ranking (${SETS} sets x ${CONTEXTS.length} contexts x 3 hooks)`, () => {
    const rng = mulberry32(4);
    let decided = 0;
    for (let index = 0; index < SETS; index++) {
      const ids = Array.from({ length: 1 + int(rng, 8) }, (_, i) => `p${i}`);
      const policies = ids.map((id) => validPolicy(rng, id, ids));
      const byId = new Map(policies.map((policy) => [policy.id, policy]));
      const reordered = shuffled(rng, policies);
      const supportsStepUp = rng() < 0.5;
      for (const ctx of CONTEXTS) {
        for (const hook of HOOKS) {
          const decision = evaluateTwice(policies, ctx, hook, supportsStepUp);
          expect(evaluateTwice(policies, ctx, hook, supportsStepUp)).toEqual(decision);
          expect(byPolicyId(evaluateTwice(reordered, ctx, hook, supportsStepUp))).toEqual(byPolicyId(decision));

          expect(new Set(decision.matches.map((match) => match.policyId)).size).toBe(decision.matches.length);
          for (const match of decision.matches) {
            const policy = byId.get(match.policyId);
            expect(policy?.expiresAt === undefined || policy.expiresAt > ctx.now).toBe(true);
            if (!supportsStepUp) expect(match.action).not.toBe("require-step-up-auth");
            if (match.suppressedBy === undefined) continue;
            expect(["behavioral", "application"]).toContain(match.category);
            const exception = byId.get(match.suppressedBy);
            expect(exception).toMatchObject({ category: "customer-exception", mode: "enforce" });
            expect(exception?.action.exempts).toContain(match.policyId);
          }

          const candidates = decision.matches.filter(
            (match) => match.mode === "enforce" && match.suppressedBy === undefined,
          );
          const priority = (id: string): number => byId.get(id)?.priority ?? -1;
          const best = [...candidates].sort(
            (a, b) =>
              ACTION_RANK[b.action] - ACTION_RANK[a.action] ||
              categoryRank(b.category) - categoryRank(a.category) ||
              priority(b.policyId) - priority(a.policyId) ||
              (a.policyId < b.policyId ? -1 : 1),
          )[0];
          expect(decision.policyId).toBe(best?.policyId);
          expect(decision.action).toBe(best?.action ?? "allow");
          if (best !== undefined) decided += 1;
        }
      }
    }
    expect(decided).toBeGreaterThan(1000);
  });
});

const HOSTILE_FIELDS = [
  ...Object.keys(FIELD_CATALOG),
  "request.query.__proto__",
  "request.query.constructor",
  "request.query._method",
  "request.headers.__proto__",
  "request.headers.hasOwnProperty",
  "request.headers.x-http-method-override",
  "request.headers.cookie",
  "session.counters.toString",
  "session.counters.exports",
  "request.",
  "request.query.",
  "__proto__",
  "",
];
const HOSTILE_ROUTES = [
  "/*",
  "/**",
  "/a*",
  "/:",
  "/:id/:id/*",
  "/a(b+)+c",
  "/(a+)+$",
  "/[",
  "/\\",
  "/a|b",
  "/$^",
  "/(?<x>a)",
  "/%",
  "/..",
  "/.",
  `/${"a/".repeat(120)}`,
  "no-slash",
  "/with space",
  "",
];
const HOSTILE_STRINGS = [
  "",
  "GET",
  "/api",
  "10.0.0.0/8",
  "0.0.0.0/0",
  "::/0",
  "10.0.0.1/8",
  "bad/33",
  "CN",
  "\u0000",
  "ñ🙂",
  "\ud800",
  "x".repeat(600),
];
const HOSTILE_PATHS = [
  "",
  "/",
  "%",
  "/%E0%A4%A",
  "/%zz",
  "/a/%2e%2e/%2e%2e/..",
  "\\..\\..\\",
  "/api/items/7;jsessionid=1",
  "//",
  "/%00",
  "/%252e%252e/%25",
  "/ñ/\ud800",
  `/${"a/".repeat(5000)}`,
  `/${"%2e%2e/".repeat(2000)}`,
  "/api/items/7",
];

function junk(rng: Rng, depth: number): unknown {
  const kind = int(rng, depth <= 0 ? 6 : 9);
  if (kind === 0) return null;
  if (kind === 1) return pick(rng, [0, 1, -1, 1.5, 1e21, Number.NaN, Number.POSITIVE_INFINITY]);
  if (kind === 2) return rng() < 0.5;
  if (kind === 3) return pick(rng, HOSTILE_STRINGS);
  if (kind === 4) return pick(rng, HOSTILE_FIELDS);
  if (kind === 5) return undefined;
  if (kind === 6) return Array.from({ length: int(rng, 4) }, () => junk(rng, depth - 1));
  const keys = ["id", "field", "operator", "value", "all", "any", "not", "type", "scope", "routes", "__proto__", "x"];
  return Object.fromEntries(Array.from({ length: int(rng, 4) }, () => [pick(rng, keys), junk(rng, depth - 1)]));
}

function hostileLeaf(rng: Rng): unknown {
  const value = pick(rng, [
    pick(rng, HOSTILE_STRINGS),
    [pick(rng, HOSTILE_STRINGS), pick(rng, HOSTILE_STRINGS)],
    [],
    int(rng, 200),
    rng() < 0.5,
    undefined,
    junk(rng, 1),
  ]);
  return { field: pick(rng, HOSTILE_FIELDS), operator: pick(rng, OPERATORS), value };
}

function hostileTree(rng: Rng, depth: number): unknown {
  if (depth === 0 || rng() < 0.4) return hostileLeaf(rng);
  const shape = int(rng, 4);
  if (shape === 0) return { not: hostileTree(rng, depth - 1) };
  if (shape === 3) return junk(rng, 2);
  const parts = Array.from({ length: int(rng, 4) }, () => hostileTree(rng, depth - 1));
  return shape === 1 ? { all: parts } : { any: parts };
}

/** A valid policy with a few parts swapped for hostile ones: most are rejected, many still validate. */
function hostilePolicy(rng: Rng, id: string): unknown {
  const policy: Record<string, unknown> = { ...validPolicy(rng, id, [id, "other"]) };
  for (let mutation = int(rng, 4); mutation > 0; mutation--) {
    const target = int(rng, 8);
    if (target === 0) policy.conditions = hostileTree(rng, 1 + int(rng, 6));
    else if (target === 1) policy.scope = { routes: [pick(rng, HOSTILE_ROUTES), pick(rng, HOSTILE_ROUTES)] };
    else if (target === 2) policy.action = { type: pick(rng, ACTION_TYPES), fallback: pick(rng, [undefined, "deny"]) };
    else if (target === 3) policy.category = pick(rng, POLICY_CATEGORIES);
    else if (target === 4) policy[pick(rng, ["id", "revision", "priority", "expiresAt", "mode", "scope"])] = junk(rng, 2);
    else if (target === 5) policy.expiresAt = pick(rng, [-1, 0, 1000, Number.MAX_SAFE_INTEGER]);
    else if (target === 6) policy.scope = { methods: [pick(rng, ["GET", "get", "", "__proto__", "CONSTRUCTOR"])] };
    else policy.conditions = hostileLeaf(rng);
  }
  return policy;
}

function hostileContext(rng: Rng): EvaluationContext {
  const ctx: EvaluationContext = {
    now: pick(rng, [0, 1000, -1, Number.NaN, Number.MAX_SAFE_INTEGER]),
    request: {
      method: pick(rng, ["GET", "post", "HEAD", "", "__proto__", "constructor", "GET\r\n"]),
      path: pick(rng, HOSTILE_PATHS),
    },
  };
  if (rng() < 0.5) ctx.request.route = pick(rng, [...HOSTILE_ROUTES, ...HOSTILE_PATHS]);
  if (rng() < 0.5) ctx.request.ip = pick(rng, ["10.1.2.3", "::ffff:10.1.2.3", "", "999.9.9.9", "__proto__"]);
  if (rng() < 0.5) ctx.request.query = { _method: pick(rng, ["delete", "", "__proto__"]), a: pick(rng, HOSTILE_STRINGS) };
  if (rng() < 0.5) {
    const headers: Record<string, string> = rng() < 0.5 ? {} : Object.create(null);
    headers["x-http-method-override"] = pick(rng, ["PUT", "toString", ""]);
    headers["user-agent"] = pick(rng, HOSTILE_STRINGS);
    ctx.request.headers = headers;
  }
  if (rng() < 0.3) ctx.request.bodySize = pick(rng, [0, -1, Number.NaN, Number.POSITIVE_INFINITY]);
  if (rng() < 0.3) ctx.request.country = pick(rng, HOSTILE_STRINGS);
  if (rng() < 0.3) ctx.request.queryKeys = [pick(rng, HOSTILE_STRINGS)];
  if (rng() < 0.4) ctx.identity = rng() < 0.3 ? {} : { userId: pick(rng, HOSTILE_STRINGS), sessionId: "s1", role: "admin" };
  if (rng() < 0.4) ctx.session = rng() < 0.3 ? {} : { riskScore: pick(rng, [0, Number.NaN]), counters: { exports: Number.NaN } };
  if (rng() < 0.4) ctx.operation = { action: pick(rng, ["item.read", "", "__proto__"]) };
  if (rng() < 0.3) ctx.deployment = rng() < 0.5 ? {} : { id: "d1" };
  return ctx;
}

const HOSTILE_POLICIES = 4000;

describe("hostile bundles and contexts", () => {
  it(`no policy that passes static validation makes the evaluator throw (${HOSTILE_POLICIES} policies, 5 contexts x 3 hooks each)`, () => {
    const rng = mulberry32(5);
    let accepted = 0;
    for (let index = 0; index < HOSTILE_POLICIES; index++) {
      const policy = hostilePolicy(rng, `h${index}`);
      const label = `policy ${index}: ${JSON.stringify(policy)?.slice(0, 400)}`;
      let ok = false;
      expect(() => {
        ok = validatePolicyStatic(policy).ok;
      }, label).not.toThrow();
      const set = compilePolicies([policy]);
      expect(set.size).toBe(ok ? 1 : 0);
      expect(set.rejected.length).toBe(ok ? 0 : 1);
      if (!ok) continue;
      accepted += 1;
      for (let run = 0; run < 5; run++) {
        const ctx = hostileContext(rng);
        const rateLimiter = rng() < 0.5 ? createRateLimiter(2) : undefined;
        for (const hook of HOOKS) {
          let decision: Decision | undefined;
          expect(() => {
            decision = evaluate(set, ctx, hook, { rateLimiter, supportsStepUp: rng() < 0.5 });
          }, `${label} ctx ${JSON.stringify(ctx).slice(0, 300)}`).not.toThrow();
          expect(ACTION_TYPES).toContain(decision?.action);
          expect(evaluate(set, ctx, hook, { supportsStepUp: true })).toEqual(
            evaluate(set, ctx, hook, { supportsStepUp: true }),
          );
        }
      }
    }
    expect(accepted).toBeGreaterThan(HOSTILE_POLICIES / 10);
  });

  it("static validation never throws on arbitrary values (3000 values)", () => {
    const rng = mulberry32(6);
    for (let index = 0; index < 3000; index++) {
      const value = junk(rng, 4);
      expect(() => validatePolicyStatic(value), JSON.stringify(value)?.slice(0, 300)).not.toThrow();
      expect(validatePolicyStatic(value).ok).toBe(false);
    }
    expect(compilePolicies([null, undefined, 1, "x", [], {}]).rejected.length).toBe(6);
  });

  it("rejects conditions nested deep enough to exhaust the stack instead of crashing the host", () => {
    for (const wrap of [
      (node: unknown): unknown => ({ not: node }),
      (node: unknown): unknown => ({ all: [node] }),
      (node: unknown): unknown => ({ any: [{ not: node }] }),
    ]) {
      for (const depth of [6, 100, 5000, 100_000]) {
        let conditions: unknown = { field: "request.method", operator: "equals", value: "GET" };
        for (let level = 0; level < depth; level++) conditions = wrap(conditions);
        const policy = { ...denyWhen({ field: "request.method", operator: "exists" }, "match"), conditions };
        expect(validatePolicyStatic(policy).ok, `depth ${depth}`).toBe(false);
        const set = compilePolicies([policy]);
        expect(set.rejected.map((entry) => entry.policyId)).toEqual(["p"]);
        expect(evaluate(set, CTX, "request").action).toBe("allow");
      }
    }
  });
});
