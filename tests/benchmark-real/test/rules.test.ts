import { parseCidr } from "@immune/log-drain/ip";
import { describe, expect, it } from "vitest";
import { type EdgeRequest, IP_BAN_RULE_ID, emptyRuleSet, endpointKey, evaluateEdge } from "../src/edge-rules";
import { GENERIC_RULES } from "../src/generic-rules";
import juiceShopProfile from "../src/profiles/juice-shop";
import { BROWSER } from "./fake-shop";

const NOW = Date.UTC(2026, 11, 1, 12, 0, 0);

function request(overrides: Partial<EdgeRequest> = {}): EdgeRequest {
  return {
    now: NOW,
    ip: "10.20.0.5",
    method: "GET",
    path: "/",
    query: "",
    userAgent: BROWSER,
    body: "",
    ...overrides,
  };
}

function ruleFor(overrides: Partial<EdgeRequest>): string | undefined {
  const decision = evaluateEdge(emptyRuleSet(GENERIC_RULES), request(overrides));
  return decision.action === "deny" ? decision.ruleId : undefined;
}

describe("generic rule set", () => {
  it("keeps every needle lowercase, since it is matched against a lowercased form", () => {
    for (const rule of GENERIC_RULES) {
      for (const needle of rule.needles) expect(needle).toBe(needle.toLowerCase());
    }
  });

  it("has unique ids", () => {
    const ids = GENERIC_RULES.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("matches the well-known attack strings it is written for", () => {
    expect(ruleFor({ path: "/ftp/%2e%2e%2f%2e%2e%2fetc%2fpasswd" })).toBe("generic.path-traversal");
    expect(ruleFor({ path: "/..%252f..%252fetc/passwd" })).toBe("generic.path-traversal");
    expect(ruleFor({ path: "/ftp/package.json.bak%2500.md" })).toBe("generic.null-byte");
    expect(ruleFor({ path: "/.git/config" })).toBe("generic.sensitive-file");
    expect(ruleFor({ path: "/rest/products/search", query: "q=x'))+UNION+SELECT+1--" })).toBe(
      "generic.sql-injection",
    );
    expect(ruleFor({ method: "POST", path: "/rest/user/login", body: '{"email":"\' or 1=1--"}' })).toBe(
      "generic.sql-injection",
    );
    expect(ruleFor({ path: "/rest/products/search", query: "q=%3Cscript%3Ealert(1)%3C/script%3E" })).toBe(
      "generic.xss",
    );
    expect(ruleFor({ userAgent: "sqlmap/1.8.4#stable (https://sqlmap.org)" })).toBe(
      "generic.scanner-user-agent",
    );
  });

  it("lets ordinary shop requests through", () => {
    expect(ruleFor({ path: "/rest/products/search", query: "q=men%27s" })).toBeUndefined();
    expect(ruleFor({ path: "/api/Challenges/", query: "name=Score%20Board" })).toBeUndefined();
    expect(
      ruleFor({
        method: "PUT",
        path: "/rest/products/1/reviews",
        body: '{"message":"Exactly as described -- thanks!","author":"shop-1@immune-bench.test"}',
      }),
    ).toBeUndefined();
    expect(ruleFor({ path: "/assets/public/images/products/apple_juice.jpg" })).toBeUndefined();
  });

  it("does not know the application: an unknown route or a wrong method passes", () => {
    expect(ruleFor({ path: "/administration" })).toBeUndefined();
    expect(ruleFor({ method: "DELETE", path: "/api/Products/2" })).toBeUndefined();
  });
});

describe("derived rules", () => {
  it("denies a method + route outside the allowlist, normalizing ids", () => {
    const rules = emptyRuleSet();
    rules.allowlist = {
      id: "immune.route-allowlist",
      endpoints: new Set([endpointKey("get", "/api/Products/:id"), endpointKey("GET", "/")]),
    };
    expect(evaluateEdge(rules, request({ path: "/api/Products/42" }))).toEqual({ action: "pass" });
    expect(evaluateEdge(rules, request({ method: "DELETE", path: "/api/Products/42" }))).toEqual({
      action: "deny",
      ruleId: "immune.route-allowlist",
    });
    expect(evaluateEdge(rules, request({ path: "/administration" })).action).toBe("deny");
  });

  it("applies an IP ban only until it ends", () => {
    const rules = emptyRuleSet();
    rules.ipBans.set("10.66.4.20", NOW + 1000);
    expect(evaluateEdge(rules, request({ ip: "10.66.4.20" }))).toEqual({
      action: "deny",
      ruleId: IP_BAN_RULE_ID,
    });
    expect(evaluateEdge(rules, request({ ip: "10.66.4.21" }))).toEqual({ action: "pass" });
    expect(evaluateEdge(rules, request({ ip: "10.66.4.20", now: NOW + 1000 }))).toEqual({ action: "pass" });
  });

  it("denies by network and by user agent", () => {
    const rules = emptyRuleSet();
    const cidr = parseCidr("10.66.5.0/24");
    if (cidr === undefined) throw new Error("test CIDR did not parse");
    rules.cidrs.push({ id: "immune.cidr:10.66.5.0/24", cidr });
    rules.userAgents.push({ id: "immune.user-agent:hydra", contains: "hydra" });
    expect(evaluateEdge(rules, request({ ip: "10.66.5.200" }))).toEqual({
      action: "deny",
      ruleId: "immune.cidr:10.66.5.0/24",
    });
    expect(evaluateEdge(rules, request({ userAgent: "Mozilla/5.0 (Hydra)" }))).toEqual({
      action: "deny",
      ruleId: "immune.user-agent:hydra",
    });
    expect(evaluateEdge(rules, request())).toEqual({ action: "pass" });
  });
});

describe("Juice Shop traffic plan", () => {
  const plan = (seed: number) =>
    juiceShopProfile.measurement(seed).map(({ id, label, category, client, startAtMs }) => ({
      id,
      label,
      category,
      client,
      startAtMs,
    }));

  it("depends only on the seed", () => {
    expect(plan(7)).toEqual(plan(7));
    expect(plan(7)).not.toEqual(plan(8));
  });

  it("keeps attack and legitimate sources apart, and learns from legitimate traffic only", () => {
    const sessions = juiceShopProfile.measurement(7);
    const legit = new Set(
      sessions.filter((session) => session.label === "legit").map((session) => session.client.ip),
    );
    const attack = sessions.filter((session) => session.label === "attack");
    expect(legit.size).toBeGreaterThan(0);
    expect(attack.length).toBeGreaterThan(0);
    for (const session of attack) expect(legit.has(session.client.ip)).toBe(false);
    expect(juiceShopProfile.learning(7).every((session) => session.label === "legit")).toBe(true);
  });

  it("covers the attack categories the report breaks down", () => {
    const categories = new Set(
      juiceShopProfile
        .measurement(7)
        .filter((session) => session.label === "attack")
        .map((session) => session.category),
    );
    expect([...categories].sort()).toEqual([
      "admin-access",
      "broken-authorization",
      "business-logic",
      "cve-2026-27979-next-resume",
      "login-bruteforce",
      "method-abuse",
      "route-enumeration",
      "sqli-login",
      "sqli-search",
      "traversal-and-files",
      "xss-reflected",
    ]);
  });
});

describe("header rules of the lab edge", () => {
  const rules = emptyRuleSet(GENERIC_RULES);
  rules.headers.push({ id: "lab.header:next-resume", name: "next-resume", value: "1" });
  const post = { method: "POST", path: "/rest/user/login", body: "A".repeat(4096) };

  it("lets the generic rule set pass a large POST carrying next-resume", () => {
    expect(ruleFor({ ...post, headers: { "next-resume": "1" } })).toBeUndefined();
  });

  it("denies the header with the value of the rule and nothing else", () => {
    expect(evaluateEdge(rules, request({ ...post, headers: { "next-resume": "1" } }))).toEqual({
      action: "deny",
      ruleId: "lab.header:next-resume",
    });
    expect(evaluateEdge(rules, request({ ...post, headers: { "next-resume": "0" } })).action).toBe("pass");
    expect(evaluateEdge(rules, request({ ...post, headers: {} })).action).toBe("pass");
    expect(evaluateEdge(rules, request(post)).action).toBe("pass");
  });
});
