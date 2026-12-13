import { describe, expect, it } from "vitest";
import { APP_MANIFEST } from "../src/app-manifest";
import { type BenchmarkPolicy, POLICY_ID_PREFIX, derivePolicies, edgeGroups, matchesGroups } from "../src/rules";
import { generateTraffic } from "../src/traffic";

function derive(manifest = APP_MANIFEST): BenchmarkPolicy[] {
  const derived = derivePolicies(manifest, { scannerUserAgents: ["Nikto"] });
  if (!derived.ok) throw new Error(derived.error);
  return derived.value;
}
const blocks = (policy: BenchmarkPolicy, method: string, path: string, userAgent = "Mozilla/5.0") => {
  const groups = edgeGroups(policy.policy);
  if (!groups) throw new Error(`${policy.policy.id} does not translate`);
  return matchesGroups(groups, { method, path, userAgent });
};
const anyBlocks = (policies: BenchmarkPolicy[], method: string, path: string, userAgent?: string) =>
  policies.some((p) => blocks(p, method, path, userAgent));

describe("derived policies", () => {
  const policies = derive();

  it("derives one path rule, one user-agent rule and one rule per set of undeclared methods", () => {
    expect(policies.map((p) => p.policy.id)).toEqual([
      "bench-vercel-sensitive-paths",
      "bench-vercel-scanner-ua-nikto",
      "bench-vercel-methods-post-put-patch-delete",
      "bench-vercel-methods-put-patch-delete",
      "bench-vercel-methods-get-put-patch-delete",
    ]);
    for (const { policy } of policies) {
      expect(policy.id.startsWith(POLICY_ID_PREFIX)).toBe(true);
      expect(policy.mode).toBe("enforce");
      expect(policy.action.type).toBe("deny");
      expect(edgeGroups(policy)).toBeDefined();
    }
  });

  it("never keys a rule on where the request comes from", () => {
    expect(JSON.stringify(policies)).not.toMatch(/request\.(ip|country|asn)/);
  });

  it("blocks undeclared methods and leaves declared ones alone", () => {
    expect(anyBlocks(policies, "DELETE", "/api/invoices/inv_1001")).toBe(true);
    expect(anyBlocks(policies, "delete", "/API/Invoices/inv_1001/")).toBe(true);
    expect(anyBlocks(policies, "POST", "/api/products")).toBe(true);
    expect(anyBlocks(policies, "GET", "/api/login")).toBe(true);
    expect(anyBlocks(policies, "HEAD", "/api/login")).toBe(true);
    expect(anyBlocks(policies, "PATCH", "/api/invoices")).toBe(true);
    expect(anyBlocks(policies, "POST", "/api/invoices")).toBe(false);
    expect(anyBlocks(policies, "POST", "/api/login")).toBe(false);
    expect(anyBlocks(policies, "GET", "/api/invoices/export")).toBe(false);
    expect(anyBlocks(policies, "OPTIONS", "/api/invoices")).toBe(false);
  });

  it("blocks well-known probes and the scanner user agent", () => {
    expect(anyBlocks(policies, "GET", "/.env")).toBe(true);
    expect(anyBlocks(policies, "GET", "/.env.production")).toBe(true);
    expect(anyBlocks(policies, "GET", "/.git/config")).toBe(true);
    expect(anyBlocks(policies, "POST", "/wp-login.php")).toBe(true);
    expect(anyBlocks(policies, "GET", "/api/v0/users")).toBe(false);
    expect(anyBlocks(policies, "GET", "/api/health", "Mozilla/5.00 (Nikto/2.5.0)")).toBe(true);
    expect(anyBlocks(policies, "GET", "/api/health")).toBe(false);
  });

  it("gives every policy a probe that it stops and no other policy does", () => {
    for (const policy of policies) {
      const { method, path, userAgent } = policy.probe;
      const stoppers = policies.filter((p) => blocks(p, method, path, userAgent)).map((p) => p.policy.id);
      expect(stoppers).toEqual([policy.policy.id]);
    }
  });

  it("matches no legitimate request of the plan, and all of the categories it is meant for", () => {
    const plan = generateTraffic({ seed: 11, total: 400 });
    const matched = (category: string) =>
      plan
        .filter((r) => r.category === category)
        .map((r) => anyBlocks(policies, r.method, r.path, r.headers["user-agent"]));
    expect(plan.filter((r) => r.label === "legit").some((r) => anyBlocks(policies, r.method, r.path, r.headers["user-agent"]))).toBe(false);
    expect(matched("method-tampering").every(Boolean)).toBe(true);
    expect(matched("scanner-user-agent").every(Boolean)).toBe(true);
    expect(matched("sensitive-file-probe").some(Boolean)).toBe(true);
    for (const category of ["login-brute-force", "admin-access", "unexpected-content-type"])
      expect(matched(category).some(Boolean)).toBe(false);
  });

  it("drops a well-known probe path that the app turns out to serve", () => {
    const withStatus = derive([...APP_MANIFEST, { route: "/server-status", methods: ["GET"] }, { route: "/.git/config", methods: ["GET"] }]);
    const routes = withStatus.find((p) => p.policy.id === "bench-vercel-sensitive-paths")?.policy.scope.routes ?? [];
    expect(routes).not.toContain("/server-status");
    expect(routes).not.toContain("/.git/*");
    expect(routes).toContain("/.env*");
  });
});
