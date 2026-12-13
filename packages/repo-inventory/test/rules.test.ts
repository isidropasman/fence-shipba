import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { Endpoint, Manifest } from "../src/contract";
import { diffManifests } from "../src/diff";
import { scanRepository } from "../src/index";
import { renderDiffMarkdown, renderRulesMarkdown } from "../src/markdown";
import { type RuleProposal, proposeRules, routesOverlap } from "../src/rules";

const here = dirname(fileURLToPath(import.meta.url));

function endpoint(overrides: Partial<Endpoint> & Pick<Endpoint, "method" | "route">): Endpoint {
  return {
    source: { file: "src/app.ts", line: 1 },
    framework: "express",
    bodyKinds: ["none"],
    auth: "unknown",
    confidence: "high",
    ...overrides,
  };
}

function manifestOf(endpoints: Endpoint[], unresolved: Manifest["unresolved"] = []): Manifest {
  return { schemaVersion: 1, endpoints, unresolved, stats: { filesScanned: 1, filesSkipped: 0, truncated: false } };
}

function pick(proposals: RuleProposal[], kind: RuleProposal["kind"], route: string): RuleProposal {
  const proposal = proposals.find((candidate) => candidate.kind === kind && candidate.route === route);
  if (!proposal) throw new Error(`no ${kind} proposal for ${route}`);
  return proposal;
}

describe("diffManifests", () => {
  const base = manifestOf([
    endpoint({ method: "GET", route: "/users" }),
    endpoint({ method: "POST", route: "/users", bodyKinds: ["json"], bodyKeys: ["email"], auth: "required", authEvidence: "middleware requireAuth (src/app.ts:3)" }),
    endpoint({ method: "GET", route: "/legacy" }),
  ]);

  it("is empty for identical manifests", () => {
    expect(diffManifests(base, base)).toEqual({ added: [], removed: [], changed: [] });
  });

  it("separates new and removed routes from changes on a known route", () => {
    const current = manifestOf([
      endpoint({ method: "GET", route: "/users" }),
      endpoint({ method: "POST", route: "/users", bodyKinds: ["json", "multipart"], bodyKeys: ["email", "avatar"], auth: "unknown" }),
      endpoint({ method: "DELETE", route: "/users" }),
      endpoint({ method: "POST", route: "/payments", bodyKinds: ["json"] }),
    ]);
    const diff = diffManifests(base, current);
    expect(diff.added.map((entry) => `${entry.method} ${entry.route}`)).toEqual(["POST /payments"]);
    expect(diff.removed.map((entry) => `${entry.method} ${entry.route}`)).toEqual(["GET /legacy"]);
    expect(diff.changed.map((entry) => [entry.endpoint.method, entry.changes])).toEqual([
      ["POST", ["auth: required -> unknown", "bodyKinds: json -> json, multipart", "bodyKeys: +avatar"]],
      ["DELETE", ["method added: DELETE (route previously accepted GET, POST)"]],
    ]);
  });

  it("reports a method dropped from a route that still exists", () => {
    const current = manifestOf([endpoint({ method: "GET", route: "/users" }), endpoint({ method: "GET", route: "/legacy" })]);
    expect(diffManifests(base, current).changed.map((entry) => entry.changes)).toEqual([["method removed: POST"]]);
  });
});

describe("proposeRules", () => {
  it("proposes a method allowlist that denies undeclared methods", () => {
    const proposals = proposeRules(manifestOf([endpoint({ method: "GET", route: "/users" }), endpoint({ method: "POST", route: "/users" })]));
    const rule = pick(proposals, "method-allowlist", "/users");
    expect(rule.methods).toEqual(["GET", "HEAD", "POST", "OPTIONS"]);
    expect(rule.suggestedAction).toBe("deny");
    expect(rule.requiresReview).toBe(false);
    expect(rule.source).toEqual({ file: "src/app.ts", line: 1 });
  });

  it("proposes a content-type allowlist only where the body kind is known", () => {
    const proposals = proposeRules(
      manifestOf([
        endpoint({ method: "POST", route: "/login", bodyKinds: ["json"] }),
        endpoint({ method: "POST", route: "/upload", bodyKinds: ["multipart", "unknown"] }),
        endpoint({ method: "GET", route: "/login" }),
      ]),
    );
    const rule = pick(proposals, "content-type-allowlist", "/login");
    expect(rule.methods).toEqual(["POST"]);
    expect(rule.contentTypes).toEqual(["application/json"]);
    expect(rule.suggestedAction).toBe("deny");
    expect(proposals.some((proposal) => proposal.kind === "content-type-allowlist" && proposal.route === "/upload")).toBe(false);
  });

  it("flags auth-required routes for review and says where the evidence is", () => {
    const proposals = proposeRules(
      manifestOf([
        endpoint({ method: "GET", route: "/me", auth: "required", authEvidence: "middleware requireAuth (src/app.ts:9)" }),
        endpoint({ method: "GET", route: "/open" }),
      ]),
    );
    const rule = pick(proposals, "require-credentials", "/me");
    expect(rule.requiresReview).toBe(true);
    expect(rule.rationale).toContain("middleware requireAuth (src/app.ts:9)");
    expect(proposals.some((proposal) => proposal.kind === "require-credentials" && proposal.route === "/open")).toBe(false);
  });

  it("never denies on a low-confidence endpoint", () => {
    const proposals = proposeRules(
      manifestOf([endpoint({ method: "POST", route: "/reports", bodyKinds: ["json"], auth: "required", confidence: "low" })]),
    );
    expect(proposals.length).toBe(3);
    expect(proposals.every((proposal) => proposal.suggestedAction === "log" && proposal.confidence === "low")).toBe(true);
  });

  it("never denies on a route whose source file has unresolved entries", () => {
    const proposals = proposeRules(
      manifestOf(
        [
          endpoint({ method: "POST", route: "/hooks/github", source: { file: "src/hooks.ts", line: 4 } }),
          endpoint({ method: "GET", route: "/users" }),
        ],
        [{ file: "src/hooks.ts", line: 9, reason: "POST route path is not a static string" }],
      ),
    );
    expect(pick(proposals, "method-allowlist", "/hooks/github").suggestedAction).toBe("log");
    expect(pick(proposals, "method-allowlist", "/users").suggestedAction).toBe("deny");
  });

  it("never denies when the scan was truncated", () => {
    const manifest = manifestOf([endpoint({ method: "GET", route: "/users" })]);
    manifest.stats.truncated = true;
    expect(proposeRules(manifest).every((proposal) => proposal.suggestedAction === "log")).toBe(true);
  });

  it("merges methods of overlapping routes so a parameter route does not block a literal one", () => {
    const proposals = proposeRules(
      manifestOf([endpoint({ method: "GET", route: "/invoices/:id" }), endpoint({ method: "POST", route: "/invoices/export" })]),
    );
    expect(pick(proposals, "method-allowlist", "/invoices/:id").methods).toEqual(["GET", "HEAD", "POST", "OPTIONS"]);
    expect(routesOverlap("/invoices/:id", "/invoices/export")).toBe(true);
    expect(routesOverlap("/files/*", "/files/a/b")).toBe(true);
    expect(routesOverlap("/invoices", "/invoices/export")).toBe(false);
  });

  it("makes no method rule for a route that accepts every method", () => {
    const proposals = proposeRules(manifestOf([endpoint({ method: "ALL", route: "/proxy" })]));
    expect(proposals).toEqual([]);
  });

  it("proposes unlisted-route logging only when asked, and only as log", () => {
    const manifest = manifestOf([endpoint({ method: "GET", route: "/api/users" }), endpoint({ method: "GET", route: "/health" })]);
    expect(proposeRules(manifest).some((proposal) => proposal.kind === "unlisted-route")).toBe(false);
    const rule = pick(proposeRules(manifest, { unlistedRoutePrefixes: ["/api"] }), "unlisted-route", "/api/*");
    expect(rule.suggestedAction).toBe("log");
    expect(rule.requiresReview).toBe(true);
    expect(rule.exceptRoutes).toEqual(["/api/users"]);
  });

  it("holds the no-deny invariant on a real scan", () => {
    const scanned = scanRepository(join(here, "fixtures", "express-app"));
    if (!scanned.ok) throw new Error(scanned.error);
    const manifest = scanned.value;
    const unresolvedFiles = new Set(manifest.unresolved.map((entry) => entry.file));
    const proposals = proposeRules(manifest);
    expect(proposals.some((proposal) => proposal.suggestedAction === "deny")).toBe(true);
    for (const proposal of proposals.filter((candidate) => candidate.suggestedAction === "deny")) {
      const backing = manifest.endpoints.filter((candidate) => candidate.route === proposal.route);
      expect(backing.every((candidate) => candidate.confidence !== "low" && !unresolvedFiles.has(candidate.source.file))).toBe(true);
    }
    expect(pick(proposals, "method-allowlist", "/reports").suggestedAction).toBe("log");
    expect(pick(proposals, "method-allowlist", "/api/v1/users").suggestedAction).toBe("deny");
  });
});

describe("markdown", () => {
  it("renders a diff table and neutralises markup coming from the scanned repository", () => {
    const hostile = endpoint({ method: "GET", route: "/a|b`<img src=x>\n| injected |" });
    const markdown = renderDiffMarkdown({ added: [hostile], removed: [], changed: [] });
    expect(markdown).toContain("1 added, 0 removed, 0 changed.");
    expect(markdown).not.toContain("<img");
    expect(markdown.split("\n").filter((line) => line.startsWith("| `GET`")).length).toBe(1);
  });

  it("says so when there is nothing to report", () => {
    expect(renderDiffMarkdown({ added: [], removed: [], changed: [] })).toContain("No endpoint changes detected.");
    expect(renderRulesMarkdown([])).toContain("No rules to propose.");
  });
});
