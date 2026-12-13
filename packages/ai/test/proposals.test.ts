import { expect, it } from "vitest";
import { Workflow, proposeVulnerabilityMitigation, type LlmProvider } from "../src/index";
import type { CompletionRequest } from "../src/index";

const budget = { tokens: 100_000, usd: 10, inputUsdPerMillion: 10, outputUsdPerMillion: 20 };
const validProposal = {
  category: "global-vulnerability",
  title: "Block NemesIIS exploitation pattern (CVE-2026-142748)",
  explanation: "Deny requests carrying the public exploit path markers.",
  scope: { routes: ["/*"] },
  conditions: { any: [{ field: "request.path", operator: "contains", value: "/.../" }] },
  onMissingContext: "match",
  action: { type: "deny" },
  confidence: 0.8,
  evidence: [{ kind: "advisory", summary: "CVE-2026-142748 NemesIIS RCE", ref: "CVE-2026-142748" }],
};
const baseOutput = {
  summary: "Proposes a path-pattern deny.",
  evidence: ["CVE-2026-142748", "exploit markers documented by Censys"],
  confidence: 0.8,
  limitations: ["Pattern-based only."],
  requiredVerification: ["Backtest legitimate traffic"],
};
const providerReturning = (output: unknown, log: CompletionRequest[] = []): LlmProvider => ({
  name: "test-llm",
  complete: async (req) => {
    log.push(req);
    return { ok: true, value: { inputTokens: 100, outputTokens: 100, output } };
  },
});

it("turns a valid model draft into a shadow-mode proposal bound to independent approval", async () => {
  const calls: CompletionRequest[] = [];
  const w = new Workflow("global", providerReturning({ ...baseOutput, proposal: validProposal }, calls), budget);
  const r = await proposeVulnerabilityMitigation({ vulnerability: { id: "CVE-2026-142748" } }, w);
  expect(r.proposal).toMatchObject({ suggestedMode: "shadow", action: { type: "deny" }, scope: { routes: ["/*"] } });
  expect(r.requiredAuthorization).toBe("independent-approval");
  expect(r.provenance).toContain("test-llm");
  expect(calls[0]?.tool?.name).toBe("propose_policy");
  expect(calls[0]?.system).toContain("field catalog");
  // The untrusted advisory is fenced exactly once.
  expect(calls[0]?.prompt.match(/<\/untrusted_data>/g)).toHaveLength(1);
});

it("drops an allow proposal and an invalid draft instead of surfacing them", async () => {
  const allow = new Workflow("global", providerReturning({ ...baseOutput, proposal: { ...validProposal, action: { type: "allow" } } }), budget);
  expect((await proposeVulnerabilityMitigation({}, allow)).proposal).toBeUndefined();
  const invalid = new Workflow(
    "global",
    providerReturning({ ...baseOutput, proposal: { ...validProposal, conditions: { field: "request.jwt", operator: "equals", value: "x" } } }),
    budget,
  );
  expect((await proposeVulnerabilityMitigation({}, invalid)).proposal).toBeUndefined();
});

it("falls back to the local adapter when the model output is unusable", async () => {
  const w = new Workflow("global", providerReturning({ nonsense: true }), budget);
  const r = await proposeVulnerabilityMitigation({}, w);
  expect(r.proposal).toBeUndefined();
  expect(r.provenance).toContain("local-test-adapter");
  expect(r.limitations).toContain("Invalid or unavailable model output");
});

it("never calls the provider once the budget is exhausted", async () => {
  const calls: CompletionRequest[] = [];
  const provider = providerReturning({ ...baseOutput, proposal: validProposal }, calls);
  const w = new Workflow("global", provider, { tokens: 1, usd: 1, inputUsdPerMillion: 10, outputUsdPerMillion: 20 });
  const first = await proposeVulnerabilityMitigation({}, w);
  expect(first.proposal).toBeUndefined();
  expect(calls).toHaveLength(0);
});

it("refunds the reserved budget when the provider fails, so outages do not drain it", async () => {
  let fail = true;
  const provider: LlmProvider = {
    name: "flaky",
    complete: async () => (fail ? { ok: false, error: "down" } : { ok: true, value: { inputTokens: 100, outputTokens: 100, output: { ...baseOutput, proposal: validProposal } } }),
  };
  const w = new Workflow("global", provider, { tokens: 50_000, usd: 2, inputUsdPerMillion: 10, outputUsdPerMillion: 20 });
  await proposeVulnerabilityMitigation({}, w);
  expect(w.usage).toEqual({ tokens: 0, usd: 0 });
  fail = false;
  const recovered = await proposeVulnerabilityMitigation({}, w);
  expect(recovered.proposal).toMatchObject({ suggestedMode: "shadow" });
  expect(w.usage.tokens).toBeGreaterThan(0);
});

it("drops a deny draft without conditions: maximum blast radius with minimum content", async () => {
  const noConditions = new Workflow("global", providerReturning({ ...baseOutput, proposal: { ...validProposal, conditions: undefined } }), budget);
  expect((await proposeVulnerabilityMitigation({}, noConditions)).proposal).toBeUndefined();
});

it("carries the model's requiredVerification into the draft", async () => {
  const w = new Workflow("global", providerReturning({ ...baseOutput, requiredVerification: ["Backtest legitimate traffic"], proposal: validProposal }), budget);
  const r = await proposeVulnerabilityMitigation({}, w);
  expect(r.proposal?.requiredVerification).toEqual(["Backtest legitimate traffic"]);
});
