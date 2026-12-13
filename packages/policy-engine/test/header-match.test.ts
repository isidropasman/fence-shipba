import type { BundledPolicy, EvaluationContext } from "@immune/policy-schema";
import { expect, it } from "vitest";
import { compilePolicies, evaluate, validatePolicyStatic } from "../src/index";

const patch = (over: Partial<BundledPolicy> = {}): BundledPolicy => ({
  id: "cve-2026-27979",
  revision: 1,
  title: "Block the next-resume header",
  category: "global-vulnerability",
  scope: {},
  conditions: { field: "request.headers.next-resume", operator: "exists" },
  onMissingContext: "no-match",
  action: { type: "deny" },
  mode: "enforce",
  priority: 500,
  ...over,
});
const request = (headers?: Record<string, string>): EvaluationContext => ({ now: 1, request: { method: "POST", path: "/", headers } });
const decide = (policy: BundledPolicy, headers?: Record<string, string>) => evaluate(compilePolicies([policy]), request(headers), "request").action;

it("blocks a request that carries next-resume and lets one without it through", () => {
  const validation = validatePolicyStatic(patch());
  expect(validation).toMatchObject({ ok: true, hook: "request", edgeRepresentable: true, requiredFields: ["request.headers.next-resume"] });
  expect(decide(patch(), { "next-resume": "1" })).toBe("deny");
  expect(decide(patch(), { accept: "*/*" })).toBe("allow");
  expect(decide(patch(), {})).toBe("allow");
  expect(decide(patch())).toBe("allow");
});

it("reads the header by its lower-cased name whatever case the policy spells it in", () => {
  const spelled = patch({ conditions: { field: "request.headers.Next-Resume", operator: "exists" } });
  expect(validatePolicyStatic(spelled).ok).toBe(true);
  expect(decide(spelled, { "next-resume": "1" })).toBe("deny");
});

it("matches the header value with equals and contains", () => {
  const equals = patch({ conditions: { field: "request.headers.next-resume", operator: "equals", value: "1" } });
  expect(decide(equals, { "next-resume": "1" })).toBe("deny");
  expect(decide(equals, { "next-resume": "0" })).toBe("allow");
  const contains = patch({ conditions: { field: "request.headers.x-forwarded-host", operator: "contains", value: "evil" } });
  expect(decide(contains, { "x-forwarded-host": "a.evil.example" })).toBe("deny");
  expect(decide(contains, { "x-forwarded-host": "a.example" })).toBe("allow");
});

it("treats a value comparison on an absent header as unknown, so onMissingContext decides", () => {
  const equals = { field: "request.headers.next-resume", operator: "equals", value: "1" } as const;
  expect(decide(patch({ conditions: equals }), {})).toBe("allow");
  expect(decide(patch({ conditions: equals, onMissingContext: "match" }), {})).toBe("deny");
  expect(decide(patch({ conditions: { not: equals } }), {})).toBe("allow");
  expect(decide(patch({ conditions: { field: "request.headers.next-resume", operator: "exists" }, onMissingContext: "match" }), {})).toBe("allow");
});
