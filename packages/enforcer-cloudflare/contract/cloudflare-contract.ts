import { CloudflareEnforcer } from "../src/index";
import { type FieldSpec, type ShapeReport, checkShape, mergeReports, prefixReport } from "./shape";

export const CLOUDFLARE_ENTRYPOINT_ENDPOINT =
  "GET https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint";
export const CLOUDFLARE_ENTRYPOINT_DOC =
  "https://developers.cloudflare.com/api/resources/rulesets/subresources/phases/methods/get/";

/** The response envelope plus the `ruleset` and `rule` schemas of `src/index.ts`. */
export const CLOUDFLARE_ENTRYPOINT_FIELDS: readonly FieldSpec[] = [
  { path: "success", kinds: ["boolean"], use: "required", purpose: "must be true; anything else is an unusable response" },
  { path: "result", kinds: ["object"], use: "required", purpose: "the entry point ruleset" },
  { path: "result.id", kinds: ["string"], use: "required", purpose: "builds /rulesets/{id}/rules for create, update and delete" },
  { path: "result.rules", kinds: ["array"], use: "optional", purpose: "where the rule owned by a policy is looked up; absent means empty" },
  { path: "result.rules[].id", kinds: ["string"], use: "required", purpose: "resourceId of the receipt; target of PATCH and DELETE" },
  { path: "result.rules[].ref", kinds: ["string"], use: "optional", purpose: "ownership: equals immune:<policyId>" },
  {
    path: "result.rules[].description",
    kinds: ["string"],
    use: "optional",
    purpose: "ownership marker immune:<revision>:<digest>; required on rules we own",
  },
  { path: "result.rules[].enabled", kinds: ["boolean"], use: "optional", purpose: "enabled === false reads as drifted" },
  { path: "result.rules[].expression", kinds: ["string"], use: "optional", purpose: "digest of the expression; required on rules we own" },
  { path: "result.rules[].action", kinds: ["string"], use: "optional", purpose: 'must be "block" on rules we own' },
  {
    path: "result.rules[].action_parameters",
    kinds: ["object"],
    use: "optional",
    purpose: "must be absent on rules we own: a block with parameters is not the rule we wrote",
    opaque: true,
  },
  { path: "result.rules[].version", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "result.rules[].last_updated", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "result.rules[].categories", kinds: ["array"], use: "known", purpose: "not read", opaque: true },
  { path: "result.rules[].logging", kinds: ["object"], use: "known", purpose: "not read", opaque: true },
  { path: "result.rules[].exposed_credential_check", kinds: ["object"], use: "known", purpose: "not read", opaque: true },
  { path: "result.rules[].ratelimit", kinds: ["object"], use: "known", purpose: "not read", opaque: true },
  { path: "result.name", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "result.description", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "result.kind", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "result.version", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "result.phase", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "result.last_updated", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "result.source", kinds: ["string"], use: "known", purpose: "not read" },
  { path: "errors", kinds: ["array"], use: "known", purpose: "not read", opaque: true },
  { path: "messages", kinds: ["array"], use: "known", purpose: "not read", opaque: true },
];

/**
 * What `inspect` needs from a rule whose ref is `immune:…`. `action_parameters` is left out on purpose:
 * its presence makes the rule read as drifted, so it surfaces here as an unknown field.
 */
export const CLOUDFLARE_OWNED_RULE_FIELDS: readonly FieldSpec[] = [
  { path: "description", kinds: ["string"], use: "required", purpose: "immune:<revision>:<digest> marker" },
  { path: "expression", kinds: ["string"], use: "required", purpose: "hashed and compared with the marker" },
  { path: "action", kinds: ["string"], use: "required", purpose: 'must be "block"' },
  { path: "enabled", kinds: ["boolean"], use: "optional", purpose: "false reads as drifted" },
];

export const CLOUDFLARE_OWNED_PREFIX = "immune:";
const SENTINEL_POLICY = "contract-sentinel";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const replay =
  (body: unknown): typeof fetch =>
  async () =>
    new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

const enforcer = (fetchImpl: typeof fetch) => new CloudflareEnforcer({ zoneId: "contract", token: "contract", fetch: fetchImpl });

export type ParseOutcome = { ok: true } | { ok: false; error: string };

/** Runs the body through the real envelope and `ruleset` schemas: the only way in is the adapter's own read path. */
export async function parseCloudflareEntrypoint(body: unknown): Promise<ParseOutcome> {
  const status = await enforcer(replay(body)).getPolicyStatus(SENTINEL_POLICY);
  return status.status === "unknown" ? { ok: false, error: status.error ?? "rejected" } : { ok: true };
}

export function readCloudflarePolicyStatus(body: unknown, policyId: string) {
  return enforcer(replay(body)).getPolicyStatus(policyId);
}

function rulesOf(body: unknown): unknown[] {
  return isRecord(body) && isRecord(body.result) && Array.isArray(body.result.rules) ? body.result.rules : [];
}

export function ownedRules(body: unknown): { index: number; policyId: string; rule: Record<string, unknown> }[] {
  return rulesOf(body).flatMap((rule, index) =>
    isRecord(rule) && typeof rule.ref === "string" && rule.ref.startsWith(CLOUDFLARE_OWNED_PREFIX)
      ? [{ index, policyId: rule.ref.slice(CLOUDFLARE_OWNED_PREFIX.length), rule }]
      : [],
  );
}

export function checkCloudflareEntrypoint(body: unknown): ShapeReport {
  const reports = [checkShape(CLOUDFLARE_ENTRYPOINT_FIELDS, body)];
  for (const { index, rule } of ownedRules(body)) {
    const strict = {
      description: rule.description,
      expression: rule.expression,
      action: rule.action,
      enabled: rule.enabled,
      action_parameters: rule.action_parameters,
    };
    reports.push(prefixReport(checkShape(CLOUDFLARE_OWNED_RULE_FIELDS, strict), `result.rules[${index}]`));
  }
  return mergeReports(reports);
}
