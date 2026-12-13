import { BacktestReportSchema, type BacktestReport, BehaviorProfileSchema, type BehaviorProfile, type BundledPolicy, PolicyProposalSchema, type PolicyProposal } from "@immune/policy-schema";
import { FIELD_CATALOG, OPERATORS_BY_TYPE } from "@immune/policy-schema";
import { translateExceptionToProposal } from "@immune/ai";
import { mitigationWorkflow } from "./ai";
import { BehavioralEventSchema, type BehavioralEvent, type Dependency, type Result, VulnerabilitySchema, type Vulnerability } from "@immune/shared-types";
import { err, ok } from "@immune/shared-types";
import {
  type Advisory,
  type AdvisorySource,
  type AppContext,
  classifyMitigation as classify,
  EpssSource,
  type Feed,
  FixtureSource,
  GhsaSource,
  KevSource,
  matchInventory as match,
  mergeVulnerability as merge,
  normalizeAdvisory as normalize,
  NvdSource,
  OsvSource,
} from "@immune/vulnerability-intelligence";
import { z } from "zod";

/**
 * The behavioral and verification engines are loaded lazily by name and probed for the functions in CONTRACTS.md; a
 * missing one degrades the route ("engine unavailable"), never the server. Vulnerability intelligence and the AI
 * workflows are direct workspace dependencies. Every engine output is re-validated here because it crosses a package
 * boundary.
 */
export type EngineError = { code: "engine-unavailable"; engine: string } | { code: "engine-failed"; engine: string; message: string };

type Fn = (...args: unknown[]) => unknown;

const cache = new Map<string, Promise<Record<string, unknown> | null>>();

async function load(name: string): Promise<Record<string, unknown> | null> {
  let pending = cache.get(name);
  if (!pending) {
    pending = import(name).then(
      (m: unknown) => (typeof m === "object" && m !== null ? (m as Record<string, unknown>) : null),
      () => null,
    );
    cache.set(name, pending);
  }
  return pending;
}

async function call<T>(engine: string, fn: string, args: unknown[], parse: (out: unknown) => T): Promise<Result<T, EngineError>> {
  const mod = await load(engine);
  const f = mod?.[fn];
  if (typeof f !== "function") return err({ code: "engine-unavailable", engine: `${engine}#${fn}` });
  try {
    return ok(parse(await (f as Fn)(...args)));
  } catch (e) {
    return err({ code: "engine-failed", engine: `${engine}#${fn}`, message: e instanceof Error ? e.message.slice(0, 300) : "unknown error" });
  }
}

const BEHAVIORAL = "@immune/behavioral-engine";
const VERIFICATION = "@immune/verification";
const VULN = "@immune/vulnerability-intelligence";

const QualitySchema = z.record(z.unknown());
const ParsedEventsSchema = z.object({ events: z.array(z.unknown()), quality: QualitySchema });

export interface ParsedEvents {
  events: BehavioralEvent[];
  invalid: number;
  quality: Record<string, unknown>;
}

export const parseEvents = (input: unknown, format: string, opts: { tenantId: string; applicationId: string; pseudonymKey: string }) =>
  call(BEHAVIORAL, "parseEvents", [input, format, opts], (out): ParsedEvents => {
    const parsed = ParsedEventsSchema.parse(out);
    const events: BehavioralEvent[] = [];
    let invalid = 0;
    for (const raw of parsed.events) {
      const e = BehavioralEventSchema.safeParse(raw);
      if (e.success) events.push({ ...e.data, tenantId: opts.tenantId, applicationId: opts.applicationId });
      else invalid++;
    }
    return { events, invalid, quality: parsed.quality };
  });

export const discoverWorkflows = (events: readonly BehavioralEvent[]) =>
  call(BEHAVIORAL, "discoverWorkflows", [events], (out) => z.record(z.unknown()).parse(out));

export interface BaselineExclusions {
  incidentSessionIds: string[];
  excludeSessionIds: string[];
  highRiskSessionIds: string[];
  lowQualityRequestIds: string[];
}

export const buildBaseline = (events: readonly BehavioralEvent[], opts: BaselineExclusions & { baselineId: string; baselineRevision: number; generatedAt: number }) =>
  call(BEHAVIORAL, "buildBaseline", [events, opts], (out): BehaviorProfile => BehaviorProfileSchema.parse(out));

export const compareBaselines = (a: BehaviorProfile, b: BehaviorProfile) => call(BEHAVIORAL, "compareBaselines", [a, b], (out): unknown => out);

/** Proposals are data, never policy: each one is re-validated and can only become a DRAFT. */
export const proposePolicies = (model: unknown, profile: BehaviorProfile, events: readonly BehavioralEvent[]) =>
  call(BEHAVIORAL, "proposePolicies", [model, profile, events], (out): PolicyProposal[] =>
    z.array(z.unknown()).parse(out).flatMap((p) => {
      const parsed = PolicyProposalSchema.safeParse(p);
      return parsed.success ? [parsed.data] : [];
    }),
  );

export const backtest = (policy: BundledPolicy, events: readonly BehavioralEvent[], profile: BehaviorProfile) =>
  call(VERIFICATION, "backtest", [policy, events, profile], (out): BacktestReport => BacktestReportSchema.parse(out));

export interface InventoryMatch {
  package: string;
  installedVersion: string;
  fixedVersion: string | null;
}

const failed = (fn: string, e: unknown): { ok: false; error: EngineError } =>
  err({ code: "engine-failed", engine: `${VULN}#${fn}`, message: e instanceof Error ? e.message.slice(0, 300) : String(e).slice(0, 300) });

export function matchInventory(vuln: Vulnerability, deps: Dependency[]): Result<InventoryMatch[], EngineError> {
  try {
    return ok(match(vuln, deps).map((m) => ({ package: m.package, installedVersion: m.installedVersion, fixedVersion: m.fixedVersion })));
  } catch (e) {
    return failed("matchInventory", e);
  }
}

export type AdvisorySourceName = "osv" | "ghsa" | "nvd" | "kev" | "epss" | "fixture";
const FEEDS: Record<AdvisorySourceName, Feed> = { osv: "osv", ghsa: "ghsa", nvd: "nvd", kev: "cisa-kev", epss: "epss", fixture: "fixture" };
export const isAdvisorySource = (s: unknown): s is AdvisorySourceName => typeof s === "string" && s in FEEDS;
/** A replayed advisory is either already canonical or a published record in one of these feed formats. */
const REPLAY_FORMATS: Feed[] = ["fixture", "osv", "ghsa", "nvd"];

export function normalizeAdvisory(raw: unknown, source: AdvisorySourceName, now: number): Result<Vulnerability, EngineError> {
  const replayed = source === "fixture";
  for (const feed of replayed ? REPLAY_FORMATS : [FEEDS[source]]) {
    const advisory: Advisory = { source: feed, data: raw, fetchedAt: now, replayed };
    const parsed = normalize(advisory);
    if (parsed.ok) return ok(replayed ? { ...parsed.value, replayed: true } : parsed.value);
  }
  return err({ code: "engine-failed", engine: `${VULN}#normalizeAdvisory`, message: `Invalid ${source} advisory` });
}

export function mergeVulnerability(existing: Vulnerability, incoming: Vulnerability): Result<Vulnerability, EngineError> {
  try {
    return ok(VulnerabilitySchema.parse(merge(existing, incoming)));
  } catch (e) {
    return failed("mergeVulnerability", e);
  }
}

export function classifyMitigation(vuln: Vulnerability, appContext: AppContext): Result<{ class: string; proposal: PolicyProposal | null; limitations: string[] }, EngineError> {
  try {
    const m = classify(vuln, appContext);
    const proposal = m.proposal === undefined ? null : PolicyProposalSchema.safeParse(m.proposal);
    return ok({ class: m.class, proposal: proposal?.success ? proposal.data : null, limitations: m.limitations });
  } catch (e) {
    return failed("classifyMitigation", e);
  }
}

export interface FetchInputs {
  /** Stored inventory: OSV is queried per installed package version. */
  dependencies: { name: string; version: string }[];
  /** CVE ids already in the catalogue: EPSS only scores known CVEs. */
  cves: string[];
  fixtureFiles: string[];
  githubToken?: string;
}

function sourceFor(source: AdvisorySourceName, inputs: FetchInputs): AdvisorySource | null {
  switch (source) {
    case "osv":
      return new OsvSource(inputs.dependencies);
    case "ghsa":
      return new GhsaSource({ token: inputs.githubToken });
    case "nvd":
      return new NvdSource();
    case "kev":
      return new KevSource();
    case "epss":
      return new EpssSource(inputs.cves);
    case "fixture":
      return inputs.fixtureFiles.length ? new FixtureSource(inputs.fixtureFiles) : null;
  }
}

export async function fetchAdvisories(source: AdvisorySourceName, cursor: string | null, inputs: FetchInputs): Promise<Result<{ advisories: unknown[]; nextCursor: string | null }, EngineError>> {
  const instance = sourceFor(source, inputs);
  if (!instance) return err({ code: "engine-unavailable", engine: `${VULN}#FixtureSource (set IMMUNE_ADVISORY_FIXTURES or send advisories inline)` });
  const batch = await instance.fetchSince(cursor);
  if (!batch.ok) return err({ code: "engine-failed", engine: `${VULN}#${source}`, message: batch.error.slice(0, 300) });
  return ok({ advisories: batch.value.advisories.map((a) => a.data), nextCursor: batch.value.nextCursor });
}

/** Customer-written exception → proposal. Deterministic grammar, no model call; only ever yields a DRAFT. */
export function translateException(text: string, context: { policies: { id: string; category: string }[]; roles: string[]; routes: string[] }): { provider: string; proposal: PolicyProposal | null; limitations: string[] } {
  const out = translateExceptionToProposal(text, context);
  const proposal = PolicyProposalSchema.safeParse(out.proposal);
  return { provider: out.provider, proposal: proposal.success ? proposal.data : null, limitations: out.limitations };
}

export interface AiMitigation {
  provider: string;
  proposal: PolicyProposal | null;
  limitations: string[];
  requiredVerification: string[];
}

const fieldCatalog = Object.entries(FIELD_CATALOG).map(([field, spec]) => ({ field, type: spec.type, hook: spec.hook, edge: spec.edge }));
/** Trusted instructions (ours): the exact conditions grammar the policy engine can evaluate. Never attacker-owned. */
const catalogAppendix = `The policy engine knows exactly these fields: ${JSON.stringify(fieldCatalog)}. Operators per type: ${JSON.stringify(OPERATORS_BY_TYPE)}. Conditions outside this catalog are refused; prefer the narrowest field that expresses the documented exploit vector.`;

/**
 * LLM-generated mitigation draft for advisories the curated table cannot cover (platform CVEs, novel patterns). The
 * proposal arrives shadow-forced and statically validated inside the ai package; the advisory is untrusted data, the
 * catalog is trusted system content.
 */
export async function proposeAiMitigation(
  tenantId: string,
  vuln: Vulnerability,
  exposure: { package: string; installedVersion: string; fixedVersion: string | null },
  appContext: AppContext,
): Promise<Result<AiMitigation, EngineError>> {
  if (!process.env.ANTHROPIC_API_KEY && !process.env.ANTHROPIC_AUTH_TOKEN)
    return ok({ provider: "none", proposal: null, limitations: [], requiredVerification: [] });
  try {
    const r = await mitigationWorkflow(tenantId).proposeMitigation({
      vulnerability: { id: vuln.id, summary: vuln.summary, details: vuln.details, cwes: vuln.cwes, affected: vuln.affected, severity: vuln.severity, knownExploited: vuln.knownExploited, epss: vuln.epss },
      exposure,
      observed: { endpoints: appContext.endpoints ?? [], frameworks: appContext.frameworks ?? [] },
    }, catalogAppendix);
    return ok({ provider: r.provenance, proposal: r.proposal ?? null, limitations: r.limitations, requiredVerification: r.requiredVerification });
  } catch (e) {
    return failed("proposeAiMitigation", e);
  }
}
