import { BacktestReportSchema, type BacktestReport, BehaviorProfileSchema, type BehaviorProfile, type BundledPolicy, PolicyProposalSchema, type PolicyProposal } from "@immune/policy-schema";
import { BehavioralEventSchema, type BehavioralEvent, type Result, VulnerabilitySchema, type Vulnerability } from "@immune/shared-types";
import { err, ok } from "@immune/shared-types";
import { z } from "zod";

/**
 * Sibling packages are written by other workstreams and may be absent or mid-change. Each engine is loaded lazily by
 * name and probed for the functions in CONTRACTS.md; their output is re-validated here because it crosses a package
 * boundary we do not control. A missing engine degrades the route ("engine unavailable"), never the server.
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
const AI = "@immune/ai";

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

export interface InventoryDependency {
  name: string;
  version: string;
  ecosystem: string;
  source: "runtime" | "lockfile" | "sbom";
}

const MatchSchema = z.object({ package: z.string().optional(), name: z.string().optional(), version: z.string().optional(), installedVersion: z.string().optional(), fixedVersion: z.string().nullable().optional() }).passthrough();
export interface InventoryMatch {
  package: string;
  installedVersion: string;
  fixedVersion: string | null;
}

export const matchInventory = (vuln: Vulnerability, deps: readonly InventoryDependency[]) =>
  call(VULN, "matchInventory", [vuln, deps], (out): InventoryMatch[] =>
    z.array(MatchSchema).parse(out).flatMap((m) => {
      const pkg = m.package ?? m.name;
      const installed = m.installedVersion ?? m.version;
      return pkg && installed ? [{ package: pkg, installedVersion: installed, fixedVersion: m.fixedVersion ?? null }] : [];
    }),
  );

export const normalizeAdvisory = (raw: unknown, source: string) =>
  call(VULN, "normalizeAdvisory", [raw, source], (out): Vulnerability => VulnerabilitySchema.parse(out));

export const mergeVulnerability = (existing: Vulnerability, incoming: Vulnerability) =>
  call(VULN, "mergeVulnerability", [existing, incoming], (out): Vulnerability => VulnerabilitySchema.parse(out));

const MitigationSchema = z.object({ class: z.string(), proposal: z.unknown().optional(), limitations: z.array(z.string()).default([]) });
export const classifyMitigation = (vuln: Vulnerability, appContext: Record<string, unknown>) =>
  call(VULN, "classifyMitigation", [vuln, appContext], (out) => {
    const m = MitigationSchema.parse(out);
    const proposal = m.proposal === undefined ? null : PolicyProposalSchema.safeParse(m.proposal);
    return { class: m.class, proposal: proposal?.success ? proposal.data : null, limitations: m.limitations };
  });

/** Pulls from a live advisory source class exported by the engine (e.g. OsvSource). */
export async function fetchAdvisories(source: string, cursor: string | null): Promise<Result<{ advisories: unknown[]; nextCursor: string | null }, EngineError>> {
  const mod = await load(VULN);
  const className = { osv: "OsvSource", ghsa: "GhsaSource", nvd: "NvdSource", kev: "KevSource", epss: "EpssSource", fixture: "FixtureSource" }[source];
  const Source = className ? mod?.[className] : undefined;
  if (typeof Source !== "function") return err({ code: "engine-unavailable", engine: `${VULN}#${className ?? source}` });
  try {
    const instance: unknown = Reflect.construct(Source, []);
    const fetchSince = typeof instance === "object" && instance !== null && "fetchSince" in instance ? instance.fetchSince : undefined;
    if (typeof fetchSince !== "function") return err({ code: "engine-unavailable", engine: `${VULN}#${className}.fetchSince` });
    const out = z.object({ advisories: z.array(z.unknown()), nextCursor: z.union([z.string(), z.number(), z.null()]).optional() }).parse(await fetchSince.call(instance, cursor));
    return ok({ advisories: out.advisories, nextCursor: out.nextCursor === undefined || out.nextCursor === null ? null : String(out.nextCursor) });
  } catch (e) {
    return err({ code: "engine-failed", engine: `${VULN}#${className}`, message: e instanceof Error ? e.message.slice(0, 300) : "unknown error" });
  }
}

/** Natural-language exception → proposal. Only ever yields a DRAFT; unavailable AI is a normal outcome. */
export const translateException = (text: string, context: Record<string, unknown>) =>
  call(AI, "translateExceptionToProposal", [text, context], (out) => {
    const o = z.object({ provider: z.string().default("unknown"), proposal: z.unknown().optional(), limitations: z.array(z.string()).default([]) }).parse(out);
    const proposal = PolicyProposalSchema.safeParse(o.proposal);
    return { provider: o.provider, proposal: proposal.success ? proposal.data : null, limitations: o.limitations };
  });
