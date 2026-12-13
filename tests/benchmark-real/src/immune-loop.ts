import {
  DEFAULT_DETECTOR_CONFIG,
  type DetectorConfig,
  type Finding,
  closeWindow,
  createDetectorState,
  ingestEntries,
} from "@immune/log-drain/detector";
import { parseCidr } from "@immune/log-drain/ip";
import { parseVercelLogDrain } from "@immune/log-drain/vercel";
import {
  DEFAULT_FUNNEL_CONFIG,
  type FunnelConfig,
  type FunnelDecision,
  type FunnelSummary,
  classifyRequest,
  createFunnelState,
  summarizeFunnel,
} from "@immune/traffic-funnel";
import {
  type AppProfile,
  type CompiledProfile,
  DEFAULT_LEARNER_CONFIG,
  type LearnerConfig,
  buildProfile,
  compileProfile,
  createLearnerState,
  observeRequest,
} from "@immune/traffic-funnel/profile";
import { matchSignatures } from "@immune/traffic-funnel/signatures";
import { type DrainReadError, type LabEntry, parseLabDrain, readDrainFrom } from "./drain-log";
import { type EdgeRuleSet, endpointKey } from "./edge-rules";
import type { Result } from "./result";

/**
 * The detector's defaults are sized for production traffic: 5-minute windows and an hour of baseline. A
 * benchmark phase lasts well under a minute, so windows and minimum counts are scaled down here. The
 * ratios, which are what decide whether an origin is anomalous, are the defaults.
 */
export const BENCH_DETECTOR_CONFIG: DetectorConfig = {
  ...DEFAULT_DETECTOR_CONFIG,
  windowMs: 2000,
  minBaselineWindows: 5,
  minBaselineRequests: 500,
  newOriginMinRequests: 40,
  shareSpikeMinRequests: 40,
  errorMinCount: 15,
  sensitiveMinCount: 10,
};

export const ALLOWLIST_RULE_ID = "immune.route-allowlist";

export interface AppliedRule {
  kind: "route-allowlist" | "ip-ban" | "cidr-deny" | "user-agent-deny";
  value: string;
  /** Wall clock, when the rule became active in the edge. */
  appliedAt: number;
  evidence: string;
}

export interface UnappliedProposal {
  kind: Finding["kind"];
  value: string;
  rule: Finding["rule"];
  suggestedAction: Finding["proposal"]["suggestedAction"];
  rationale: string;
  whyNotApplied: string;
}

export interface LearningOutcome {
  logEntries: number;
  learnedFrom: number;
  skippedDeniedAtEdge: number;
  skippedSignatureHit: number;
  profile: AppProfile;
}

export interface ImmuneLoopOptions {
  logPath: string;
  /** The live rule set of the edge; mutated when `enforce` is on. */
  rules: EdgeRuleSet;
  /**
   * true: derived rules are applied to the edge as soon as they exist, with no human approval. That is a
   * benchmark shortcut: in the product every one of them is a proposal that goes through the policy
   * lifecycle. false: everything is computed and nothing is applied.
   */
  enforce: boolean;
  /**
   * true: the learning-phase log is skipped entirely, as if Immune had been connected the moment the
   * measurement starts. No profile, no allowlist, no detector baseline.
   */
  coldStart?: boolean;
  funnel?: FunnelConfig;
  learner?: LearnerConfig;
  detector?: DetectorConfig;
}

export interface ImmuneLoop {
  finishLearning(): Result<LearningOutcome, DrainReadError>;
  /** Reads the access records written since the last call and reacts to them. */
  tick(): Result<number, DrainReadError>;
  /** Closes the detector's open window so the last seconds of traffic are evaluated too. */
  finish(): Result<number, DrainReadError>;
  decisions: Map<string, FunnelDecision>;
  deniedBy: Map<string, string>;
  measured: LabEntry[];
  applied: AppliedRule[];
  proposals: UnappliedProposal[];
  invalidLines(): number;
  funnelSummary(): FunnelSummary;
  learnerProfile(coverage: AppProfile["coverage"]): AppProfile;
}

export function createImmuneLoop(options: ImmuneLoopOptions): ImmuneLoop {
  const funnelConfig = options.funnel ?? DEFAULT_FUNNEL_CONFIG;
  const learnerConfig = options.learner ?? DEFAULT_LEARNER_CONFIG;
  const detectorConfig = options.detector ?? BENCH_DETECTOR_CONFIG;
  const learner = createLearnerState();
  const detector = createDetectorState();
  const funnel = createFunnelState();
  const decisions = new Map<string, FunnelDecision>();
  const deniedBy = new Map<string, string>();
  const measured: LabEntry[] = [];
  const applied: AppliedRule[] = [];
  const proposals: UnappliedProposal[] = [];
  const seenFindings = new Set<string>();
  let offset = 0;
  let invalid = 0;
  let compiled: CompiledProfile = compileProfile({ endpoints: [], coverage: "partial" });

  const feedDetector = (text: string): Finding[] => {
    const parsed = parseVercelLogDrain(text);
    if (!parsed.ok) return [];
    const ordered = [...parsed.value.entries].sort((a, b) => a.timestamp - b.timestamp);
    return ingestEntries(detector, ordered, detectorConfig);
  };

  const handleFindings = (findings: readonly Finding[]): void => {
    for (const finding of findings) {
      const key = `${finding.kind} ${finding.key}`;
      if (seenFindings.has(key)) continue;
      seenFindings.add(key);
      const { proposal } = finding;
      const unapplied = (whyNotApplied: string): void => {
        proposals.push({
          kind: finding.kind,
          value: proposal.value,
          rule: finding.rule,
          suggestedAction: proposal.suggestedAction,
          rationale: proposal.rationale,
          whyNotApplied,
        });
      };
      if (!options.enforce) {
        unapplied("observe-only arm");
        continue;
      }
      if (proposal.suggestedAction !== "deny") {
        unapplied(`the lab edge only denies; "${proposal.suggestedAction}" is left as a proposal`);
        continue;
      }
      if (finding.kind === "cidr") {
        const cidr = parseCidr(proposal.value);
        if (cidr === undefined) {
          unapplied("not a valid CIDR");
          continue;
        }
        options.rules.cidrs.push({ id: `immune.cidr:${proposal.value}`, cidr });
        applied.push({
          kind: "cidr-deny",
          value: proposal.value,
          appliedAt: Date.now(),
          evidence: proposal.rationale,
        });
      } else if (finding.kind === "user-agent" && proposal.value.length > 0) {
        options.rules.userAgents.push({
          id: `immune.user-agent:${proposal.value}`,
          contains: proposal.value,
        });
        applied.push({
          kind: "user-agent-deny",
          value: proposal.value,
          appliedAt: Date.now(),
          evidence: proposal.rationale,
        });
      } else {
        unapplied("not expressible as a rule of the lab edge");
      }
    }
  };

  const tick = (): Result<number, DrainReadError> => {
    const chunk = readDrainFrom(options.logPath, offset);
    if (!chunk.ok) return chunk;
    offset = chunk.value.nextOffset;
    if (chunk.value.text.length === 0) return { ok: true, value: 0 };
    const lab = parseLabDrain(chunk.value.text);
    invalid += lab.invalid;
    for (const entry of lab.entries) {
      measured.push(entry);
      if (entry.deniedBy !== undefined) deniedBy.set(entry.requestId, entry.deniedBy);
      const decision = classifyRequest(funnel, entry.request, compiled, funnelConfig);
      decisions.set(entry.requestId, decision);
      if (decision.banStarted !== undefined && options.enforce) {
        options.rules.ipBans.set(decision.banStarted.ip, decision.banStarted.until);
        applied.push({
          kind: "ip-ban",
          value: decision.banStarted.ip,
          appliedAt: Date.now(),
          evidence: `${funnelConfig.ban.maxFailures} failures in ${funnelConfig.ban.windowMs / 1000} s; last: ${decision.reason}`,
        });
      }
    }
    handleFindings(feedDetector(chunk.value.text));
    return { ok: true, value: lab.entries.length };
  };

  return {
    decisions,
    deniedBy,
    measured,
    applied,
    proposals,
    tick,
    invalidLines: () => invalid,
    funnelSummary: () => summarizeFunnel(funnel),
    learnerProfile: (coverage) => buildProfile(learner, learnerConfig, coverage),
    finish() {
      const last = tick();
      if (!last.ok) return last;
      handleFindings(closeWindow(detector, detectorConfig));
      return last;
    },
    finishLearning() {
      const chunk = readDrainFrom(options.logPath, offset);
      if (!chunk.ok) return chunk;
      offset = chunk.value.nextOffset;
      const lab = parseLabDrain(chunk.value.text);
      invalid += lab.invalid;
      if (options.coldStart === true) {
        return {
          ok: true,
          value: {
            logEntries: lab.entries.length,
            learnedFrom: 0,
            skippedDeniedAtEdge: 0,
            skippedSignatureHit: 0,
            profile: buildProfile(learner, learnerConfig, "partial"),
          },
        };
      }
      let skippedDeniedAtEdge = 0;
      let skippedSignatureHit = 0;
      for (const entry of lab.entries) {
        // Traffic the first floor already rejects must not teach the profile what the application is.
        if (entry.deniedBy !== undefined) skippedDeniedAtEdge += 1;
        else if (matchSignatures(entry.request, funnelConfig.signatures) !== undefined)
          skippedSignatureHit += 1;
        else observeRequest(learner, entry.request, learnerConfig);
      }
      feedDetector(chunk.value.text);
      const profile = buildProfile(learner, learnerConfig, "complete");
      compiled = compileProfile(profile);
      if (options.enforce) {
        options.rules.allowlist = {
          id: ALLOWLIST_RULE_ID,
          endpoints: new Set(
            profile.endpoints.map((endpoint) => endpointKey(endpoint.method, endpoint.route)),
          ),
        };
        applied.push({
          kind: "route-allowlist",
          value: `${profile.endpoints.length} endpoints`,
          appliedAt: Date.now(),
          evidence: `learned from ${learner.observed} requests of the learning phase`,
        });
      }
      return {
        ok: true,
        value: {
          logEntries: lab.entries.length,
          learnedFrom: learner.observed,
          skippedDeniedAtEdge,
          skippedSignatureHit,
          profile,
        },
      };
    },
  };
}
