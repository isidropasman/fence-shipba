import type { BacktestReport, BehaviorProfile, Policy, PolicyProposal, RiskLevel, SignedBundle, ValidationIssue } from "@fence/policy-schema";
import type {
  AuthorityAction,
  AuthorityGrant,
  AuthorityMode,
  DistributionState,
  Exposure,
  Incident,
  ProtectionStatus,
  Quarantine,
  RestorationChecklist,
  Sensitivity,
  Vulnerability,
} from "@fence/shared-types";

export interface Application {
  id: string;
  tenantId: string;
  name: string;
  slug: string;
  environment: string;
  protectionPaused: boolean;
  createdAt: number;
  updatedAt: number;
}

export type AppStatus = ProtectionStatus & {
  applicationId: string;
  protectionPaused: boolean;
  agents: { live: number; stale: number; offline: number };
  activeBundleRevision: number | null;
  enforcingPolicies: number;
  shadowPolicies: number;
  activeQuarantines: number;
  openIncidents: number;
};

export interface InstallInfo {
  applicationId: string;
  controlPlaneUrl: string;
  packageName: string;
  env: Record<string, string>;
  commands: { install: string; commonjs: string; esm: string };
  snippet: string;
}

export interface Deployment {
  id: string;
  applicationId: string;
  externalId: string;
  appVersion: string | null;
  gitCommit: string | null;
  containerImage: string | null;
  firstSeenAt: number;
  lastSeenAt: number;
  agentCount: number;
}

export interface Agent {
  id: string;
  applicationId: string;
  deploymentId: string | null;
  instanceId: string;
  agentVersion: string;
  runtime: { name: string; version: string; platform: string; arch: string };
  moduleSystem: string;
  frameworks: { name: string; version?: string }[];
  capabilities: string[];
  unsupported: string[];
  status: "live" | "stale" | "offline";
  activeBundleRevision: number;
  bundleStale: boolean;
  protectionPaused: boolean;
  queueDepth: number;
  droppedEventsTotal: number;
  evalP50Us: number | null;
  evalP99Us: number | null;
  registeredAt: number;
  lastSeenAt: number;
}

export interface InventoryItem {
  id: string;
  applicationId: string;
  deploymentId: string | null;
  name: string;
  version: string;
  ecosystem: string;
  direct: boolean | null;
  source: "runtime" | "lockfile" | "sbom";
  firstSeenAt: number;
  lastSeenAt: number;
}

export interface Endpoint {
  id: string;
  applicationId: string;
  method: string;
  route: string;
  hits: number;
  firstSeenAt: number;
  lastSeenAt: number;
  sensitivity: Sensitivity | null;
  quarantined: boolean;
}

export interface Baseline {
  id: string;
  applicationId: string;
  revision: number;
  status: "candidate" | "approved" | "superseded" | "rolled-back";
  eventCount: number;
  sessionCount: number;
  windowStart: number;
  windowEnd: number;
  excluded: { incidentSessions: number; quarantinedSessions: number; highRiskSessions: number; blockedEvents: number };
  profile: BehaviorProfile;
  createdAt: number;
  promotedAt: number | null;
  promotedBy: string | null;
}

export interface SessionAnomaly {
  sessionId: string;
  applicationId: string;
  userId: string | null;
  role: string | null;
  level: RiskLevel;
  score: number;
  signals: string[];
  eventCount: number;
  firstSeenAt: number;
  lastSeenAt: number;
}

export interface QualityReport {
  total: number;
  accepted: number;
  rejected: { row: number; reason: string }[];
  duplicates: number;
  fieldCoverage: Record<string, number>;
  timeRange?: { start: number; end: number };
  capabilities: string[];
}

export interface BehaviorQuality {
  applicationId: string;
  imports: { importId: string; at: number; format: string; accepted: number; rejected: number; quality: QualityReport }[];
  storedEvents: number;
  firstEventAt: number | null;
  lastEventAt: number | null;
}

export interface WorkflowEdge {
  source: string;
  target: string;
  count: number;
  probability: number;
}
export interface WorkflowModel {
  nodes: { id: string; label: string; count: number; sensitive: boolean; critical: boolean }[];
  edges: WorkflowEdge[];
  entryPoints: { id: string; count: number; probability: number }[];
  frequentSequences: { steps: string[][]; count: number }[];
  variants: { cohort: string; sessions: number; edges: WorkflowEdge[]; entryPoints: { id: string; count: number; probability: number }[] }[];
  rareTransitions: WorkflowEdge[];
  sensitiveOperations: string[];
  criticalOperations: string[];
  sessions: number;
}
export interface WorkflowsResponse {
  applicationId: string;
  generatedAt: number;
  eventCount: number;
  model: WorkflowModel | null;
}

export interface Distribution {
  state: DistributionState;
  liveAgents: number;
  distributed: number;
  received: number;
  active: number;
  verified: number;
  rejected: number;
}
export interface BundleSummary {
  applicationId: string;
  revision: number;
  issuedAt: number;
  expiresAt: number;
  keyId: string;
  alg: string;
  policyCount: number;
  policyIds: string[];
  protectionPaused: boolean;
  baselineId: string | null;
  reason: string;
  distribution: Distribution;
}
export interface AgentDistribution {
  agentId: string;
  instanceId: string;
  agentStatus: "live" | "stale" | "offline";
  status: "distributed" | "received" | "active" | "enforcement-verified" | "rejected" | "pending";
  reason: string | null;
  at: number | null;
}
export type BundleDetail = BundleSummary & { agents: AgentDistribution[]; signed: SignedBundle };

export interface Approval {
  id: string;
  applicationId: string;
  kind: "policy-activation" | "quarantine" | "restoration" | "external-deployment";
  action: AuthorityAction;
  resourceType: "policy" | "quarantine";
  resourceId: string;
  policyId: string | null;
  policyRevision: number | null;
  actionHash: string;
  summary: string;
  status: "pending" | "approved" | "rejected" | "expired";
  requestedBy: string;
  decidedBy: string | null;
  decidedAt: number | null;
  comment: string | null;
  expiresAt: number;
  createdAt: number;
}

export type QuarantineView = Quarantine & { reviewOverdue: boolean; distribution: Distribution | null };

export interface RemediationContext {
  incident: Incident;
  vulnerability: Vulnerability | null;
  exposures: Exposure[];
  quarantines: Quarantine[];
  activePolicies: Policy[];
  dependencyUpgrades: { package: string; installedVersion: string; fixedVersion: string | null }[];
  affectedEndpoints: { method: string; route: string }[];
  recommendations: string[];
  verificationRequirements: string[];
  restorationChecklist: RestorationChecklist | null;
  uncertainties: string[];
  generatedAt: number;
}

export interface Integrations {
  slack: { connected: boolean; mode: "local-outbox" | "web-api"; channel: string | null; lastDelivery?: { at: number; error: string | null } | null };
  github: { connected: boolean };
  cloudflare: { connected: boolean };
  vercel: { connected: boolean };
}
export interface OutboxMessage {
  id: string;
  at: number;
  channel: string;
  text: string;
  blocks: unknown[];
  incidentId: string | null;
  approvalId: string | null;
}

export interface AuthorityEntry {
  mode: AuthorityMode;
  limits: AuthorityGrant["limits"];
  grantId: string | null;
  source: "default" | "grant";
  expiresAt: number | null;
}
export interface AuthorityMatrix {
  applicationId: string;
  matrix: Record<AuthorityAction, AuthorityEntry>;
}

export interface PolicyVersion {
  revision: number;
  status: string;
  at: number;
  actor: string;
  policy: Policy;
}

export interface SimulateResponse {
  available: boolean;
  backtest: BacktestReport | null;
  limitations: string[];
}
export interface TranslateResponse {
  provider: string;
  proposal: PolicyProposal | null;
  policy: Policy | null;
  limitations: string[];
}
export interface ValidateResponse {
  policy: Policy;
  static: { ok: boolean; issues: ValidationIssue[] };
  conflicts: ValidationIssue[];
  backtest: BacktestReport | null;
}

export interface SecurityEvent {
  id: string;
  type: string;
  applicationId: string | null;
  at: number;
  data: Record<string, unknown>;
}

/** Event names the control plane emits on `/v1/events/stream`; an EventSource only delivers the ones it listens for. */
export const SECURITY_EVENT_TYPES = ["enforcement", "incident.created", "incident.updated", "quarantine.updated", "policy.updated", "policy.external", "bundle.published", "bundle.ack", "approval.created", "approval.decided", "agent.registered", "log-drain.batch", "log-drain.finding", "code-inventory.received"] as const;

export interface ExternalState {
  provider: "vercel" | "cloudflare";
  status: string;
  resourceId: string | null;
  revision: number;
  at: number;
  reasons?: string[];
  approvalId?: string;
}

export interface ExternalIntegration {
  connected: boolean;
  applicationId?: string | null;
  capabilities?: { fields: string[]; actions: string[]; limitations: string[]; permissions: string[] };
  error?: string;
}

export interface LogDrainView {
  id: string;
  applicationId: string;
  provider: string;
  label: string;
  ingestUrl: string;
  createdAt: number;
  lastReceivedAt: number | null;
  counters: { batches: number; entriesReceived: number; entriesAccepted: number; entriesSkipped: number; findings: number };
  baseline: { windowsLearned: number; windowsRequired: number; openWindowStart: number | null };
  detector: { windowSeconds: number; proposeKinds: ("country" | "cidr" | "user-agent")[] };
}

export interface OriginStats {
  requests: number;
  total: number;
  share: number;
  errorRatio: number;
  sensitiveRatio: number;
}

export interface LogDrainProposal {
  id: string;
  applicationId: string;
  drainId: string;
  kind: "country" | "cidr" | "user-agent";
  value: string;
  policyId: string;
  rules: string[];
  suggestedAction: "deny" | "challenge" | "log";
  requiresReview: boolean;
  rationale: string;
  evidence: { windowStart: number; windowEnd: number; sampleCount: number; observed: OriginStats; baseline: OriginStats & { windows: number; overallErrorRatio: number; overallSensitiveRatio: number } };
  occurrences: number;
  firstSeenAt: number;
  lastSeenAt: number;
  policy: { id: string; title: string; status: Policy["status"]; mode: "shadow" | "enforce"; revision: number; action: { type: string }; scope: { routes?: string[]; methods?: string[] }; explanation: string };
  external: ExternalState[];
}

export interface DatadogSourceView extends Omit<LogDrainView, "ingestUrl"> {
  mode: "pull";
  datadog: { site: string; query: string; indexes: string[] } | null;
  pull: {
    status: "never-run" | "ok" | "error" | "rate-limited";
    intervalSeconds: number;
    cursor: number | null;
    nextPullAt: number | null;
    lastPullAt: number | null;
    consecutiveFailures: number;
    lastError: { code: string; status?: number; detail: string; at: number } | null;
    lastRun: { from: number; to: number; events: number; accepted: number; duplicates: number; truncated: string | null } | null;
  };
}

export interface FunnelSummary {
  total: number;
  stage1: { blocked: number; byRule: Record<string, number> };
  stage2: { allowed: number; flagged: number; byReason: Record<string, number> };
  stage3: { review: number; byReason: Record<string, number> };
  reviewRate: number;
}

export type FunnelProfile = { source: "code"; coverage: "complete" | "partial"; endpoints: number; commit: string; repository: string } | { source: "learned"; coverage: "partial"; endpoints: number; observed: number };

export interface FunnelView {
  drainId: string;
  provider: string;
  readable: boolean;
  cumulative: FunnelSummary;
  recent: FunnelSummary & { windowSeconds: number; windows: number; from: number | null; to: number | null };
  windows: (FunnelSummary & { start: number; end: number })[];
  profile: FunnelProfile | null;
  inactive: { stage: 1 | 2 | 3; rule: string; why: string }[];
  review: { at: number; method: string; path: string; status: number; network: string | null; reason: string; detail: string }[];
}

export interface CodeEndpointRef {
  method: string;
  route: string;
  file: string;
  line: number;
  changes?: string[];
}

export interface CodeInventoryPublish {
  id: string;
  commit: string;
  ref: string;
  repository: string;
  generatedAt: number;
  receivedAt: number;
  applied: boolean;
  endpoints: number;
  unresolved: number;
  diff: { counts: { added: number; removed: number; changed: number }; added: CodeEndpointRef[]; removed: CodeEndpointRef[]; changed: CodeEndpointRef[] };
}

export interface CodeInventoryView {
  applicationId: string;
  current: { publishId: string; commit: string; ref: string; repository: string; generatedAt: number; receivedAt: number; manifest: { endpoints: unknown[]; stats: { truncated: boolean } } } | null;
  lastPublish: CodeInventoryPublish | null;
  history: CodeInventoryPublish[];
}

type CodePolicyBrief = LogDrainProposal["policy"];

export interface CodeProposal {
  id: string;
  applicationId: string;
  kind: "method-allowlist" | "content-type-allowlist" | "require-credentials" | "unlisted-route";
  route: string;
  variant: string;
  policyId: string | null;
  revisionPolicyId: string | null;
  reason: string | null;
  edge: { vercel: boolean; cloudflare: boolean; reasons: string[] } | null;
  rule: { methods?: string[]; contentTypes?: string[]; confidence: "high" | "medium" | "low"; suggestedAction: "deny" | "log"; requiresReview: boolean; rationale: string; source: { file: string; line: number } };
  deniedMethods: string[];
  deployable: boolean;
  stale: boolean;
  staleSince: number | null;
  staleReason: string | null;
  commit: string;
  lastSeenAt: number;
  policy: CodePolicyBrief | null;
  revisionPolicy: CodePolicyBrief | null;
  external: ExternalState[];
}
