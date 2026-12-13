import { z } from "zod";

export type Result<T, E> = { ok: true; value: T } | { ok: false; error: E };
export const ok = <T>(value: T): { ok: true; value: T } => ({ ok: true, value });
export const err = <E>(error: E): { ok: false; error: E } => ({ ok: false, error });

/* ───────────── Telemetry ───────────── */

export const ActorTypeSchema = z.enum(["human", "agent", "service"]);
export const SensitivitySchema = z.enum(["low", "medium", "high", "critical"]);
export type Sensitivity = z.infer<typeof SensitivitySchema>;

/**
 * Normalized behavioral event. Optional = "unknown / not provided", never "false" or "zero".
 * userId / sessionId are pseudonyms by the time they leave the customer process.
 */
export const BehavioralEventSchema = z.object({
  tenantId: z.string(),
  applicationId: z.string(),
  deploymentId: z.string().optional(),
  timestamp: z.number(),
  requestId: z.string(),
  traceId: z.string().optional(),
  userId: z.string().optional(),
  sessionId: z.string().optional(),
  role: z.string().optional(),
  actorType: ActorTypeSchema.optional(),
  /** End-customer tenant inside the protected app (not the Immune tenant). */
  appTenantId: z.string().optional(),
  method: z.string(),
  normalizedRoute: z.string(),
  businessAction: z.string().optional(),
  resourceType: z.string().optional(),
  resourceId: z.string().optional(),
  statusCode: z.number().int().optional(),
  durationMs: z.number().optional(),
  requestSize: z.number().optional(),
  responseSize: z.number().optional(),
  deviceContext: z.string().optional(),
  authenticationOutcome: z.enum(["success", "failure"]).optional(),
  authorizationOutcome: z.enum(["allowed", "denied"]).optional(),
  sensitivity: SensitivitySchema.optional(),
  /** Local agent assessment (baseline scorer or in-process heuristics). Signals are codes, never payloads or addresses. */
  riskLevel: z.string().optional(),
  riskScore: z.number().optional(),
  riskSignals: z.array(z.string()).max(16).optional(),
});
export type BehavioralEvent = z.infer<typeof BehavioralEventSchema>;

/** Operation key used by every behavioral model. */
export const operationKey = (e: Pick<BehavioralEvent, "businessAction" | "method" | "normalizedRoute">): string =>
  e.businessAction ?? `${e.method} ${e.normalizedRoute}`;

export const EnforcementRecordSchema = z.object({
  timestamp: z.number(),
  requestId: z.string(),
  hook: z.enum(["request", "identity", "operation"]),
  policyId: z.string(),
  policyRevision: z.number().int(),
  category: z.string(),
  action: z.string(),
  mode: z.enum(["shadow", "enforce"]),
  /** True only when this record's policy produced the response (not shadow, not out-ranked, not suppressed). */
  enforced: z.boolean(),
  incidentId: z.string().optional(),
  method: z.string(),
  normalizedRoute: z.string(),
  sessionId: z.string().optional(),
  userId: z.string().optional(),
  role: z.string().optional(),
  riskLevel: z.string().optional(),
  riskScore: z.number().optional(),
  riskSignals: z.array(z.string()).max(16).optional(),
});
export type EnforcementRecord = z.infer<typeof EnforcementRecordSchema>;

/* ───────────── Agent <-> control plane (Authorization: Bearer <IMMUNE_API_KEY>) ───────────── */

export const DependencySchema = z.object({
  name: z.string().max(214),
  version: z.string().max(64),
  /** Lowercase OSV-style ecosystem: "npm", "nuget", "pypi", "rubygems", … Runtime inventory is npm today; SBOM imports carry the real one. */
  ecosystem: z.string().max(40).default("npm"),
  direct: z.boolean().optional(),
  /** "runtime" = resolved from the running process; "lockfile"/"sbom" = imported, may not be deployed. */
  source: z.enum(["runtime", "lockfile", "sbom"]).default("runtime"),
});
export type Dependency = z.infer<typeof DependencySchema>;

export const AgentRegisterRequestSchema = z.object({
  applicationId: z.string(),
  instanceId: z.string(),
  agentVersion: z.string(),
  runtime: z.object({ name: z.literal("node"), version: z.string(), platform: z.string(), arch: z.string() }),
  moduleSystem: z.enum(["commonjs", "esm", "unknown"]),
  frameworks: z.array(z.object({ name: z.string(), version: z.string().optional() })).max(16),
  deploymentId: z.string().optional(),
  appVersion: z.string().optional(),
  gitCommit: z.string().optional(),
  containerImage: z.string().optional(),
  dependencies: z.array(DependencySchema).max(5000),
  capabilities: z.array(z.string()).max(64),
  unsupported: z.array(z.string()).max(64).default([]),
});
export type AgentRegisterRequest = z.infer<typeof AgentRegisterRequestSchema>;

export const AgentRegisterResponseSchema = z.object({
  agentId: z.string(),
  tenantId: z.string(),
  pollIntervalMs: z.number().int(),
  telemetryFlushMs: z.number().int(),
  heartbeatMs: z.number().int(),
  /** Per-tenant key for pseudonymizing identities inside the customer process. */
  pseudonymKey: z.string(),
  trustedKeys: z.record(z.object({ alg: z.enum(["ecdsa-p384-sha384", "ml-dsa-87"]), publicKeyPem: z.string() })),
});
export type AgentRegisterResponse = z.infer<typeof AgentRegisterResponseSchema>;

export const TelemetryBatchSchema = z.object({
  agentId: z.string(),
  applicationId: z.string(),
  sentAt: z.number(),
  events: z.array(BehavioralEventSchema.omit({ tenantId: true, applicationId: true })).max(2000),
  enforcement: z.array(EnforcementRecordSchema).max(2000),
  /** Events dropped locally because the bounded queue was full, since the previous batch. */
  droppedEvents: z.number().int().min(0),
  endpoints: z.array(z.object({ method: z.string(), route: z.string(), count: z.number().int(), contentTypes: z.array(z.string().max(100)).max(8).optional() })).max(2000).optional(),
});
export type TelemetryBatch = z.infer<typeof TelemetryBatchSchema>;

export const BUNDLE_ACK_STATUSES = ["received", "active", "enforcement-verified", "rejected"] as const;
export const BundleAckSchema = z.object({
  agentId: z.string(),
  applicationId: z.string(),
  revision: z.number().int(),
  status: z.enum(BUNDLE_ACK_STATUSES),
  reason: z.string().max(200).optional(),
  at: z.number(),
});
export type BundleAck = z.infer<typeof BundleAckSchema>;

export const AgentHeartbeatSchema = z.object({
  agentId: z.string(),
  applicationId: z.string(),
  at: z.number(),
  activeBundleRevision: z.number().int(),
  bundleStale: z.boolean(),
  queueDepth: z.number().int(),
  droppedEventsTotal: z.number().int(),
  evalP50Us: z.number().optional(),
  evalP99Us: z.number().optional(),
  rssBytes: z.number().optional(),
  protectionPaused: z.boolean(),
});
export type AgentHeartbeat = z.infer<typeof AgentHeartbeatSchema>;

/* ───────────── Policy distribution status (never collapse these into one "deployed" flag) ───────────── */

export const DISTRIBUTION_STATES = ["approved", "distributed", "received", "active", "enforcement-verified", "propagation-incomplete"] as const;
export type DistributionState = (typeof DISTRIBUTION_STATES)[number];

/* ───────────── Incidents ───────────── */

export const INCIDENT_STATES = [
  "DETECTED",
  "INVESTIGATING",
  "INCONCLUSIVE",
  "CONFIRMED",
  "DISMISSED",
  "CONTAINING",
  "PARTIALLY_CONTAINED",
  "CONTAINMENT_FAILED",
  "CONTAINED",
  "REMEDIATING",
  "VERIFYING",
  "RESOLVED",
] as const;
export const IncidentStateSchema = z.enum(INCIDENT_STATES);
export type IncidentState = z.infer<typeof IncidentStateSchema>;

export const INCIDENT_TRANSITIONS: Record<IncidentState, readonly IncidentState[]> = {
  DETECTED: ["INVESTIGATING", "CONTAINING", "DISMISSED"],
  INVESTIGATING: ["CONFIRMED", "DISMISSED", "INCONCLUSIVE", "CONTAINING"],
  INCONCLUSIVE: ["INVESTIGATING", "DISMISSED", "CONFIRMED"],
  CONFIRMED: ["CONTAINING", "REMEDIATING", "DISMISSED"],
  DISMISSED: ["INVESTIGATING"],
  CONTAINING: ["CONTAINED", "PARTIALLY_CONTAINED", "CONTAINMENT_FAILED"],
  PARTIALLY_CONTAINED: ["CONTAINING", "CONTAINED", "REMEDIATING"],
  CONTAINMENT_FAILED: ["CONTAINING", "INVESTIGATING"],
  CONTAINED: ["REMEDIATING", "CONTAINING", "DISMISSED"],
  REMEDIATING: ["VERIFYING", "CONTAINING"],
  VERIFYING: ["RESOLVED", "REMEDIATING", "CONTAINING"],
  RESOLVED: ["INVESTIGATING"],
};

export const SeveritySchema = z.enum(["low", "medium", "high", "critical"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const IncidentSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  applicationId: z.string(),
  deploymentId: z.string().nullable(),
  title: z.string(),
  state: IncidentStateSchema,
  severity: SeveritySchema,
  confidence: z.number().min(0).max(1),
  detectionSource: z.enum(["vulnerability-intelligence", "behavioral", "runtime-policy", "manual", "verification"]),
  /** Stable key used to fold repeated signals into one incident. */
  dedupKey: z.string(),
  vulnerabilityId: z.string().nullable(),
  affectedEndpoints: z.array(z.object({ method: z.string(), route: z.string() })),
  affectedSessions: z.array(z.string()),
  behavioralDeviations: z.array(z.string()),
  potentialImpact: z.string(),
  /** Only what evidence shows actually happened. Null = not established. */
  observedImpact: z.string().nullable(),
  containmentStatus: z.enum(["none", "requested", "partial", "contained", "failed", "restored"]),
  activePolicyIds: z.array(z.string()),
  remediationRecommendations: z.array(z.string()),
  verificationRequirements: z.array(z.string()),
  uncertainties: z.array(z.string()),
  assignedOwner: z.string().nullable(),
  signalCount: z.number().int(),
  createdAt: z.number(),
  updatedAt: z.number(),
  resolvedAt: z.number().nullable(),
});
export type Incident = z.infer<typeof IncidentSchema>;

export const IncidentTimelineEntrySchema = z.object({
  id: z.string(),
  incidentId: z.string(),
  at: z.number(),
  kind: z.enum(["signal", "state-change", "evidence", "action", "approval", "notification", "verification", "note"]),
  actor: z.string(),
  summary: z.string(),
  data: z.record(z.unknown()).optional(),
});
export type IncidentTimelineEntry = z.infer<typeof IncidentTimelineEntrySchema>;

/* ───────────── Quarantine ───────────── */

export const QUARANTINE_STATES = [
  "THREAT_IDENTIFIED",
  "CONTAINMENT_AUTHORIZED",
  "QUARANTINING",
  "PARTIALLY_QUARANTINED",
  "QUARANTINE_FAILED",
  "QUARANTINED",
  "REMEDIATION_IN_PROGRESS",
  "VERIFYING",
  "READY_FOR_RESTORATION",
  "RESTORED",
] as const;
export const QuarantineStateSchema = z.enum(QUARANTINE_STATES);
export type QuarantineState = z.infer<typeof QuarantineStateSchema>;

export const QUARANTINE_TRANSITIONS: Record<QuarantineState, readonly QuarantineState[]> = {
  THREAT_IDENTIFIED: ["CONTAINMENT_AUTHORIZED"],
  CONTAINMENT_AUTHORIZED: ["QUARANTINING"],
  QUARANTINING: ["QUARANTINED", "PARTIALLY_QUARANTINED", "QUARANTINE_FAILED"],
  PARTIALLY_QUARANTINED: ["QUARANTINED", "QUARANTINING", "QUARANTINE_FAILED"],
  QUARANTINE_FAILED: ["QUARANTINING"],
  QUARANTINED: ["REMEDIATION_IN_PROGRESS", "VERIFYING"],
  REMEDIATION_IN_PROGRESS: ["VERIFYING", "QUARANTINED"],
  VERIFYING: ["READY_FOR_RESTORATION", "REMEDIATION_IN_PROGRESS", "QUARANTINED"],
  READY_FOR_RESTORATION: ["RESTORED", "QUARANTINED"],
  RESTORED: ["QUARANTINING"],
};

/** All six must be true before a quarantine may be lifted. A passed review deadline satisfies none of them. */
export const RestorationChecklistSchema = z.object({
  fixImplemented: z.boolean(),
  securityTestsPass: z.boolean(),
  regressionTestsPass: z.boolean(),
  fixedVersionDeployed: z.boolean(),
  vulnerableInstancesDrained: z.boolean(),
  restorationAuthorized: z.boolean(),
});
export type RestorationChecklist = z.infer<typeof RestorationChecklistSchema>;

export const QuarantineSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  applicationId: z.string(),
  incidentId: z.string(),
  state: QuarantineStateSchema,
  /** Same shape as PolicyScope in @immune/policy-schema. */
  scope: z.record(z.array(z.string())),
  reason: z.string(),
  policyId: z.string(),
  authorizedBy: z.string(),
  owner: z.string().nullable(),
  operationalImpact: z.string(),
  reviewAt: z.number(),
  restorationConditions: z.array(z.string()),
  checklist: RestorationChecklistSchema,
  createdAt: z.number(),
  updatedAt: z.number(),
  restoredAt: z.number().nullable(),
});
export type Quarantine = z.infer<typeof QuarantineSchema>;

/* ───────────── Vulnerability intelligence ───────────── */

export const MITIGATION_CLASSES = [
  "existing-protection-sufficient",
  "verified-virtual-patch-available",
  "partial-mitigation-available",
  "restrict-affected-functionality",
  "dependency-upgrade-required",
  "infrastructure-change-required",
  "insufficient-evidence",
  "no-reliable-mitigation",
] as const;
export const MitigationClassSchema = z.enum(MITIGATION_CLASSES);
export type MitigationClass = z.infer<typeof MitigationClassSchema>;

export const VulnerabilitySchema = z.object({
  /** Canonical id: CVE when one exists, else GHSA / OSV id. */
  id: z.string(),
  aliases: z.array(z.string()),
  summary: z.string(),
  details: z.string().optional(),
  sources: z.array(z.object({ source: z.enum(["osv", "ghsa", "nvd", "cve", "cisa-kev", "epss", "vendor", "research", "fixture"]), url: z.string().optional(), fetchedAt: z.number(), modifiedAt: z.number().optional() })),
  publishedAt: z.number().optional(),
  modifiedAt: z.number().optional(),
  affected: z.array(
    z.object({
      ecosystem: z.string(),
      package: z.string(),
      /** OSV-style ranges: introduced/fixed pairs, semver. */
      ranges: z.array(z.object({ introduced: z.string(), fixed: z.string().optional(), lastAffected: z.string().optional() })),
      versions: z.array(z.string()).optional(),
    }),
  ),
  cwes: z.array(z.string()),
  severity: SeveritySchema.optional(),
  cvss: z.number().optional(),
  epss: z.number().optional(),
  knownExploited: z.boolean(),
  /** What an attacker needs for the weakness to be reachable, as far as sources state. */
  exposureRequirements: z.array(z.string()),
  mitigations: z.array(z.object({ class: MitigationClassSchema, description: z.string(), limitations: z.array(z.string()) })),
  confidence: z.number().min(0).max(1),
  revision: z.number().int(),
  /** True for demo/replayed advisories; UI must label them as replayed, never as live discoveries. */
  replayed: z.boolean().default(false),
});
export type Vulnerability = z.infer<typeof VulnerabilitySchema>;

export const ExposureSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  applicationId: z.string(),
  vulnerabilityId: z.string(),
  package: z.string(),
  installedVersion: z.string(),
  fixedVersion: z.string().nullable(),
  /** Where we learned the dependency is present. "runtime" outranks repo-only evidence. */
  presence: z.enum(["runtime", "lockfile", "sbom"]),
  reachability: z.enum(["reachable", "likely-reachable", "unknown", "likely-unreachable"]),
  reachabilityEvidence: z.array(z.string()),
  mitigationClass: MitigationClassSchema,
  proposedPolicyId: z.string().nullable(),
  status: z.enum(["open", "mitigated", "accepted", "fixed"]),
  createdAt: z.number(),
  updatedAt: z.number(),
});
export type Exposure = z.infer<typeof ExposureSchema>;

/* ───────────── Authority (delegated autonomy) ───────────── */

export const AUTHORITY_ACTIONS = [
  "collect-additional-telemetry",
  "apply-verified-global-rules",
  "increase-monitoring",
  "rate-limit-sessions",
  "request-additional-authentication",
  "restrict-sensitive-operations",
  "revoke-sessions",
  "block-endpoints",
  "apply-external-waf-policies",
  "request-remediation",
  "create-pull-requests",
  "restore-endpoints",
] as const;
export const AuthorityActionSchema = z.enum(AUTHORITY_ACTIONS);
export type AuthorityAction = z.infer<typeof AuthorityActionSchema>;

export const AuthorityModeSchema = z.enum(["never", "ask-first", "automatic"]);
export type AuthorityMode = z.infer<typeof AuthorityModeSchema>;

/** Defaults never grant disruptive standing authority. */
export const DEFAULT_AUTHORITY: Record<AuthorityAction, AuthorityMode> = {
  "collect-additional-telemetry": "automatic",
  "apply-verified-global-rules": "ask-first",
  "increase-monitoring": "automatic",
  "rate-limit-sessions": "ask-first",
  "request-additional-authentication": "ask-first",
  "restrict-sensitive-operations": "ask-first",
  "revoke-sessions": "ask-first",
  "block-endpoints": "ask-first",
  "apply-external-waf-policies": "ask-first",
  "request-remediation": "automatic",
  "create-pull-requests": "never",
  "restore-endpoints": "ask-first",
};

export const AuthorityGrantSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  applicationId: z.string(),
  action: AuthorityActionSchema,
  mode: AuthorityModeSchema,
  /** Only meaningful for mode=automatic. */
  limits: z
    .object({
      minSeverity: SeveritySchema.optional(),
      minConfidence: z.number().min(0).max(1).optional(),
      maxEndpoints: z.number().int().optional(),
      maxSessions: z.number().int().optional(),
      maxActionsPerHour: z.number().int().optional(),
      maxDurationSeconds: z.number().int().optional(),
    })
    .default({}),
  grantedBy: z.string(),
  createdAt: z.number(),
  expiresAt: z.number().nullable(),
  lastUsedAt: z.number().nullable(),
  revokedAt: z.number().nullable(),
});
export type AuthorityGrant = z.infer<typeof AuthorityGrantSchema>;

/* ───────────── Protection status: independent facts, never one "fully protected" flag ───────────── */

export const ProtectionStatusSchema = z.object({
  installed: z.boolean(),
  observing: z.boolean(),
  learning: z.boolean(),
  globalRulesActive: z.boolean(),
  behavioralRulesApproved: z.boolean(),
  behavioralEnforcementActive: z.boolean(),
  externalEnforcementConnected: z.boolean(),
  appCloneAvailable: z.boolean(),
  degraded: z.array(z.string()),
});
export type ProtectionStatus = z.infer<typeof ProtectionStatusSchema>;

/* ───────────── Verification ───────────── */

export const VERIFICATION_RESULTS = [
  "vulnerability-reproduced",
  "not-reproduced-under-tested-conditions",
  "mitigation-verified-under-tested-conditions",
  "regression-detected",
  "insufficient-fidelity",
  "inconclusive",
] as const;
export const VerificationResultSchema = z.enum(VERIFICATION_RESULTS);
export type VerificationResult = z.infer<typeof VerificationResultSchema>;

export const VerificationJobSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  applicationId: z.string(),
  incidentId: z.string().nullable(),
  kind: z.enum(["policy-validation", "remediation-verification", "restoration-verification"]),
  target: z.object({ policyId: z.string().optional(), image: z.string().optional(), deploymentId: z.string().optional(), appVersion: z.string().optional() }),
  status: z.enum(["queued", "running", "completed", "failed", "timed-out"]),
  result: VerificationResultSchema.nullable(),
  securityTestsPass: z.boolean().nullable(),
  regressionTestsPass: z.boolean().nullable(),
  evidence: z.array(z.object({ step: z.string(), outcome: z.string(), detail: z.string().optional() })),
  limitations: z.array(z.string()),
  createdAt: z.number(),
  finishedAt: z.number().nullable(),
});
export type VerificationJob = z.infer<typeof VerificationJobSchema>;

/* ───────────── Audit ───────────── */

export const AuditEventSchema = z.object({
  id: z.string(),
  tenantId: z.string(),
  at: z.number(),
  actorType: z.enum(["user", "agent", "system", "mcp-client", "slack-user", "ai-agent"]),
  actorId: z.string(),
  action: z.string(),
  resourceType: z.string(),
  resourceId: z.string(),
  applicationId: z.string().nullable(),
  requestId: z.string().nullable(),
  outcome: z.enum(["success", "denied", "failed"]),
  detail: z.record(z.unknown()),
});
export type AuditEvent = z.infer<typeof AuditEventSchema>;

/* ───────────── API envelope ───────────── */

export const ApiErrorSchema = z.object({
  error: z.object({ code: z.string(), message: z.string(), requestId: z.string().optional(), details: z.unknown().optional() }),
});
export type ApiError = z.infer<typeof ApiErrorSchema>;

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

export const ROLES = ["owner", "admin", "security", "developer", "viewer"] as const;
export type Role = (typeof ROLES)[number];

/** Scopes carried by user and MCP tokens. MCP tokens are read-only unless a write scope is explicitly granted. */
export const TOKEN_SCOPES = [
  "read",
  "policies:write",
  "approvals:write",
  "incidents:write",
  "quarantines:write",
  "authority:write",
  "integrations:write",
  "verification:request",
  "restoration:request",
  /** Reporting verification outcomes flips restoration checklist items, so it is never granted to MCP tokens. */
  "verification:report",
] as const;
export type TokenScope = (typeof TOKEN_SCOPES)[number];
