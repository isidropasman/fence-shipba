import { z } from "zod";

export const POLICY_CATEGORIES = [
  "endpoint-quarantine",
  "incident-containment",
  "business-invariant",
  "global-vulnerability",
  "application",
  "behavioral",
  "customer-exception",
] as const;
export const PolicyCategorySchema = z.enum(POLICY_CATEGORIES);
export type PolicyCategory = z.infer<typeof PolicyCategorySchema>;

export const ACTION_TYPES = [
  "allow",
  "observe",
  "collect-telemetry",
  "alert",
  "rate-limit",
  "restrict-session",
  "require-step-up-auth",
  "deny",
  "quarantine",
] as const;
export const ActionTypeSchema = z.enum(ACTION_TYPES);
export type ActionType = z.infer<typeof ActionTypeSchema>;

export const DISRUPTIVE_ACTIONS: ReadonlySet<ActionType> = new Set([
  "rate-limit",
  "restrict-session",
  "require-step-up-auth",
  "deny",
  "quarantine",
]);

export const POLICY_STATUSES = [
  "DRAFT",
  "VALIDATING",
  "VALIDATION_FAILED",
  "VALIDATED",
  "PENDING_APPROVAL",
  "REJECTED",
  "APPROVED",
  "SHADOW",
  "ENFORCING",
  "SUPERSEDED",
  "REVOKED",
] as const;
export const PolicyStatusSchema = z.enum(POLICY_STATUSES);
export type PolicyStatus = z.infer<typeof PolicyStatusSchema>;

export const POLICY_TRANSITIONS: Record<PolicyStatus, readonly PolicyStatus[]> = {
  DRAFT: ["VALIDATING", "REVOKED"],
  VALIDATING: ["VALIDATED", "VALIDATION_FAILED"],
  VALIDATION_FAILED: ["DRAFT", "REVOKED"],
  VALIDATED: ["PENDING_APPROVAL", "APPROVED", "REVOKED"],
  PENDING_APPROVAL: ["APPROVED", "REJECTED", "REVOKED"],
  REJECTED: ["DRAFT"],
  APPROVED: ["SHADOW", "ENFORCING", "REVOKED"],
  SHADOW: ["ENFORCING", "REVOKED", "SUPERSEDED"],
  ENFORCING: ["SHADOW", "REVOKED", "SUPERSEDED"],
  SUPERSEDED: [],
  REVOKED: [],
};

export const HOOKS = ["request", "identity", "operation"] as const;
export type Hook = (typeof HOOKS)[number];

export type FieldType = "string" | "number" | "boolean" | "string-set";

export interface FieldSpec {
  type: FieldType;
  hook: Hook;
  /** Whether an external edge provider could plausibly evaluate this field. */
  edge: boolean;
}

export const FIELD_CATALOG: Record<string, FieldSpec> = {
  "request.method": { type: "string", hook: "request", edge: true },
  "request.path": { type: "string", hook: "request", edge: true },
  "request.route": { type: "string", hook: "request", edge: false },
  "request.contentType": { type: "string", hook: "request", edge: true },
  "request.bodySize": { type: "number", hook: "request", edge: true },
  "request.bodyKeys": { type: "string-set", hook: "request", edge: false },
  "request.queryKeys": { type: "string-set", hook: "request", edge: false },
  "request.ip": { type: "string", hook: "request", edge: true },
  "identity.authenticated": { type: "boolean", hook: "identity", edge: false },
  "identity.userId": { type: "string", hook: "identity", edge: false },
  "identity.sessionId": { type: "string", hook: "identity", edge: false },
  "identity.role": { type: "string", hook: "identity", edge: false },
  "identity.tenantId": { type: "string", hook: "identity", edge: false },
  "identity.actorType": { type: "string", hook: "identity", edge: false },
  "session.riskLevel": { type: "string", hook: "identity", edge: false },
  "session.riskScore": { type: "number", hook: "identity", edge: false },
  "operation.action": { type: "string", hook: "operation", edge: false },
  "operation.sensitivity": { type: "string", hook: "operation", edge: false },
  "operation.resourceType": { type: "string", hook: "operation", edge: false },
  "operation.resourceTenantId": { type: "string", hook: "operation", edge: false },
  "deployment.id": { type: "string", hook: "request", edge: false },
  "deployment.version": { type: "string", hook: "request", edge: false },
};

const DYNAMIC_FIELD_PREFIXES: Record<string, FieldSpec> = {
  "request.query.": { type: "string", hook: "request", edge: true },
  "request.headers.": { type: "string", hook: "request", edge: true },
  "session.counters.": { type: "number", hook: "identity", edge: false },
};

const DYNAMIC_SUFFIX = /^[a-zA-Z0-9_.-]{1,64}$/;
const FORBIDDEN_HEADERS = new Set(["authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key"]);

export function resolveField(field: string): FieldSpec | undefined {
  const fixed = FIELD_CATALOG[field];
  if (fixed) return fixed;
  for (const [prefix, spec] of Object.entries(DYNAMIC_FIELD_PREFIXES)) {
    if (!field.startsWith(prefix)) continue;
    const suffix = field.slice(prefix.length);
    if (!DYNAMIC_SUFFIX.test(suffix)) return undefined;
    if (prefix === "request.headers." && FORBIDDEN_HEADERS.has(suffix.toLowerCase())) return undefined;
    return spec;
  }
  return undefined;
}

export const OPERATORS = [
  "equals",
  "not-equals",
  "in",
  "not-in",
  "gt",
  "gte",
  "lt",
  "lte",
  "contains",
  "starts-with",
  "ends-with",
  "intersects",
  "exists",
] as const;
export const OperatorSchema = z.enum(OPERATORS);
export type Operator = z.infer<typeof OperatorSchema>;

export const OPERATORS_BY_TYPE: Record<FieldType, readonly Operator[]> = {
  string: ["equals", "not-equals", "in", "not-in", "contains", "starts-with", "ends-with", "exists"],
  number: ["equals", "not-equals", "gt", "gte", "lt", "lte", "exists"],
  boolean: ["equals", "not-equals", "exists"],
  "string-set": ["contains", "intersects", "exists"],
};

const ScalarSchema = z.union([z.string().max(512), z.number().finite(), z.boolean()]);
export const ConditionValueSchema = z.union([ScalarSchema, z.array(z.string().max(512)).max(256)]);

export const ConditionLeafSchema = z
  .object({
    field: z.string().min(1).max(128),
    operator: OperatorSchema,
    value: ConditionValueSchema.optional(),
  })
  .strict();
export type ConditionLeaf = z.infer<typeof ConditionLeafSchema>;

export type ConditionNode =
  | ConditionLeaf
  | { all: ConditionNode[] }
  | { any: ConditionNode[] }
  | { not: ConditionNode };

export const ConditionNodeSchema: z.ZodType<ConditionNode> = z.lazy(() =>
  z.union([
    ConditionLeafSchema,
    z.object({ all: z.array(ConditionNodeSchema).min(1).max(32) }).strict(),
    z.object({ any: z.array(ConditionNodeSchema).min(1).max(32) }).strict(),
    z.object({ not: ConditionNodeSchema }).strict(),
  ]),
);

export const MAX_CONDITION_DEPTH = 5;
export const MAX_CONDITION_LEAVES = 64;

const Id = z.string().min(1).max(128).regex(/^[a-zA-Z0-9_.:-]+$/);
const RoutePattern = z.string().min(1).max(256).regex(/^\/[^\s?#]*$/);

/** Empty/absent dimension means "any". Route patterns: `/a/:id/b`, trailing `*` wildcard. */
export const PolicyScopeSchema = z
  .object({
    methods: z.array(z.string().regex(/^[A-Z]+$/)).max(10).optional(),
    routes: z.array(RoutePattern).max(64).optional(),
    operations: z.array(z.string().max(128)).max(64).optional(),
    deploymentIds: z.array(Id).max(32).optional(),
    tenantIds: z.array(z.string().max(128)).max(64).optional(),
    roles: z.array(z.string().max(64)).max(64).optional(),
    sessionIds: z.array(z.string().max(128)).max(256).optional(),
  })
  .strict();
export type PolicyScope = z.infer<typeof PolicyScopeSchema>;

export const PolicyActionSchema = z
  .object({
    type: ActionTypeSchema,
    /** Used when the primary action is unsupported at the evaluating hook (e.g. step-up not wired). */
    fallback: z.enum(["deny", "observe"]).optional(),
    rateLimit: z
      .object({
        limit: z.number().int().min(1).max(1_000_000),
        windowSeconds: z.number().int().min(1).max(86_400),
        key: z.enum(["session", "user", "ip", "global"]),
      })
      .strict()
      .optional(),
    /** restrict-session: how long the session stays restricted. */
    durationSeconds: z.number().int().min(1).max(604_800).optional(),
    /** allow (customer-exception only): the behavioral/application policy ids this exception suppresses. */
    exempts: z.array(Id).max(32).optional(),
  })
  .strict();
export type PolicyAction = z.infer<typeof PolicyActionSchema>;

/** The enforcement-relevant projection of a policy; this is what ships inside signed bundles. */
export const BundledPolicySchema = z
  .object({
    id: Id,
    revision: z.number().int().min(1),
    category: PolicyCategorySchema,
    title: z.string().max(200),
    scope: PolicyScopeSchema,
    conditions: ConditionNodeSchema.optional(),
    onMissingContext: z.enum(["no-match", "match"]).default("no-match"),
    action: PolicyActionSchema,
    mode: z.enum(["shadow", "enforce"]),
    priority: z.number().int().min(0).max(1000).default(500),
    expiresAt: z.number().int().optional(),
    incidentId: z.string().max(128).optional(),
  })
  .strict();
export type BundledPolicy = z.infer<typeof BundledPolicySchema>;

export const EvidenceSchema = z
  .object({
    kind: z.enum(["advisory", "historical-data", "runtime", "backtest", "shadow", "controlled-test", "human", "research"]),
    summary: z.string().max(2000),
    ref: z.string().max(512).optional(),
  })
  .strict();
export type Evidence = z.infer<typeof EvidenceSchema>;

export const ValidationIssueSchema = z.object({
  code: z.string(),
  message: z.string(),
  path: z.string().optional(),
  severity: z.enum(["error", "warning"]),
});
export type ValidationIssue = z.infer<typeof ValidationIssueSchema>;

export const BacktestReportSchema = z.object({
  eventsEvaluated: z.number().int(),
  matchedEvents: z.number().int(),
  affectedSessions: z.number().int(),
  affectedUsers: z.number().int(),
  potentialInterventions: z.number().int(),
  confirmedLegitimateMatches: z.number().int(),
  confirmedMaliciousMatches: z.number().int(),
  unknownMatches: z.number().int(),
  missingDataRate: z.number().min(0).max(1),
  windowStart: z.number().optional(),
  windowEnd: z.number().optional(),
  limitations: z.array(z.string()),
});
export type BacktestReport = z.infer<typeof BacktestReportSchema>;

export const PolicyValidationSchema = z.object({
  static: z.object({ ok: z.boolean(), issues: z.array(ValidationIssueSchema), at: z.number() }).optional(),
  backtest: BacktestReportSchema.extend({ at: z.number() }).optional(),
  shadow: z
    .object({
      evaluations: z.number().int(),
      matches: z.number().int(),
      affectedSessions: z.number().int(),
      since: z.number(),
      at: z.number(),
    })
    .optional(),
  controlled: z
    .object({
      result: z.enum([
        "vulnerability-reproduced",
        "not-reproduced-under-tested-conditions",
        "mitigation-verified-under-tested-conditions",
        "regression-detected",
        "insufficient-fidelity",
        "inconclusive",
      ]),
      verificationJobId: z.string(),
      at: z.number(),
    })
    .optional(),
});
export type PolicyValidation = z.infer<typeof PolicyValidationSchema>;

export const PolicySchema = BundledPolicySchema.extend({
  tenantId: z.string().min(1).max(128),
  applicationId: Id,
  explanation: z.string().max(4000),
  source: z
    .object({
      kind: z.enum(["global-intelligence", "behavioral-learning", "customer", "incident-response", "system"]),
      generatedBy: z.enum(["deterministic", "llm-proposal", "human"]),
      ref: z.string().max(512).optional(),
    })
    .strict(),
  evidence: z.array(EvidenceSchema).max(32).default([]),
  confidence: z.number().min(0).max(1),
  status: PolicyStatusSchema,
  requiresApproval: z.boolean(),
  authorizationRef: z.string().max(256).optional(),
  createdAt: z.number().int(),
  effectiveAt: z.number().int().optional(),
  reviewAt: z.number().int().optional(),
  expiration: z.enum(["none", "at-expiry", "review-required"]).default("none"),
  rollback: z
    .object({ strategy: z.enum(["remove", "revert-to-previous"]), previousRevision: z.number().int().optional() })
    .strict()
    .default({ strategy: "remove" }),
  validation: PolicyValidationSchema.default({}),
}).strict();
export type Policy = z.infer<typeof PolicySchema>;

/** What an LLM or the behavioral engine may propose. Never enforced directly: it goes through the compiler. */
export const PolicyProposalSchema = PolicySchema.pick({
  category: true,
  title: true,
  explanation: true,
  scope: true,
  conditions: true,
  onMissingContext: true,
  action: true,
  priority: true,
  evidence: true,
  confidence: true,
  expiresAt: true,
}).extend({
  suggestedMode: z.enum(["shadow", "enforce"]).default("shadow"),
  limitations: z.array(z.string().max(1000)).max(16).default([]),
  requiredVerification: z.array(z.string().max(500)).max(16).default([]),
});
export type PolicyProposal = z.infer<typeof PolicyProposalSchema>;

export const BUNDLE_SCHEMA_VERSION = 1;

export const BehaviorStatSchema = z.object({ median: z.number(), mad: z.number(), p95: z.number(), p99: z.number(), n: z.number().int() });
export type BehaviorStat = z.infer<typeof BehaviorStatSchema>;

/** Compact, privacy-free statistical profile for one cohort; evaluated locally by the runtime agent. */
export const CohortProfileSchema = z.object({
  sessions: z.number().int(),
  events: z.number().int(),
  knownOperations: z.array(z.string()).max(2000),
  /** Smoothed P(next | prev). Operation key = businessAction ?? `${method} ${normalizedRoute}`. "^" = session start. */
  transitions: z.record(z.record(z.number())),
  eventsPerMinute: BehaviorStatSchema,
  eventsPerSession: BehaviorStatSchema,
  sensitiveOpsPerSession: BehaviorStatSchema,
  distinctResourcesPerSession: BehaviorStatSchema,
  responseBytesPerSession: BehaviorStatSchema,
  errorRate: BehaviorStatSchema,
  activeHoursUtc: z.array(z.number()).length(24),
});
export type CohortProfile = z.infer<typeof CohortProfileSchema>;

export const BehaviorProfileSchema = z.object({
  baselineId: z.string(),
  baselineRevision: z.number().int(),
  generatedAt: z.number().int(),
  minSessionsForConfidence: z.number().int().default(30),
  application: CohortProfileSchema,
  /** Key: `${actorType}:${role}`. Humans are never compared against service cohorts. */
  cohorts: z.record(CohortProfileSchema),
  sensitiveOperations: z.record(z.enum(["low", "medium", "high", "critical"])),
});
export type BehaviorProfile = z.infer<typeof BehaviorProfileSchema>;

export const PolicyBundleSchema = z
  .object({
    schemaVersion: z.literal(BUNDLE_SCHEMA_VERSION),
    tenantId: z.string(),
    applicationId: z.string(),
    /** Strictly monotonic per application. Agents refuse revision <= active revision. */
    revision: z.number().int().min(1),
    issuedAt: z.number().int(),
    notBefore: z.number().int(),
    /** After this instant, the agent keeps enforcing (last-known-good) but reports the bundle as stale. */
    expiresAt: z.number().int(),
    minAgentVersion: z.string(),
    nonce: z.string().min(16),
    policies: z.array(BundledPolicySchema).max(2000),
    behaviorProfile: BehaviorProfileSchema.optional(),
    protectionPaused: z.boolean().default(false),
  })
  .strict();
export type PolicyBundle = z.infer<typeof PolicyBundleSchema>;

/** ml-dsa-87 needs a Node runtime with ML-DSA support (24.6+); ecdsa-p384-sha384 works on every supported LTS. */
export const SIGNATURE_ALGORITHMS = ["ecdsa-p384-sha384", "ml-dsa-87"] as const;
export type SignatureAlgorithm = (typeof SIGNATURE_ALGORITHMS)[number];

export const SignedBundleSchema = z
  .object({
    /** base64url of the exact UTF-8 bytes that were signed (canonical JSON of PolicyBundle). */
    payload: z.string(),
    signature: z.string(),
    keyId: z.string(),
    alg: z.enum(SIGNATURE_ALGORITHMS),
  })
  .strict();
export type SignedBundle = z.infer<typeof SignedBundleSchema>;

export const RISK_LEVELS = ["none", "low", "elevated", "high"] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

export interface EvaluationContext {
  now: number;
  request: {
    method: string;
    path: string;
    route?: string;
    query?: Record<string, string>;
    headers?: Record<string, string>;
    contentType?: string;
    bodySize?: number;
    bodyKeys?: string[];
    queryKeys?: string[];
    ip?: string;
  };
  identity?: {
    authenticated?: boolean;
    userId?: string;
    sessionId?: string;
    role?: string;
    tenantId?: string;
    actorType?: "human" | "agent" | "service";
  };
  session?: { riskLevel?: RiskLevel; riskScore?: number; counters?: Record<string, number> };
  operation?: { action: string; sensitivity?: string; resourceType?: string; resourceTenantId?: string };
  deployment?: { id?: string; version?: string };
}

export interface PolicyMatch {
  policyId: string;
  revision: number;
  category: PolicyCategory;
  action: ActionType;
  mode: "shadow" | "enforce";
  incidentId?: string;
  suppressedBy?: string;
}

export interface Decision {
  /** The enforced outcome. Shadow matches never change this. */
  action: ActionType;
  policyId?: string;
  policyRevision?: number;
  incidentId?: string;
  retryAfterSeconds?: number;
  restrictSessionSeconds?: number;
  /** Every policy that matched, including shadow and suppressed ones (for telemetry). */
  matches: PolicyMatch[];
}
