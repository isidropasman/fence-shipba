import { sql } from "drizzle-orm";
import { bigint, bigserial, boolean, doublePrecision, index, integer, jsonb, pgTable, primaryKey, real, text, uniqueIndex } from "drizzle-orm/pg-core";

const ms = (name: string) => bigint(name, { mode: "number" });
const id = () => text("id").primaryKey();
const tenant = () => text("tenant_id").notNull();
const app = () => text("application_id").notNull();
const json = <T>(name: string) => jsonb(name).$type<T>();

type Json = Record<string, unknown>;

/* ───────────── Identity and tenancy ───────────── */

export const organizations = pgTable("organizations", {
  id: id(),
  slug: text("slug").notNull().unique(),
  name: text("name").notNull(),
  pseudonymKey: text("pseudonym_key").notNull(),
  createdAt: ms("created_at").notNull(),
});

export const users = pgTable("users", {
  id: id(),
  email: text("email").notNull().unique(),
  name: text("name").notNull(),
  createdAt: ms("created_at").notNull(),
});

export const memberships = pgTable(
  "memberships",
  {
    id: id(),
    tenantId: tenant(),
    userId: text("user_id").notNull(),
    role: text("role").notNull(),
    createdAt: ms("created_at").notNull(),
  },
  (t) => [uniqueIndex("memberships_tenant_user").on(t.tenantId, t.userId)],
);

export const apiTokens = pgTable(
  "api_tokens",
  {
    id: id(),
    tenantId: tenant(),
    kind: text("kind").$type<"agent" | "user" | "mcp">().notNull(),
    tokenHash: text("token_hash").notNull().unique(),
    /** Agent keys: the single application the key is bound to. */
    applicationId: text("application_id"),
    userId: text("user_id"),
    role: text("role"),
    scopes: json<string[]>("scopes").notNull(),
    /** MCP tokens: application allow-list. Null = not restricted (user tokens). */
    applicationIds: json<string[]>("application_ids"),
    label: text("label").notNull(),
    createdAt: ms("created_at").notNull(),
    lastUsedAt: ms("last_used_at"),
    revokedAt: ms("revoked_at"),
  },
  (t) => [index("api_tokens_tenant").on(t.tenantId, t.kind)],
);

/* ───────────── Applications, deployments, agents, inventory ───────────── */

export const applications = pgTable(
  "applications",
  {
    id: id(),
    tenantId: tenant(),
    name: text("name").notNull(),
    slug: text("slug").notNull(),
    environment: text("environment").notNull(),
    protectionPaused: boolean("protection_paused").notNull().default(false),
    /** Last bundle revision cut for this application; incremented under a row lock. */
    bundleRevision: integer("bundle_revision").notNull().default(0),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
    deletedAt: ms("deleted_at"),
  },
  (t) => [uniqueIndex("applications_tenant_slug").on(t.tenantId, t.slug), index("applications_tenant_created").on(t.tenantId, t.createdAt)],
);

export const deployments = pgTable(
  "deployments",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    externalId: text("external_id").notNull(),
    appVersion: text("app_version"),
    gitCommit: text("git_commit"),
    containerImage: text("container_image"),
    firstSeenAt: ms("first_seen_at").notNull(),
    lastSeenAt: ms("last_seen_at").notNull(),
  },
  (t) => [uniqueIndex("deployments_app_external").on(t.applicationId, t.externalId), index("deployments_tenant_app").on(t.tenantId, t.applicationId, t.lastSeenAt)],
);

export interface AgentInfo {
  agentVersion: string;
  runtime: { name: string; version: string; platform: string; arch: string };
  moduleSystem: string;
  frameworks: { name: string; version?: string }[];
  capabilities: string[];
  unsupported: string[];
}

export const agents = pgTable(
  "runtime_agents",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    deploymentId: text("deployment_id"),
    instanceId: text("instance_id").notNull(),
    info: json<AgentInfo>("info").notNull(),
    activeBundleRevision: integer("active_bundle_revision").notNull().default(0),
    bundleStale: boolean("bundle_stale").notNull().default(false),
    protectionPaused: boolean("protection_paused").notNull().default(false),
    queueDepth: integer("queue_depth").notNull().default(0),
    droppedEventsTotal: bigint("dropped_events_total", { mode: "number" }).notNull().default(0),
    evalP50Us: real("eval_p50_us"),
    evalP99Us: real("eval_p99_us"),
    registeredAt: ms("registered_at").notNull(),
    lastSeenAt: ms("last_seen_at").notNull(),
  },
  (t) => [uniqueIndex("agents_app_instance").on(t.applicationId, t.instanceId), index("agents_tenant_app_seen").on(t.tenantId, t.applicationId, t.lastSeenAt)],
);

/** Application inventory: one row per (application, package, version, evidence source). */
export const dependencies = pgTable(
  "dependencies",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    deploymentId: text("deployment_id"),
    name: text("name").notNull(),
    version: text("version").notNull(),
    ecosystem: text("ecosystem").notNull().default("npm"),
    direct: boolean("direct"),
    source: text("source").$type<"runtime" | "lockfile" | "sbom">().notNull(),
    firstSeenAt: ms("first_seen_at").notNull(),
    lastSeenAt: ms("last_seen_at").notNull(),
  },
  (t) => [
    uniqueIndex("dependencies_app_pkg").on(t.applicationId, t.name, t.version, t.source),
    index("dependencies_tenant_app").on(t.tenantId, t.applicationId, t.name),
    index("dependencies_pkg").on(t.ecosystem, t.name),
  ],
);

export const inventoryImports = pgTable(
  "application_inventories",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    format: text("format").notNull(),
    source: text("source").notNull(),
    imported: integer("imported").notNull(),
    createdAt: ms("created_at").notNull(),
  },
  (t) => [index("inventories_tenant_app").on(t.tenantId, t.applicationId, t.createdAt)],
);

export const endpoints = pgTable(
  "endpoints",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    method: text("method").notNull(),
    route: text("route").notNull(),
    hits: bigint("hits", { mode: "number" }).notNull().default(0),
    contentTypes: json<string[]>("content_types").notNull().default([]),
    sensitivity: text("sensitivity"),
    firstSeenAt: ms("first_seen_at").notNull(),
    lastSeenAt: ms("last_seen_at").notNull(),
  },
  (t) => [uniqueIndex("endpoints_app_method_route").on(t.applicationId, t.method, t.route), index("endpoints_tenant_app_hits").on(t.tenantId, t.applicationId, t.hits)],
);

/* ───────────── Behavior ───────────── */

export const actors = pgTable(
  "actors",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    pseudonym: text("pseudonym").notNull(),
    role: text("role"),
    actorType: text("actor_type"),
    eventCount: bigint("event_count", { mode: "number" }).notNull().default(0),
    firstSeenAt: ms("first_seen_at").notNull(),
    lastSeenAt: ms("last_seen_at").notNull(),
  },
  (t) => [uniqueIndex("actors_app_pseudonym").on(t.applicationId, t.pseudonym), index("actors_tenant_app").on(t.tenantId, t.applicationId, t.lastSeenAt)],
);

export const sessions = pgTable(
  "sessions",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    sessionId: text("session_id").notNull(),
    userId: text("user_id"),
    role: text("role"),
    riskLevel: text("risk_level").notNull().default("none"),
    riskScore: real("risk_score").notNull().default(0),
    signals: json<string[]>("signals").notNull(),
    eventCount: bigint("event_count", { mode: "number" }).notNull().default(0),
    blockedCount: integer("blocked_count").notNull().default(0),
    incidentId: text("incident_id"),
    firstSeenAt: ms("first_seen_at").notNull(),
    lastSeenAt: ms("last_seen_at").notNull(),
  },
  (t) => [uniqueIndex("sessions_app_session").on(t.applicationId, t.sessionId), index("sessions_tenant_app_risk").on(t.tenantId, t.applicationId, t.riskLevel, t.lastSeenAt)],
);

/**
 * Unbounded by nature: every row carries expires_at and the worker's retention job deletes expired rows in batches
 * (see infrastructure/README.md).
 */
export const behavioralEvents = pgTable(
  "behavioral_events",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    tenantId: tenant(),
    applicationId: app(),
    ts: ms("ts").notNull(),
    sessionId: text("session_id"),
    userId: text("user_id"),
    origin: text("origin").$type<"runtime" | "import">().notNull(),
    importId: text("import_id"),
    event: json<Json>("event").notNull(),
    expiresAt: ms("expires_at").notNull(),
  },
  (t) => [
    index("behavioral_events_tenant_app_ts").on(t.tenantId, t.applicationId, t.ts),
    index("behavioral_events_session").on(t.applicationId, t.sessionId, t.ts),
    index("behavioral_events_expires").on(t.expiresAt),
  ],
);

export const enforcementRecords = pgTable(
  "enforcement_records",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    tenantId: tenant(),
    applicationId: app(),
    agentId: text("agent_id").notNull(),
    ts: ms("ts").notNull(),
    policyId: text("policy_id").notNull(),
    policyRevision: integer("policy_revision").notNull(),
    mode: text("mode").notNull(),
    enforced: boolean("enforced").notNull(),
    action: text("action").notNull(),
    sessionId: text("session_id"),
    requestId: text("request_id").notNull(),
    record: json<Json>("record").notNull(),
    expiresAt: ms("expires_at").notNull(),
  },
  (t) => [
    index("enforcement_tenant_app_policy_ts").on(t.tenantId, t.applicationId, t.policyId, t.ts),
    index("enforcement_tenant_app_ts").on(t.tenantId, t.applicationId, t.ts),
    index("enforcement_expires").on(t.expiresAt),
  ],
);

export const behaviorImports = pgTable(
  "behavior_imports",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    format: text("format").notNull(),
    accepted: integer("accepted").notNull(),
    rejected: integer("rejected").notNull(),
    quality: json<Json>("quality").notNull(),
    createdAt: ms("created_at").notNull(),
  },
  (t) => [index("behavior_imports_tenant_app").on(t.tenantId, t.applicationId, t.createdAt)],
);

export const workflowModels = pgTable(
  "workflow_models",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    eventCount: integer("event_count").notNull(),
    model: json<Json>("model").notNull(),
    generatedAt: ms("generated_at").notNull(),
  },
  (t) => [index("workflow_models_tenant_app").on(t.tenantId, t.applicationId, t.generatedAt)],
);

/** One row per application: which baseline revision is approved (what ships in bundles). */
export const baselines = pgTable(
  "behavioral_baselines",
  {
    applicationId: text("application_id").primaryKey(),
    tenantId: tenant(),
    approvedRevisionId: text("approved_revision_id"),
    lastRevision: integer("last_revision").notNull().default(0),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [index("baselines_tenant").on(t.tenantId)],
);

export const baselineRevisions = pgTable(
  "baseline_revisions",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    revision: integer("revision").notNull(),
    status: text("status").$type<"candidate" | "approved" | "superseded" | "rolled-back">().notNull(),
    eventCount: integer("event_count").notNull(),
    sessionCount: integer("session_count").notNull(),
    windowStart: ms("window_start").notNull(),
    windowEnd: ms("window_end").notNull(),
    excluded: json<Record<string, number>>("excluded").notNull(),
    profile: json<Json>("profile").notNull(),
    createdAt: ms("created_at").notNull(),
    promotedAt: ms("promoted_at"),
    promotedBy: text("promoted_by"),
  },
  (t) => [uniqueIndex("baseline_revisions_app_rev").on(t.applicationId, t.revision), index("baseline_revisions_tenant_app").on(t.tenantId, t.applicationId, t.createdAt)],
);

/* ───────────── Vulnerability intelligence (global catalogue, tenant-scoped exposures) ───────────── */

export const vulnerabilities = pgTable(
  "vulnerabilities",
  {
    id: id(),
    aliases: json<string[]>("aliases").notNull(),
    severity: text("severity"),
    knownExploited: boolean("known_exploited").notNull().default(false),
    replayed: boolean("replayed").notNull().default(false),
    packages: json<string[]>("packages").notNull(),
    data: json<Json>("data").notNull(),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [index("vulnerabilities_updated").on(t.updatedAt), index("vulnerabilities_kev").on(t.knownExploited, t.updatedAt)],
);

export const vulnerabilitySources = pgTable(
  "vulnerability_sources",
  {
    source: text("source").primaryKey(),
    cursor: text("cursor"),
    lastRunAt: ms("last_run_at"),
    lastStatus: text("last_status"),
    ingested: integer("ingested").notNull().default(0),
  },
);

export const exposures = pgTable(
  "exposure_assessments",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    vulnerabilityId: text("vulnerability_id").notNull(),
    package: text("package").notNull(),
    installedVersion: text("installed_version").notNull(),
    status: text("status").notNull(),
    data: json<Json>("data").notNull(),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [
    uniqueIndex("exposures_app_vuln_pkg").on(t.applicationId, t.vulnerabilityId, t.package, t.installedVersion),
    index("exposures_tenant_app_status").on(t.tenantId, t.applicationId, t.status, t.createdAt),
    index("exposures_tenant_vuln").on(t.tenantId, t.vulnerabilityId),
  ],
);

/* ───────────── Policies ───────────── */

export const policyProposals = pgTable(
  "policy_proposals",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    origin: text("origin").notNull(),
    proposal: json<Json>("proposal").notNull(),
    policyId: text("policy_id"),
    createdBy: text("created_by").notNull(),
    createdAt: ms("created_at").notNull(),
  },
  (t) => [index("policy_proposals_tenant_app").on(t.tenantId, t.applicationId, t.createdAt)],
);

export const policies = pgTable(
  "policies",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    status: text("status").notNull(),
    category: text("category").notNull(),
    revision: integer("revision").notNull(),
    supersedes: text("supersedes"),
    data: json<Json>("data").notNull(),
    /** Server-side provenance, written once at creation and never from a request body: the digest of the rule logic the platform derived for `data.source.ref`. */
    platformConditionHash: text("platform_condition_hash"),
    /** Set only by the adopt endpoint; a template's feedback counters follow this column, never `data.evidence`. */
    adoptedFromTemplateId: text("adopted_from_template_id"),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [index("policies_tenant_app_status").on(t.tenantId, t.applicationId, t.status), index("policies_tenant_created").on(t.tenantId, t.createdAt)],
);

export const policyVersions = pgTable(
  "policy_versions",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    tenantId: tenant(),
    policyId: text("policy_id").notNull(),
    revision: integer("revision").notNull(),
    status: text("status").notNull(),
    actor: text("actor").notNull(),
    at: ms("at").notNull(),
    data: json<Json>("data").notNull(),
  },
  (t) => [index("policy_versions_policy").on(t.tenantId, t.policyId, t.id)],
);

export const policyBundles = pgTable(
  "policy_bundles",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    revision: integer("revision").notNull(),
    keyId: text("key_id").notNull(),
    alg: text("alg").notNull(),
    issuedAt: ms("issued_at").notNull(),
    expiresAt: ms("expires_at").notNull(),
    policyIds: json<string[]>("policy_ids").notNull(),
    protectionPaused: boolean("protection_paused").notNull(),
    baselineId: text("baseline_id"),
    reason: text("reason").notNull(),
    signed: json<Json>("signed").notNull(),
  },
  (t) => [uniqueIndex("policy_bundles_app_rev").on(t.applicationId, t.revision), index("policy_bundles_tenant_app").on(t.tenantId, t.applicationId, t.revision)],
);

export const approvals = pgTable(
  "policy_approvals",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    kind: text("kind").notNull(),
    action: text("action").notNull(),
    resourceType: text("resource_type").notNull(),
    resourceId: text("resource_id").notNull(),
    policyId: text("policy_id"),
    policyRevision: integer("policy_revision"),
    actionHash: text("action_hash").notNull(),
    summary: text("summary").notNull(),
    status: text("status").notNull(),
    requestedBy: text("requested_by").notNull(),
    decidedBy: text("decided_by"),
    decidedAt: ms("decided_at"),
    comment: text("comment"),
    expiresAt: ms("expires_at").notNull(),
    createdAt: ms("created_at").notNull(),
  },
  (t) => [index("approvals_tenant_status").on(t.tenantId, t.status, t.createdAt), index("approvals_resource").on(t.tenantId, t.resourceType, t.resourceId)],
);

/** Per-agent distribution state of each bundle revision. */
export const deploymentReceipts = pgTable(
  "policy_deployment_receipts",
  {
    tenantId: tenant(),
    applicationId: app(),
    revision: integer("revision").notNull(),
    agentId: text("agent_id").notNull(),
    status: text("status").notNull(),
    reason: text("reason"),
    at: ms("at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.applicationId, t.revision, t.agentId] }), index("receipts_tenant_app_rev").on(t.tenantId, t.applicationId, t.revision)],
);

/**
 * One row per (policy, provider): what Fence asked the customer's own firewall to do and what the provider answered.
 * `resourceId` is the provider's rule id; `reasons` carries why a policy was not deployed or why a call failed.
 */
export const externalDeployments = pgTable(
  "external_policy_deployments",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    policyId: text("policy_id").notNull(),
    provider: text("provider").notNull(),
    status: text("status").notNull(),
    revision: integer("revision").notNull(),
    resourceId: text("resource_id"),
    reasons: json<string[]>("reasons").notNull().default([]),
    approvalId: text("approval_id"),
    at: ms("at").notNull(),
  },
  (t) => [uniqueIndex("external_deployments_policy_provider").on(t.policyId, t.provider), index("external_deployments_tenant_app").on(t.tenantId, t.applicationId, t.status)],
);

/**
 * A customer's log drain. `secret` is stored as given, like the firewall credentials in `integrations.config`:
 * verifying the provider's HMAC needs the raw value. `windowStart` mirrors the open window of
 * `detectorState` so the worker can find drains to close without reading every snapshot.
 */
export const logDrains = pgTable(
  "log_drains",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    provider: text("provider").notNull(),
    label: text("label").notNull(),
    secret: text("secret").notNull(),
    /** Per-drain overrides, validated when the drain is registered. Empty = the detector's defaults and every origin kind. */
    settings: json<{ windowSeconds?: number; proposeKinds?: ("country" | "cidr" | "user-agent")[]; autoSubmit?: boolean; datadog?: { site: string; query: string; indexes?: string[] }; pullIntervalSeconds?: number }>("settings").notNull().default({}),
    detectorState: json<unknown>("detector_state"),
    /** Traffic funnel counters, ban state and learned profile; written under the same row lock as `detectorState`. */
    funnelState: json<unknown>("funnel_state"),
    /**
     * Pull sources only (`provider = 'datadog'`): the provider keys, stored as given like `secret` and the firewall
     * tokens in `integrations.config`. Never selected into an API response, an audit entry or an event.
     */
    credentials: json<Record<string, string>>("credentials"),
    /** Pull sources only: time cursor, event ids seen in the overlap, last outcome. */
    pullState: json<unknown>("pull_state"),
    nextPullAt: ms("next_pull_at"),
    windowStart: ms("window_start"),
    batches: integer("batches").notNull().default(0),
    entriesReceived: ms("entries_received").notNull().default(0),
    entriesAccepted: ms("entries_accepted").notNull().default(0),
    entriesSkipped: ms("entries_skipped").notNull().default(0),
    findings: integer("findings").notNull().default(0),
    lastReceivedAt: ms("last_received_at"),
    createdBy: text("created_by").notNull(),
    createdAt: ms("created_at").notNull(),
    deletedAt: ms("deleted_at"),
  },
  (t) => [index("log_drains_tenant_app").on(t.tenantId, t.applicationId), index("log_drains_open_window").on(t.windowStart, t.lastReceivedAt), index("log_drains_next_pull").on(t.nextPullAt)],
);

/**
 * One row per origin (application, kind, value) a drain detector reported, pointing at the DRAFT policy
 * proposed for it. The unique index is what keeps a sustained anomaly from producing a policy per window.
 */
export const logDrainProposals = pgTable(
  "log_drain_proposals",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    drainId: text("drain_id").notNull(),
    kind: text("kind").$type<"country" | "cidr" | "user-agent">().notNull(),
    value: text("value").notNull(),
    policyId: text("policy_id").notNull(),
    rules: json<string[]>("rules").notNull(),
    suggestedAction: text("suggested_action").$type<"deny" | "challenge" | "log">().notNull(),
    requiresReview: boolean("requires_review").notNull(),
    rationale: text("rationale").notNull(),
    evidence: json<Json>("evidence").notNull(),
    occurrences: integer("occurrences").notNull(),
    lastWindowStart: ms("last_window_start").notNull(),
    firstSeenAt: ms("first_seen_at").notNull(),
    lastSeenAt: ms("last_seen_at").notNull(),
  },
  (t) => [uniqueIndex("log_drain_proposals_origin").on(t.tenantId, t.applicationId, t.kind, t.value), index("log_drain_proposals_policy").on(t.tenantId, t.policyId)],
);

/** The endpoint manifest in force for an application: the last one a CI pipeline published that was not older than the stored one. */
export const codeInventories = pgTable(
  "code_inventories",
  {
    applicationId: text("application_id").primaryKey(),
    tenantId: tenant(),
    publishId: text("publish_id").notNull(),
    commit: text("commit").notNull(),
    ref: text("ref").notNull(),
    repository: text("repository").notNull(),
    generatedAt: ms("generated_at").notNull(),
    receivedAt: ms("received_at").notNull(),
    /** `Manifest` of `@fence/repo-inventory/contract`, validated when it was received. */
    manifest: json<unknown>("manifest").notNull(),
  },
  (t) => [index("code_inventories_tenant").on(t.tenantId)],
);

/** Short history of publishes per application (the manifest itself is kept only for the one in force). */
export const codeInventoryPublishes = pgTable(
  "code_inventory_publishes",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    commit: text("commit").notNull(),
    ref: text("ref").notNull(),
    repository: text("repository").notNull(),
    generatedAt: ms("generated_at").notNull(),
    receivedAt: ms("received_at").notNull(),
    /** False when the manifest was older than the one in force and changed nothing. */
    applied: boolean("applied").notNull(),
    endpoints: integer("endpoints").notNull(),
    unresolved: integer("unresolved").notNull(),
    /** Against the manifest previously in force, computed here; each list is cut to a bounded length. */
    diff: json<Json>("diff").notNull(),
    summary: json<Json>("summary").notNull(),
  },
  (t) => [index("code_inventory_publishes_app").on(t.tenantId, t.applicationId, t.receivedAt)],
);

/**
 * One row per rule the manifest in force justifies, keyed by (application, kind, route, variant). `policyId` is the
 * DRAFT (or later) policy created for it; null means a recommendation that cannot be deployed, with `reason`.
 * `staleSince` marks an active policy the code no longer agrees with: it is never changed here, only flagged.
 */
export const codeInventoryProposals = pgTable(
  "code_inventory_proposals",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    kind: text("kind").$type<"method-allowlist" | "content-type-allowlist" | "require-credentials" | "unlisted-route">().notNull(),
    route: text("route").notNull(),
    /** Distinguishes several rules of one kind on one route (the content types of a content-type allowlist); empty otherwise. */
    variant: text("variant").notNull().default(""),
    policyId: text("policy_id"),
    /** The DRAFT proposed to replace a stale active policy. */
    revisionPolicyId: text("revision_policy_id"),
    reason: text("reason"),
    edge: json<{ vercel: boolean; cloudflare: boolean; reasons: string[] }>("edge"),
    /** The `RuleProposal` of `@fence/repo-inventory/rules` this row was derived from. */
    rule: json<Json>("rule").notNull(),
    deniedMethods: json<string[]>("denied_methods").notNull().default([]),
    staleSince: ms("stale_since"),
    staleReason: text("stale_reason"),
    commit: text("commit").notNull(),
    firstSeenAt: ms("first_seen_at").notNull(),
    lastSeenAt: ms("last_seen_at").notNull(),
  },
  (t) => [uniqueIndex("code_inventory_proposals_rule").on(t.tenantId, t.applicationId, t.kind, t.route, t.variant), index("code_inventory_proposals_policy").on(t.tenantId, t.policyId)],
);

/** Bundle signing keys. Global: agents receive every non-retired public key as trustedKeys. */
export const signingKeys = pgTable("signing_keys", {
  keyId: text("key_id").primaryKey(),
  alg: text("alg").notNull(),
  publicKeyPem: text("public_key_pem").notNull(),
  privateKeyPem: text("private_key_pem").notNull(),
  status: text("status").$type<"active" | "next" | "retired">().notNull(),
  createdAt: ms("created_at").notNull(),
  activatedAt: ms("activated_at"),
  retiredAt: ms("retired_at"),
});

/* ───────────── Authority ───────────── */

export const authorityGrants = pgTable(
  "authority_grants",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    action: text("action").notNull(),
    mode: text("mode").notNull(),
    limits: json<Record<string, unknown>>("limits").notNull(),
    grantedBy: text("granted_by").notNull(),
    createdAt: ms("created_at").notNull(),
    expiresAt: ms("expires_at"),
    lastUsedAt: ms("last_used_at"),
    revokedAt: ms("revoked_at"),
  },
  (t) => [index("authority_grants_lookup").on(t.tenantId, t.applicationId, t.action, t.createdAt)],
);

/** One row per automatic use of a grant; feeds maxActionsPerHour. Pruned by the retention job after 7 days. */
export const authorityUses = pgTable(
  "authority_uses",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    tenantId: tenant(),
    applicationId: app(),
    action: text("action").notNull(),
    at: ms("at").notNull(),
  },
  (t) => [index("authority_uses_lookup").on(t.tenantId, t.applicationId, t.action, t.at)],
);

/* ───────────── Incidents, quarantines, verification ───────────── */

export const incidents = pgTable(
  "incidents",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    state: text("state").notNull(),
    severity: text("severity").notNull(),
    dedupKey: text("dedup_key").notNull(),
    /** Optimistic-concurrency version required by the incident-engine IncidentStore contract. */
    version: integer("version").notNull().default(1),
    data: json<Json>("data").notNull(),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [index("incidents_tenant_app_state").on(t.tenantId, t.applicationId, t.state, t.createdAt), uniqueIndex("incidents_open_dedup").on(t.tenantId, t.dedupKey).where(sql`state NOT IN ('RESOLVED', 'DISMISSED')`), index("incidents_tenant_created").on(t.tenantId, t.createdAt)],
);

/** Incident timeline (signals, evidence, state changes, notes). */
export const incidentEvidence = pgTable(
  "incident_evidence",
  {
    id: id(),
    tenantId: tenant(),
    incidentId: text("incident_id").notNull(),
    at: ms("at").notNull(),
    kind: text("kind").notNull(),
    actor: text("actor").notNull(),
    summary: text("summary").notNull(),
    data: json<Json>("data"),
  },
  (t) => [index("incident_evidence_incident").on(t.tenantId, t.incidentId, t.at)],
);

export const incidentActions = pgTable(
  "incident_actions",
  {
    id: id(),
    tenantId: tenant(),
    incidentId: text("incident_id").notNull(),
    at: ms("at").notNull(),
    action: text("action").notNull(),
    actor: text("actor").notNull(),
    outcome: text("outcome").notNull(),
    data: json<Json>("data"),
  },
  (t) => [index("incident_actions_incident").on(t.tenantId, t.incidentId, t.at)],
);

export const quarantines = pgTable(
  "quarantines",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    incidentId: text("incident_id").notNull(),
    state: text("state").notNull(),
    policyId: text("policy_id").notNull(),
    bundleRevision: integer("bundle_revision"),
    data: json<Json>("data").notNull(),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [index("quarantines_tenant_app_state").on(t.tenantId, t.applicationId, t.state, t.createdAt), index("quarantines_incident").on(t.tenantId, t.incidentId), index("quarantines_policy").on(t.policyId)],
);

export const verificationJobs = pgTable(
  "verification_jobs",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    incidentId: text("incident_id"),
    status: text("status").notNull(),
    data: json<Json>("data").notNull(),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [index("verification_jobs_tenant_app").on(t.tenantId, t.applicationId, t.createdAt), index("verification_jobs_status").on(t.status, t.createdAt)],
);

export const verificationResults = pgTable(
  "verification_results",
  {
    id: id(),
    tenantId: tenant(),
    jobId: text("job_id").notNull(),
    result: text("result"),
    data: json<Json>("data").notNull(),
    at: ms("at").notNull(),
  },
  (t) => [index("verification_results_job").on(t.tenantId, t.jobId, t.at)],
);

export const sandboxExecutions = pgTable(
  "sandbox_executions",
  {
    id: id(),
    tenantId: tenant(),
    jobId: text("job_id").notNull(),
    status: text("status").notNull(),
    data: json<Json>("data").notNull(),
    startedAt: ms("started_at").notNull(),
    finishedAt: ms("finished_at"),
  },
  (t) => [index("sandbox_executions_job").on(t.tenantId, t.jobId)],
);

/* ───────────── Integrations, audit, idempotency ───────────── */

export const integrations = pgTable(
  "integrations",
  {
    id: id(),
    tenantId: tenant(),
    provider: text("provider").notNull(),
    connected: boolean("connected").notNull(),
    config: json<Record<string, string>>("config").notNull(),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [uniqueIndex("integrations_tenant_provider").on(t.tenantId, t.provider)],
);

/** Messages captured by the local Slack adapter. Pruned by the retention job with the events retention. */
export const slackOutbox = pgTable(
  "slack_outbox",
  {
    id: id(),
    tenantId: tenant(),
    at: ms("at").notNull(),
    channel: text("channel").notNull(),
    text: text("text").notNull(),
    blocks: json<unknown[]>("blocks").notNull(),
    incidentId: text("incident_id"),
    approvalId: text("approval_id"),
  },
  (t) => [index("slack_outbox_tenant_at").on(t.tenantId, t.at)],
);

/** Append-only. expires_at drives the retention job (default 365 days). */
export const auditEvents = pgTable(
  "audit_events",
  {
    id: id(),
    tenantId: tenant(),
    at: ms("at").notNull(),
    actorType: text("actor_type").notNull(),
    actorId: text("actor_id").notNull(),
    action: text("action").notNull(),
    resourceType: text("resource_type").notNull(),
    resourceId: text("resource_id").notNull(),
    applicationId: text("application_id"),
    requestId: text("request_id"),
    outcome: text("outcome").notNull(),
    detail: json<Json>("detail").notNull(),
    expiresAt: ms("expires_at").notNull(),
  },
  (t) => [index("audit_tenant_at").on(t.tenantId, t.at), index("audit_tenant_resource").on(t.tenantId, t.resourceType, t.resourceId, t.at), index("audit_expires").on(t.expiresAt)],
);

export const idempotencyKeys = pgTable(
  "idempotency_keys",
  {
    principalId: text("principal_id").notNull(),
    key: text("key").notNull(),
    tenantId: tenant(),
    route: text("route").notNull(),
    bodyHash: text("body_hash").notNull(),
    statusCode: integer("status_code"),
    response: json<unknown>("response"),
    createdAt: ms("created_at").notNull(),
    expiresAt: ms("expires_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.principalId, t.key] }), index("idempotency_expires").on(t.expiresAt)],
);

/* ───────────── Learning: rule feedback + cross-tenant templates ───────────── */

export const ruleFeedback = pgTable(
  "rule_feedback",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    ruleClass: text("rule_class").notNull(),
    outcome: text("outcome").$type<"false_positive" | "rollback" | "true_positive">().notNull(),
    policyId: text("policy_id"),
    source: text("source").notNull(),
    createdBy: text("created_by").notNull(),
    createdAt: ms("created_at").notNull(),
  },
  (t) => [index("rule_feedback_tenant_class").on(t.tenantId, t.ruleClass, t.outcome), index("rule_feedback_tenant_policy").on(t.tenantId, t.policyId)],
);

/** Global by design: no tenant_id column, and nothing in a row may identify the tenants that validated it. */
export const ruleTemplates = pgTable(
  "rule_templates",
  {
    id: id(),
    ruleClass: text("rule_class").notNull(),
    vulnerabilityId: text("vulnerability_id").notNull(),
    conditionHash: text("condition_hash").notNull(),
    condition: json<Json>("condition").notNull(),
    tenantsValidated: integer("tenants_validated").notNull().default(0),
    blockedCount: integer("blocked_count").notNull().default(0),
    fpCount: integer("fp_count").notNull().default(0),
    confidence: doublePrecision("confidence").notNull(),
    /** Salted one-way digests, only to count a tenant once; never returned by the API. */
    validatorHashes: json<string[]>("validator_hashes").notNull().default(sql`'[]'::jsonb`),
    /** Same kind of digest as `validatorHashes`, under a different label: an adopting tenant counts for at most one false positive. */
    fpReporterHashes: json<string[]>("fp_reporter_hashes").notNull().default(sql`'[]'::jsonb`),
    /** Null until a platform operator has reviewed the template; an unreviewed template is never offered to another tenant. */
    reviewedAt: ms("reviewed_at"),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [uniqueIndex("rule_templates_condition").on(t.vulnerabilityId, t.conditionHash), index("rule_templates_class").on(t.ruleClass)],
);

/**
 * One row per alarm firing: a deterministic trigger over drained request logs (`@fence/alarms`), its window of
 * redacted evidence, and what the off-path agent made of it. Suppressed repeats inside the cooldown only bump
 * `suppressed` on the firing they repeat. `agentStatus` doubles as the work queue the worker drains.
 */
export const alarmFirings = pgTable(
  "alarm_firings",
  {
    id: id(),
    tenantId: tenant(),
    applicationId: app(),
    drainId: text("drain_id").notNull(),
    alarm: text("alarm").notNull(),
    key: text("key").notNull(),
    keyKind: text("key_kind").notNull(),
    severity: text("severity").notNull(),
    /** Event time of the triggering log entry. */
    triggerAt: ms("trigger_at").notNull(),
    reason: text("reason").notNull(),
    goal: text("goal").notNull(),
    metrics: json<Record<string, number | string>>("metrics").notNull(),
    windowFrom: ms("window_from").notNull(),
    windowTo: ms("window_to").notNull(),
    windowTruncated: integer("window_truncated").notNull().default(0),
    /** Redacted entries (`RedactedEntry` of `@fence/alarms/redact`): no raw address, no query values but attack payloads. */
    window: json<unknown[]>("window").notNull(),
    /** Validated candidate proposals the agent chooses from (`Candidate` of `@fence/alarms/candidates`). */
    candidates: json<unknown[]>("candidates").notNull(),
    suppressed: integer("suppressed").notNull().default(0),
    lastSuppressedAt: ms("last_suppressed_at"),
    incidentId: text("incident_id"),
    /** pending | running | proposed | no-action | ai-unavailable | budget-exceeded | failed */
    agentStatus: text("agent_status").notNull(),
    agentAttempts: integer("agent_attempts").notNull().default(0),
    agentStartedAt: ms("agent_started_at"),
    /** Whether a model was actually called for this firing; what the per-tenant budget counts. */
    agentCalledModel: boolean("agent_called_model").notNull().default(false),
    agentTokens: integer("agent_tokens").notNull().default(0),
    agent: json<Record<string, unknown>>("agent"),
    policyId: text("policy_id"),
    createdAt: ms("created_at").notNull(),
    updatedAt: ms("updated_at").notNull(),
  },
  (t) => [
    index("alarm_firings_tenant_created").on(t.tenantId, t.createdAt, t.id),
    index("alarm_firings_cooldown").on(t.tenantId, t.applicationId, t.alarm, t.key, t.createdAt),
    index("alarm_firings_queue").on(t.agentStatus, t.createdAt),
    index("alarm_firings_budget").on(t.tenantId, t.agentStartedAt),
  ],
);
