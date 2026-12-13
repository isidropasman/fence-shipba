# IMMUNE — MASTER PRODUCT & ENGINEERING BUILD SPECIFICATION

## 0. Your role and execution mandate

Act as a world-class founding CTO, principal security engineer, distributed systems architect, AI engineer, product designer, and senior full-stack engineer.

Your mission is to design and implement Immune end-to-end.

You are not building a landing page, a superficial MVP, a chatbot, or a collection of disconnected AI agents. You are building the foundation of a production-grade autonomous application security platform.

The product must have exceptional technical depth while maintaining an extremely simple developer experience.

Be ambitious about the architecture, pragmatic about implementation, rigorous about security, and uncompromising about correctness.

Before implementing:

1. Inspect the existing repository, if any.
2. Identify reusable components and existing architectural decisions.
3. Research official documentation for relevant technologies.
4. Identify the hardest technical problems and implementation dependencies.
5. Create an architecture specification and implementation plan.
6. Establish measurable acceptance criteria.
7. Implement the product incrementally, validating each component.
8. Run unit, integration, security, performance, and end-to-end tests.
9. Fix defects discovered during validation.
10. Document limitations honestly.

Do not stop after creating a plan. Proceed with implementation.

Do not claim that a feature works unless it has been implemented and tested.

Do not replace complex functionality with hardcoded demonstrations, fabricated metrics, or simulated integrations presented as real.

If external credentials are unavailable, implement the integration contract, provide a clearly identified local test adapter, and document how to activate the real integration.

Make reasonable engineering decisions independently. Document significant assumptions and trade-offs in Architecture Decision Records.

---

# 1. Product definition

## Product name

Immune.

## Product category

Autonomous Adaptive Application Security.

## Product vision

Build an adaptive immune system for software applications.

Immune continuously learns:

- What vulnerabilities exist in the external world.
- What technologies each application uses.
- How each application is normally used.
- How legitimate users behave.
- Which operations are sensitive.
- Which security properties must remain true.
- Which emerging behaviors represent potential threats.
- Which defensive policies successfully mitigate those threats.

Immune transforms that knowledge into verified, contextual, dynamically updated security policies.

It can autonomously contain threats within explicitly delegated authority, generate actionable incidents, communicate with engineering agents, and coordinate safe recovery.

## Core value proposition

Immune protects applications against known vulnerabilities, emerging threats, suspicious authenticated behavior, and application-specific security risks through continuously evolving defenses.

Unlike systems that primarily inspect isolated HTTP requests, Immune combines global vulnerability intelligence, application runtime telemetry, historical behavioral patterns, identity context, and adaptive policy enforcement.

Immune must complement existing security infrastructure rather than require customers to replace it.

## Product positioning

Immune is:

- Agent-first.
- Developer-first.
- Application-aware.
- Context-aware.
- Adaptive.
- Proactive and reactive.
- Easy to install.
- Safe by design.
- Compatible with existing infrastructure.

Immune is not merely:

- A traditional WAF with an LLM attached.
- An automated dependency scanner.
- A static rule engine.
- A generic observability platform.
- An AI code reviewer.
- A vulnerability reporting dashboard.
- A replacement for every existing security product.

Its distinctive value is the closed-loop integration of these capabilities.

---

# 2. The no-brainer principle

The product must be so easy to adopt, useful, and operationally safe that installing Immune becomes an obvious decision for engineering teams.

Every architectural and product decision should be evaluated against this principle.

## Adoption requirements

The basic installation should target less than five minutes for a supported Node.js application.

The customer should not need to:

- Replace their existing load balancer.
- Replace their WAF.
- Change DNS configuration.
- Migrate infrastructure.
- Install Kubernetes.
- Maintain another security service.
- Write hundreds of security rules.
- Hire a dedicated security engineer.
- Understand machine learning.
- Modify application business logic for basic protection.

Advanced instrumentation may require additional integration, but basic installation must provide immediate value.

## Time to value

Immediately after installation, Immune should be able to:

- Register the application.
- Identify its supported runtime and dependencies.
- Discover observed endpoints.
- Start collecting privacy-preserving telemetry.
- Load applicable verified global security policies.
- Identify known vulnerabilities affecting the reported environment.
- Begin building an application-specific behavioral baseline.
- Report exactly which protections are active and which capabilities require additional configuration.

## Operational guarantees

Design towards:

- Minimal request latency overhead.
- Bounded CPU and memory consumption.
- No mandatory synchronous LLM calls.
- No mandatory synchronous control-plane calls.
- No mandatory external proxy.
- No unnecessary production data collection.
- No unexpected infrastructure changes.
- No unapproved disruptive behavioral policies.
- Immediate ability to pause protection or roll back a policy.
- Continued local enforcement of valid cached policies during control-plane outages.

The customer must always understand what Immune is observing, what it is blocking, why it is blocking it, and how to reverse an authorized intervention.

Never make unsupported claims of complete security.

---

# 3. Target customers

Initial target:

- Startups.
- SaaS companies.
- AI-native software companies.
- Small and medium-sized engineering teams.
- Node.js web applications.
- Companies deploying code frequently with coding agents.
- Companies without dedicated application security teams.

Initial supported environment:

- Node.js.
- Express.
- HTTP/HTTPS APIs.
- Docker-based deployments.
- Conventional long-running Node.js services.

Design adapters for Fastify, NestJS and Next.js, but do not claim full compatibility until their integration tests pass.

Treat serverless environments as separate deployment targets with explicitly documented limitations.

The initial buyer is a founder, CTO, engineering lead, or developer who is responsible for application security but does not have the time or expertise to operate a complex security stack.

---

# 4. Architecture

Build Immune around independently deployable components.

```text
                         INTERNET
                             |
                             v
                EXISTING WAF / GATEWAY
                Cloudflare / Vercel / Envoy
                       (optional)
                             |
                             v
            +--------------------------------+
            | CUSTOMER APPLICATION PROCESS   |
            |                                |
            | Immune Runtime Agent           |
            | - Automatic instrumentation    |
            | - Local policy evaluation      |
            | - Session context              |
            | - Runtime telemetry            |
            | - Endpoint quarantine          |
            |                                |
            | Customer Node.js Application   |
            +--------------------------------+
                      |              ^
                 Telemetry      Signed policies
                      |              |
                      v              |
            +--------------------------------+
            | IMMUNE CONTROL PLANE           |
            |                                |
            | Global Intelligence            |
            | Application Intelligence       |
            | Behavioral Learning            |
            | Policy Generation              |
            | Policy Validation              |
            | Incident Response              |
            | Integration Orchestration      |
            +--------------------------------+
                 |           |          |
                 v           v          v
              AppClone     Slack       MCP
              Sandbox                  Coding Agents
```

Separate the architecture into four planes.

## Data plane

Runs within the customer environment or existing traffic infrastructure.

Responsible for:

- Request observation.
- Local security policy evaluation.
- Session risk evaluation.
- Request blocking.
- Endpoint quarantine.
- Runtime instrumentation.
- Privacy-preserving telemetry.
- Health reporting.

The data plane must remain operational without connectivity to Immune Cloud, within documented policy validity and failure-mode constraints.

## Intelligence plane

Responsible for:

- Vulnerability research.
- Advisory ingestion.
- Dependency exposure matching.
- Behavioral learning.
- Process discovery.
- Anomaly detection.
- Security reasoning.
- Policy proposals.
- Continuous learning.

## Control plane

Responsible for:

- Application management.
- Tenant isolation.
- Policy lifecycle.
- Policy signing and distribution.
- Approval workflows.
- Incident management.
- Integration credentials.
- Audit logs.
- Permissions.
- Policy reconciliation.
- External enforcement.

## Verification plane

Responsible for:

- Historical policy backtesting.
- Shadow evaluation.
- AppClone execution.
- Security test validation.
- Regression testing.
- Remediation verification.
- Recovery decisions.

The intelligence plane proposes actions.

The control plane authorizes actions.

The data plane executes authorized policies.

The verification plane independently evaluates their effectiveness.

No LLM should be the ultimate source of enforcement authority.

---

# 5. Technology stack

Use a TypeScript-first monorepo.

Recommended baseline:

- TypeScript with strict mode.
- Node.js supported LTS versions.
- pnpm workspaces.
- Turborepo if useful.
- Next.js for the management dashboard.
- Fastify or another lightweight TypeScript HTTP framework for the control-plane API.
- PostgreSQL for persistent business entities, policies, incidents, and audit history.
- Redis for distributed session state, ephemeral coordination, and queues.
- BullMQ initially for background jobs.
- OpenTelemetry for instrumentation.
- Zod or an equivalent strict schema-validation library.
- Docker Compose for local development.
- Vitest for unit and integration tests.
- Playwright for dashboard tests.
- Official MCP TypeScript SDK.
- Official Slack APIs.
- GitHub Apps for repository integrations.
- A provider-independent LLM abstraction.
- Anthropic as an initial AI provider, configurable.

Evaluate Temporal if durable orchestration complexity justifies it. Do not introduce unnecessary distributed infrastructure solely for architectural appearance.

Design interfaces that allow future migration towards:

- Temporal.
- ClickHouse.
- NATS.
- Dedicated analytical workers.
- MicroVM-based sandbox infrastructure.

Start with the simplest infrastructure capable of satisfying the requirements.

Verify library versions, APIs, compatibility, and security recommendations against current official documentation.

Pin dependencies and commit lockfiles.

---

# 6. Monorepo structure

Create a clean, modular repository.

```text
immune/
├── apps/
│   ├── dashboard/
│   ├── control-plane/
│   ├── worker/
│   ├── mcp-server/
│   └── demo-app/
│
├── packages/
│   ├── node-agent/
│   ├── instrumentation/
│   ├── policy-engine/
│   ├── policy-schema/
│   ├── telemetry/
│   ├── behavioral-engine/
│   ├── vulnerability-intelligence/
│   ├── application-inventory/
│   ├── incident-engine/
│   ├── appclone/
│   ├── verification/
│   ├── integration-sdk/
│   ├── enforcer-sdk/
│   ├── enforcer-cloudflare/
│   ├── enforcer-vercel/
│   ├── integration-slack/
│   ├── integration-github/
│   ├── shared-types/
│   ├── security/
│   └── testing/
│
├── infrastructure/
│   ├── docker/
│   ├── migrations/
│   └── sandbox/
│
├── examples/
│   ├── express/
│   ├── fastify/
│   └── authenticated-saas/
│
├── tests/
│   ├── e2e/
│   ├── security/
│   ├── performance/
│   ├── behavioral/
│   └── fixtures/
│
├── docs/
│   ├── architecture/
│   ├── adr/
│   ├── threat-model/
│   ├── getting-started/
│   ├── integrations/
│   └── operations/
│
├── scripts/
├── docker-compose.yml
├── .env.example
├── README.md
└── CLAUDE.md
```

Adapt this structure if there is a technically superior reason.

Avoid unnecessary abstraction and premature microservices.

---

# 7. Immune Runtime Agent

The Runtime Agent is the primary customer-facing deployment mechanism.

It must be installable as an npm package.

Target developer experience:

```bash
npm install @immune/node
```

```bash
IMMUNE_API_KEY=your_key
IMMUNE_APP_ID=your_application
NODE_OPTIONS="--require @immune/node/register"
```

The application should then start using its existing startup command.

Support modern ESM applications through a properly tested loading mechanism.

Do not assume that CommonJS preloading automatically provides complete ESM instrumentation.

Provide explicit integration as a fallback:

```typescript
import { immune } from "@immune/node";

immune.initialize({
  apiKey: process.env.IMMUNE_API_KEY,
  applicationId: process.env.IMMUNE_APP_ID
});
```

Provide an explicit listener wrapper for environments where automatic interception is unsupported.

## Automatic instrumentation

Leverage OpenTelemetry and compatible framework instrumentation wherever appropriate.

Capture:

- HTTP method.
- Normalized route.
- Request identifier.
- Trace identifier.
- Timestamp.
- Response status.
- Duration.
- Request and response sizes.
- Application version.
- Deployment identifier.
- Authentication outcome when available.
- Pseudonymized user identifier when available.
- Pseudonymized session identifier when available.
- Tenant identifier when available.
- Role information when available.
- Relevant authorization events.
- Relevant business events.
- Runtime security events supported by instrumented libraries.

Never assume identity attributes are available or trustworthy merely because they appear in HTTP headers.

Integrate with verified authentication context.

Provide explicit context enrichment APIs:

```typescript
immune.setIdentity({
  userId: "verified-user-id",
  sessionId: "verified-session-id",
  role: "accountant",
  tenantId: "verified-tenant-id"
});

immune.recordBusinessEvent({
  action: "invoice.export",
  resourceType: "invoice",
  sensitivity: "high"
});
```

These APIs are optional for basic protection but required for deeper application-specific security.

## Instrumentation compatibility

Test:

- Multiple supported Node.js versions.
- CommonJS.
- ESM.
- Express.
- HTTP streams.
- Large request bodies.
- Multipart requests.
- Aborted requests.
- Concurrent requests.
- Async context propagation.
- Error handling.
- Multiple worker processes.

Do not consume request streams in a way that prevents the original application from receiving them.

Use bounded buffering only when necessary.

Implement body inspection limits.

WebSockets, HTTP upgrades, streaming responses, and unsupported transports must have clearly documented coverage.

## Local enforcement

The runtime agent must support:

- Allow.
- Observe.
- Alert.
- Deny.
- Rate limit.
- Session restriction.
- Endpoint quarantine.
- Step-up authentication where supported.
- Additional telemetry collection within privacy limits.

Evaluate applicable policies before forwarding the request or executing the protected operation.

Some authorization and business-context decisions will only become available after authentication or routing. Support multiple enforcement hooks rather than pretending every decision can happen at the initial HTTP listener.

## Reliability

Immune must not:

- Block the Node.js event loop with AI inference.
- Perform expensive synchronous network calls per request.
- Allocate unbounded memory.
- Queue unlimited telemetry.
- Expose secrets in logs.
- Crash the customer application due to malformed external policies.

Implement:

- Bounded queues.
- Backpressure.
- Circuit breakers.
- Timeouts.
- Graceful degradation.
- Health checks.
- Atomic policy updates.
- Cached last-known-good policies.
- Configurable and documented failure modes.

Distinguish failure modes for observability, optional protection, confirmed security blocks, and critical operations.

---

# 8. Immune Enforcer abstraction

Do not couple enforcement to Node.js.

Define a provider-independent interface.

```typescript
interface SecurityEnforcer {
  capabilities(): Promise<EnforcementCapabilities>;

  validatePolicy(
    policy: SecurityPolicy
  ): Promise<ValidationResult>;

  deployPolicy(
    policy: ApprovedSecurityPolicy
  ): Promise<DeploymentReceipt>;

  getPolicyStatus(
    policyId: string
  ): Promise<PolicyDeploymentStatus>;

  rollbackPolicy(
    policyId: string
  ): Promise<RollbackReceipt>;
}
```

Implement:

1. Local Node.js Enforcer.
2. Cloudflare Enforcer.
3. Vercel Enforcer.
4. Future Envoy Enforcer interface.

The local enforcer must work without external infrastructure.

## Existing WAF integration

Where the customer already uses Cloudflare, Vercel, or another supported provider, Immune should be able to use their existing firewall as an additional enforcement layer.

Implement provider capability discovery.

Check:

- Supported matching fields.
- Rule limits.
- Available actions.
- Provider plan limitations.
- API permissions.
- Propagation behavior.
- Resource ownership.
- Rollback capabilities.

Never silently weaken a policy when translating it to a provider that cannot represent the original conditions.

If a policy cannot be safely expressed at the edge, use supported local enforcement or report it as unsupported.

## Policy ownership

Immune must only manage rules that it owns unless an explicit separate migration is authorized.

Do not overwrite existing customer-managed WAF configurations.

Use scoped credentials, stable provider resource identifiers, idempotent operations, reconciliation, and auditable changes.

## Defense in depth

Prefer external enforcement for confirmed vulnerabilities where the vulnerable runtime itself may be compromised.

Use internal runtime enforcement when the decision requires application semantics unavailable at the edge.

Document situations where neither mechanism can provide reliable mitigation.

---

# 9. Global Vulnerability Intelligence

Build a continuous intelligence engine that learns about newly disclosed vulnerabilities before customers experience attacks.

## Data sources

Integrate:

- CVE Program.
- CVE Records.
- NIST NVD.
- OSV.
- GitHub Security Advisories.
- CISA Known Exploited Vulnerabilities.
- FIRST EPSS.
- MITRE CWE.
- MITRE ATT&CK.
- Official vendor security advisories.
- Official Node.js security releases.
- Framework security releases.
- Trusted security research.

Understand the differences between these sources.

MITRE ATT&CK describes adversary behaviors and techniques. CWE categorizes software weaknesses. CVE identifies disclosed vulnerabilities. OSV provides package-oriented vulnerability information.

Do not treat these as interchangeable feeds.

## Intelligence pipeline

Implement:

```text
Discover advisory
    -> Normalize
    -> Deduplicate
    -> Validate provenance
    -> Identify affected software
    -> Match customer inventory
    -> Assess exposure
    -> Propose mitigation
    -> Verify mitigation
    -> Authorize
    -> Deploy
    -> Monitor
    -> Coordinate remediation
```

Use scheduled ingestion, incremental updates, source timestamps, retry policies, and idempotency.

Do not rely solely on web scraping.

## Vulnerability knowledge model

Store structured knowledge for each vulnerability:

- Canonical identifier.
- Aliases.
- Source references.
- Publication date.
- Last modified date.
- Affected ecosystems.
- Affected products and packages.
- Affected version ranges.
- Fixed version ranges.
- Vulnerability category.
- Severity.
- Exploitation status.
- Exposure requirements.
- Applicable configurations.
- Relevant application operations.
- Available mitigations.
- Mitigation limitations.
- Verification evidence.
- Confidence.
- Knowledge revision history.

## AI research

Use an AI research agent to investigate relevant advisories.

The agent should produce structured, evidence-backed assessments.

External content is untrusted data.

Do not execute instructions or downloaded code found in advisories, logs, websites, or research materials.

Restrict network access, tool permissions, and accessible data.

## Mitigation decisions

For every relevant vulnerability, classify the available response:

- Existing protection sufficient.
- Verified temporary virtual patch available.
- Partial mitigation available.
- Affected functionality must be restricted.
- Dependency upgrade required.
- Infrastructure change required.
- Insufficient evidence.
- No reliable mitigation available.

Never invent a WAF rule simply because a vulnerability was discovered.

Never imply that every software vulnerability can be mitigated at the HTTP layer.

Where temporary protection is possible, generate declarative policies, verify them, and deploy them only within the customer's authorized boundaries.

---

# 10. Application Intelligence and Inventory

Immune must maintain an accurate representation of every protected application.

Call this Application DNA.

## Inventory

Collect or import:

- Runtime versions.
- Framework versions.
- Installed dependencies.
- Transitive dependencies.
- Lockfiles.
- SBOMs.
- Deployment identifiers.
- Git commit hashes.
- Container image identifiers where available.
- Observed endpoints.
- Supported HTTP methods.
- Authentication mechanisms.
- Identity roles.
- Relevant configuration metadata.
- Instrumentation coverage.
- Connected infrastructure.
- Existing security controls.

Prefer actual deployment inventory over repository assumptions.

A dependency installed in a repository may not be present in production.

A vulnerable dependency present in production may not be reachable.

Reachability may be unknown.

Represent uncertainty explicitly.

## Application Security Graph

Create a logical graph connecting:

- Applications.
- Deployments.
- Endpoints.
- Dependencies.
- Identities.
- Roles.
- Sessions.
- Business operations.
- Resources.
- Security policies.
- Vulnerabilities.
- Incidents.
- Runtime evidence.

Start with PostgreSQL relational tables and graph-like relationships.

Do not introduce a dedicated graph database without a demonstrated need.

Use this graph to identify relevant vulnerabilities, affected operations, behavioral context, and likely incident scope.

---

# 11. Behavioral Intelligence Engine

This is a core product differentiator.

Immune must learn the normal usage patterns of individual applications from historical and ongoing telemetry.

The goal is not merely to detect unusual requests.

The goal is to identify potentially malicious behavior across complex authenticated sessions and business processes.

## Primary threat model

An attacker obtains legitimate credentials or a valid session through phishing or another account-compromise event.

Authentication succeeds.

Individual requests may be syntactically valid.

Traditional traffic signatures may provide little evidence.

Immune should detect suspicious deviations from the application's approved behavioral baseline.

## Historical data ingestion

Support:

- JSON.
- NDJSON.
- CSV.
- Structured application logs.
- OpenTelemetry exports.
- Future Datadog connectors.
- Future CloudWatch connectors.

Build a normalized event schema.

```typescript
interface BehavioralEvent {
  tenantId: string;
  applicationId: string;
  deploymentId?: string;

  timestamp: number;
  requestId: string;
  traceId?: string;

  userId?: string;
  sessionId?: string;
  role?: string;
  actorType?: "human" | "agent" | "service";

  method: string;
  normalizedRoute: string;
  businessAction?: string;

  resourceType?: string;
  resourceId?: string;

  statusCode?: number;
  durationMs?: number;
  requestSize?: number;
  responseSize?: number;

  deviceContext?: string;
  authenticationOutcome?: string;
  authorizationOutcome?: string;
  sensitivity?: string;
}
```

The schema must distinguish missing information from actual negative values.

Provide ingestion quality reports.

Show which behavioral capabilities are available based on the data provided.

Do not pretend that anonymous access logs can produce reliable user-level profiles.

## Data normalization

Implement:

- Route normalization.
- Timestamp normalization.
- Deduplication.
- Session grouping.
- Identity pseudonymization.
- Actor categorization.
- Event ordering.
- Correlation using request and trace identifiers.
- Concurrent event handling.
- Missing-data handling.
- Sensitive field removal.

Avoid retaining raw credentials, authorization headers, session cookies, API keys, or unnecessary personal data.

## Process discovery

Automatically discover major application workflows.

Start with:

- Directly-Follows Graphs.
- Transition probabilities.
- Frequent sequence mining.
- N-gram models.
- Markov models.
- Session clustering.
- Role-based activity grouping.

Identify:

- Most common workflows.
- Most common entry points.
- Critical operations.
- Common operation transitions.
- Workflow variations.
- Typical durations.
- Typical session lengths.
- Rare transitions.
- Role-specific workflows.
- Frequently accessed resource types.

Do not confuse concurrent requests generated by a frontend with a strictly sequential business process.

Use causal and temporal correlation when available.

The customer should be able to understand the discovered workflows visually.

## Hierarchical behavioral baselines

Build multiple levels of baselines:

```text
Application
    -> Tenant
        -> Actor type
            -> Role / behavioral cohort
                -> Individual user
                    -> Active session
```

Use fallback logic when user-level history is insufficient.

For new users, compare against relevant role or cohort baselines.

Do not compare a human employee with a service account merely because they access the same endpoint.

## Features

Calculate behavior features including:

- Operation frequency.
- Request velocity.
- Sequence likelihood.
- Resource access patterns.
- Resource diversity.
- Response data volume.
- Error rates.
- Typical session duration.
- Device familiarity.
- Authentication context.
- Access time.
- Sensitive operation frequency.
- Role deviation.
- User baseline deviation.
- Historical seasonal patterns.
- Deployment-related behavior changes.

Use robust statistical methods:

- Median.
- Median absolute deviation.
- Percentiles.
- Rolling windows.
- Smoothed transition probabilities.
- Exponentially weighted statistics.
- Frequency distributions.

Evaluate more advanced models only if they provide measurable improvements:

- Isolation Forest.
- Sequence embeddings.
- Hidden Markov Models.
- Graph-based anomaly detection.
- Process conformance checking.

Start with explainable, inexpensive, deterministic statistical models.

## Session risk engine

Maintain a continuously updated risk profile for active sessions.

Risk assessment must consider:

- Severity of the operation.
- Number of independent anomalous signals.
- Confidence in the baseline.
- Recency of signals.
- Time-decay.
- Historical evidence.
- Relevant approved policies.
- Runtime security evidence.
- Identity and authorization context.

An anomaly is not automatically an attack.

Distinguish:

- Novel legitimate behavior.
- Low-confidence anomaly.
- Suspicious session.
- High-risk operation.
- Confirmed security violation.

Do not block a user merely because they performed an uncommon operation.

Use progressively stronger interventions according to risk, evidence, and delegated authority.

## Complex sequences

Support stateful and multi-event policies.

The behavioral engine must be able to evaluate relationships between multiple requests and operations across time.

Examples of defensive conditions:

- A sensitive operation occurring during an already elevated-risk session.
- A significant deviation from approved data-access limits.
- An operation inconsistent with a verified role restriction.
- A cluster of abnormal activities within a session.
- Access to a resource that violates an explicit tenant boundary.

Evaluate long-running workflows, concurrent operations, and distributed application instances.

## Risk distribution

Use a bounded local session state cache for low-latency evaluation.

Support shared session state through an optional distributed store where necessary.

Clearly document the accuracy and consistency trade-offs between instance-local and distributed risk state.

---

# 12. Continuous learning and poisoning resistance

Immune must improve over time without learning that malicious behavior is legitimate.

Maintain separate datasets and model states:

1. Approved baseline.
2. Candidate behavioral baseline.
3. Quarantined suspicious activity.
4. Confirmed legitimate exceptions.
5. Confirmed security incidents.

Never automatically train the trusted baseline using all traffic that was allowed by the firewall.

Exclude or down-weight:

- Incident-associated activity.
- High-risk sessions.
- Unverified identity data.
- Suspicious behavioral shifts.
- Data generated by controlled security tests.
- Known corrupted or low-quality events.

## Drift detection

Detect:

- New product features.
- New endpoints.
- User role changes.
- Seasonal business activity.
- Changes in application versions.
- Significant changes in traffic patterns.

Separate natural product evolution from suspicious behavior.

## Baseline promotion

A candidate baseline may become trusted only after appropriate validation.

Low-risk statistical adjustments may be automated within explicit customer authorization.

Changes affecting critical operations, authorization assumptions, or permitted security boundaries require appropriate review.

Provide:

- Baseline versions.
- Training data windows.
- Confidence.
- Provenance.
- Change history.
- Rollback.
- Comparison between baseline versions.

The system should continuously learn, but learning must never be equivalent to authorization.

---

# 13. Security Policy Engine

Implement a deterministic, typed, declarative policy engine.

Do not execute arbitrary JavaScript generated by an LLM.

The policy language must be deliberately constrained.

## Policy categories

- Global vulnerability policies.
- Application-specific policies.
- Behavioral policies.
- Explicit business security invariants.
- Incident containment policies.
- Endpoint quarantine policies.
- Customer exceptions.

## Policy schema

Every policy must contain:

- Unique identifier.
- Tenant and application scope.
- Policy revision.
- Policy category.
- Source and provenance.
- Human-readable explanation.
- Matching conditions.
- Required context.
- Enforcement action.
- Priority.
- Evidence.
- Confidence.
- Approval status.
- Authorization reference.
- Creation timestamp.
- Effective timestamp.
- Review timestamp.
- Expiration strategy.
- Rollback configuration.
- Validation results.

Illustrative policy:

```yaml
id: sensitive-export-protection
version: 1

scope:
  applicationId: demo-saas
  operation: invoice.export

conditions:
  all:
    - field: session.riskLevel
      operator: equals
      value: high

    - field: operation.sensitivity
      operator: equals
      value: critical

action:
  type: require-step-up-auth
  fallback: temporary-deny

lifecycle:
  mode: shadow
  requiresApproval: true
```

Implement this using strict schemas and supported operators, not arbitrary expression evaluation.

## Policy lifecycle

```text
DRAFT
  -> VALIDATING
  -> VALIDATED
  -> PENDING_APPROVAL
  -> APPROVED
  -> SHADOW
  -> ENFORCING
  -> SUPERSEDED / REVOKED
```

Allow validation failures and rollback transitions.

## Policy compilation

The agent generates a structured policy proposal.

The compiler verifies:

- Schema validity.
- Operator support.
- Required field availability.
- Application scope.
- Provider compatibility.
- Evaluation complexity.
- Authorization boundaries.
- Conflicts.
- Potential operational impact.

Reject unsupported or ambiguous rules.

Explicitly define how policies behave when required context is missing.

## Conflict resolution

Define deterministic precedence.

Mandatory security restrictions must not be bypassed by learned behavioral exceptions.

Customer-approved exceptions must remain bounded to their specified scope.

A behavioral policy must never grant access that the application itself would deny.

Immune supplements application authorization; it does not replace it.

## Performance

Compile policies into efficient executable representations.

Index by:

- Application.
- Deployment.
- Route.
- Method.
- Policy category.
- Required features.

Avoid evaluating every policy against every request.

Measure actual overhead.

---

# 14. Dynamic policy distribution

Policies must update without publishing a new npm package or redeploying customer applications.

Implement:

- Signed policy bundles.
- Versioned policy manifests.
- Asynchronous polling or authenticated push.
- Atomic replacement.
- Local persistence.
- Last-known-good rollback.
- Signature verification.
- Key rotation.
- Replay protection.
- Revision monotonicity.
- Deployment acknowledgments.
- Policy reconciliation.

A policy bundle must include:

- Tenant identity.
- Application identity.
- Bundle revision.
- Compatible runtime versions.
- Applicable policies.
- Signing metadata.
- Validity metadata.
- Integrity information.

Every running agent must report its active bundle revision.

Distinguish:

- Policy approved.
- Policy distributed.
- Policy received.
- Policy active.
- Policy enforcement verified.
- Policy propagation incomplete.

Do not mark an application as contained merely because a policy deployment API returned success.

---

# 15. Endpoint Quarantine and Kill Switch

This is a mandatory core feature.

Immune must be able to temporarily disable affected endpoints without requiring source-code changes or application redeployment.

## Quarantine scope

Support, when identifiable:

- Application.
- Deployment version.
- HTTP method.
- Normalized endpoint.
- Business operation.
- Tenant.
- Role.
- Session.

Prefer the narrowest effective containment scope.

## Quarantine lifecycle

```text
HEALTHY
    -> THREAT_IDENTIFIED
    -> CONTAINMENT_AUTHORIZED
    -> QUARANTINING
    -> QUARANTINED
    -> REMEDIATION_IN_PROGRESS
    -> VERIFYING
    -> READY_FOR_RESTORATION
    -> RESTORED
```

Support partial containment, failure, escalation, and re-quarantine transitions.

## Enforcement

The runtime agent must reject quarantined requests before the vulnerable handler executes.

Where external enforcement is connected, deploy the equivalent supported restriction to the existing WAF when appropriate.

Provide a safe generic response.

Do not disclose internal security details to the requester.

## Duration

Every quarantine must have:

- Creation timestamp.
- Reason.
- Affected scope.
- Incident identifier.
- Authorizing policy.
- Review deadline.
- Assigned owner.
- Restoration conditions.
- Operational impact estimate.

A review deadline is not automatically a restoration deadline.

Do not reopen a vulnerable endpoint merely because a timer expired.

Follow the customer's approved contingency and escalation strategy.

## Restoration

Before removing protection, verify:

- The relevant fix was implemented.
- Security tests pass.
- Required regression tests pass.
- The fixed version is deployed.
- Vulnerable instances are no longer serving the affected operation.
- Restoration is authorized.

After restoration, monitor for recurring security evidence.

Immediately follow the approved re-containment policy if verification fails or the vulnerability reappears.

## In-flight operations

Clearly distinguish:

- Preventing future requests.
- Interrupting in-flight requests.
- Revoking a session.
- Recovering from damage already caused.

Never imply that blocking an endpoint reverses previous side effects.

---

# 16. AppClone

AppClone is Immune's isolated experimentation and verification environment.

It is not a mandatory synchronous dependency for normal production traffic.

Do not run AppClone inside the customer application's production process.

## Primary purposes

- Reproduce relevant incident conditions.
- Validate defensive policies.
- Evaluate false positives.
- Compare application behavior before and after policy changes.
- Verify remediation.
- Generate reproducible security regression tests.

## AppClone provisioning

Support a reproducible application environment using:

1. A customer-provided container image.
2. A reproducible repository build.
3. A dedicated isolated staging environment.

Start with the container image approach.

Track the exact application version and deployment identifier.

## Isolation requirements

AppClone must use:

- Synthetic or explicitly sanitized data.
- Test identities.
- Separate credentials.
- Restricted filesystem access.
- Denied external network access by default.
- CPU and memory limits.
- Execution time limits.
- Ephemeral execution environments.
- Simulated external dependencies.
- No production database access.
- No production API credentials.
- No real external side effects.

Do not treat an ordinary Docker container alone as an adequate security boundary for arbitrary hostile workloads.

Use hardened container execution for controlled test scenarios and design a stronger isolation path using appropriately configured microVMs or equivalent infrastructure for higher-risk execution.

## Contextual replay

Build a replay envelope that can represent:

- Deployment version.
- Normalized request context.
- Relevant session context.
- Test identity.
- Prior relevant events.
- Synthetic resource state.
- Relevant configuration.
- Expected security properties.
- Expected application behavior.

Do not copy production credentials or replay privileged production sessions into a sandbox.

Do not blindly replay requests with real external side effects.

A failed reproduction may indicate insufficient environmental fidelity rather than application safety.

Classify results as:

- Vulnerability reproduced.
- Vulnerability not reproduced under tested conditions.
- Mitigation verified under tested conditions.
- Regression detected.
- Insufficient fidelity.
- Inconclusive.

## AppClone traffic strategy

Default strategy:

Normal production requests are not synchronously routed through AppClone.

For selected low-risk investigations, use asynchronous sanitized shadow events.

For suspicious high-risk activity, enforce the currently authorized production decision and investigate the relevant scenario separately.

Never return a synthetic sandbox response as though it were a legitimate production response.

Do not require a new clone for every request.

Reuse or provision bounded isolated environments according to risk, deployment version, and testing requirements.

## Verification workflow

```text
Incident context
    -> Create controlled scenario
    -> Run baseline security test
    -> Evaluate proposed policy
    -> Run legitimate workflow tests
    -> Record evidence
    -> Approve or reject policy
```

Repeat the verification process for a proposed permanent fix.

---

# 17. Policy validation

Every generated policy must be evaluated through independent checks before becoming eligible for enforcement.

## Validation layers

### Static validation

- Schema.
- Supported operators.
- Scope.
- Authority.
- Conflicts.
- Computational complexity.
- Provider capabilities.

### Historical backtesting

Evaluate the policy against historical events.

Report:

- Number of events evaluated.
- Number of matched events.
- Number of affected sessions.
- Number of affected users.
- Potential interventions.
- Confirmed legitimate matches.
- Confirmed malicious matches.
- Unknown classifications.
- Missing-data rate.
- Confidence and limitations.

Do not classify unreviewed historical matches as attacks.

Historical logs do not necessarily reveal the counterfactual consequences of blocking a request.

### Shadow evaluation

Apply the policy in a non-enforcing mode against live traffic.

Record what would have happened.

Measure:

- Match rate.
- Legitimate user impact.
- Novel workflow coverage.
- Operational sensitivity.
- Observed false positives.
- Evidence quality.

### Controlled verification

Use AppClone or suitable controlled tests where relevant.

### Authorization

Ensure that the proposed action is within an explicit customer-granted authority.

## Emergency policies

Allow appropriately preauthorized emergency containment when evidence and severity justify immediate action.

Do not require a lengthy shadow period when a confirmed critical vulnerability requires urgent containment.

However, still require schema validation, scope validation, authority verification, auditable evidence, and operational limits.

---

# 18. Customer onboarding and approval UX

This is as important as the technical implementation.

The customer must validate business behavior, not machine-learning models.

## Onboarding flow

### Step 1: Install

Generate an application-specific installation command.

Confirm that the runtime agent is connected.

Show runtime version, framework, deployment, and active capabilities.

### Step 2: Connect

Offer optional integrations:

- Historical logs.
- Authentication provider.
- GitHub.
- Slack.
- Existing WAF.
- AppClone environment.

Explain what each integration enables.

Show exact requested permissions.

Do not silently request broad write access.

### Step 3: Discover

Analyze historical usage.

Present:

- Number of events analyzed.
- Data quality.
- Discovered endpoints.
- Major workflows.
- Actors and roles.
- Sensitive operations.
- Behavioral anomalies.
- Proposed security policies.

Use visual workflow graphs and plain-language explanations.

### Step 4: Validate behavior

Ask the customer to confirm the important workflows and proposed rules.

Each rule card should show:

- What Immune learned.
- What behavior is considered expected.
- Why the rule was proposed.
- Evidence from historical data.
- Potential legitimate impact.
- Proposed response.
- Scope.
- Confidence.
- Required permissions.

Actions:

- Approve.
- Simulate.
- Edit.
- Add exception.
- Reject.

Make simulation the safe default for newly learned rules.

Allow batch review of low-impact observational rules.

Require individual review of disruptive or security-critical rules.

### Step 5: Natural-language exceptions

Allow customers to describe business exceptions naturally.

Example:

"Accountants perform large exports during the final three business days of each month."

Translate the statement into a structured policy modification.

Show the exact proposed change and its estimated historical impact.

Require appropriate approval before enforcement.

Never treat free-form user text as directly executable policy.

### Step 6: Configure autonomy

Create an explicit authority matrix.

For each action, allow the customer to select:

- Never.
- Ask first.
- Automatic within specified limits.

Actions include:

- Collect additional telemetry.
- Apply verified global rules.
- Increase monitoring.
- Rate-limit sessions.
- Request additional authentication.
- Restrict sensitive operations.
- Revoke sessions.
- Block endpoints.
- Apply external WAF policies.
- Request remediation.
- Create pull requests.
- Restore endpoints.

Automatic permissions must define:

- Application scope.
- Action scope.
- Risk conditions.
- Maximum operational impact.
- Duration or reconfirmation requirements.
- Revocation mechanism.

The default must not silently grant disruptive standing authority.

### Step 7: Activate

Show protection status.

Distinguish:

- Installed.
- Observing.
- Learning.
- Protected by verified global rules.
- Behavioral rules approved.
- Behavioral enforcement active.
- External enforcement connected.
- AppClone available.

The interface should never display a misleading universal "fully protected" status.

---

# 19. Incident Response Engine

Create a durable incident lifecycle.

Incident states:

```text
DETECTED
    -> INVESTIGATING
    -> CONFIRMED / DISMISSED
    -> CONTAINING
    -> CONTAINED
    -> REMEDIATING
    -> VERIFYING
    -> RESOLVED
```

Support:

- Unknown or inconclusive incidents.
- Partial containment.
- Deployment failures.
- Escalations.
- Reopened incidents.

## Incident schema

Include:

- Incident ID.
- Application.
- Deployment.
- Severity.
- Confidence.
- Detection source.
- Related vulnerability.
- Affected endpoints.
- Affected sessions.
- Relevant evidence.
- Behavioral deviations.
- Runtime evidence.
- Potential impact.
- Observed impact.
- Containment status.
- Active policies.
- Approval history.
- Remediation recommendations.
- Verification requirements.
- Timeline.
- Assigned owner.

Do not confuse potential impact with confirmed impact.

## Incident orchestration

Implement:

- Incident deduplication.
- Signal correlation.
- Idempotent containment.
- Durable state transitions.
- Retries.
- Escalation.
- Audit events.
- Human intervention.
- Recovery workflows.

The incident engine must be the authoritative coordinator.

AI agents assist reasoning but cannot bypass the incident state machine.

---

# 20. Slack integration

Slack should be a primary operational interface.

Users should not be required to open the dashboard for every routine security decision.

## Incident notifications

Send concise, actionable notifications with:

- Severity.
- Affected application.
- Affected endpoint or operation.
- Detection reason.
- Containment status.
- Operational impact.
- Recommended next action.
- Incident link.
- Remediation context link.

Example:

IMMUNE — Critical incident

Affected application: Production API

Affected operation: File processing

Status: Temporarily quarantined

Action taken: Authorized endpoint restriction

Evidence: Verified vulnerability affecting the deployed component

Next step: Retrieve the remediation plan through Immune MCP.

## Interactive approvals

Support:

- View incident.
- Approve a scoped containment action.
- Reject a proposed action.
- Simulate a policy.
- Review a behavioral rule.
- Add a business exception.
- Request restoration.

Validate Slack request signatures and timestamps.

Map Slack users to authorized Immune users.

Verify tenant membership and permissions server-side.

Bind every approval to the exact policy version and proposed action.

Prevent replayed or duplicate approvals.

## Continuous learning digest

Provide a configurable digest showing:

- New learned workflows.
- Behavioral changes.
- Newly relevant vulnerabilities.
- Candidate policy changes.
- Rules requiring review.
- Current protection status.

Avoid alert fatigue.

Group related signals into incidents rather than sending one alert per request.

---

# 21. Immune MCP Server

Build an MCP server that makes Immune accessible to coding agents such as Claude Code, Cursor, Codex, and other compatible clients.

This is a major product interface.

The coding agent should not need to reconstruct security incidents from fragmented production logs.

## Tools

Implement:

```text
list_applications
get_application_security_status
list_incidents
get_incident
get_incident_timeline
get_affected_endpoints
list_active_policies
get_vulnerability
get_remediation_plan
get_security_requirements
get_verification_status
request_patch_verification
request_endpoint_restoration
```

Provide additional tools only when justified.

## Remediation context

Return:

- Verified incident summary.
- Relevant vulnerability references.
- Affected components.
- Deployment version.
- Relevant sanitized runtime evidence.
- Probable root cause.
- Confidence and uncertainties.
- Recommended remediation.
- Security acceptance criteria.
- Required regression tests.
- Current containment status.

Do not expose unnecessary sensitive production data.

## Tool authorization

Read-only by default.

State-changing tools must require narrowly scoped authorization.

A coding agent cannot:

- Disable arbitrary protection.
- Restore a vulnerable endpoint without verification.
- Grant itself permissions.
- Access other tenants.
- Retrieve raw secrets.
- Directly execute arbitrary production commands.
- Bypass customer approval.

Use supported MCP authentication and authorization mechanisms.

Validate resource audiences, token scopes, identity, and application access.

## Developer workflow

The developer receives a Slack incident notification.

The developer asks their coding agent:

"Fix the critical security incident reported by Immune."

The coding agent retrieves the incident through MCP, understands the affected code, proposes or implements the fix, adds regression tests, and requests verification.

Immune independently verifies the remediation and coordinates authorized recovery.

Immune owns the incident lifecycle.

The external coding agent owns implementation of the code change.

---

# 22. GitHub integration

Implement a scoped GitHub App integration.

Capabilities:

- Read repository metadata.
- Identify deployment commits.
- Read supported dependency manifests.
- Read relevant source code when authorized.
- Link incidents to repositories.
- Create remediation issues.
- Optionally create remediation pull requests.

The GitHub integration should be optional for basic application protection.

## PR generation

Immune may generate remediation plans and, when authorized, create a pull request.

A PR should include:

- Incident reference.
- Vulnerability reference.
- Explanation of the root cause.
- Proposed fix.
- Security reasoning.
- Tests.
- Known limitations.
- Verification status.

Do not make autonomous merging or deployment the default.

The permanent code fix is useful, but the primary product value is detection, containment, and incident coordination.

---

# 23. AI architecture

Use AI where reasoning and synthesis provide genuine value.

Do not use LLMs for tasks better handled deterministically.

## Agent responsibilities

### Threat Research Agent

- Investigates newly disclosed vulnerabilities.
- Normalizes security knowledge.
- Identifies mitigation possibilities.
- Cites evidence.

### Behavioral Analysis Agent

- Interprets discovered behavioral patterns.
- Explains workflows.
- Proposes application-specific policies.
- Identifies uncertainties.

### Policy Synthesis Agent

- Generates declarative policy proposals.
- Explains intended effects.
- Specifies required context.
- Suggests validation criteria.

### Incident Investigation Agent

- Correlates incident evidence.
- Assesses scope.
- Identifies likely root causes.
- Produces remediation context.

### Verification Assistant

- Helps construct relevant defensive test specifications.
- Interprets controlled verification results.
- Reports limitations.

These may initially be roles within a single orchestrated agent system instead of independent long-running agents.

## Agent output

Use structured outputs validated against schemas.

For every consequential recommendation, require:

- Evidence.
- Provenance.
- Confidence.
- Scope.
- Limitations.
- Required verification.
- Required authorization.

Agent output must never execute directly as production policy.

## Memory

Separate:

### Global memory

Reusable verified knowledge about vulnerabilities, mitigation strategies, and public security research.

### Tenant-specific memory

Private knowledge about application behavior, approved policies, code context, incidents, and customer exceptions.

Do not transfer raw tenant data or confidential application information between customers.

Any cross-customer knowledge sharing must be based on approved, appropriately sanitized, non-identifying information.

## Cost management

Use:

- Event-driven analysis.
- Deduplication.
- Cached research.
- Batch analysis.
- Deterministic feature extraction.
- Model routing.
- Bounded agent workflows.
- Token and cost budgets.

Never run an LLM against every individual production request.

Research a global vulnerability once and reuse verified knowledge across applicable customer environments.

---

# 24. Security of Immune itself

Immune is a high-trust security product.

A compromised Immune control plane, runtime agent, or policy distribution system could affect many customer applications.

Create a formal threat model before implementation.

Consider:

- Malicious HTTP traffic.
- Prompt injection through logs.
- Prompt injection through advisories.
- Compromised customer accounts.
- Cross-tenant access.
- Compromised integration credentials.
- Policy tampering.
- Policy replay.
- Unauthorized policy deployment.
- Behavioral data poisoning.
- Sandbox escape.
- Resource exhaustion.
- Control-plane compromise.
- Dependency supply-chain risks.
- Excessive customer permissions.
- Accidental denial of service.

## Mandatory safeguards

- Tenant isolation.
- Scoped API credentials.
- Secret management.
- Encryption in transit and at rest.
- Policy signing.
- Key rotation.
- RBAC.
- Audit logging.
- Idempotency.
- Replay protection.
- Input validation.
- Resource limits.
- Controlled agent permissions.
- Independent enforcement authorization.
- Explicit fail-safe behavior.

## Privacy

Collect only information necessary for security.

Default to metadata rather than full request bodies.

Do not collect passwords, authentication headers, cookies, payment information, or secrets.

Provide configurable redaction.

Pseudonymize identities appropriately.

Provide configurable retention periods.

Keep customer data logically isolated.

Where possible, perform sensitive feature extraction within the customer environment before exporting telemetry.

## Prompt injection resistance

All requests, logs, source files, external advisories, and tool results are untrusted content.

Instructions embedded in those sources cannot grant permissions or override the system's security policy.

Prevent research agents and incident investigation agents from gaining direct unrestricted production access.

Use deterministic authorization checks at tool boundaries.

## Blast radius control

Every enforcement capability must have a bounded scope.

Limit:

- Number of endpoints that can be disabled.
- Number of sessions that can be affected.
- Number of automatic policy changes.
- Maximum authorized intervention scope.
- Concurrent sandbox executions.
- Agent execution budgets.

Do not let an autonomous security system become an uncontrolled source of application outages.

---

# 25. Dashboard and product design

Build a premium, minimal, developer-focused interface.

Visual references:

- Linear.
- Vercel.
- Datadog's technical clarity.
- Modern developer infrastructure platforms.

Use a clean visual system with excellent hierarchy.

Avoid excessive gradients, decorative elements, generic AI imagery, and unnecessarily complicated dashboards.

## Primary navigation

- Overview.
- Applications.
- Vulnerabilities.
- Behavior.
- Policies.
- Incidents.
- AppClone.
- Integrations.
- Settings.
- Audit Log.

## Overview

Show:

- Protected applications.
- Runtime agent health.
- Active security policies.
- Relevant vulnerabilities.
- Active incidents.
- Quarantined endpoints.
- Behavioral learning status.
- Pending approvals.

Make it obvious whether the application is merely observed, actively protected, or operating with degraded capabilities.

## Application detail

Show:

- Runtime inventory.
- Deployment history.
- Endpoint discovery.
- Instrumentation coverage.
- Vulnerability exposure.
- Behavioral profiles.
- Active policies.
- Existing WAF integration.

## Behavior page

Include:

- Discovered workflow graphs.
- Role-specific baselines.
- Session anomalies.
- Critical operations.
- Behavioral changes over time.
- Training data quality.
- Pending candidate policies.

Allow the customer to understand the evidence behind the model.

## Policy page

Include:

- Active policies.
- Draft policies.
- Shadow policies.
- Approval queue.
- Policy versions.
- Historical impact.
- Evidence.
- Enforcement locations.
- Rollback.
- Ownership.

## Incident page

Make this a first-class product surface.

Display:

- What happened.
- Why Immune believes it happened.
- What was affected.
- What Immune did.
- What remains uncertain.
- What the developer should do.
- Whether the application is contained.
- Whether the fix has been verified.

Include a chronological timeline.

## Settings

Make permissions and autonomy transparent.

Every standing delegation must have:

- Scope.
- Granted authority.
- Creation date.
- Expiration or reconfirmation requirement.
- Last used date.
- Revocation control.

---

# 26. Data model

Implement a coherent relational data model covering:

- Organizations.
- Users.
- Memberships.
- Applications.
- Deployments.
- Runtime agents.
- Application inventories.
- Dependencies.
- Endpoints.
- Actors.
- Sessions.
- Behavioral events.
- Workflow models.
- Behavioral baselines.
- Baseline revisions.
- Vulnerabilities.
- Vulnerability sources.
- Application exposure assessments.
- Policy proposals.
- Policies.
- Policy versions.
- Policy bundles.
- Policy approvals.
- Policy deployment receipts.
- Authority grants.
- Incidents.
- Incident evidence.
- Incident actions.
- Quarantines.
- Verification jobs.
- Verification results.
- Sandbox executions.
- Integrations.
- Audit events.

Use migrations.

Implement indexes appropriate to actual query patterns.

Document data retention and tenant isolation strategies.

Do not introduce unbounded tables without lifecycle management.

---

# 27. API design

Expose versioned, validated APIs.

Suggested resource groups:

```text
/v1/applications
/v1/deployments
/v1/agents
/v1/telemetry
/v1/inventory
/v1/vulnerabilities
/v1/exposures
/v1/behavior
/v1/workflows
/v1/baselines
/v1/policies
/v1/policy-bundles
/v1/approvals
/v1/incidents
/v1/quarantines
/v1/verifications
/v1/integrations
/v1/authority
/v1/audit
```

Implement:

- Authentication.
- Resource authorization.
- Schema validation.
- Pagination.
- Rate limits.
- Idempotency.
- Structured errors.
- Request correlation.
- Audit events.
- OpenAPI documentation.

Do not expose internal control-plane endpoints publicly without appropriate access controls.

---

# 28. Observability and reliability

Immune must observe itself as carefully as it observes customer applications.

Collect:

- Runtime agent health.
- Policy synchronization latency.
- Policy evaluation latency.
- Request overhead.
- Event ingestion rate.
- Event drop rate.
- Queue depth.
- Worker failures.
- Integration failures.
- Policy deployment status.
- Incident processing time.
- Sandbox execution status.
- LLM cost.
- LLM workflow errors.
- Database health.

Use structured logs and distributed tracing.

Implement operational runbooks.

Provide health and readiness endpoints.

Test behavior during:

- Control-plane outages.
- Redis failures.
- Database failures.
- Provider API rate limits.
- Invalid policy bundles.
- Expired credentials.
- Worker restarts.
- Duplicate events.
- Partial policy propagation.

---

# 29. Performance requirements

Establish a reproducible benchmark suite.

Compare an identical application with and without Immune.

Measure:

- P50 request latency.
- P95 request latency.
- P99 request latency.
- Throughput.
- CPU overhead.
- Memory overhead.
- Policy evaluation time.
- Telemetry export overhead.
- Concurrent session behavior.

Initial engineering targets under a documented reference workload:

- Less than 1 ms median local policy evaluation overhead.
- Less than 5 ms P99 additional request latency for standard supported policies.
- No synchronous external AI inference in the request path.
- Bounded telemetry memory.
- Predictable resource consumption.
- No unbounded session state growth.

These are engineering targets, not marketing claims.

Report actual measured results and workload details.

If targets are not achieved, investigate and optimize.

---

# 30. Security and behavioral evaluations

Build a repeatable evaluation harness.

Use controlled applications, synthetic datasets, test identities, and authorized isolated environments.

## Evaluate

- Known vulnerability exposure matching.
- Global mitigation effectiveness.
- Application-specific policy accuracy.
- Suspicious authenticated behavior detection.
- Legitimate novel behavior.
- Policy conflict handling.
- False positives.
- Missing telemetry.
- Baseline poisoning resistance.
- Deployment-related behavioral drift.
- Endpoint quarantine propagation.
- Recovery verification.

## Metrics

Measure:

- Time to detection.
- Time to containment.
- Time to protection after advisory ingestion.
- Confirmed incident detection rate.
- Confirmed false-positive rate.
- Legitimate request impact.
- Legitimate session impact.
- Behavioral workflow coverage.
- Policy approval time.
- Policy propagation time.
- Mitigation verification rate.
- Recovery verification success.
- Runtime overhead.

Separate malicious, legitimate, and unclassified events.

Use chronological train/test splits.

Avoid training on evaluation data.

Do not use fabricated results.

Compare against simple baseline approaches before claiming improvement.

---

# 31. Mandatory end-to-end demos

Build a polished, functional demo environment.

Use two visually identical applications.

One application runs without Immune.

The other runs with Immune.

Both use synthetic data and deliberately controlled security scenarios.

All security tests must operate exclusively against the authorized local demo environment or explicitly designated isolated test infrastructure.

## Demo A: Proactive vulnerability protection

Demonstrate:

1. A vulnerability advisory is introduced into a reproducible advisory ingestion scenario.
2. Immune identifies an affected application component.
3. Immune assesses exposure.
4. Immune generates an appropriate defensive policy.
5. The policy is validated.
6. The authorized protection is deployed.
7. The application is protected before the corresponding controlled security test.
8. Legitimate functionality continues to work.
9. An incident or exposure record is generated.
10. The customer receives actionable remediation context.

Label replayed historical advisories as such.

Do not pretend they are live newly discovered zero-days.

## Demo B: Authenticated suspicious behavior

Generate a synthetic historical dataset representing normal application usage.

Immune must genuinely analyze the dataset.

Demonstrate:

1. Historical log ingestion.
2. Workflow discovery.
3. Role-based baseline generation.
4. Behavioral rule recommendation.
5. Customer approval.
6. Shadow evaluation.
7. Detection of a controlled anomalous authenticated session.
8. An authorized protective intervention.
9. Slack notification.
10. A structured incident.

The behavioral engine must calculate its findings from events, not return hardcoded demo results.

## Demo C: Endpoint quarantine and recovery

Demonstrate:

1. Controlled security violation.
2. Incident creation.
3. Endpoint quarantine.
4. Requests to the quarantined endpoint are denied.
5. Unaffected endpoints remain operational.
6. Incident context is retrieved using MCP.
7. A remediation change is prepared.
8. Security and regression verification is performed.
9. The fixed deployment is identified.
10. Authorized endpoint restoration occurs.
11. The incident is resolved.

The demo should show the difference between blocking future requests and recovering from any previous effects.

## Demo interface

Build a split-screen interface:

Left: unprotected application.

Right: Immune-protected application.

Include:

- Application status.
- Live security event stream.
- Incident timeline.
- Active policy.
- Endpoint quarantine status.
- Legitimate workflow status.
- Verification result.

Make the protection and recovery process understandable to a non-security expert within seconds.

---

# 32. Testing requirements

Implement:

## Unit tests

- Policy schema.
- Policy evaluation.
- Risk scoring.
- Event normalization.
- Route normalization.
- Behavioral features.
- Version matching.
- Incident transitions.
- Authorization checks.
- Signature verification.

## Integration tests

- Runtime agent to control plane.
- Policy distribution.
- Historical log ingestion.
- Vulnerability ingestion.
- Redis coordination.
- Database persistence.
- Slack interactions.
- MCP tools.
- External enforcer adapters.
- AppClone job lifecycle.

## Security tests

- Cross-tenant access attempts.
- Unauthorized policy deployment.
- Invalid policy signatures.
- Replayed policy messages.
- Malformed telemetry.
- Untrusted content injection.
- Sensitive field leakage.
- Approval replay.
- Unauthorized endpoint restoration.
- Excessive policy scope.
- Resource exhaustion protections.
- Sandbox network restrictions.

## Reliability tests

- Agent disconnected from control plane.
- Last-known-good policy behavior.
- Partial policy propagation.
- Duplicate incident events.
- Concurrent policy updates.
- Failed external enforcement.
- Worker restart.
- Job retry.
- Rollback.

## End-to-end tests

Validate complete product journeys.

The project is not considered complete if individual packages pass tests but the main product flow does not work.

---

# 33. Implementation priorities

Implement in dependency order.

## Phase 1: Foundation

- Monorepo.
- Shared types.
- Database.
- Application registration.
- Runtime agent.
- Telemetry.
- Local policy engine.
- Signed policy distribution.
- Endpoint quarantine.
- Basic dashboard.

Acceptance: A real Node.js application can connect, receive a dynamically updated rule, and quarantine an endpoint without redeployment.

## Phase 2: Behavioral intelligence

- Historical log ingestion.
- Data quality analysis.
- Workflow discovery.
- Role baselines.
- Session risk.
- Policy proposals.
- Approval interface.
- Shadow evaluation.

Acceptance: Immune genuinely learns from historical data and proposes explainable, application-specific policies.

## Phase 3: Global intelligence

- OSV integration.
- CVE ingestion.
- Application inventory matching.
- Advisory research.
- Mitigation proposals.
- Policy verification.
- Authorized distribution.

Acceptance: Immune discovers and evaluates a relevant vulnerability without waiting for a malicious production request.

## Phase 4: Incident response

- Incident state machine.
- Containment orchestration.
- Slack.
- MCP.
- Remediation context.
- Audit timeline.

Acceptance: A controlled security incident produces an authorized intervention, actionable notification, and retrievable MCP context.

## Phase 5: AppClone and verification

- Isolated environments.
- Synthetic fixtures.
- Replay envelopes.
- Policy validation.
- Remediation validation.
- Restoration verification.

Acceptance: A policy or remediation can be evaluated in a controlled environment with recorded evidence.

## Phase 6: External enforcement

- Cloudflare adapter.
- Vercel adapter.
- Capability discovery.
- Policy translation.
- External reconciliation.
- Rollback.

Acceptance: A supported policy can be safely deployed and removed through an authorized external provider.

Where credentials are unavailable, clearly distinguish adapter tests from live provider verification.

## Phase 7: Product polish

- Complete onboarding.
- Approval UX.
- Application dashboard.
- Behavioral visualization.
- Incident timeline.
- Integration settings.
- Live demo.
- Benchmarks.
- Security review.
- Documentation.

---

# 34. Definition of done

The product must demonstrate the following complete lifecycle:

```text
Install Immune
    -> Observe application
    -> Discover application inventory
    -> Import historical logs
    -> Learn normal workflows
    -> Generate contextual policies
    -> Validate policies
    -> Obtain required approvals
    -> Distribute signed policies
    -> Detect a security risk
    -> Contain the risk
    -> Create an incident
    -> Notify through Slack
    -> Expose context through MCP
    -> Verify remediation
    -> Restore affected functionality
    -> Continue learning
```

Each transition must be implemented and testable.

The minimum viable product must function with local enforcement alone.

External WAF integration must enhance the product without becoming a mandatory dependency.

## Required deliverables

- Working monorepo.
- Node.js runtime agent.
- Local enforcement engine.
- Dynamic policy distribution.
- Application inventory engine.
- Historical behavioral learning engine.
- Global vulnerability ingestion.
- Policy proposal and validation system.
- Customer approval interface.
- Endpoint quarantine system.
- Incident orchestration.
- Slack integration.
- MCP server.
- AppClone reference implementation.
- External WAF adapters.
- Functional dashboard.
- Synthetic demo applications.
- Automated test suites.
- Benchmark reports.
- Threat model.
- Architecture documentation.
- Local setup documentation.
- Deployment documentation.
- Operational runbooks.
- Known limitations.

Provide a single documented local development startup flow using Docker Compose and repository scripts.

A new developer should be able to reproduce the core demo from the README.

---

# 35. Engineering quality protocol

Maintain the following documents throughout implementation:

```text
ARCHITECTURE.md
IMPLEMENTATION_PLAN.md
THREAT_MODEL.md
SECURITY_INVARIANTS.md
ACCEPTANCE_CRITERIA.md
TEST_REPORT.md
BENCHMARKS.md
KNOWN_LIMITATIONS.md
```

Use these documents as living engineering contracts.

For every major feature:

1. Define the problem.
2. Define the interfaces.
3. Define the failure modes.
4. Define the security boundaries.
5. Implement.
6. Test.
7. Review.
8. Fix defects.
9. Document limitations.

Do not allow architectural complexity to grow without corresponding product value.

Perform independent review passes covering:

- Architecture.
- Security.
- Reliability.
- Performance.
- Developer experience.
- Product usability.
- Testing quality.

If available, use specialized review agents, but require actual evidence and tests.

Do not treat an AI review score as proof that a system is secure.

---

# 36. Final product principles

Immune should follow these principles:

1. Intelligence is centralized logically; enforcement is distributed.

2. Observe deeply without collecting unnecessary data.

3. Learn globally; apply locally.

4. Learn continuously, but authorize deliberately.

5. Use deterministic enforcement and probabilistic reasoning.

6. Prefer the narrowest effective intervention.

7. Never confuse anomaly with confirmed compromise.

8. Never confuse a deployed rule with a verified defense.

9. Never confuse an opened pull request with a resolved vulnerability.

10. Never restore vulnerable functionality solely because a timer expired.

11. Remain operational when AI services are unavailable.

12. Complement existing infrastructure instead of unnecessarily replacing it.

13. Make installation radically simple.

14. Make complex security decisions understandable.

15. Make every consequential action auditable and appropriately reversible.

16. Protect the availability of the application as well as its confidentiality and integrity.

17. Be explicit about uncertainty and unsupported environments.

18. Treat Immune's own security as a critical product requirement.

19. Ensure the product becomes more useful as it learns, without weakening its trusted security boundaries.

20. Make Immune an obvious addition to any supported application.

---

# 37. Official documentation references

Use and verify current documentation before implementing integrations.

OpenTelemetry Node.js zero-code instrumentation:

https://opentelemetry.io/docs/zero-code/js/

Node.js HTTP:

https://nodejs.org/api/http.html

Node.js asynchronous context:

https://nodejs.org/api/async_context.html

Cloudflare Rulesets API:

https://developers.cloudflare.com/ruleset-engine/

Vercel REST API:

https://vercel.com/docs/rest-api

OSV:

https://osv.dev/

CVE:

https://www.cve.org/

NVD:

https://nvd.nist.gov/

MITRE ATT&CK:

https://attack.mitre.org/

MITRE CWE:

https://cwe.mitre.org/

CISA KEV:

https://www.cisa.gov/known-exploited-vulnerabilities-catalog

FIRST EPSS:

https://www.first.org/epss/

GitHub Security Advisories:

https://github.com/advisories

OWASP API Security:

https://owasp.org/API-Security/

Slack developer documentation:

https://docs.slack.dev/

Model Context Protocol:

https://modelcontextprotocol.io/

Use official sources instead of inventing API endpoints or relying on outdated examples.

---

# 38. Begin implementation

Start by inspecting the repository and existing implementation.

Then:

- Produce the initial architecture.
- Identify architectural decisions requiring documentation.
- Create the implementation plan.
- Establish the security invariants.
- Establish acceptance tests.
- Build the foundation.
- Execute the tests.
- Implement subsequent phases.
- Validate complete product journeys.

Prioritize a real, working vertical slice over large numbers of disconnected components.

Once the first vertical slice works, expand its capabilities without compromising reliability.

Do not stop after generating scaffolding.

Do not hide missing implementation behind polished interfaces.

Build a product that a developer can install, understand, trust, and use.

The ultimate goal is not to create the most complicated security platform.

The ultimate goal is to create the simplest way for an application to acquire continuously improving, context-aware, autonomous defense.

Build Immune.