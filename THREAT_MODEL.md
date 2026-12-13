# Threat model for Immune

Scope is the system that can observe and interrupt customer traffic, including its build, operators and downstream services. Protect confidentiality of tenant evidence and credentials, integrity of authority and enforcement, auditability of recovery, and availability of legitimate operations. A signed decision may still be wrong.

## Assets and actors

* Highest impact assets are signing keys, agent trust roots and cache, authority grants, approval bindings, deployment identity, restoration evidence and provider write credentials. A change here can affect many requests.
* Sensitive assets include inventory, routes, behavioral profiles, pseudonym keys, session histories, evidence, incident timelines, database backups and local environment files. Pseudonyms remain linkable.
* Availability depends on application CPU, memory and event loop time, bounded telemetry and session state, database and queue capacity, verification slots and the ability to distribute a correction.
* Actors include anonymous clients, authenticated users with stolen sessions, malicious tenants, compromised operators or bots, poisoned feed maintainers, dependency publishers, hostile test images and honest reviewers making scope errors. Assume an attacker can supply arbitrary text, delay messages and repeat previously valid data.

## Trust boundaries

| Crossing | What must be trusted |
|---|---|
| Internet → customer process | Treat requests as hostile. The application authenticates and supplies identity before sensitive effects. |
| Customer process ↔ agent | Same address space and privileges. Application code can bypass or change instrumentation. The agent can observe application memory. |
| Agent ↔ control plane | Registration carries inventory and returns trust material. Authenticate transport and protect local cache independently of signature checks. The server relies on agents for truthful receipts. |
| Dashboard, MCP and integrations ↔ control plane | Bearer credentials and provider assertions identify principals. Each target needs separate tenant, app, scope and action checks. A provider resource can outlive a local policy. |
| Data stores ↔ intelligence plane | Public advisories may be shared. Private observations, proposals and explanations must stay tenant scoped. Imports are claims about history. |
| Intelligence ↔ LLM providers | Inputs may contain instructions or secrets. Sending text crosses an organizational boundary. Model output is untrusted even after structural validation. |
| Control ↔ verification sandbox | Treat scenario data, images and returned evidence as untrusted. The host running containers has infrastructure privileges. Keep production identities and networks outside this boundary. |

## STRIDE register

S = spoofing, T = tampering, R = repudiation, I = information disclosure, D = denial of service, E = elevation of privilege. Paths below start at `packages/` unless qualified. A schema limits shape only. Residuals describe conditions that still need operational controls or implementation.

| Threat | Class | Existing control and source | Residual exposure |
|---|---|---|---|
| Malicious HTTP traffic | T/D | `policy-engine/src/index.ts` canonicalizes paths and considers multiple effective methods. `instrumentation/src/index.ts` bounds JSON inspection. | Custom routing, unsupported encodings and late hooks can miss effects. |
| Prompt injection in logs | T/E | `shared-types/src/index.ts` projects behavioral events onto named fields. `behavioral-engine/src/baseline.ts` computes statistics without executing text. | Route and action strings can still mislead a reviewer or model. |
| Prompt injection in advisories | T/E | `policy-schema/src/index.ts` separates a proposal from a policy and excludes executable actions. | `ai/src/index.ts` fences input and only selects supplied candidates. False source claims and convincing prose can steer proposals. Validate references independently. |
| Compromised customer account | S/R | `security/src/index.ts` generates random tokens and hashes them for lookup. `shared-types/src/index.ts` distinguishes scopes. | The local dashboard uses a server-side token without individual sessions (`apps/dashboard/src/app/api/cp/[...path]/route.ts`). A stolen live bearer can act as its holder. Audit attribution alone does not identify the person. |
| Cross-tenant access | I/E | `security/src/index.ts` verifies application and, when supplied, tenant. Tenant-keyed HMAC separates pseudonyms. | `apps/control-plane/src/core.ts` checks tenant and allow-list in getApp. A missing predicate on any read, join, stream or job can leak data. Customer identity tenant differs from Immune tenant. |
| Compromised integration credentials | S/E | `integration-sdk/src/index.ts` SecretValue masks serialization. `integration-slack/src/index.ts` verifies signed callbacks. | Redaction misses free text and deep structures. A stolen provider token can be used outside Immune. Revoke upstream. |
| Policy tampering | T | `security/src/index.ts` verifies exact payload bytes with an own-property key lookup and trusted algorithm before decoding JSON. | A replaced trust store or compromised signer can authenticate malicious state. |
| Policy replay | T | `verifyBundle` rejects revisions at or below the supplied active revision and checks notBefore with clock tolerance. | Losing the revision floor permits older signed state. Expiry alone does not reject a bundle. |
| Unauthorized deployment | E/R | `policy-engine/src/index.ts` checks action/category combinations and restricts exceptions. `apps/control-plane/src/services/policies.ts` validates drafts, invokes authority on submission and checks a bound approval on activation. | Static validation cannot prove operator consent. Direct provider access bypasses local checks. |
| Behavioral poisoning | T | `behavioral-engine/src/baseline.ts` accepts incident, high-risk, test and low-quality exclusions and compares drift. | Callers must supply labels. Slow shifts or fabricated histories can distort even robust statistics. |
| Sandbox escape | E/I | `appclone/src/runner.ts` Docker mode uses non-root execution, dropped capabilities, no-new-privileges, read-only root, resource limits and default network none. | The process runner has no filesystem or network isolation. Shared kernels and daemon access are high trust. Exclude arbitrary untrusted images. |
| Resource exhaustion | D | `telemetry/src/index.ts` drops oldest records and backs off. `policy-engine/src/rate-limiter.ts` bounds keys. Static limits are 64 leaves and depth 5. | Limits apply after parsing. Cardinality, individual string sizes, recursion, work per request and queue loss still matter. |
| Control-plane compromise | T/E/D | `policy-schema/src/index.ts` limits distributed actions and `security/src/index.ts` requires signed state. | `db/src/schema.ts` has a global private PEM column. A compromised signing service or registration path can disable protection or block legitimate traffic across apps. Require independent recovery access. |
| Dependency supply chain | T/E | Root `pnpm-lock.yaml` records resolved dependencies. `application-inventory/src/index.ts` provides inventory inputs. | Locking cannot establish publisher integrity or runtime reachability. Agent dependencies share host privileges. |
| Excessive permissions | E | `shared-types/src/index.ts` enumerates distinct actions and defaults PR creation to never. | Broad owner tokens, provider permissions or unbounded grants can exceed the intended operation. |
| Accidental denial of service | D | `policy-engine/src/index.ts` separates shadow matches and rejects empty quarantine scope. | A wildcard route can still cover the app. Missing-context match, stale policy and inaccurate impact estimates can interrupt valid users. |

## Deployment assumptions

Use isolated development credentials and synthetic traffic for local demos. Production would require authenticated encrypted links, protected storage and backups, independently controlled key recovery, provider-side least privilege, resource quotas and an audit sink outside the administrative failure domain. This repository alone cannot attest to those controls. Revisit the register when adding a trust source, a transport, a provider write, a new action or a sandbox runtime. See [invariants](SECURITY_INVARIANTS.md) for falsifiable checks.
