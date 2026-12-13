# 014 · Failure handling by category

## Context

A logging outage should not interrupt requests. Dropping a confirmed containment rule during a local evaluation error can reopen a restricted route.

## Decision

BatchExporter drops oldest telemetry under pressure. LocalNodeEnforcer.evaluate in packages/enforcer-sdk/src/local.ts counts exceptions and defaults to closed for matching active endpoint-quarantine and incident-containment scopes. Other exceptions allow. The caller can turn this fallback off.

## Consequences

Fallback checks method and scope directly, without normal condition or full canonical routing evaluation. It can overblock or miss aliases. Missing context, no loaded policy and failed bundle installation follow separate paths.

## Alternatives

Failing closed universally turns instrumentation faults into outages. Opening universally drops known containment.
