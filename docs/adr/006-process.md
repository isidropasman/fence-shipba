# 006 · In-process enforcement

## Context

Basic installation must preserve routing infrastructure and later access verified application context.

## Decision

Intercept Node HTTP and HTTPS request events in packages/instrumentation/src/index.ts. Explicit listener integration can avoid global patching.

## Consequences

No extra network hop. Process compromise defeats this boundary. Initialization order, competing patches and worker coverage matter. An independent edge can protect some early traffic.

## Alternatives

A reverse proxy requires routing changes and cannot reliably infer business context. Edge-only evaluation excludes application fields.
