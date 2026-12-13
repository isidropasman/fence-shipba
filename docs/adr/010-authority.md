# 010 · Deterministic enforcement authority

## Context

Confidence scores, recommendations and possession of an integration token cannot establish customer consent.

## Decision

Require server-side scope checks and an application/action decision using DEFAULT_AUTHORITY and AuthorityGrantSchema in packages/shared-types/src/index.ts. For ask-first bind a decision to the reviewed change. Treat this as a requirement on every deployment caller.

## Consequences

A policy compiler or provider SDK alone cannot authorize deployment. Automatic rules need explicit bounds. Check actual route coverage in [invariants](../../SECURITY_INVARIANTS.md).

## Alternatives

Model discretion cannot be replayed reliably. Blanket standing access increases the impact of a mistaken proposal.
