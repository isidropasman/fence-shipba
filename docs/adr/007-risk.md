# 007 · Process-local session risk

## Context

A synchronous shared lookup would make request availability depend on the store.

## Decision

Keep the scorer in packages/behavioral-engine/src/runtime/index.ts. Defaults allow 10,000 sessions, reset on owner change or 30 minutes of inactivity and decay signal weight with a two-minute half-life.

## Consequences

Replica changes, capacity eviction and restarts fragment history. Affinity can reduce fragmentation. A distributed store is planned only and would require partition keys, ordering, expiry and an outage policy.

## Alternatives

Central synchronous counters improve consistency at a latency cost. Async replication can miss closely spaced actions.
