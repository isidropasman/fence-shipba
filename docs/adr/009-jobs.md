# 009 · BullMQ for background work

## Context

Verification and research may outlive an API request. Retrying an effect can duplicate it.

## Decision

Target BullMQ on Redis with persistent business outcomes in PostgreSQL. Treat a queued job as a request for work. See [implementation status](../../IMPLEMENTATION_PLAN.md) for actual consumers.

## Consequences

Track job identity separately from attempts and reconcile interrupted work against stored evidence. Delivery and persistence are separate failure domains.

## Alternatives

Temporal is a future migration option for multi-day workflows with timers, compensation and versioned replay. Preserve stable job identifiers and move one workflow at a time.
