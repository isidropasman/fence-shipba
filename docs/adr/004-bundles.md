# 004 · Full-state bundles and last-known-good recovery

## Context

Incremental delivery can miss a deletion when an agent disconnects.

## Decision

Ship the complete app policy set, optional profile and pause flag. Control.install in packages/node-agent/src/control.ts verifies and replaces the set. Cache registration and signed state together with an API-key MAC and temporary-file rename.

## Consequences

A rollback needs a higher revision. A stale bundle can continue blocking. Cache loss erases the local revision floor and changing API key invalidates the MAC. The cache contains sensitive plaintext.

## Alternatives

Deltas reduce bytes but require gap recovery. Expiring the entire set could remove quarantine during an outage.
