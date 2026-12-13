# 013 · Separate training from promotion

## Context

Permitted traffic can include incidents, tests and compromised accounts.

## Decision

Build versioned candidates with buildBaseline in packages/behavioral-engine/src/baseline.ts. Supply exclusion sets, compare cohort, operation and velocity changes, then review before distributing a profile.

## Consequences

Missing labels leave contamination risk. A role fallback has weaker confidence. Changing baseline ID or revision recreates the agent scorer. A profile cannot itself authorize a deny.

## Alternatives

Continuously updating trusted statistics from all traffic would normalize sustained abuse. A static profile ignores deployments and legitimate drift.
