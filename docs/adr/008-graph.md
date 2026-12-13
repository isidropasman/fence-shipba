# 008 · PostgreSQL as the application graph

## Context

Exposure, deployment and incident queries need provenance and tenant filters across related records.

## Decision

Use relational identities and joins for the graph described in [the API](../architecture/API.md). Keep public vulnerability records distinct from tenant-specific exposure records.

## Consequences

Index by tenant, application and access pattern. Inventory evidence must distinguish a runtime observation from a lockfile. This decision does not imply a materialized graph or complete traversal API.

## Alternatives

A separate graph database duplicates isolation, backups and synchronization. Revisit after measuring recursive query costs.
