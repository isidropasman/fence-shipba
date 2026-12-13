# 001 · Source-exported TypeScript workspace

## Context

The schema, compiler and API evolve together. Consumers in customer processes cannot be assumed to run a TS loader.

## Decision

Use strict TypeScript and pnpm workspaces. Internal packages expose source. Build @immune/node with separate require/import entries for the root and register, as declared in packages/node-agent/package.json.

## Consequences

Internal runners must transpile workspace source. Rebuild the agent after dependency changes and test the packed artifact separately.

## Alternatives

Building every workspace first adds ordering and stale artifact risk. Publishing source alone would push loader requirements into customer apps.
