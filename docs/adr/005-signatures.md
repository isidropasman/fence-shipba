# 005 · P-384 first, algorithm agility by trusted key

## Context

The customer fleet includes Node 20 and 22. Those agents cannot rely on native ML-DSA-87.

## Decision

Use ECDSA P-384 with SHA-384 by default. packages/security/src/index.ts binds the algorithm to the trusted public key and exposes supportsAlgorithm. The [Node crypto history](https://nodejs.org/api/crypto.html#cryptogeneratekeypairsynctype-options) and schema identify 24.6 as the native ML-DSA threshold.

## Consequences

Probe actual builds before migration, introduce new trust material first and wait for compatible agents. A single envelope has one signature. Mixed fleets need a common supported algorithm.

## Alternatives

An envelope-selected digest allows algorithm confusion. A simultaneous fleet cutover risks stranding old agents.
