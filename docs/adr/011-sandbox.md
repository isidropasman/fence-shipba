# 011 · Controlled containers before microVMs

## Context

Reproduction needs isolated fixtures and a versioned target. Hostile workloads require a stronger boundary.

## Decision

Limit AppClone to controlled workloads. Require synthetic data, no outbound network, bounded CPU, memory and time, ephemeral storage and no production secrets. VerificationJobSchema separates test outcomes and limitations.

## Consequences

A container shares its host kernel. Refuse untrusted customer workloads until an isolated microVM runner with independent credentials, egress controls and disposable disks is available. An inconclusive result cannot clear a fix.

## Alternatives

Executing inside production can repeat side effects. A microVM per job adds provisioning and image management costs.
