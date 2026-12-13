# 002 · A constrained three-valued policy language

## Context

An absent risk score is different from a low score. Negating an unknown must preserve uncertainty.

## Decision

Use the field catalog and typed operators in packages/policy-schema/src/index.ts. compileNode in packages/policy-engine/src/index.ts propagates unknown through negation. False dominates all, true dominates any, and exists explicitly checks presence. Resolve remaining unknown via onMissingContext, default no-match.

## Consequences

Depth 5 and 64 leaves constrain accepted expressions. A missing deployment in a deployment scope fails scope directly. A missing rate key skips the limit. Review explicit match for overblocking.

## Alternatives

Boolean coercion loses uncertainty. Evaluating generated JavaScript would grant process privileges.
