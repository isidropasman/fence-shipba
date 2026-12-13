# 003 · Three points of enforcement

## Context

Before routing, the listener cannot prove a user role or which business operation will execute.

## Decision

validatePolicyStatic takes the latest requirement among fields, scope and action. compilePolicies indexes each policy at exactly one hook, request, identity or operation, then by method.

## Consequences

Call the identity hook after authentication and the operation hook before effects. A skipped hook cannot apply even an explicit missing-context match. Exceptions must coincide with the target evaluation.

## Alternatives

A single early pass lacks context. Re-running every rule after each enrichment would count rate hits multiple times.
