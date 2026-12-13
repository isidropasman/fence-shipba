# 012 · LLMs can propose only

## Context

Provider outages and untrusted advisory or log text must not control runtime decisions.

## Decision

Keep PolicyProposalSchema separate from BundledPolicySchema. Use deterministic statistical proposals in packages/behavioral-engine/src/proposals.ts even without provider access. Require downstream validation and approval independently of source.

## Consequences

A valid proposal may still be wrong. Record evidence and limitations, keep model credentials outside the request path and return no suggestion when evidence is insufficient.

## Alternatives

Model-generated executable code would bypass typed operators. Synchronous inference would couple application latency to provider health.
