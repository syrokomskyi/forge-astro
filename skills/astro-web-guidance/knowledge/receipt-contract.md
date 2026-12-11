# Receipt contract (forge-astro:mwg-receipt/v1)

Every provider invocation persists an immutable receipt at
`docs/guidance/receipts/<content-hash>.json` — committed evidence, written
once, never edited. Fields: operation, providerVersion, providerIntegrity
(sha256 of the installed provider package.json), policyDigest, inputDigest
(canonical JSON of operation inputs), scopeRef, status, exitCode-or-null,
durationMs, outputDigest (sha256 of exact output bytes), guideIds, errorCode.

Statuses: SUCCESS, NO_MATCH, POLICY_DENIED, UNAVAILABLE, TIMEOUT,
INVALID_OUTPUT, SCOPE_DENIED, EXECUTION_ERROR. The pin exits 0 on operational
errors — only strict output shape decides success; overlimit output is an
error, never partial success.

## Gate semantics (astro.guidance.receipt.validate)

Passes for a scopeRef only when a stored receipt is structurally valid,
answers that exact scope, and is either a SUCCESS retrieve carrying guideIds
or a NO_MATCH with boundedSearchEvidence. Everything else fails closed.

## Privacy

Queries are generic capability phrases. Path-like, URL-like, or secret-shaped
content is refused before spawn. Telemetry is disabled by argv flag; retrieval
and scanning are offline operations — no network egress occurs at all.

## Known limitation

Receipts bind evidence; they cannot prove the agent read the guide. This is
inherent to agent-executed workflows — mitigation is digest-bound evidence
plus review-time recalculation, not pretense.
