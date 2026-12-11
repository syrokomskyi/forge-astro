# Receipt contract (forge-astro:mwg-receipt/v1)

Every provider invocation persists an immutable receipt at
`docs/guidance/receipts/<content-hash>.json` — committed evidence, written
once, never edited. Fields: operation, providerVersion, providerIntegrity
(sha256 over a canonical composite binding the COMPLETE installed package
tree: the canonical package.json digest, the digests of every executable the
pin spawns — modern-web.mjs, search.mjs, legacy-scan.mjs — and the digests of
every runtime asset (guides, indices, skill content) with symlink entries
bound by their targets — all read through the workspace port with bounded
enumeration; unreadable bytes, truncated enumeration, or unclassifiable
entries fail closed), policyDigest, inputDigest
(canonical JSON of operation inputs), scopeRef, status, exitCode-or-null,
durationMs, outputDigest (sha256 of exact output bytes), guideIds, errorCode.

Statuses: SUCCESS, NO_MATCH, POLICY_DENIED, UNAVAILABLE, TIMEOUT,
INVALID_OUTPUT, SCOPE_DENIED, EXECUTION_ERROR. The pin exits 0 on operational
errors — only strict output shape decides success; overlimit output is an
error, never partial success.

## Gate semantics (astro.guidance.receipt.validate)

Passes for a scopeRef only when a stored receipt is structurally valid,
answers that exact scope, and is either a SUCCESS retrieve carrying guideIds
or bounded NO_MATCH evidence — at least two distinct same-scope NO_MATCH
search receipts with distinct query values, derived at the gate (never
caller-declared). Everything else fails closed.

## Privacy

Queries are generic capability phrases. Path-like, URL-like, or secret-shaped
content is refused before spawn. Telemetry is disabled by argv flag; retrieval
and scanning are offline operations — no network egress occurs at all.

## Known limitation

Receipts bind evidence; they cannot prove the agent read the guide. This is
inherent to agent-executed workflows — mitigation is digest-bound evidence
plus review-time recalculation, not pretense.

## Episode semantics (normative)

The receipt gate is a **working-episode control**: evidence is current iff its
`revision` equals HEAD at validation time. Committing the episode's work (with
its receipts) supersedes them — superseded receipts are immutable history,
never blockers, never passes. A scope fails only for absence of current
passing evidence. In a non-git or unreadable workspace the gate fails closed
(MWG-GATE-07). Audit invariant for committed receipts: a receipt in commit C
is well-formed iff `receipt.revision == rev-parse(C^)`.

Practical workflow: consult guidance (search/retrieve) → do the work → run
`astro.guidance.receipt.validate` → commit everything in one commit. Never
consult once and reuse across commits — each episode re-consults.
