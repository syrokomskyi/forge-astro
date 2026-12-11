# @warpgogol/forge-astro

Forge first-party Astro stack plugin: the astro-site profile, astro validators,
and the pinned Modern Web Guidance integration (RFC-0059).

## Guidance workflow

Web-capability edits are gated on current, task-scoped platform guidance from
the pinned offline `modern-web-guidance` catalog (exact `1.0.4`, telemetry
disabled, no network in retrieval/scan paths):

- `astro.guidance.search` — offline catalog search, persists a logical receipt
- `astro.guidance.retrieve` — full guide retrieval, digest-bound receipt
- `astro.guidance.receipt.validate` — the gate: fails closed on missing or
  non-passing receipts for a scope
- `astro.modernize.scan` — advisory modernization candidate register over an
  explicit authored-source scope (never automatic fixes)

See `skills/astro-web-guidance/SKILL.md` for the workflow contract.
