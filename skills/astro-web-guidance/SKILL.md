---
name: astro-web-guidance
description: Pre-edit web platform guidance for web-capability tasks in Astro workspaces — search/retrieve the pinned offline MWG catalog and leave a passing receipt before editing web UI.
invocation: model
category: shared
concerns: code-mutation
languagePolicy: ref(PREFERENCES.md)
knowledge:
  - receipt-contract.md
triggerPhrases:
  - "implement a web ui feature"
  - "add a component to the astro site"
  - "modernize legacy markup"
  - "build a dialog"
  - "build a form"
notApplicableWhen:
  - "the change is backend-only, config-only, copy-only, or test-only — no web platform behavior is authored"
  - "the workspace is not an Astro site stack"
---

# astro-web-guidance

Modern web platform behavior changes fast. Training-weight memory carries
obsolete patterns: custom modal divs instead of `<dialog>`, physical instead of
logical CSS properties, missing reduced-motion handling, non-semantic tables.
This skill binds every web-capability edit to current, task-scoped guidance
from the pinned offline Modern Web Guidance catalog (`modern-web-guidance`
exact `1.0.4`, invoked offline, telemetry disabled).

## When this applies

Applies to any task that authors or edits web platform behavior: components,
pages, styles, client scripts, forms, dialogs, media, animation, accessibility
surfaces in an Astro workspace. Does NOT apply to backend-only, config-only,
copy-only, or test-only changes — say so explicitly and move on.

## The workflow (mandatory before editing)

1. **Scope the task.** Name the scopeRef: the directory or surface you are
   about to edit (e.g. `src/components`, `src/pages/checkout`).
2. **Search** with a generic 2–5 word capability phrase — never file paths,
   URLs, or anything secret-shaped (the command refuses those):
   `astro.guidance.search --query "modal dialog" --scope src/components`
3. **Retrieve** the guides for the relevant hit ids:
   `astro.guidance.retrieve --ids dialog,light-dismiss-a-dialog --scope src/components`
4. **Read the guide content** and apply it in the edit. Cite the guide ids in
   your change narrative.
5. **The gate**: `astro.guidance.receipt.validate --scope src/components` must
   pass before the change integrates. It fails closed on missing, malformed,
   or non-passing receipts.

## NO_MATCH discipline

A NO_MATCH search is acceptable evidence ONLY when the bounded search workflow
is documented: at least two distinct generic queries attempted, receipts
persisted — the gate derives boundedness from at least two distinct same-scope
NO_MATCH search receipts. One lazy query is not evidence.

## Modernization scans

`astro.modernize.scan --scope src/legacy-view` produces an advisory candidate
register. Candidates are review items — never automatic fixes, and zero
candidates is never a quality pass: the deterministic scanner covers ~20% of
the guidance corpus by design. Triage candidates against the guide's Keep/Drop
criteria; retrieve the cited guides before touching anything.

## Hard rules

- Never run the provider's `install`/`update`/`uninstall` subcommands; never
  opt into volatile or origin-trial guides; never pass `--skill-version`.
- Never fork, copy, or reimplement the catalog — the npm pin is the sole
  provider.
- Receipts are immutable evidence. Never edit or fabricate one; a stale or
  missing receipt means re-run the workflow, not patch the JSON.
- Unavailability of the tool BLOCKS required guidance — it never masquerades
  as zero findings or empty success.

See `knowledge/receipt-contract.md` for the receipt schema and gate semantics.
