# Changelog

All notable changes to `@warpgogol/forge-astro` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.0] — 2026-12-14

### Changed

- The host floor is now `@warpgogol/forge` `>=11.5.0` in both the npm peer range and `forgeRange`: managed-product guidance execution depends on the host's read-only `runtimeClosure` SDK capability introduced in 11.5.0. Older hosts fail closed by contract rather than appearing compatible.

### Fixed

- Modern Web Guidance now runs in centrally managed products: the plugin declares `runtimeClosure: read`, evidence-binds the exact pinned `modern-web-guidance` bytes through the trusted authority runtime closure when they are outside the product workspace, and declares the product/context command topology required for central invocation. Workspace-local provider resolution remains unchanged.

## [1.3.1] — 2026-12-13

### Fixed

- Two monorepo-layout certification tests now skip explicitly in the standalone extracted artifact instead of failing the mirror CI: the OBS-E-13 host-lifecycle test requires the in-flight forge core sibling checkout (`packages/forge`), and the stable-key oracle staging test resolves the candidate scan module through the monorepo development layout — both certifications are meaningful only where forge-astro is developed. Pre-tag extraction verification runs install/build but neither lint nor the test suite, so the mismatch reached the public mirror of 1.3.0, where the mirror CI test gate correctly failed closed and skipped the npm publish — 1.3.0 never reached npm and this patch is the first published 1.3.x. Monorepo verification is unchanged: both tests run fully and green there.

## [1.3.0] — 2026-12-13

### Added

- Modern Web Guidance integration (RFC-0059): the exact-pinned `modern-web-guidance` 1.0.4 provider — the Chrome team's offline-capable catalog of modern web platform guides plus its deterministic `legacy-scan` analyzer — is invoked through the SDK process port with argv never shell-interpolated, telemetry disabled and strictly parsed output, and logical receipts carrying digests are persisted immutably. New commands: `astro.guidance.search`, `astro.guidance.retrieve`, `astro.guidance.receipt.validate`, `astro.guidance.receipt.audit` and `astro.modernize.scan`. New skill `astro-web-guidance` with the receipt-contract knowledge file, plus the frozen benchmark protocol `benchmarks/guidance-protocol.v1.yaml`. The echo-only lint and test placeholders are replaced by real eslint and vitest suites, including offline integration tests against the real pin.
- Stable-key scan contract (`src/contracts/scan-stable-key.ts`): scan finding identity is a stable original-path key, consumable as a proof oracle for targeted RFC work verification — the same scan output a consumer sees, executable inside a materialized candidate tree.

### Changed

- Episode downgrade now flows through structured error codes and result status rather than message text.
- Scan staging relocated from hidden directories to the non-hidden `forge-tmp` tree; the scan seeds the self-ignoring shell, declares `forge-tmp` in its writes contract, and all three hygiene behaviors are pinned by tests.
- The README now documents the guidance workflow surface; a private-program reference that violated the public/private boundary in the published package was removed.
- The host version contract is explicit: `forgeRange >=11.3.0`, with coupled SDK and plugin release sequencing deliberate.

### Fixed

- Host-independent child-environment isolation: the provider child is spawned through a wrapper that scrubs the inherited environment to a PATH/locale/tmp allowlist plus `DISABLE_TELEMETRY=1` and confines TMPDIR before the provider binary loads. Privacy no longer depends on the host implementing the new spawn-env contract — on older hosts the confinement failed closed and retrieve was unusable.
- Retrieve SUCCESS determination no longer uses substring error heuristics, and error-worded valid guide output is handled correctly.
- The astro contract test consumes the forge public surface rather than internal paths.

### Security

- Remediation of more than thirty review rounds on the guidance surface before these commands reach first publication: credential-shape detection in windowed, quoted and multiword-separated forms with strict-label rejection and entropy precision; `.env` descendant paths refused coherently across the scan and privacy surfaces; query and scope privacy depth with scope-descent confinement; platform-honest ancestor containment with exclusive writes and honest gate reads; pre-open FIFO refusal and executable-file requirements; full-package integrity with exact coverage reconciliation and strict semver pins; audit reads confined to a single honest pass with fail-closed store validation; non-empty id and guideId enforcement in strict parsers; stable original-path candidate keys and non-empty rule ids on findings.

### Scope

- Delivered behavior as verified offline against the exact pin in the authoring workspace and in a clean consumer. Not claimed: operation on host versions below the declared range (refused by contract rather than supported), executed benchmark results (the protocol is frozen, not yet scored), and completeness of the hardening against future finding classes.

## [1.2.5] — 2026-12-11

### Changed

- Compass contract metadata was completed on the plugin command modules. Documentation-only governance hygiene; no runtime behavior change.

## [1.2.4] — 2026-12-09

### Fixed

- The peer dependency range now explicitly accepts Forge 11 alongside Forge 10, matching the business control-plane runtime activation line.

## [1.2.3] — 2026-12-09

### Fixed

- The `astro-site` profile now declares its lifecycle artifact and dev server through managed-product semantic command bindings, allowing central Forge lifecycle commands to resolve them from the target product instead of requiring product-local runtime authority.

## [1.2.2] — 2026-12-07

### Fixed

- Actually ship the manifest-version synchronization promised by 1.2.1: `forge.plugin.yaml` now moves to 1.2.2 with `package.json`. The 1.2.1 artifact was cut through the stale `forge-stable` 10.13.3 binary, which predates the sync implementation, so it still carried manifest version 1.2.0.

## [1.2.1] — 2026-12-06

### Fixed

- `forge.plugin.yaml` now truthfully reports the artifact version being published; previous manifests lagged the package release line.

## [1.2.0] — 2026-12-03

### Fixed

- package.json `repository.url` now names the standalone repository — the 1.1.0 CI publish was correctly refused by npm sigstore provenance validation (E422: declared forge.git, attested forge-astro/forge-system.git). No content change; 1.1.0 never reached npm.

## [1.1.0] — 2026-12-03

### Added

- First extraction-pipeline release — the package now publishes through the same repo-extract + CI provenance-carried path as forge and forge-typescript (extract.config.yaml, standalone GitHub repository, npm provenance attestation). No content change over 1.0.3; this release replaces the manual provenance-less publication line.

## [1.0.3] — 2026-12-02

### Added

- **The `astro-site` stack profile ships inside the plugin** (RFC-0026) — `forge create --profile forge-astro/astro-site` scaffolds the reference Astro content site: typed content collections, sitemap + mdx integrations, strictest TypeScript (TS-6 pin), plain-CSS design tokens, CI running the forge gates, and a removable GitHub Pages deploy workflow. `forge create` fetches the plugin tarball at create time when the plugin is not locally resolvable — the exact resolved version is recorded into the scaffolded `package.json` and `forge.yaml`.
