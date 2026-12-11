# Changelog

All notable changes to `@warpgogol/forge-astro` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
