# Changelog

All notable changes to `@warpgogol/forge-astro` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] — 2026-12-03

### Added

- First extraction-pipeline release — the package now publishes through the same repo-extract + CI provenance-carried path as forge and forge-typescript (extract.config.yaml, standalone GitHub repository, npm provenance attestation). No content change over 1.0.3; this release replaces the manual provenance-less publication line.

## [1.0.3] — 2026-12-02

### Added

- **The `astro-site` stack profile ships inside the plugin** (RFC-0026) — `forge create --profile forge-astro/astro-site` scaffolds the reference Astro content site: typed content collections, sitemap + mdx integrations, strictest TypeScript (TS-6 pin), plain-CSS design tokens, CI running the forge gates, and a removable GitHub Pages deploy workflow. `forge create` fetches the plugin tarball at create time when the plugin is not locally resolvable — the exact resolved version is recorded into the scaffolded `package.json` and `forge.yaml`.
