# Changelog

All notable changes to **`guap-e2e`** are documented in this file.
Releases follow GUAP Policy G10 (`YYYY.MM.DD-<h4 >` Git tags; Cargo SemVer `YYYY.M.D+<h4 >`).

## [Unreleased]

- Added `SECURITY.md`, `CHANGELOG.md`, `NOTICE`, and `.github/workflows/codeql.yml` (CodeQL scanning for Rust and GitHub Actions).
- Expanded `e2e-r4` to **56 R4 rules** (`R4-API-CRED-07..08`, `R4-INJ-05..06`), covering compiled **PE, ELF, and Mach-O** binaries, multi-language source/script lexers (`.rs`, `.py`, `.ps1`, `.sh`, `.c`, `.h`, `.ts`, `.js`), all **13 public code workspaces**, and generic directory exclusions (`--exclude-dir`, `R4_EXCLUDE_DIRS`, `.r4ignore`).
- Standardized workspace MSRV to Rust `1.89`, enforced `cargo-deny` (`advisories bans licenses sources`), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4 >`).

## [0.1.0] - 2026-11-27

- Initial 4-crate E2E & R4 compliance workspace (`e2e-fixtures`, `e2e-r4`, `e2e-tiers`, `e2e-runner`) covering 79 fixtures, 360 Tier 1–4 checks, and the initial R4 clean-room compliance rule set.
