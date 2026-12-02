# Changelog

All notable changes to **`guap-e2e`** are documented in this file.
Releases follow GUAP Policy G10 (`YYYY.MM.DD-<h4 >` Git tags; Cargo SemVer `YYYY.M.D+<h4 >`).

## [Unreleased]

- **396-Check Tier 1–4 Gate (`170+170+37+19`) & `TEST_READY.md` Refresh**: Expanded the opaque-box verification matrix across all `34` feature groups (`236` discrete items, `79` synthetic fixtures, `56` R4 rules with `0` violations), including flagship `guap` (`T4-S17`), `robocopy2rust` (`T4-S18`), and `mail2mail` (`T4-S19`) coverage.
- **Schema Validation & `-32003` Precedence Integration Tests (`schema_and_rollback.rs`, `tiers_live_smoke.rs`)**: Added end-to-end verification for `guap_mcp::validate_against_schema()`, strict `-32003` (`POLICY_DENIED`) precedence before `-32602` (`INVALID_PARAMS`) across both `ActionCommand` and `TableProvider` dispatch (direct and via the `guap` bridge), `supports_offline_flag` `--offline --tools` contract checks, and downstream conditional-write/runtime error preservation.
- **Compensating Rollback & Tamper-Rejection Coverage**: Added `guap/rollback` contract tests, `SuiteWorkbenchHost` undo guards, and live CLI `stage -> approve -> rollback` smoke coverage verifying tampered `.receipt.json` / `.custody.json` rejection and `.rollback.custody.json` chaining.
- Added `SECURITY.md`, `CHANGELOG.md`, `NOTICE`, and `.github/workflows/codeql.yml` (CodeQL scanning for Rust and GitHub Actions).
- Expanded `e2e-r4` to **56 R4 rules** (`R4-API-CRED-07..08`, `R4-INJ-05..06`), covering compiled **PE, ELF, and Mach-O** binaries, multi-language source/script lexers (`.rs`, `.py`, `.ps1`, `.sh`, `.c`, `.h`, `.ts`, `.js`), all **13 public code workspaces**, and generic directory exclusions (`--exclude-dir`, `R4_EXCLUDE_DIRS`, `.r4ignore`).
- Standardized workspace MSRV to Rust `1.89`, enforced `cargo-deny` (`advisories bans licenses sources`), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4 >`).

## [0.1.0] - 2026-11-27

- Initial 4-crate E2E & R4 compliance workspace (`e2e-fixtures`, `e2e-r4`, `e2e-tiers`, `e2e-runner`) covering 79 fixtures, 360 Tier 1–4 checks, and the initial R4 clean-room compliance rule set.
