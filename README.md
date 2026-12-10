# `guap-e2e` — Unified 4-Tier E2E Test Harness, Synthetic Fixtures & R4 Compliance Scanner

> [!WARNING]
> **Status: Active Development — Not Ready for Public Use.** GUAP and `guap-e2e` are currently under active development; APIs, CLI flags, profiles, and packaging formats are subject to change and are not yet ready for production or public use.

Part of the **GUAP** Ecosystem (`guap.ca`) • [**Ecosystem Hub: https://guap.ca**](https://guap.ca) • [**Project Wiki**](https://github.com/adpaolucci/guap-e2e/wiki)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust: 2024](https://img.shields.io/badge/Rust-2024%20(1.89%2B)-orange.svg)](Cargo.toml)
[![Workspace: 4 Crates](https://img.shields.io/badge/Workspace-4%20Crates-emerald.svg)](Cargo.toml)
[![CI](https://github.com/adpaolucci/guap-e2e/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/adpaolucci/guap-e2e/actions/workflows/ci.yml)

**`guap-e2e`** is the standalone cross-workspace verification harness spanning all **13 GUAP public code workspaces** (`guap`, `guap-kit`, `guap-e2e`, `forensics2rust`, `chrome2rust`, `mail2rust`, `mail2mail`, `android2rust`, `winctl2rust`, `net2rust`, `sys2rust`, `fs2rust`, and `robocopy2rust`). It deterministically materializes **79 valid and corrupt binary fixtures**, executes **396 opaque-box checks across Tiers 1–4**, runs a **56-rule automated R4 exclusion/security scanner** (`0` violations) across source/script trees (`.rs`, `.py`, `.ps1`, `.sh`, `.c`, `.h`, `.ts`, `.js`), Rust ASTs, compiled **PE, ELF, and Mach-O** binaries (`ASCII` + `UTF-16LE`), CLIs, and MCP servers, and emits signed verification artifacts (`TEST_READY.md` & JSON reports).

---

## Workspace Architecture (4 Crates)

```text
guap-e2e/
├── Cargo.toml                  # 4-crate workspace (`e2e-fixtures`, `e2e-tiers`, `e2e-r4`, `e2e-runner`)
├── .cargo/config.toml          # 16 MiB stack link args for Windows builds
├── LICENSE                     # Apache-2.0 License
└── crates/
    ├── e2e-fixtures/           # Materializes & SHA-256/structurally verifies 79 deterministic fixtures
    ├── e2e-tiers/              # 396-check 4-tier runner, MCP JSON-RPC client, RFC-4180/Merkle verifiers & mock-guap-suite
    ├── e2e-r4/                 # 56-rule R4 compliance scanner (FS/scripts, AST, PE/ELF/Mach-O ASCII/UTF-16LE binaries, CLI & MCP probes)
    └── e2e-runner/             # Unified `guap-e2e` CLI binary & TEST_READY.md gate generator
```

---

## 79 Synthetic Fixtures (`e2e-fixtures`)

Every fixture is generated deterministically in code with valid checksums, magic headers, and **zero real credentials** (`65` positive + `14` negative/corrupt fixtures):

- **EVTX (`evtx/`)**: 9 `.evtx` files (`Security.evtx`, `System.evtx`, WLAN-AutoConfig, Windows Defender, TerminalServices LSM & RCM, PowerShell, TaskScheduler, Kernel-PnP)
- **Registry Hives (`hive/`)**: 4 valid `regf`/`hbin` hives (`NTUSER.DAT`, `UsrClass.dat`, `SYSTEM`, `SOFTWARE`)
- **ESE Databases (`srum/`)**: 2 valid `0x89ABCDEF` ESE databases (`SRUDB.dat` with ECC+XOR pages, `DataStore.edb`)
- **Windows Artifacts (`artifacts/`)**: Uncompressed `SCCA v30` Prefetch, compressed `MAM\x04` Prefetch, `[MS-SHLLINK]` `.lnk`, `CFBF` + `DestList v4` `.automaticDestinations-ms`, `setupapi.dev.log`
- **Crash & Posture (`crash/`)**: `MDMP` 4-stream `memory.dmp`, UTF-16LE `Report.wer`, `CBS.log`, `wmi_posture.json`
- **Browser & Media (`browser/`)**: EXIF `II*\0` JPEG, `fMP4`/`m4s` segments, Firefox `cache2`/`places.sqlite`/`cookies.sqlite`/`formhistory.sqlite`/`.jsonlz4`, Safari `Cache.db`/`History.db`/`Bookmarks.plist`, Opera `dcache4.url`/SimpleCache
- **Mail, WPD, Winctl & Net (`mail/`, `wpd/`, `winctl/`, `net/`)**: `outlook.NK2`, MS-CFB `sample_attachment.msg`, EML, `wpd_device_tree.json`, 256B VESA EDID 1.4 + CEA-861, Script/Launch/Audio mocks, 13-packet IPv4+L4 checksummed PCAP, 802.11 RadioTap beacon PCAP, WLAN/BLE mock JSON
- **PE/.NET & Filesystem (`sys_fs/`)**: PE32 DLL with exports & 3-level `.rsrc`, PE32+ `.NET` EXE (`BSJB` `#~`), `usnjrnl_j.bin` (`USN_RECORD_V2`), mod-256 checksummed ATA SMART `.bin`, CSV/TSV/HTML/VCF/JSONL vectors (including formula-injection probes)
- **Negative / Corrupt (`corrupt_dir/`)**: 14 malformed/truncated SQLite, NK2, `.jsonlz4`, `.plist`, PE, EDID, PCAP, EXIF, ATA SMART, and `$UsnJrnl` binaries

---

## 4-Tier 396-Check Matrix (`e2e-tiers`)

| Tier | Checks | Scope Across 34 Feature Groups (236 Items) |
|---|---:|---|
| **Tier 1** | 170 | `cargo check`/`test` per domain crate, CLI `--help` discovery for all 236 items, `mcp --tools` JSON Schema & annotations, live MCP `2024-11-05` `tools/call`, CLI JSON fixtures |
| **Tier 2** | 170 | Missing paths without panic or clap exit-2, corrupt/truncated fixtures, 0-byte input + invalid `--filter`/`--sort` + invalid flags, non-privileged/missing-hw fallbacks, malformed MCP (`-32700`, `-32602`, `-32601`), schema validation parity (`TableProvider` & `ActionCommand`) |
| **Tier 3** | 37 | Pairwise CSV RFC-4180 formula neutralization, SHA-256/512 Merkle `CustodyManifest` verification, MCP `ReadOnlyOnly` `-32003` gates (enforced before `-32602` schema errors), `guap/rollback` contract & `usb-forensics` lockouts, R4 Wi-Fi `<keyMaterial>` redaction checks |
| **Tier 4** | 19 | End-to-end scenarios `T4-S01`..`T4-S19`, including multi-workspace correlations (`Mail2Rust`+`Chrome2Rust`, `Sys2Rust`+`Fs2Rust`), flagship `guap` bundle/custody round-trip, `robocopy2rust`, `mail2mail`, and `ComCtl v6` manifest validation across `-win32` crates |

### Integration Test Suites (`e2e-tiers/tests/`)
- **`schema_and_rollback.rs`**: Verifies `validate_against_schema()` subset coverage, `-32003` precedence before `-32602` across both `ActionCommand` and `TableProvider` dispatch, the `guap/rollback` JSON-RPC contract, and `SuiteWorkbenchHost` / `GuapShellState` undo guards.
- **`tiers_live_smoke.rs`**: Exercises live `TableProvider` direct vs. `guap` bridge schema parity, `--offline --tools` contract parity, downstream runtime/conditional-write `-32003`/`-32602` error preservation, and full live CLI `stage -> approve -> rollback` round-trips with tampered receipt/custody rejection.

---

## Automated 56-Rule R4 Compliance Scanner (`e2e-r4`)

Scans all **13 public GUAP code workspaces** across 5 surfaces and fails closed on any prohibited pattern:
- **Credentials & Plaintext Keys (`R4-CRED-01..02`, `R4-API-CRED-01..08`)**: Blocks `cred2rust`, password/secret dumping, `CryptUnprotectData`, `VaultEnumerateItems`, `CredEnumerateW`, `CredReadW`/`CredReadDomainCredentialsW`, `LsaRetrievePrivateData`, `LsaOpenSecret`, `WLAN_PROFILE_GET_PLAINTEXT_KEY` (`0x0000_0004`), and unredacted `<keyMaterial>`.
- **Injection, Hooking & Process Hollowing (`R4-INJ-01..06`)**: Blocks `CreateRemoteThread`, `NtCreateThreadEx`, `QueueUserAPC`, external-DLL `SetWindowsHookExW`, cross-process `WriteProcessMemory`, `SetThreadContext`, `NtUnmapViewOfSection`/`ZwUnmapViewOfSection`, Detours/minhook/IAT patching, and `RunAsDate`.
- **Retired Legacy Tools (`R4-LEGACY-01..39`)**: Verifies zero overlap with the 39 retired legacy Windows utilities.
- **5 Inspection Surfaces**: Filesystem, Cargo manifests, and multi-language sources/scripts (`.rs`, `.py`, `.ps1`, `.sh`, `.c`, `.h`, `.ts`, `.js`) (`surface_fs`), `syn` Rust AST taint analysis (`rust_ast`), compiled **PE, ELF, and Mach-O** `ASCII` + `UTF-16LE` string scans (`surface_bin`), CLI subcommand probing, and MCP tool schema/callout probing (`surface_cli_mcp`), supporting generic directory exclusions via `--exclude-dir`, `R4_EXCLUDE_DIRS`, or `.r4ignore`, while documenting pre-existing classification-only `R4-BASELINE-CHROME` files.

---

## `guap-e2e` CLI Usage

When checked out alongside the sibling GUAP repositories (`../guap-kit`, `../forensics2rust`, etc.), `guap-e2e` auto-detects the workspace root (override anytime via `--guap-root <PATH>` or `GUAP_ROOT`):

```powershell
# Run the full Tier 1-4 gate + 56-rule R4 compliance scan & write TEST_READY.md
cargo run --offline --bin guap-e2e -- --all --r4-check --write-test-ready TEST_READY.md

# Scope tiers and R4 check to a single workspace, emitting machine-readable JSON
cargo run --offline --bin guap-e2e -- --tier 1 --tier 3 --target net2rust --json

# Run only R4 compliance across the sibling workspace root (with optional generic directory exclusion)
cargo run --offline --bin guap-e2e -- --r4-check --guap-root .. --exclude-dir <dir> --json
```

---

## Building & Testing `guap-e2e`

```powershell
# Fast harness unit & mock tests (deterministic, offline)
cargo check --offline --workspace --tests
cargo test --offline -p e2e-fixtures -p e2e-runner
cargo test --offline -p e2e-tiers --test tiers_catalog --test tiers_mock_e2e
cargo test --offline -p e2e-r4 -- --skip live_guap_workspace_compliance_scan

# Live cross-workspace E2E & compliance tests (across all 13 public GUAP code workspaces)
cargo test --offline --workspace
```

---

## Roadmap: Live-Host & USB-Forensics Verification (Planned)

See the flagship [GUAP Roadmap](https://github.com/adpaolucci/guap/blob/main/ROADMAP.md) for the full Dual-Mode schedule. Planned `guap-e2e` Tier-4 verification additions:

- **Catalog Parity Across Target Modes:** Validate `target_mode` (`live-host` | `offline-artifact` | `dual`) registration across all `326` MCP tools and `10` domain suites.
- **Read-Only Refusal (`-32003`) Enforcement:** Verify all mutating tools fail closed with JSON-RPC `-32003` when executed under `--profile usb-forensics`.
- **Zero-Write Evidence Integrity:** Confirm block-level evidence image checksums remain unchanged before and after `usb_offline_triage` runs, alongside explicit `VOLUME_ENCRYPTED`, `HIBERNATION_ACTIVE`, and `LIVE_ONLY_SKIPPED` handling.

---

## Wiki Documentation

Explore the full [`guap-e2e` Project Wiki](https://github.com/adpaolucci/guap-e2e/wiki):
- [Architecture](https://github.com/adpaolucci/guap-e2e/wiki/Architecture)
- [Synthetic Fixtures (79 Catalog)](https://github.com/adpaolucci/guap-e2e/wiki/Synthetic-Fixtures-79-Catalog)
- [Four-Tier 396-Check Matrix](https://github.com/adpaolucci/guap-e2e/wiki/Four-Tier-396-Check-Matrix)
- [R4 Compliance Scanner (56 Rules)](https://github.com/adpaolucci/guap-e2e/wiki/R4-Compliance-Scanner)
- [CLI Reference & `TEST_READY.md` Gate](https://github.com/adpaolucci/guap-e2e/wiki/CLI-Reference-and-TEST-READY-Gate)
- [Building, Testing & CI/CD](https://github.com/adpaolucci/guap-e2e/wiki/Building-Testing-and-CI-CD)

## License

Licensed under the [**Apache License, Version 2.0**](LICENSE).
