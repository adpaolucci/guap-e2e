use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::SystemTime;

use guap_export::custody::{
    CustodyLeaf, CustodyManifest, EdgeCaseFlag, MountVerification, sha256_hex, sha512_hex,
    try_build_custody_manifest, verify_custody_manifest_strict,
};
use guap_mcp::{
    ActionCommand, ActionRiskLevel, JsonRpcError, McpServerRegistry, McpToolError, PolicyGate,
    PolicyMode,
};
use guap_table::{GuapToolTargetMetadata, OperatingSystem, TargetMode, TargetProfile};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use walkdir::WalkDir;

fn guap_root() -> PathBuf {
    if let Some(env_root) = std::env::var_os("GUAP_ROOT") {
        return PathBuf::from(env_root);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new(".."))
        .to_path_buf()
}

fn newest_source_mtime(dir: &Path) -> Option<SystemTime> {
    if !dir.is_dir() {
        return None;
    }
    let mut newest: Option<SystemTime> = None;
    for entry in WalkDir::new(dir).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if !(name.ends_with(".rs") || name == "Cargo.toml") {
            continue;
        }
        if let Some(mtime) = entry.metadata().ok().and_then(|m| m.modified().ok())
            && newest.is_none_or(|prev| mtime > prev)
        {
            newest = Some(mtime);
        }
    }
    newest
}

fn is_guap_binary_fresh(root: &Path, guap_dir: &Path, bin: &Path) -> bool {
    let Ok(bin_mtime) = std::fs::metadata(bin).and_then(|m| m.modified()) else {
        return false;
    };
    if let Some(src_mtime) = newest_source_mtime(&guap_dir.join("crates"))
        && src_mtime > bin_mtime
    {
        return false;
    }
    if let Some(kit_mtime) = newest_source_mtime(&root.join("guap-kit").join("crates"))
        && kit_mtime > bin_mtime
    {
        return false;
    }
    true
}

fn find_or_build_guap_binary(root: &Path) -> Option<PathBuf> {
    let guap_dir = root.join("guap");
    if !guap_dir.join("Cargo.toml").is_file() {
        return None;
    }
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let debug = guap_dir
        .join("target")
        .join("debug")
        .join(format!("guap{suffix}"));
    if debug.is_file() && is_guap_binary_fresh(root, &guap_dir, &debug) {
        return Some(debug);
    }
    let release = guap_dir
        .join("target")
        .join("release")
        .join(format!("guap{suffix}"));
    if release.is_file() && is_guap_binary_fresh(root, &guap_dir, &release) {
        return Some(release);
    }
    let out = Command::new("cargo")
        .current_dir(&guap_dir)
        .env_remove("CARGO_TARGET_DIR")
        .args(["build", "--offline", "-p", "guap-cli"])
        .output()
        .expect("spawn cargo build for guap-cli");
    assert!(
        out.status.success(),
        "cargo build --offline -p guap-cli failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        debug.is_file(),
        "expected guap binary at {}",
        debug.display()
    );
    Some(debug)
}

#[test]
fn tier1_sibling_metadata_json_target_mode_contract() {
    let root = guap_root();
    let suites = [
        "forensics2rust",
        "fs2rust",
        "sys2rust",
        "winctl2rust",
        "robocopy2rust",
        "net2rust",
        "chrome2rust",
        "mail2rust",
        "android2rust",
        "mail2mail",
    ];

    if let Some(missing) = suites
        .iter()
        .find(|suite| !root.join(suite).join("metadata.json").is_file())
    {
        // Standalone guap-e2e CI checks out only guap-e2e and guap-kit; the sibling
        // contract runs in a full workspace checkout.
        eprintln!(
            "Skipping tier1_sibling_metadata_json_target_mode_contract: sibling suite \'{missing}\' not checked out"
        );
        return;
    }

    let mut validated_suites = 0usize;
    let mut total_tools = 0usize;

    for suite in suites {
        let suite_dir = root.join(suite);
        assert!(
            suite_dir.is_dir(),
            "missing sibling suite directory: {}",
            suite_dir.display()
        );
        let meta_path = suite_dir.join("metadata.json");
        assert!(
            meta_path.is_file(),
            "{suite} directory exists without metadata.json at {}",
            meta_path.display()
        );
        let raw = std::fs::read_to_string(&meta_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", meta_path.display()));
        let doc: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", meta_path.display()));

        // Suite-level GEMSTAGE1130 fields
        assert!(
            doc.get("target_mode").and_then(Value::as_str).is_some(),
            "{suite}/metadata.json missing suite-level target_mode"
        );
        let suite_os = doc
            .get("supported_os")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("{suite}/metadata.json missing suite-level supported_os"));
        assert!(
            !suite_os.is_empty(),
            "{suite}/metadata.json supported_os must be non-empty"
        );
        assert!(
            doc.get("offline_args").and_then(Value::as_array).is_some(),
            "{suite}/metadata.json missing suite-level offline_args"
        );
        assert!(
            doc.get("requires_elevation_live")
                .and_then(Value::as_bool)
                .is_some(),
            "{suite}/metadata.json missing suite-level requires_elevation_live"
        );
        assert!(
            doc.get("unavailable_reason_offline").is_some(),
            "{suite}/metadata.json missing suite-level unavailable_reason_offline key"
        );

        let declared_count = doc
            .get("mcp_tools_count")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("{suite}/metadata.json missing mcp_tools_count"))
            as usize;
        let tools = doc
            .get("tools")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("{suite}/metadata.json missing tools array"));
        assert_eq!(
            tools.len(),
            declared_count,
            "{suite}/metadata.json tools.len() != mcp_tools_count"
        );

        for tool in tools {
            let tool_id = tool
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("<unknown>");
            for req_key in [
                "target_mode",
                "supported_os",
                "offline_args",
                "requires_elevation_live",
                "unavailable_reason_offline",
            ] {
                assert!(
                    tool.get(req_key).is_some(),
                    "{suite}/metadata.json tool '{tool_id}' missing '{req_key}'"
                );
            }

            let meta: GuapToolTargetMetadata = serde_json::from_value(tool.clone())
                .unwrap_or_else(|e| {
                    panic!("{suite}/metadata.json tool '{tool_id}' failed GuapToolTargetMetadata deserialization: {e}")
                });
            assert!(
                !meta.supported_os.is_empty(),
                "{suite} tool '{tool_id}' has empty supported_os"
            );
            assert!(meta.supported_os.iter().all(|os| matches!(
                os,
                OperatingSystem::Windows | OperatingSystem::Linux | OperatingSystem::Macos
            )));

            match meta.target_mode {
                TargetMode::Dual | TargetMode::OfflineArtifact => {
                    assert!(
                        meta.is_available_in(TargetProfile::UsbForensics),
                        "{suite} tool '{tool_id}' must be available in UsbForensics"
                    );
                    assert!(
                        !meta.offline_args.is_empty(),
                        "{suite} dual/offline tool '{tool_id}' must declare non-empty offline_args"
                    );
                    assert!(
                        meta.unavailable_reason_offline.is_none(),
                        "{suite} dual/offline tool '{tool_id}' must have null unavailable_reason_offline"
                    );
                }
                TargetMode::LiveHost => {
                    assert!(
                        meta.is_available_in(TargetProfile::LiveHost),
                        "{suite} live-host tool '{tool_id}' must be available in LiveHost"
                    );
                    assert!(
                        !meta.is_available_in(TargetProfile::UsbForensics),
                        "{suite} live-host tool '{tool_id}' must NOT be available in UsbForensics"
                    );
                    assert!(
                        meta.offline_args.is_empty(),
                        "{suite} live-host tool '{tool_id}' must have empty offline_args"
                    );
                    assert!(
                        meta.unavailable_reason_offline
                            .as_deref()
                            .is_some_and(|r| !r.trim().is_empty()),
                        "{suite} live-host tool '{tool_id}' must explain unavailable_reason_offline"
                    );
                }
            }
            total_tools += 1;
        }
        validated_suites += 1;
    }

    if validated_suites > 0 {
        assert_eq!(
            validated_suites, 10,
            "expected all 10 sibling domain suites"
        );
        assert_eq!(
            total_tools, 329,
            "expected the complete 329-tool sibling catalog"
        );
    }
}

struct TestWriteAction {
    id: &'static str,
    risk: ActionRiskLevel,
}

impl ActionCommand for TestWriteAction {
    fn command_id(&self) -> &'static str {
        self.id
    }

    fn description(&self) -> &'static str {
        "Synthetic forensic-lock test action"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        self.risk
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "output_dir": { "type": "string" }
            }
        })
    }

    fn execute(&self, args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({ "executed": self.id, "args": args }))
    }
}

#[test]
fn tier3_usb_forensics_refuses_every_mutating_sibling_action() {
    let root = guap_root();
    let suites = [
        "forensics2rust",
        "fs2rust",
        "sys2rust",
        "winctl2rust",
        "robocopy2rust",
        "net2rust",
        "chrome2rust",
        "mail2rust",
        "android2rust",
        "mail2mail",
    ];
    if let Some(missing) = suites
        .iter()
        .find(|suite| !root.join(suite).join("metadata.json").is_file())
    {
        // Standalone guap-e2e CI checks out only guap-e2e and guap-kit; the sibling
        // contract runs in a full workspace checkout.
        eprintln!(
            "Skipping tier3_usb_forensics_refuses_every_mutating_sibling_action: sibling suite \'{missing}\' not checked out"
        );
        return;
    }
    let mut mutating_ids = Vec::new();

    for suite in suites {
        let meta_path = root.join(suite).join("metadata.json");
        let raw = std::fs::read_to_string(&meta_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", meta_path.display()));
        let doc: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", meta_path.display()));
        let tools = doc["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("{suite}/metadata.json missing tools array"));
        for tool in tools {
            if tool["is_mutating"].as_bool() == Some(true) {
                let id = tool["id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{suite}/metadata.json mutating tool missing id"));
                mutating_ids.push((suite, id.to_string()));
            }
        }
    }

    assert_eq!(
        mutating_ids.len(),
        79,
        "expected the complete sibling mutating-action set"
    );

    let mut registry = McpServerRegistry::new_forensic_locked(vec![root.join("evidence_ro")]);
    for (_suite, id) in &mutating_ids {
        registry.register_action(Arc::new(TestWriteAction {
            id: Box::leak(id.clone().into_boxed_str()),
            risk: ActionRiskLevel::Mutating,
        }));
    }

    for (suite, id) in mutating_ids {
        let resp = registry
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": id,
                    "arguments": { "dry_run": true }
                }
            }))
            .unwrap();
        assert_eq!(
            resp.pointer("/error/code"),
            Some(&json!(JsonRpcError::POLICY_DENIED)),
            "USB-forensics must refuse mutating sibling action {suite}/{id}: {resp}"
        );
    }
}

#[test]
fn tier2_forensic_lock_enforces_minus_32003_on_escalation_and_protected_roots() {
    let tmp = TempDir::new().unwrap();
    let evidence_root = tmp.path().join("evidence_ro");
    let custody_dir = tmp.path().join("custody_rw");
    std::fs::create_dir_all(evidence_root.join("Windows/System32/config")).unwrap();
    std::fs::create_dir_all(&custody_dir).unwrap();

    let mut gate = PolicyGate::new_forensic_locked(vec![evidence_root.clone()]);
    assert_eq!(gate.mode(), PolicyMode::ReadOnlyOnly);
    assert!(gate.is_forensic_locked());

    // Escalation attempts must fail with JSON-RPC -32003
    for mode in [PolicyMode::DryRunOnly, PolicyMode::AllowMutating] {
        let err = gate.set_mode(mode).unwrap_err();
        assert_eq!(err.code, JsonRpcError::POLICY_DENIED);
        assert_eq!(gate.mode(), PolicyMode::ReadOnlyOnly);
    }

    // Protected evidence root write checks must fail with -32003
    let ev_target = evidence_root.join("Windows/System32/config/SYSTEM");
    let prot_err = gate.validate_write_paths(&[ev_target]).unwrap_err();
    assert_eq!(prot_err.code, JsonRpcError::POLICY_DENIED);

    // Separate custody dir write check passes
    gate.validate_write_paths(&[custody_dir.join("CustodyManifest.json")])
        .unwrap();

    // Mutating tool metadata must be rejected under ReadOnlyOnly
    let mutating_meta = GuapToolTargetMetadata {
        target_mode: TargetMode::Dual,
        is_mutating: true,
        offline_args: vec!["--output".to_string()],
        supported_os: vec![OperatingSystem::Windows, OperatingSystem::Linux],
        ..Default::default()
    };
    let exec_err = gate.validate_execution(&mutating_meta, &[]).unwrap_err();
    assert_eq!(exec_err.code, JsonRpcError::POLICY_DENIED);

    // McpServerRegistry forensic lock enforcement via JSON-RPC
    let mut registry = McpServerRegistry::new_forensic_locked(vec![evidence_root.clone()]);
    assert_eq!(
        registry
            .try_set_policy(PolicyMode::AllowMutating)
            .unwrap_err()
            .code,
        JsonRpcError::POLICY_DENIED
    );
    registry.register_action(Arc::new(TestWriteAction {
        id: "test_mutating_op",
        risk: ActionRiskLevel::Mutating,
    }));
    registry.register_action(Arc::new(TestWriteAction {
        id: "test_readonly_export_op",
        risk: ActionRiskLevel::ReadOnly,
    }));

    // Mutating tool call blocked with -32003 even when dry_run=true
    let mut_resp = registry
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "test_mutating_op",
                "arguments": { "dry_run": true, "output_dir": custody_dir.to_string_lossy() }
            }
        }))
        .unwrap();
    assert_eq!(
        mut_resp.pointer("/error/code"),
        Some(&json!(JsonRpcError::POLICY_DENIED))
    );

    // Read-only tool writing output_dir inside protected evidence_root blocked with -32003
    let ev_write_resp = registry
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "test_readonly_export_op",
                "arguments": { "output_dir": evidence_root.join("nested").to_string_lossy() }
            }
        }))
        .unwrap();
    assert_eq!(
        ev_write_resp.pointer("/error/code"),
        Some(&json!(JsonRpcError::POLICY_DENIED))
    );

    // Read-only tool writing to separate custody_dir succeeds
    let cu_write_resp = registry
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "test_readonly_export_op",
                "arguments": { "output_dir": custody_dir.to_string_lossy() }
            }
        }))
        .unwrap();
    assert_eq!(
        cu_write_resp.pointer("/result/isError"),
        Some(&json!(false))
    );
}

#[test]
fn tier3_mount_verification_edge_flags_and_custody_chaining() {
    let strict_mount = MountVerification {
        block_device: "/dev/nvme0n1p3".to_string(),
        fs_type: "ntfs".to_string(),
        mount_flags: vec![
            "ro".to_string(),
            "noatime".to_string(),
            "nodev".to_string(),
            "noexec".to_string(),
            "nosuid".to_string(),
        ],
        is_read_only_verified: true,
    };
    assert!(strict_mount.has_strict_forensic_flags());

    for missing in ["ro", "noatime", "nodev", "noexec", "nosuid"] {
        let filtered: Vec<String> = strict_mount
            .mount_flags
            .iter()
            .filter(|f| f.as_str() != missing)
            .cloned()
            .collect();
        let weak = MountVerification {
            mount_flags: filtered,
            ..strict_mount.clone()
        };
        assert!(
            !weak.has_strict_forensic_flags(),
            "missing '{missing}' must fail has_strict_forensic_flags()"
        );
    }
    let unverified = MountVerification {
        is_read_only_verified: false,
        ..strict_mount.clone()
    };
    assert!(!unverified.has_strict_forensic_flags());

    let parent = try_build_custody_manifest(
        "guap-preboot-baseline",
        "0.1.0",
        vec![CustodyLeaf {
            index: 0,
            path: "preboot.json".to_string(),
            size_bytes: 12,
            sha256: sha256_hex(b"preboot-data"),
            sha512: sha512_hex(b"preboot-data"),
        }],
    )
    .unwrap();
    verify_custody_manifest_strict(&parent).unwrap();

    let mut child = try_build_custody_manifest(
        "guap.runbook.usb_offline_triage",
        "0.1.0",
        vec![CustodyLeaf {
            index: 0,
            path: "usb_offline_triage_summary.json".to_string(),
            size_bytes: 24,
            sha256: sha256_hex(b"usb-offline-triage-data!"),
            sha512: sha512_hex(b"usb-offline-triage-data!"),
        }],
    )
    .unwrap();
    child.target_profile = TargetProfile::UsbForensics;
    child.mount_verification = Some(strict_mount);
    child.edge_case_flags = vec![
        EdgeCaseFlag::VolumeEncrypted,
        EdgeCaseFlag::HibernationActive,
        EdgeCaseFlag::LiveOnlySkipped,
    ];

    assert!(!child.verify_parent_link(&parent));
    child.chain_from_parent(&parent);
    assert!(child.verify_parent_link(&parent));
    verify_custody_manifest_strict(&child).unwrap();

    // JSON round-trip preserves additive forensic fields & link verification
    let encoded = serde_json::to_vec(&child).unwrap();
    let decoded: CustodyManifest = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded.target_profile, TargetProfile::UsbForensics);
    assert_eq!(decoded.edge_case_flags.len(), 3);
    assert!(decoded.verify_parent_link(&parent));
    verify_custody_manifest_strict(&decoded).unwrap();

    // Tamper detection: SHA-256 parent link, SHA-512 parent link, and metadata Merkle root
    let mut bad_256 = decoded.clone();
    bad_256.parent_manifest_sha256 = Some(sha256_hex(b"tampered"));
    assert!(!bad_256.verify_parent_link(&parent));

    let mut bad_512 = decoded.clone();
    bad_512.parent_manifest_sha512 = Some(sha512_hex(b"tampered"));
    assert!(!bad_512.verify_parent_link(&parent));

    let mut bad_meta = decoded;
    bad_meta.metadata_merkle_root_sha256 = Some(sha256_hex(b"tampered-meta"));
    assert!(verify_custody_manifest_strict(&bad_meta).is_err());
}

fn snapshot_tree_hashes(root: &Path) -> BTreeMap<PathBuf, (u64, String)> {
    let mut map = BTreeMap::new();
    for entry in WalkDir::new(root).sort_by_file_name() {
        let entry = entry.unwrap();
        let rel = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
        if rel.as_os_str().is_empty() {
            continue;
        }
        if entry.file_type().is_dir() {
            map.insert(rel.to_path_buf(), (0, "directory".to_string()));
        } else if entry.file_type().is_symlink() {
            let target = std::fs::read_link(entry.path()).unwrap();
            let target_bytes = target.to_string_lossy().as_bytes().to_vec();
            let digest = hex::encode(Sha256::digest(&target_bytes));
            map.insert(
                rel.to_path_buf(),
                (target_bytes.len() as u64, format!("symlink:{digest}")),
            );
        } else if entry.file_type().is_file() {
            let bytes = std::fs::read(entry.path()).unwrap();
            let digest = hex::encode(Sha256::digest(&bytes));
            map.insert(rel.to_path_buf(), (bytes.len() as u64, digest));
        }
    }
    map
}

#[test]
fn tier4_s17_zero_write_evidence_integrity_and_write_separation() {
    let root = guap_root();
    let Some(guap_bin) = find_or_build_guap_binary(&root) else {
        eprintln!(
            "Skipping T4-S17 live guap binary test: sibling guap workspace not found at {}",
            root.display()
        );
        return;
    };

    let tmp = TempDir::new().unwrap();
    let evidence_root = tmp.path().join("evidence_disk");
    let custody_dir = tmp.path().join("custody_usb");
    let state_dir = tmp.path().join("state");

    let config_dir = evidence_root.join("Windows/System32/config");
    let evtx_dir = evidence_root.join("Windows/System32/winevt/Logs");
    let chrome_dir =
        evidence_root.join("Users/Examiner/AppData/Local/Google/Chrome/User Data/Default");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&evtx_dir).unwrap();
    std::fs::create_dir_all(&chrome_dir).unwrap();
    std::fs::create_dir_all(&custody_dir).unwrap();

    std::fs::write(config_dir.join("SYSTEM"), b"regf-synthetic-system-hive").unwrap();
    std::fs::write(config_dir.join("SOFTWARE"), b"regf-synthetic-software-hive").unwrap();
    std::fs::write(evtx_dir.join("System.evtx"), b"ElfFile\x00synthetic-evtx").unwrap();
    std::fs::write(chrome_dir.join("History"), b"SQLite format 3\0synthetic").unwrap();
    std::fs::write(evidence_root.join("hiberfil.sys"), b"HIBR-synthetic").unwrap();

    let before_hashes = snapshot_tree_hashes(&evidence_root);
    let evidence_file_count = before_hashes
        .values()
        .filter(|(_, digest)| digest != "directory" && !digest.starts_with("symlink:"))
        .count();
    assert_eq!(evidence_file_count, 5);

    let out = Command::new(&guap_bin)
        .args([
            "--offline",
            "--state-dir",
            &state_dir.to_string_lossy(),
            "--profile",
            "usb-forensics",
            "--evidence-root",
            &evidence_root.to_string_lossy(),
            "--custody-dir",
            &custody_dir.to_string_lossy(),
            "runbook",
            "run",
            "usb_offline_triage",
            "--json",
        ])
        .output()
        .expect("run guap usb_offline_triage");
    // A temp dir is never a verified read-only (ro,noatime,nodev,noexec,nosuid) mount, so
    // Runbook #7 must fail closed: refuse to start, write no custody manifest, and leave the
    // evidence untouched. The verified-mount success path (including the HibernationActive
    // flag and strict manifest verification) is covered in guap-runbooks with an injected
    // mount table.
    assert!(
        !out.status.success(),
        "usb_offline_triage must refuse an unverified evidence mount: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // T4-S17 zero-write guarantee: every evidence file must remain byte-for-byte identical
    let after_hashes = snapshot_tree_hashes(&evidence_root);
    assert_eq!(
        before_hashes, after_hashes,
        "T4-S17 VIOLATION: evidence_root mutated during usb_offline_triage"
    );
    assert!(
        !custody_dir.join("CustodyManifest.json").exists(),
        "a refused triage must not write CustodyManifest.json"
    );

    // Write-separation rejection when --custody-dir is inside --evidence-root
    let bad_custody = evidence_root.join("nested_custody_forbidden");
    let bad_out = Command::new(&guap_bin)
        .args([
            "--offline",
            "--state-dir",
            &state_dir.to_string_lossy(),
            "--profile",
            "usb-forensics",
            "--evidence-root",
            &evidence_root.to_string_lossy(),
            "--custody-dir",
            &bad_custody.to_string_lossy(),
            "runbook",
            "run",
            "usb_offline_triage",
        ])
        .output()
        .expect("run guap write-separation negative check");
    assert!(
        !bad_out.status.success(),
        "expected write-separation violation when --custody-dir is inside --evidence-root"
    );
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_stderr.contains("Write separation violation"),
        "expected 'Write separation violation' in stderr, got: {bad_stderr}"
    );
    assert!(
        !bad_custody.exists(),
        "forbidden nested custody dir must not be created"
    );
    assert_eq!(before_hashes, snapshot_tree_hashes(&evidence_root));

    // usb-forensics approvals rollback must also fail closed with zero writes to evidence_root
    let rb_out = Command::new(&guap_bin)
        .args([
            "--offline",
            "--state-dir",
            &state_dir.to_string_lossy(),
            "--profile",
            "usb-forensics",
            "--evidence-root",
            &evidence_root.to_string_lossy(),
            "--custody-dir",
            &custody_dir.to_string_lossy(),
            "approvals",
            "rollback",
            "test-card",
            "--json",
        ])
        .output()
        .expect("run guap usb-forensics approvals rollback");
    assert!(
        !rb_out.status.success(),
        "guap --profile usb-forensics approvals rollback unexpectedly succeeded"
    );
    assert_ne!(
        rb_out.status.code(),
        Some(2),
        "approvals rollback must be recognized by CLI (not clap exit-2): {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    let rb_diag = format!(
        "{} {}",
        String::from_utf8_lossy(&rb_out.stderr),
        String::from_utf8_lossy(&rb_out.stdout)
    )
    .to_ascii_lowercase();
    assert!(
        rb_diag.contains("usbforensics")
            || rb_diag.contains("policy")
            || rb_diag.contains("disabled")
            || rb_diag.contains("-32003"),
        "expected UsbForensics lockout diagnostic, got: {rb_diag}"
    );
    assert_eq!(
        before_hashes,
        snapshot_tree_hashes(&evidence_root),
        "evidence_root mutated during usb-forensics approvals rollback lockout"
    );
}
