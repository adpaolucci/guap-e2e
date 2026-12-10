use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use e2e_fixtures::materialize_all;
use e2e_tiers::export_verify::{
    verify_csv_formula_neutralization_min_rows, verify_custody_manifest,
};
use e2e_tiers::mcp_client::McpSession;
use e2e_tiers::{TargetWorkspace, Tier, TierRunConfig, run_tiers};
use serde_json::{Value, json};
use tempfile::TempDir;

fn newest_source_mtime(dir: &Path) -> Option<SystemTime> {
    if !dir.is_dir() {
        return None;
    }
    let mut newest: Option<SystemTime> = None;
    for entry in walkdir::WalkDir::new(dir).into_iter().flatten() {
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

fn is_ws_binary_fresh(root: &Path, ws_dir: &Path, bin: &Path) -> bool {
    let Ok(bin_mtime) = std::fs::metadata(bin).and_then(|m| m.modified()) else {
        return false;
    };
    let ws_crates = ws_dir.join("crates");
    if let Some(src_mtime) = newest_source_mtime(&ws_crates)
        && src_mtime > bin_mtime
    {
        return false;
    }
    let kit_crates = root.join("guap-kit").join("crates");
    if let Some(kit_mtime) = newest_source_mtime(&kit_crates)
        && kit_mtime > bin_mtime
    {
        return false;
    }
    true
}

fn is_binary_fresh_for_workspace(root: &Path, ws: TargetWorkspace, bin: &Path) -> bool {
    is_ws_binary_fresh(root, &root.join(ws.dir_name()), bin)
}

fn guap_root() -> PathBuf {
    if let Some(env_root) = std::env::var_os("GUAP_ROOT") {
        return PathBuf::from(env_root);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap_or_else(|| std::path::Path::new(".."))
        .to_path_buf()
}

fn find_or_build_binary(root: &Path, ws_dir: &Path, bin_name: &str, pkg: &str) -> PathBuf {
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let debug = ws_dir
        .join("target")
        .join("debug")
        .join(format!("{bin_name}{suffix}"));
    if debug.is_file() && is_ws_binary_fresh(root, ws_dir, &debug) {
        return debug;
    }
    let release = ws_dir
        .join("target")
        .join("release")
        .join(format!("{bin_name}{suffix}"));
    if release.is_file() && is_ws_binary_fresh(root, ws_dir, &release) {
        return release;
    }
    let out = Command::new("cargo")
        .current_dir(ws_dir)
        .env_remove("CARGO_TARGET_DIR")
        .args(["build", "--offline", "-p", pkg])
        .output()
        .expect("spawn cargo build");
    assert!(
        out.status.success(),
        "cargo build --offline -p {pkg} in {} failed: {}",
        ws_dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(debug.is_file(), "expected binary at {}", debug.display());
    debug
}

#[test]
fn test_live_smoke_guap_kit_unbuilt_and_built_suites_via_run_tiers() {
    let root = guap_root();
    if !root.join("guap-kit/Cargo.toml").is_file() {
        eprintln!(
            "Skipping live smoke: GUAP repo not found at {}",
            root.display()
        );
        return;
    }

    let fix_tmp = TempDir::new().unwrap();
    let fixtures = materialize_all(fix_tmp.path()).unwrap();

    // 1) GuapKit static contracts + meta gate (skip_cargo_build=true so GUAP is not mutated/built)
    let kit_report = run_tiers(&TierRunConfig {
        guap_root: root.clone(),
        fixtures: fixtures.clone(),
        tiers: Tier::all(),
        target: TargetWorkspace::GuapKit,
        skip_cargo_build: true,
    })
    .unwrap();
    let kit_fails: Vec<_> = kit_report
        .results
        .iter()
        .filter(|r| !r.passed && !r.skipped)
        .map(|r| format!("{}: {}", r.id, r.message))
        .collect();
    assert!(
        kit_fails.is_empty(),
        "GuapKit failures:\n{}",
        kit_fails.join("\n")
    );
    assert!(
        kit_report.passed >= 6,
        "Expected GuapKit static+meta checks to pass, got {}",
        kit_report.passed
    );

    if !root.join("forensics2rust/Cargo.toml").is_file() {
        eprintln!(
            "Skipping built-suite live smoke: sibling suites not present under {}",
            root.display()
        );
        return;
    }

    // 2) Built suites executed strictly end-to-end through run_tiers(Tier::all())
    let probe_session = e2e_tiers::workspace::WorkspaceSession::new(root.clone(), true);
    for ws in [
        TargetWorkspace::Guap,
        TargetWorkspace::Robocopy2Rust,
        TargetWorkspace::Mail2Mail,
        TargetWorkspace::Forensics2Rust,
        TargetWorkspace::Chrome2Rust,
        TargetWorkspace::Mail2Rust,
        TargetWorkspace::Android2Rust,
        TargetWorkspace::Winctl2Rust,
        TargetWorkspace::Net2Rust,
        TargetWorkspace::Sys2Rust,
        TargetWorkspace::Fs2Rust,
    ] {
        if ws.is_python_workspace() {
            if !probe_session.is_workspace_present(ws) {
                continue;
            }
        } else {
            let Some(bin) = probe_session.find_existing_binary(ws) else {
                eprintln!(
                    "Skipping unbuilt suite {:?} live smoke (no target/debug or target/release binary)",
                    ws
                );
                continue;
            };
            if !is_binary_fresh_for_workspace(&root, ws, &bin) {
                eprintln!(
                    "Skipping stale pre-built binary for {:?} ({}) older than workspace/guap-kit sources",
                    ws,
                    bin.display()
                );
                continue;
            }
        }
        let report = run_tiers(&TierRunConfig {
            guap_root: root.clone(),
            fixtures: fixtures.clone(),
            tiers: Tier::all(),
            target: ws,
            skip_cargo_build: true,
        })
        .unwrap();
        let fails: Vec<_> = report
            .results
            .iter()
            .filter(|r| !r.passed && !r.skipped)
            .map(|r| format!("{}: {}", r.id, r.message))
            .collect();
        assert!(
            fails.is_empty(),
            "{:?} live run_tiers failures:\n{}",
            ws,
            fails.join("\n")
        );
        assert!(
            report.passed >= 8
                && report
                    .results
                    .iter()
                    .filter(|r| r.skipped)
                    .all(|r| r.id.ends_with("-01")),
            "{:?} live run_tiers expected all checks to pass without skips, got passed={} skipped={} total={}",
            ws,
            report.passed,
            report.skipped,
            report.total
        );
    }
}

#[test]
fn appliance_and_robocopy_live_smoke() {
    let root = guap_root();
    let guap_dir = root.join("guap");
    let robo_dir = root.join("robocopy2rust");
    if !guap_dir.join("Cargo.toml").is_file() || !robo_dir.join("Cargo.toml").is_file() {
        eprintln!(
            "Skipping appliance_and_robocopy_live_smoke: sibling workspaces not present under {}",
            root.display()
        );
        return;
    }

    // 1) robocopy2rust CLI mcp --tools + live MCP JSON-RPC contract
    let robo_bin = find_or_build_binary(&root, &robo_dir, "robocopy2rust", "robocopy2rust-cli");
    let robo_tools_out = Command::new(&robo_bin)
        .args(["mcp", "--tools"])
        .output()
        .unwrap();
    assert!(
        robo_tools_out.status.success(),
        "robocopy2rust mcp --tools failed: {}",
        String::from_utf8_lossy(&robo_tools_out.stderr)
    );
    let robo_tools: Vec<Value> = serde_json::from_slice(&robo_tools_out.stdout).unwrap();
    assert_eq!(robo_tools.len(), 9);
    for t in &robo_tools {
        let ann = t.get("annotations").and_then(Value::as_object).unwrap();
        assert!(ann.get("readOnlyHint").and_then(Value::as_bool).is_some());
        assert!(
            ann.get("destructiveHint")
                .and_then(Value::as_bool)
                .is_some()
        );
    }

    let mut robo_mcp = McpSession::spawn(&robo_bin, &["mcp"], &[]).unwrap();
    robo_mcp.initialize().unwrap();
    let robo_listed = robo_mcp.tools_list().unwrap();
    assert_eq!(robo_listed.len(), 9);
    let presets_resp = robo_mcp
        .tools_call("robocopy2rust_presets", json!({}))
        .unwrap();
    assert_eq!(presets_resp["result"]["isError"], json!(false));
    let bad_json = robo_mcp.send_raw_line_and_read("{bad json").unwrap();
    assert_eq!(bad_json.pointer("/error/code"), Some(&json!(-32700)));
    let bad_args = robo_mcp
        .tools_call("robocopy2rust_presets", json!("not_object"))
        .unwrap();
    assert_eq!(bad_args.pointer("/error/code"), Some(&json!(-32602)));
    let unknown_tool = robo_mcp
        .tools_call("__nonexistent_robo_tool", json!({}))
        .unwrap();
    assert_eq!(unknown_tool.pointer("/error/code"), Some(&json!(-32601)));
    let safety_resp = robo_mcp
        .tools_call(
            "robocopy2rust_run",
            json!({
                "preset": "exact-mirror",
                "source": "C:\\Src",
                "destination": "D:\\Dst"
            }),
        )
        .unwrap();
    assert_eq!(safety_resp.pointer("/error/code"), Some(&json!(-32003)));
    let safety_msg = safety_resp
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        safety_msg.contains("SAFETY REFUSAL"),
        "expected SAFETY REFUSAL in -32003 error message, got {safety_resp}"
    );
    robo_mcp.close().unwrap();

    // 2) guap appliance CLI + CSV/Merkle + compact 6-meta-tool MCP + portable bundle round-trip
    let guap_bin = find_or_build_binary(&root, &guap_dir, "guap", "guap-cli");
    let state_tmp = TempDir::new().unwrap();
    let state_dir = state_tmp.path().join("state");
    let state_str = state_dir.display().to_string();

    let st_out = Command::new(&guap_bin)
        .args(["--offline", "--state-dir", &state_str, "status", "--json"])
        .output()
        .unwrap();
    assert!(
        st_out.status.success(),
        "guap status --json failed: {}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    let st_val: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert!(st_val.get("appliance").is_some());
    assert!(st_val.get("suites").is_some());

    let suites_csv = Command::new(&guap_bin)
        .args([
            "--offline",
            "--state-dir",
            &state_str,
            "suites",
            "--format",
            "csv",
        ])
        .output()
        .unwrap();
    assert!(
        suites_csv.status.success(),
        "guap suites --format csv failed: {}",
        String::from_utf8_lossy(&suites_csv.stderr)
    );
    verify_csv_formula_neutralization_min_rows(&suites_csv.stdout, &[], 10).unwrap();

    let guap_tools_out = Command::new(&guap_bin)
        .args(["--offline", "--state-dir", &state_str, "mcp", "--tools"])
        .output()
        .unwrap();
    assert!(guap_tools_out.status.success());
    let guap_tools: Vec<Value> = serde_json::from_slice(&guap_tools_out.stdout).unwrap();
    let compact_len = serde_json::to_string(&guap_tools).unwrap().len();
    assert!(
        compact_len < 4800,
        "guap 6 meta-tools exceeded prompt budget: {compact_len} compact bytes"
    );
    assert_eq!(guap_tools.len(), 6);
    for t in &guap_tools {
        assert!(t.get("annotations").and_then(Value::as_object).is_some());
    }

    let mut guap_mcp = McpSession::spawn(
        &guap_bin,
        &["--offline", "--state-dir", &state_str, "mcp"],
        &[],
    )
    .unwrap();
    guap_mcp.initialize().unwrap();
    assert_eq!(guap_mcp.tools_list().unwrap().len(), 6);
    let host_summary = guap_mcp.tools_call("guap_host_summary", json!({})).unwrap();
    assert_eq!(host_summary["result"]["isError"], json!(false));
    let find_tools = guap_mcp
        .tools_call("guap_find_tools", json!({ "query": "process" }))
        .unwrap();
    assert_eq!(find_tools["result"]["isError"], json!(false));
    let mut_blocked = guap_mcp
        .tools_call(
            "guap_call_readonly",
            json!({ "tool": "sys2rust/service_set_start_mode" }),
        )
        .unwrap();
    assert_eq!(mut_blocked.pointer("/error/code"), Some(&json!(-32003)));
    let staged = guap_mcp
        .tools_call(
            "guap_stage_fix",
            json!({
                "tool": "sys2rust/service_set_start_mode",
                "arguments": { "target": "Fax" },
                "rationale": "test",
                "rollback_hint": "undo"
            }),
        )
        .unwrap();
    assert_eq!(staged["result"]["isError"], json!(false));
    let staged_text = staged["result"]["content"][0]["text"].as_str().unwrap();
    let staged_val: Value = serde_json::from_str(staged_text).unwrap();
    assert_eq!(staged_val["staged"], json!(true));
    assert_eq!(
        guap_mcp
            .send_raw_line_and_read("{bad json")
            .unwrap()
            .pointer("/error/code"),
        Some(&json!(-32700))
    );
    assert_eq!(
        guap_mcp
            .tools_call("guap_find_tools", json!("not_object"))
            .unwrap()
            .pointer("/error/code"),
        Some(&json!(-32602))
    );
    assert_eq!(
        guap_mcp
            .tools_call("__nonexistent_guap_tool", json!({}))
            .unwrap()
            .pointer("/error/code"),
        Some(&json!(-32601))
    );
    guap_mcp.close().unwrap();

    let bundle_dir = state_tmp.path().join("bundle");
    let bundle_str = bundle_dir.display().to_string();
    let create_out = Command::new(&guap_bin)
        .args([
            "--offline",
            "--state-dir",
            &state_str,
            "bundle",
            "create",
            "--out",
            &bundle_str,
        ])
        .output()
        .unwrap();
    assert!(
        create_out.status.success(),
        "guap bundle create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let verify_out = Command::new(&guap_bin)
        .args([
            "--offline",
            "--state-dir",
            &state_str,
            "bundle",
            "verify",
            "--dir",
            &bundle_str,
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "guap bundle verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let manifest_bytes = std::fs::read(bundle_dir.join("portable-manifest.custody.json")).unwrap();
    verify_custody_manifest(&manifest_bytes, false).unwrap();
}

#[test]
fn all_suites_mcp_annotations_and_jsonrpc_contract() {
    #[derive(Clone, Copy)]
    struct SuiteMcpContractSpec {
        dir_name: &'static str,
        bin_name: &'static str,
        pkg_name: &'static str,
        extra_args: &'static [&'static str],
        expected_total: usize,
        expected_ro: usize,
        expected_mut: usize,
    }

    let root = guap_root();
    let specs = [
        SuiteMcpContractSpec {
            dir_name: "chrome2rust",
            bin_name: "chrome2rust-mcp",
            pkg_name: "chrome2rust-mcp",
            extra_args: &[],
            expected_total: 29,
            expected_ro: 27,
            expected_mut: 2,
        },
        SuiteMcpContractSpec {
            dir_name: "android2rust",
            bin_name: "android2rust-mcp",
            pkg_name: "android2rust-mcp",
            extra_args: &[],
            expected_total: 13,
            expected_ro: 9,
            expected_mut: 4,
        },
        SuiteMcpContractSpec {
            dir_name: "mail2rust",
            bin_name: "mail2rust-mcp",
            pkg_name: "mail2rust-mcp",
            extra_args: &[],
            expected_total: 15,
            expected_ro: 8,
            expected_mut: 7,
        },
        SuiteMcpContractSpec {
            dir_name: "robocopy2rust",
            bin_name: "robocopy2rust-mcp",
            pkg_name: "robocopy2rust-mcp",
            extra_args: &[],
            expected_total: 9,
            expected_ro: 6,
            expected_mut: 3,
        },
    ];

    for spec in specs {
        if !root.join(spec.dir_name).join("Cargo.toml").is_file() {
            eprintln!(
                "Skipping all_suites_mcp_annotations_and_jsonrpc_contract: missing {}",
                spec.dir_name
            );
            return;
        }
    }

    for SuiteMcpContractSpec {
        dir_name,
        bin_name,
        pkg_name,
        extra_args,
        expected_total,
        expected_ro,
        expected_mut,
    } in specs
    {
        let ws_dir = root.join(dir_name);
        let bin = find_or_build_binary(&root, &ws_dir, bin_name, pkg_name);
        let mut sess = McpSession::spawn(&bin, extra_args, &[]).unwrap();
        sess.initialize().unwrap();

        let tools = sess.tools_list().unwrap();
        assert_eq!(
            tools.len(),
            expected_total,
            "{dir_name} tool count mismatch"
        );
        let mut ro_count = 0usize;
        let mut mut_count = 0usize;
        for t in &tools {
            let ann = t
                .get("annotations")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("{dir_name} tool '{}' missing annotations", t["name"]));
            let ro = ann
                .get("readOnlyHint")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| {
                    panic!("{dir_name} tool '{}' missing bool readOnlyHint", t["name"])
                });
            assert!(
                ann.get("destructiveHint")
                    .and_then(Value::as_bool)
                    .is_some(),
                "{dir_name} tool '{}' missing bool destructiveHint",
                t["name"]
            );
            if ro {
                ro_count += 1;
            } else {
                mut_count += 1;
            }
        }
        assert_eq!(
            ro_count, expected_ro,
            "{dir_name} RO annotation count mismatch"
        );
        assert_eq!(
            mut_count, expected_mut,
            "{dir_name} Mut annotation count mismatch"
        );

        let bad_json = sess.send_raw_line_and_read("{bad json").unwrap();
        assert_eq!(
            bad_json.pointer("/error/code"),
            Some(&json!(-32700)),
            "{dir_name} parse error"
        );

        let first_tool = tools[0]["name"].as_str().unwrap();
        let bad_args = sess.tools_call(first_tool, json!("not_object")).unwrap();
        assert_eq!(
            bad_args.pointer("/error/code"),
            Some(&json!(-32602)),
            "{dir_name} -32602 check"
        );

        let unknown = sess
            .tools_call("__nonexistent_contract_tool", json!({}))
            .unwrap();
        assert_eq!(
            unknown.pointer("/error/code"),
            Some(&json!(-32601)),
            "{dir_name} -32601 check"
        );

        sess.close().unwrap();
    }
}

#[test]
fn table_provider_direct_vs_guap_bridge_schema_parity() {
    let root = guap_root();
    for dir in ["guap", "sys2rust", "net2rust", "winctl2rust", "fs2rust"] {
        if !root.join(dir).join("Cargo.toml").is_file() {
            eprintln!("Skipping table_provider_direct_vs_guap_bridge_schema_parity: missing {dir}");
            return;
        }
    }

    let guap_bin = find_or_build_binary(&root, &root.join("guap"), "guap", "guap-cli");
    let sys_bin = find_or_build_binary(
        &root,
        &root.join("sys2rust"),
        "sys2rust-mcp",
        "sys2rust-mcp",
    );
    let net_bin = find_or_build_binary(
        &root,
        &root.join("net2rust"),
        "net2rust-mcp",
        "net2rust-mcp",
    );
    let winctl_bin = find_or_build_binary(
        &root,
        &root.join("winctl2rust"),
        "winctl2rust-mcp",
        "winctl2rust-mcp",
    );
    let fs_bin = find_or_build_binary(&root, &root.join("fs2rust"), "fs2rust-mcp", "fs2rust-mcp");

    let state_tmp = TempDir::new().unwrap();
    let root_str = root.display().to_string();
    let state_str = state_tmp.path().join("state").display().to_string();

    let mut sys_sess = McpSession::spawn(&sys_bin, &["--offline"], &[]).unwrap();
    sys_sess.initialize().unwrap();

    let mut guap_sess = McpSession::spawn(
        &guap_bin,
        &[
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "mcp",
        ],
        &[],
    )
    .unwrap();
    guap_sess.initialize().unwrap();

    for (label, args) in [
        ("bogus", json!({ "bogus": 1 })),
        ("dry_run", json!({ "dry_run": false })),
        ("bad_sort_int", json!({ "sort": 123 })),
    ] {
        let direct_resp = sys_sess.tools_call("hw_services", args.clone()).unwrap();
        let bridge_resp = guap_sess
            .tools_call(
                "guap_call_readonly",
                json!({ "tool": "sys2rust/hw_services", "arguments": args }),
            )
            .unwrap();
        assert_eq!(
            direct_resp.pointer("/error/code"),
            Some(&json!(-32602)),
            "direct sys2rust-mcp hw_services {label} must return -32602, got {direct_resp}"
        );
        assert_eq!(
            bridge_resp.pointer("/error/code"),
            Some(&json!(-32602)),
            "guap bridge sys2rust/hw_services {label} must return -32602, got {bridge_resp}"
        );
    }

    for (label, args) in [
        ("string_sort", json!({ "sort": "service_name:asc" })),
        (
            "array_sort",
            json!({ "sort": [{ "column": "service_name", "direction": "desc" }] }),
        ),
    ] {
        let direct_ok = sys_sess.tools_call("hw_services", args.clone()).unwrap();
        let bridge_ok = guap_sess
            .tools_call(
                "guap_call_readonly",
                json!({ "tool": "sys2rust/hw_services", "arguments": args }),
            )
            .unwrap();
        assert_eq!(
            direct_ok.pointer("/result/isError"),
            Some(&json!(false)),
            "direct sys2rust-mcp hw_services {label} failed: {direct_ok}"
        );
        // The guap bridge runs sys2rust live (no --offline fixture), and hw_services needs
        // Win32/WMI. Elsewhere the suite must refuse cleanly instead of returning data.
        if cfg!(windows) {
            assert_eq!(
                bridge_ok.pointer("/result/isError"),
                Some(&json!(false)),
                "guap bridge sys2rust/hw_services {label} failed: {bridge_ok}"
            );
        } else {
            assert!(
                bridge_ok.to_string().contains("NOT_SUPPORTED"),
                "guap bridge sys2rust/hw_services {label} must report NOT_SUPPORTED off Windows: {bridge_ok}"
            );
        }
    }

    sys_sess.close().unwrap();
    guap_sess.close().unwrap();

    for (suite, bin, extra_args, tool) in [
        ("net2rust", &net_bin, &["--offline"][..], "capture.cookies"),
        ("winctl2rust", &winctl_bin, &[][..], "audio_app_config"),
        (
            "fs2rust",
            &fs_bin,
            &["--offline"][..],
            "alternate_stream_view",
        ),
    ] {
        let mut sess = McpSession::spawn(bin, extra_args, &[]).unwrap();
        sess.initialize().unwrap();
        let resp = sess.tools_call(tool, json!({ "bogus": 1 })).unwrap();
        assert_eq!(
            resp.pointer("/error/code"),
            Some(&json!(-32602)),
            "{suite}/{tool} with bogus property must return -32602, got {resp}"
        );
        sess.close().unwrap();
    }
}

#[test]
fn supports_offline_flag_suites_accept_bare_offline_tools() {
    let root = guap_root();
    let catalog_path = root.join("guap/crates/guap-catalog/src/lib.rs");
    if !catalog_path.is_file() {
        eprintln!(
            "Skipping supports_offline_flag_suites_accept_bare_offline_tools: missing {}",
            catalog_path.display()
        );
        return;
    }

    let catalog_src = std::fs::read_to_string(&catalog_path).unwrap();
    let known_start = catalog_src
        .find("pub const KNOWN_SUITES: &[SuiteSpec] = &[")
        .expect("KNOWN_SUITES start");
    let known_end = catalog_src[known_start..]
        .find("];")
        .map(|off| known_start + off)
        .expect("KNOWN_SUITES end");
    let known_block = &catalog_src[known_start..known_end];

    let extract_str = |block: &str, key: &str| -> String {
        let pat = format!("{key}: \"");
        let start = block
            .find(&pat)
            .unwrap_or_else(|| panic!("missing {key} in SuiteSpec block: {block}"))
            + pat.len();
        let end = start + block[start..].find('"').unwrap();
        block[start..end].to_string()
    };

    let mut offline_specs = Vec::new();
    for chunk in known_block.split("SuiteSpec {").skip(1) {
        let body = chunk.split("},").next().unwrap_or(chunk);
        let suite_id = extract_str(body, "suite_id");
        let supports_offline = body.contains("supports_offline_flag: true");
        assert!(
            body.contains("supports_offline_flag: true")
                || body.contains("supports_offline_flag: false"),
            "unexpected supports_offline_flag in {suite_id}"
        );
        if suite_id == "winctl2rust" {
            assert!(
                !supports_offline,
                "winctl2rust must declare supports_offline_flag: false"
            );
        }
        if !supports_offline {
            continue;
        }
        let repo_dir = extract_str(body, "repo_dir");
        let mcp_bin = extract_str(body, "mcp_bin");
        let hint_pat = "expected_tools_hint: ";
        let hint_start = body.find(hint_pat).unwrap() + hint_pat.len();
        let hint_end = hint_start
            + body[hint_start..]
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(body[hint_start..].len());
        let expected_tools_hint: usize = body[hint_start..hint_end].parse().unwrap();
        let has_mcp_prefix = body.contains("mcp_prefix_args: &[\"mcp\"]");
        offline_specs.push((
            suite_id,
            repo_dir,
            mcp_bin,
            has_mcp_prefix,
            expected_tools_hint,
        ));
    }

    assert!(
        offline_specs.len() >= 3,
        "expected at least 3 suites with supports_offline_flag: true, got {:?}",
        offline_specs
    );

    for (suite_id, repo_dir, mcp_bin, has_mcp_prefix, expected_tools_hint) in offline_specs {
        let ws_dir = root.join(&repo_dir);
        if !ws_dir.join("Cargo.toml").is_file() {
            eprintln!("Skipping {suite_id}: missing {}", ws_dir.display());
            continue;
        }
        let pkg = if has_mcp_prefix {
            format!("{repo_dir}-cli")
        } else {
            mcp_bin.clone()
        };
        let bin = find_or_build_binary(&root, &ws_dir, &mcp_bin, &pkg);
        let mut cmd = Command::new(&bin);
        if has_mcp_prefix {
            cmd.arg("mcp");
        }
        cmd.args(["--offline", "--tools"]);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{mcp_bin} --offline --tools failed (exit={:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let tools: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{mcp_bin} --offline --tools returned invalid JSON ({e}): {}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
        assert_eq!(
            tools.len(),
            expected_tools_hint,
            "{mcp_bin} --offline --tools tool count mismatch"
        );
    }
}

#[test]
fn live_guap_bridge_rollback_and_tampered_receipt_rejection() {
    let root = guap_root();
    let guap_dir = root.join("guap");
    let robo_dir = root.join("robocopy2rust");
    if !guap_dir.join("Cargo.toml").is_file() || !robo_dir.join("Cargo.toml").is_file() {
        eprintln!(
            "Skipping live_guap_bridge_rollback_and_tampered_receipt_rejection: missing guap or robocopy2rust"
        );
        return;
    }

    let guap_bin = find_or_build_binary(&root, &guap_dir, "guap", "guap-cli");
    let _robo_mcp_bin =
        find_or_build_binary(&root, &robo_dir, "robocopy2rust-mcp", "robocopy2rust-mcp");

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let profiles_dir = tmp.path().join("profiles");
    std::fs::create_dir_all(&profiles_dir).unwrap();

    let root_str = root.display().to_string();
    let state_str = state_dir.display().to_string();
    let profiles_str = profiles_dir.display().to_string();

    // 1. Spawn live non-offline guap mcp and stage robocopy2rust_profiles save
    let mut guap_mcp = McpSession::spawn(
        &guap_bin,
        &[
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "mcp",
        ],
        &[],
    )
    .unwrap();
    guap_mcp.initialize().unwrap();

    let stage_resp = guap_mcp
        .tools_call(
            "guap_stage_fix",
            json!({
                "tool": "robocopy2rust/robocopy2rust_profiles",
                "arguments": {
                    "action": "save",
                    "name": "tier5_e2e_probe",
                    "description": "Tier 5 live E2E rollback probe",
                    "store_dir": profiles_str
                },
                "rationale": "Verify live bridge compensating rollback and tamper detection",
                "rollback_hint": "Restore isolated profile store directory"
            }),
        )
        .unwrap();
    assert_eq!(
        stage_resp.pointer("/result/isError"),
        Some(&json!(false)),
        "guap_stage_fix failed: {stage_resp}"
    );
    let stage_text = stage_resp["result"]["content"][0]["text"].as_str().unwrap();
    let stage_val: Value = serde_json::from_str(stage_text).unwrap();
    assert_eq!(stage_val["staged"], json!(true));
    let card_id = stage_val["card"]["card_id"].as_str().unwrap().to_string();
    guap_mcp.close().unwrap();

    // 2. Approve & execute live via guap CLI
    let approve_out = Command::new(&guap_bin)
        .args([
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "approvals",
            "approve",
            &card_id,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        approve_out.status.success(),
        "approvals approve failed: {}",
        String::from_utf8_lossy(&approve_out.stderr)
    );
    let approved_card: Value = serde_json::from_slice(&approve_out.stdout).unwrap();
    assert_eq!(approved_card["status"], json!("executed"));
    assert!(
        approved_card["execution_result"]["rollback_snapshot"]["restorable"] == json!(true),
        "expected restorable rollback_snapshot in execution_result: {approved_card}"
    );

    // 3. Tamper with on-disk receipt and confirm rollback fails closed leaving card status at 'executed'
    let receipt_path = state_dir
        .join("receipts")
        .join(format!("{card_id}.receipt.json"));
    let orig_receipt = std::fs::read(&receipt_path).unwrap();
    let mut tampered = orig_receipt.clone();
    tampered.push(b' ');
    std::fs::write(&receipt_path, &tampered).unwrap();

    let tamper_rb = Command::new(&guap_bin)
        .args([
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "approvals",
            "rollback",
            &card_id,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !tamper_rb.status.success(),
        "expected tampered receipt rollback to fail, got success: {}",
        String::from_utf8_lossy(&tamper_out_or_err(&tamper_rb))
    );
    let tamper_err = String::from_utf8_lossy(&tamper_rb.stderr).to_ascii_lowercase();
    assert!(
        tamper_err.contains("custody") || tamper_err.contains("tamper"),
        "expected custody/tamper error message, got: {tamper_err}"
    );

    let inspect_after_tamper = Command::new(&guap_bin)
        .args([
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "approvals",
            "inspect",
            &card_id,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(inspect_after_tamper.status.success());
    let after_tamper_card: Value = serde_json::from_slice(&inspect_after_tamper.stdout).unwrap();
    assert_eq!(after_tamper_card["status"], json!("executed"));

    // 4. Restore receipt bytes, run dry-run rollback, then live rollback, then custody verify & double-rollback check
    std::fs::write(&receipt_path, &orig_receipt).unwrap();

    let dry_rb = Command::new(&guap_bin)
        .args([
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "approvals",
            "rollback",
            &card_id,
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dry_rb.status.success(),
        "approvals rollback --dry-run failed: {}",
        String::from_utf8_lossy(&dry_rb.stderr)
    );
    let dry_card: Value = serde_json::from_slice(&dry_rb.stdout).unwrap();
    assert_eq!(dry_card["status"], json!("executed"));
    assert_eq!(
        dry_card["execution_result"]["rollback_dry_run_preview"]["dry_run"],
        json!(true)
    );

    let live_rb = Command::new(&guap_bin)
        .args([
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "approvals",
            "rollback",
            &card_id,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        live_rb.status.success(),
        "approvals rollback live failed: {}",
        String::from_utf8_lossy(&live_rb.stderr)
    );
    let live_card: Value = serde_json::from_slice(&live_rb.stdout).unwrap();
    assert_eq!(live_card["status"], json!("rolled_back"));
    assert_eq!(
        live_card["execution_result"]["rollback_result"]["rolled_back"],
        json!(true)
    );

    let custody_out = Command::new(&guap_bin)
        .args([
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "custody",
            "verify",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        custody_out.status.success(),
        "custody verify failed: {}",
        String::from_utf8_lossy(&custody_out.stderr)
    );
    let custody_val: Value = serde_json::from_slice(&custody_out.stdout).unwrap();
    assert_eq!(custody_val["verified"], json!(true));
    assert!(
        custody_val["entries_checked"].as_u64().unwrap_or(0) >= 2,
        "expected >= 2 custody entries, got {custody_val}"
    );

    let double_rb = Command::new(&guap_bin)
        .args([
            "--workspace-root",
            &root_str,
            "--state-dir",
            &state_str,
            "approvals",
            "rollback",
            &card_id,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !double_rb.status.success(),
        "double rollback must fail for already rolled_back card"
    );
}

fn tamper_out_or_err(out: &std::process::Output) -> Vec<u8> {
    if out.stderr.is_empty() {
        out.stdout.clone()
    } else {
        out.stderr.clone()
    }
}

#[test]
fn guap_bridge_runtime_errors_and_conditional_write_parity() {
    let root = guap_root();
    for dir in [
        "guap",
        "sys2rust",
        "net2rust",
        "winctl2rust",
        "fs2rust",
        "forensics2rust",
        "chrome2rust",
        "mail2rust",
        "android2rust",
    ] {
        if !root.join(dir).join("Cargo.toml").is_file() {
            eprintln!(
                "Skipping guap_bridge_runtime_errors_and_conditional_write_parity: missing {dir}"
            );
            return;
        }
    }

    let guap_mcp_bin = find_or_build_binary(&root, &root.join("guap"), "guap-mcp", "guap-cli");
    let sys_bin = find_or_build_binary(
        &root,
        &root.join("sys2rust"),
        "sys2rust-mcp",
        "sys2rust-mcp",
    );
    let net_bin = find_or_build_binary(
        &root,
        &root.join("net2rust"),
        "net2rust-mcp",
        "net2rust-mcp",
    );
    let winctl_bin = find_or_build_binary(
        &root,
        &root.join("winctl2rust"),
        "winctl2rust-mcp",
        "winctl2rust-mcp",
    );
    let fs_bin = find_or_build_binary(&root, &root.join("fs2rust"), "fs2rust-mcp", "fs2rust-mcp");
    let forensics_bin = find_or_build_binary(
        &root,
        &root.join("forensics2rust"),
        "forensics2rust",
        "forensics2rust-cli",
    );
    let chrome_bin = find_or_build_binary(
        &root,
        &root.join("chrome2rust"),
        "chrome2rust-mcp",
        "chrome2rust-mcp",
    );
    let mail_bin = find_or_build_binary(
        &root,
        &root.join("mail2rust"),
        "mail2rust-mcp",
        "mail2rust-mcp",
    );
    let android_bin = find_or_build_binary(
        &root,
        &root.join("android2rust"),
        "android2rust-mcp",
        "android2rust-mcp",
    );

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let probe_dir = tmp.path().join("probe_dir");
    std::fs::create_dir_all(&probe_dir).unwrap();
    let probe_mbox = tmp.path().join("probe.mbox");
    std::fs::write(
        &probe_mbox,
        b"From test@example.com Mon Jan 01 00:00:00 2024\nSubject: Probe\n\nBody\n",
    )
    .unwrap();
    let out_file = tmp.path().join("out.dat").display().to_string();
    let out_dir = tmp.path().join("out_dir").display().to_string();
    let probe_dir_str = probe_dir.display().to_string();
    let probe_mbox_str = probe_mbox.display().to_string();

    let root_str = root.display().to_string();
    let state_str = state_dir.display().to_string();

    let mut guap_mcp = McpSession::spawn(
        &guap_mcp_bin,
        &["--workspace-root", &root_str, "--state-dir", &state_str],
        &[],
    )
    .unwrap();
    guap_mcp.initialize().unwrap();

    // 1. Runtime filter/sort -32602 parity across TableProvider suites & forensics2rust/srum.db
    struct RuntimeErrorCase<'a> {
        bin: &'a Path,
        extra_args: &'a [&'a str],
        suite: &'a str,
        tool: &'a str,
        cases: Vec<(&'a str, Value)>,
    }
    let runtime_cases = [
        RuntimeErrorCase {
            bin: &sys_bin,
            extra_args: &["--offline"],
            suite: "sys2rust",
            tool: "hw_services",
            cases: vec![
                ("bad_filter_obj", json!({ "filter": { "bad": 1 } })),
                ("bad_filter_int", json!({ "filter": 123 })),
                ("bad_filter_str", json!({ "filter": "bad===" })),
            ],
        },
        RuntimeErrorCase {
            bin: &net_bin,
            extra_args: &["--offline"],
            suite: "net2rust",
            tool: "capture.cookies",
            cases: vec![("bad_filter_obj", json!({ "filter": { "bad": 1 } }))],
        },
        RuntimeErrorCase {
            bin: &winctl_bin,
            extra_args: &[],
            suite: "winctl2rust",
            tool: "audio_app_config",
            cases: vec![("bad_filter_obj", json!({ "filter": { "bad": 1 } }))],
        },
        RuntimeErrorCase {
            bin: &fs_bin,
            extra_args: &["--offline"],
            suite: "fs2rust",
            tool: "alternate_stream_view",
            cases: vec![("bad_filter_obj", json!({ "filter": { "bad": 1 } }))],
        },
        RuntimeErrorCase {
            bin: &forensics_bin,
            extra_args: &["mcp"],
            suite: "forensics2rust",
            tool: "srum.db",
            cases: vec![
                ("runtime_sort", json!({ "sort": "id:asc" })),
                ("bad_filter_int", json!({ "filter": 123 })),
            ],
        },
    ];

    for RuntimeErrorCase {
        bin,
        extra_args,
        suite,
        tool,
        cases,
    } in runtime_cases
    {
        let mut direct = McpSession::spawn(bin, extra_args, &[]).unwrap();
        direct.initialize().unwrap();
        let qualified = format!("{suite}/{tool}");
        for (label, args) in cases {
            let direct_resp = direct.tools_call(tool, args.clone()).unwrap();
            let bridge_resp = guap_mcp
                .tools_call(
                    "guap_call_readonly",
                    json!({ "tool": qualified, "arguments": args }),
                )
                .unwrap();
            assert_eq!(
                direct_resp.pointer("/error/code"),
                Some(&json!(-32602)),
                "direct {qualified} ({label}) must return -32602, got {direct_resp}"
            );
            assert_eq!(
                bridge_resp.pointer("/error/code"),
                Some(&json!(-32602)),
                "guap-mcp {qualified} ({label}) must return -32602, got {bridge_resp}"
            );
        }
        direct.close().unwrap();
    }

    // 2. Conditional write readOnlyHint: true tools: -32003 parity and precedence before -32602
    let assert_conditional_parity = |direct: &mut McpSession,
                                     bridge: &mut McpSession,
                                     suite: &str,
                                     tool: &str,
                                     write_key: &str,
                                     valid_base: Value,
                                     invalid_base: Value| {
        let qualified = format!("{suite}/{tool}");
        let non_empty_val = if write_key.ends_with("_dir") {
            json!(out_dir)
        } else {
            json!(out_file)
        };

        let mut valid_with_write = valid_base.as_object().unwrap().clone();
        valid_with_write.insert(write_key.to_string(), non_empty_val.clone());

        let mut invalid_with_write = invalid_base.as_object().unwrap().clone();
        invalid_with_write.insert(write_key.to_string(), non_empty_val);

        let mut invalid_with_empty = invalid_base.as_object().unwrap().clone();
        invalid_with_empty.insert(write_key.to_string(), json!(""));

        let mut invalid_with_null = invalid_base.as_object().unwrap().clone();
        invalid_with_null.insert(write_key.to_string(), Value::Null);

        for (label, args, expected_code) in [
            ("valid_with_write", Value::Object(valid_with_write), -32003),
            (
                "invalid_with_write",
                Value::Object(invalid_with_write),
                -32003,
            ),
            (
                "invalid_with_empty",
                Value::Object(invalid_with_empty),
                -32602,
            ),
            (
                "invalid_with_null",
                Value::Object(invalid_with_null),
                -32602,
            ),
        ] {
            let direct_resp = direct.tools_call(tool, args.clone()).unwrap();
            let bridge_resp = bridge
                .tools_call(
                    "guap_call_readonly",
                    json!({ "tool": qualified, "arguments": args }),
                )
                .unwrap();
            assert_eq!(
                direct_resp.pointer("/error/code"),
                Some(&json!(expected_code)),
                "direct {qualified} ({write_key}/{label}) expected {expected_code}, got {direct_resp}"
            );
            assert_eq!(
                bridge_resp.pointer("/error/code"),
                Some(&json!(expected_code)),
                "guap-mcp {qualified} ({write_key}/{label}) expected {expected_code}, got {bridge_resp}"
            );
        }
    };

    {
        let mut chrome = McpSession::spawn(&chrome_bin, &[], &[]).unwrap();
        chrome.initialize().unwrap();
        assert_conditional_parity(
            &mut chrome,
            &mut guap_mcp,
            "chrome2rust",
            "chrome2rust_custody",
            "output_manifest",
            json!({ "path": probe_dir_str }),
            json!({ "path": 123 }),
        );
        assert_conditional_parity(
            &mut chrome,
            &mut guap_mcp,
            "chrome2rust",
            "chrome2rust_carve_images",
            "extract_dir",
            json!({ "path": probe_dir_str }),
            json!({ "limit": 0 }),
        );
        assert_conditional_parity(
            &mut chrome,
            &mut guap_mcp,
            "chrome2rust",
            "chrome2rust_carve_video",
            "extract_dir",
            json!({ "path": probe_dir_str }),
            json!({ "limit": 0 }),
        );
        chrome.close().unwrap();
    }

    {
        let mut mail = McpSession::spawn(&mail_bin, &[], &[]).unwrap();
        mail.initialize().unwrap();
        assert_conditional_parity(
            &mut mail,
            &mut guap_mcp,
            "mail2rust",
            "mail2rust_audit",
            "output_csv",
            json!({ "path": probe_mbox_str }),
            json!({ "path": 123 }),
        );
        mail.close().unwrap();
    }

    {
        let mut android = McpSession::spawn(&android_bin, &[], &[]).unwrap();
        android.initialize().unwrap();
        for write_key in ["copy_out_dir", "export_path"] {
            assert_conditional_parity(
                &mut android,
                &mut guap_mcp,
                "android2rust",
                "android2rust_mobile_file_search",
                write_key,
                json!({ "source_dir": probe_dir_str }),
                json!({ "limit": 0 }),
            );
        }
        android.close().unwrap();
    }

    // 6th conditional write tool: mail2mail/mail2mail_audit when Python + mail2mcp.py are available
    let mail2mcp_path = ["mail2mail", "all2pst"]
        .into_iter()
        .map(|d| root.join(d).join("mail2mcp.py"))
        .find(|p| p.is_file());
    let python_exe = ["python", "python3", "python.exe"]
        .into_iter()
        .find(|cand| {
            Command::new(cand)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
    if let (Some(script), Some(py)) = (mail2mcp_path, python_exe) {
        let script_str = script.display().to_string();
        let mut mail2mail = McpSession::spawn(Path::new(py), &[script_str.as_str()], &[]).unwrap();
        mail2mail.initialize().unwrap();
        assert_conditional_parity(
            &mut mail2mail,
            &mut guap_mcp,
            "mail2mail",
            "mail2mail_audit",
            "output_csv",
            json!({ "path": probe_mbox_str }),
            json!({ "path": 123 }),
        );
        mail2mail.close().unwrap();
    } else {
        eprintln!("Skipping mail2mail_audit parity check: python or mail2mcp.py unavailable");
    }

    guap_mcp.close().unwrap();
}
