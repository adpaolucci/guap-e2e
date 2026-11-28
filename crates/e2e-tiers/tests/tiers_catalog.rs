use std::collections::BTreeSet;

use e2e_tiers::catalog::{all_items, catalog_checks, feature_groups, validate_catalog_invariants};
use e2e_tiers::{TargetWorkspace, Tier};

#[test]
fn test_catalog_counts_and_floor() {
    validate_catalog_invariants().expect("catalog invariants must hold");
    let checks = catalog_checks();
    assert!(
        checks.len() >= 356,
        "coverage floor is 356, got {}",
        checks.len()
    );
    assert_eq!(checks.len(), 360);
    assert_eq!(feature_groups().len(), 31);
    assert_eq!(all_items().len(), 227);
}

#[test]
fn test_catalog_tier_distribution_and_workspace_coverage() {
    let checks = catalog_checks();
    let t1 = checks.iter().filter(|c| c.tier == Tier::Tier1).count();
    let t2 = checks.iter().filter(|c| c.tier == Tier::Tier2).count();
    let t3 = checks.iter().filter(|c| c.tier == Tier::Tier3).count();
    let t4 = checks.iter().filter(|c| c.tier == Tier::Tier4).count();

    assert_eq!(t1, 155);
    assert_eq!(t2, 155);
    assert_eq!(t3, 34);
    assert_eq!(t4, 16);

    let workspaces: BTreeSet<TargetWorkspace> =
        checks.iter().map(|c| c.primary_workspace).collect();
    for ws in TargetWorkspace::concrete_workspaces() {
        assert!(
            workspaces.contains(ws),
            "workspace {:?} has no primary checks in catalog",
            ws
        );
    }
}

#[test]
fn test_ecosystem_registry_includes_guap_robocopy_and_mail2mail() {
    let all = TargetWorkspace::all_variants();
    let eco = TargetWorkspace::ecosystem_workspaces();
    let suites = TargetWorkspace::domain_suites();

    assert_eq!(eco.len(), 12);
    assert_eq!(suites.len(), 10);
    assert_eq!(all.len(), 13);

    for (raw, expected, expected_bin, is_python) in [
        ("guap", TargetWorkspace::Guap, Some("guap"), false),
        (
            "robocopy2rust",
            TargetWorkspace::Robocopy2Rust,
            Some("robocopy2rust"),
            false,
        ),
        ("mail2mail", TargetWorkspace::Mail2Mail, None, true),
    ] {
        let parsed = TargetWorkspace::parse(raw).expect("workspace should parse");
        assert_eq!(parsed, expected);
        assert_eq!(parsed.dir_name(), raw);
        assert_eq!(parsed.to_string(), raw);
        assert_eq!(parsed.binary_name(), expected_bin);
        assert_eq!(parsed.is_python_workspace(), is_python);
        assert!(all.contains(&expected));
        assert!(eco.contains(&expected));
    }

    assert!(suites.contains(&TargetWorkspace::Robocopy2Rust));
    assert!(suites.contains(&TargetWorkspace::Mail2Mail));
    assert!(!suites.contains(&TargetWorkspace::Guap));

    // Verify WorkspaceSession detects mail2mail via pyproject.toml and guap/robocopy2rust via Cargo.toml
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("guap")).unwrap();
    std::fs::write(tmp.path().join("guap/Cargo.toml"), "[workspace]\n").unwrap();
    std::fs::create_dir_all(tmp.path().join("robocopy2rust")).unwrap();
    std::fs::write(tmp.path().join("robocopy2rust/Cargo.toml"), "[workspace]\n").unwrap();
    std::fs::create_dir_all(tmp.path().join("mail2mail")).unwrap();
    std::fs::write(
        tmp.path().join("mail2mail/pyproject.toml"),
        "[project]\nname = \"mail2mail\"\n",
    )
    .unwrap();

    let session = e2e_tiers::workspace::WorkspaceSession::new(tmp.path().to_path_buf(), true);
    assert!(session.is_workspace_present(TargetWorkspace::Guap));
    assert!(session.is_workspace_present(TargetWorkspace::Robocopy2Rust));
    assert!(session.is_workspace_present(TargetWorkspace::Mail2Mail));
    assert!(!session.is_workspace_present(TargetWorkspace::Fs2Rust));
}
