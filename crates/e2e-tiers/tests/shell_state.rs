use std::sync::Arc;

use guap_table::{
    ApprovalCardViewModel, ApprovalStatus, CellValue, ColumnDef, ColumnType, DiffKind,
    ForensicCaseLock, GuapQuery, GuapShellAction, GuapShellMode, GuapShellState,
    InMemoryTableProvider, RollbackContract, Row, SuiteWorkbenchHost, TableData, TableProvider,
    TableProvidersWorkbenchHost, TableSchema, TableSnapshot, TableTextCompare, TargetEnvironment,
    UiPolicyPosture,
};

fn sample_process_snapshot(rows: Vec<(u64, u64, &str)>) -> TableSnapshot {
    let schema = TableSchema::new(
        "proc.list",
        "Processes",
        vec![
            ColumnDef::new("pid", "PID", ColumnType::Uint),
            ColumnDef::new("name", "Name", ColumnType::Text),
        ],
    );
    let row_vec: Vec<Row> = rows
        .into_iter()
        .map(|(id, pid, name)| {
            Row::new(
                id,
                vec![CellValue::Uint(pid), CellValue::Text(name.to_string())],
            )
        })
        .collect();
    let total = row_vec.len();
    TableSnapshot {
        tool_id: "proc.list".to_string(),
        data: TableData {
            schema,
            rows: row_vec,
            total_rows: total,
        },
        cli_preview: "sys2rust proc list".to_string(),
        custody_root_sha256: None,
    }
}

fn sample_approval_cards() -> Vec<ApprovalCardViewModel> {
    vec![
        ApprovalCardViewModel {
            card_id: "card-reversible".to_string(),
            suite: "fs2rust".to_string(),
            tool_name: "ads_delete".to_string(),
            cli_preview: "fs2rust ads delete C:\\evidence\\sample.txt:payload".to_string(),
            json_rpc_args: r#"{"path":"C:\\evidence\\sample.txt","stream":"payload"}"#.to_string(),
            dry_run_diff_summary: vec!["Remove :payload alternate data stream".to_string()],
            validation_warnings: Vec::new(),
            rollback: RollbackContract::ReversibleSnapshot {
                snapshot_manifest_path: "custody/fs2rust_ads_delete.json".to_string(),
            },
            status: ApprovalStatus::Pending,
        },
        ApprovalCardViewModel {
            card_id: "card-irreversible".to_string(),
            suite: "android2rust".to_string(),
            tool_name: "fastboot_flash".to_string(),
            cli_preview: "android2rust fastboot flash bootloader bootloader.img".to_string(),
            json_rpc_args: r#"{"partition":"bootloader"}"#.to_string(),
            dry_run_diff_summary: vec!["Flash bootloader partition".to_string()],
            validation_warnings: vec!["CRITICAL_PARTITION_FLASH".to_string()],
            rollback: RollbackContract::IrreversibleConfirmToken {
                required_token: "bootloader".to_string(),
            },
            status: ApprovalStatus::Pending,
        },
    ]
}

#[test]
fn forensic_case_lock_forces_readonly_and_refuses_approve_card() {
    let mut state = GuapShellState::new(
        GuapShellMode::FlagshipAppliance,
        "guap",
        UiPolicyPosture::AllowMutating,
    );
    state.approval_cards = sample_approval_cards();

    state.dispatch(GuapShellAction::ToggleForensicCaseLock(Some(
        ForensicCaseLock {
            enabled: true,
            case_id: "CASE-2026-001".to_string(),
            evidence_id: "EV-USB-01".to_string(),
            examiner: "examiner".to_string(),
            bates_prefix: Some("GUAP-".to_string()),
        },
    )));

    assert_eq!(state.policy_posture, UiPolicyPosture::ReadOnlyOnly);
    assert_eq!(state.effective_policy(), UiPolicyPosture::ReadOnlyOnly);

    state.dispatch(GuapShellAction::SetPolicyPosture(
        UiPolicyPosture::AllowMutating,
    ));
    assert_eq!(state.effective_policy(), UiPolicyPosture::ReadOnlyOnly);
    assert!(
        state
            .status_banner
            .as_deref()
            .is_some_and(|s| s.contains("-32003 SAFETY REFUSAL"))
    );

    state.dispatch(GuapShellAction::ApproveCard {
        card_id: "card-reversible".to_string(),
        typed_confirmation: None,
    });
    assert_eq!(
        state.approval_cards[0].status,
        ApprovalStatus::RefusedReadOnlyLock
    );
    assert!(
        state
            .status_banner
            .as_deref()
            .is_some_and(|s| s.contains("-32003 SAFETY REFUSAL"))
    );

    state.dispatch(GuapShellAction::ApproveCard {
        card_id: "card-irreversible".to_string(),
        typed_confirmation: Some("bootloader".to_string()),
    });
    assert_eq!(
        state.approval_cards[1].status,
        ApprovalStatus::RefusedReadOnlyLock
    );
}

#[test]
fn irreversible_confirm_token_rejects_mismatch_and_executes_exact_match() {
    let mut state = GuapShellState::new(
        GuapShellMode::FlagshipAppliance,
        "android2rust",
        UiPolicyPosture::AllowMutating,
    );
    state.approval_cards = sample_approval_cards();

    // Missing token is rejected
    state.dispatch(GuapShellAction::ApproveCard {
        card_id: "card-irreversible".to_string(),
        typed_confirmation: None,
    });
    assert_eq!(state.approval_cards[1].status, ApprovalStatus::Pending);

    // Mismatched token is rejected
    state.dispatch(GuapShellAction::ApproveCard {
        card_id: "card-irreversible".to_string(),
        typed_confirmation: Some("system".to_string()),
    });
    assert_eq!(state.approval_cards[1].status, ApprovalStatus::Pending);
    assert!(
        state
            .status_banner
            .as_deref()
            .is_some_and(|s| s.contains("Confirmation mismatch"))
    );

    // Case mismatch is rejected
    state.dispatch(GuapShellAction::ApproveCard {
        card_id: "card-irreversible".to_string(),
        typed_confirmation: Some("BOOTLOADER".to_string()),
    });
    assert_eq!(state.approval_cards[1].status, ApprovalStatus::Pending);

    // Exact match executes with can_undo = false and cannot be undone
    state.dispatch(GuapShellAction::ApproveCard {
        card_id: "card-irreversible".to_string(),
        typed_confirmation: Some("bootloader".to_string()),
    });
    assert!(matches!(
        state.approval_cards[1].status,
        ApprovalStatus::Executed {
            can_undo: false,
            ..
        }
    ));

    state.dispatch(GuapShellAction::UndoExecutedCard {
        card_id: "card-irreversible".to_string(),
    });
    assert!(matches!(
        state.approval_cards[1].status,
        ApprovalStatus::Executed {
            can_undo: false,
            ..
        }
    ));
}

#[test]
fn toggle_pin_baseline_computes_deterministic_added_removed_modified_diffs() {
    let mut state = GuapShellState::new(
        GuapShellMode::StandaloneSuite,
        "sys2rust",
        UiPolicyPosture::ReadOnlyOnly,
    );
    let baseline = sample_process_snapshot(vec![(1, 100, "init"), (2, 200, "svchost.exe")]);
    let updated = sample_process_snapshot(vec![(1, 100, "init-hardened"), (3, 300, "agent.exe")]);

    state.set_snapshot(baseline.clone());
    state.dispatch(GuapShellAction::TogglePinBaseline);
    assert!(state.pinned_baseline.is_some());

    state.set_snapshot(updated.clone());

    let diff = state
        .latest_diff
        .as_ref()
        .expect("latest_diff should be computed when baseline is pinned");
    assert_eq!(diff.summary.modified, 1);
    assert_eq!(diff.summary.added, 1);
    assert_eq!(diff.summary.removed, 1);
    assert_eq!(diff.summary.unchanged, 0);
    assert_eq!(state.row_diff_kind(0), Some(DiffKind::Modified));
    assert_eq!(state.row_diff_kind(1), Some(DiffKind::Added));

    let direct_diff =
        TableTextCompare::diff(&baseline.data, &updated.data, &["pid".to_string()]).unwrap();
    assert_eq!(direct_diff.summary, diff.summary);
    assert!(
        direct_diff
            .rows
            .iter()
            .any(|row| row.kind == DiffKind::Removed && row.key == vec![CellValue::Uint(200)])
    );

    state.dispatch(GuapShellAction::TogglePinBaseline);
    assert!(state.pinned_baseline.is_none());
    assert!(state.latest_diff.is_none());
}

#[test]
fn table_providers_workbench_host_groups_providers_and_stages_irreversible_tokens() {
    let adb_schema = TableSchema::new(
        "adb.devices",
        "Connected ADB Devices",
        vec![ColumnDef::new("serial", "Serial", ColumnType::Text)],
    );
    let fastboot_schema = TableSchema::new(
        "fastboot.vars",
        "Fastboot Variables",
        vec![ColumnDef::new("var", "Variable", ColumnType::Text)],
    );
    let summary_schema = TableSchema::new(
        "device_summary",
        "Device Summary",
        vec![ColumnDef::new("model", "Model", ColumnType::Text)],
    );

    let providers: Vec<Arc<dyn TableProvider>> = vec![
        Arc::new(InMemoryTableProvider::new(
            "adb.devices",
            "Connected ADB Devices",
            adb_schema,
            vec![Row::new(
                1,
                vec![CellValue::Text("emulator-5554".to_string())],
            )],
        )),
        Arc::new(InMemoryTableProvider::new(
            "fastboot.vars",
            "Fastboot Variables",
            fastboot_schema,
            vec![Row::new(1, vec![CellValue::Text("unlocked".to_string())])],
        )),
        Arc::new(InMemoryTableProvider::new(
            "device_summary",
            "Device Summary",
            summary_schema,
            vec![Row::new(1, vec![CellValue::Text("Pixel".to_string())])],
        )),
    ];

    let host = TableProvidersWorkbenchHost::new(
        "android2rust",
        "android2rust ADB/Fastboot Studio",
        UiPolicyPosture::DryRunOnly,
        providers,
    )
    .with_irreversible_tokens(vec!["bootloader", "efs"]);

    assert_eq!(host.suite_id(), "android2rust");
    assert_eq!(host.default_posture(), UiPolicyPosture::DryRunOnly);

    let tree = host.domain_tree();
    assert_eq!(tree.len(), 3);
    assert_eq!(tree[0].category_id, "adb");
    assert_eq!(tree[0].tools[0].tool_id, "adb.devices");
    assert!(!tree[0].tools[0].is_mutating);
    assert_eq!(tree[1].category_id, "fastboot");
    assert_eq!(tree[1].tools[0].tool_id, "fastboot.vars");
    assert_eq!(tree[2].category_id, "tools");
    assert_eq!(tree[2].tools[0].tool_id, "device_summary");

    let snap = host
        .execute_readonly_table(
            "adb.devices",
            &GuapQuery::new(),
            &TargetEnvironment::LiveHost,
        )
        .expect("adb.devices snapshot");
    assert_eq!(snap.data.rows.len(), 1);
    assert_eq!(snap.cli_preview, "android2rust adb.devices");

    let irrev_card = host
        .stage_mutating_action("fastboot_flash", r#"{"partition":"bootloader"}"#)
        .expect("irreversible card staged");
    assert_eq!(irrev_card.status, ApprovalStatus::Pending);
    assert!(matches!(
        irrev_card.rollback,
        RollbackContract::IrreversibleConfirmToken { ref required_token }
            if required_token == "bootloader"
    ));

    let rev_card = host
        .stage_mutating_action("adb_pull_logs", r#"{"dest":"custody"}"#)
        .expect("reversible card staged");
    assert!(matches!(
        rev_card.rollback,
        RollbackContract::ReversibleSnapshot { .. }
    ));
}
