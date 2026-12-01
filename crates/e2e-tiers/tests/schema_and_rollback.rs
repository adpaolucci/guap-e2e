use std::sync::{Arc, Mutex};

use guap_mcp::{
    ActionCommand, ActionRiskLevel, JsonRpcError, McpServerRegistry, McpToolError, PolicyMode,
    RollbackSnapshot, RollbackStore, validate_against_schema,
};
use guap_table::shell::{
    ApprovalCardViewModel, ApprovalStatus, GuapShellAction, GuapShellMode, GuapShellState,
    RollbackContract, SuiteWorkbenchHost, UiPolicyPosture,
};
use guap_table::{
    ColumnDef, ColumnType, GuapQuery, Row, TableData, TableSchema, TableSnapshot, TargetEnvironment,
};
use serde_json::{Value, json};
use tempfile::TempDir;

struct ProbeMutAction {
    rollback_calls: Arc<Mutex<Vec<(String, bool)>>>,
}

impl ActionCommand for ProbeMutAction {
    fn command_id(&self) -> &'static str {
        "probe_service_restart"
    }

    fn description(&self) -> &'static str {
        "Strict schema + rollback probe action"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "service": { "type": "string", "minLength": 2, "maxLength": 32 },
                "retries": { "type": "integer", "minimum": 0, "maximum": 5 },
                "tags": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1 } },
                "mode": { "type": ["string", "integer"] },
                "note": { "type": "string" }
            },
            "required": ["service"],
            "additionalProperties": false
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({
            "service": args["service"],
            "dry_run": dry_run,
            "applied": !dry_run
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        self.rollback_calls
            .lock()
            .unwrap()
            .push((snapshot.snapshot_id.clone(), dry_run));
        Ok(json!({
            "snapshot_id": snapshot.snapshot_id,
            "action": snapshot.action,
            "dry_run": dry_run,
            "rolled_back": !dry_run,
            "before_state": snapshot.before_state
        }))
    }
}

struct NonRollableReadOnlyAction;

impl ActionCommand for NonRollableReadOnlyAction {
    fn command_id(&self) -> &'static str {
        "probe_ro_inspect"
    }

    fn description(&self) -> &'static str {
        "Read-only action without rollback override"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({ "type": "object", "properties": {} })
    }

    fn execute(&self, _args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
        Ok(json!({ "ok": true }))
    }
}

#[test]
fn validate_against_schema_covers_full_subset_matrix() {
    let schema = json!({
        "type": "object",
        "properties": {
            "name": { "type": "string", "minLength": 2, "maxLength": 4 },
            "count": { "type": "integer", "minimum": -5, "maximum": 9_007_199_254_740_993i64 },
            "weight": { "type": "number", "minimum": 0.5, "maximum": 2.5 },
            "kind": { "type": "string", "enum": ["fast", "safe"] },
            "union_field": { "type": ["string", "array"] },
            "items_list": { "type": "array", "minItems": 1, "items": { "type": "integer", "minimum": 1 } },
            "optional_label": { "type": "string", "minLength": 1 }
        },
        "required": ["name"],
        "additionalProperties": false
    });

    // Valid with optional null, Unicode .chars().count() ("éa" == 2 chars), i64 > 2^53
    validate_against_schema(
        &schema,
        &json!({
            "name": "éa",
            "count": 9_007_199_254_740_993i64,
            "weight": 1.5,
            "kind": "safe",
            "union_field": ["a", "b"],
            "items_list": [1, 2],
            "optional_label": null
        }),
    )
    .expect("valid schema instance with optional null and i128 boundary must pass");

    // Missing required and explicit null on required must both fail with InvalidParams
    for bad in [
        json!({}),
        json!({ "name": null }),
        json!({ "name": "é" }),     // 1 Unicode char (< minLength 2)
        json!({ "name": "abcde" }), // 5 chars (> maxLength 4)
        json!({ "name": "ok", "count": 1.0 }), // float literal rejected for integer
        json!({ "name": "ok", "count": -6 }), // < minimum
        json!({ "name": "ok", "count": 9_007_199_254_740_994i64 }), // > maximum (tests exact integer comparison!)
        json!({ "name": "ok", "weight": 0.4 }),
        json!({ "name": "ok", "kind": "turbo" }),
        json!({ "name": "ok", "union_field": 42 }),
        json!({ "name": "ok", "items_list": [] }),
        json!({ "name": "ok", "items_list": [0] }),
        json!({ "name": "ok", "extra": 1 }),
        json!({ "name": "ok", "extra": null }),
    ] {
        let err = validate_against_schema(&schema, &bad).unwrap_err();
        assert!(
            matches!(err, McpToolError::InvalidParams(_)),
            "expected InvalidParams for {bad}, got {err:?}"
        );
    }
}

#[test]
fn mcp_registry_enforces_32003_precedence_and_guap_rollback_contract() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut reg = McpServerRegistry::new(PolicyMode::ReadOnlyOnly);
    let action = Arc::new(ProbeMutAction {
        rollback_calls: Arc::clone(&calls),
    });
    assert!(action.supports_rollback());
    assert!(!NonRollableReadOnlyAction.supports_rollback());
    reg.register_action(action);
    reg.register_action(Arc::new(NonRollableReadOnlyAction));

    let init = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .unwrap();
    assert_eq!(
        init["result"]["capabilities"]["experimental"]["guapRollback"],
        true
    );

    // ReadOnlyOnly returns -32003 BEFORE -32602 for both tools/call and guap/rollback
    let ro_call = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "probe_service_restart", "arguments": { "bogus": 1, "dry_run": "bad" } }
        }))
        .unwrap();
    assert_eq!(ro_call["error"]["code"], JsonRpcError::POLICY_DENIED);

    let ro_rb = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "guap/rollback",
            "params": { "snapshot": "malformed" }
        }))
        .unwrap();
    assert_eq!(ro_rb["error"]["code"], JsonRpcError::POLICY_DENIED);

    // DryRunOnly: invalid augmented schema returns -32602; valid dry_run=true passes even with optional null
    reg.set_policy(PolicyMode::DryRunOnly);
    let dry_bad = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "probe_service_restart", "arguments": { "service": "Spooler", "dry_run": true, "bogus": 1 } }
        }))
        .unwrap();
    assert_eq!(dry_bad["error"]["code"], JsonRpcError::INVALID_PARAMS);

    let dry_ok = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "probe_service_restart", "arguments": { "service": "Spooler", "note": null, "dry_run": true } }
        }))
        .unwrap();
    assert_eq!(dry_ok["result"]["isError"], false);

    // guap/rollback under DryRunOnly: non-restorable -> -32602, dry_run=false -> -32003, dry_run=true -> Ok
    let non_rest =
        RollbackSnapshot::non_restorable("probe_service_restart", "Spooler", json!({}), "n/a");
    let non_rest_resp = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "guap/rollback",
            "params": { "snapshot": non_rest, "dry_run": true }
        }))
        .unwrap();
    assert_eq!(non_rest_resp["error"]["code"], JsonRpcError::INVALID_PARAMS);

    let snap = RollbackSnapshot::new(
        "probe_service_restart",
        "Spooler",
        json!({ "was_running": false }),
        "Stop Spooler",
        true,
    )
    .with_snapshot_id("rb-e2e-1");

    let dry_rb_denied = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "guap/rollback",
            "params": { "snapshot": snap, "dry_run": false }
        }))
        .unwrap();
    assert_eq!(dry_rb_denied["error"]["code"], JsonRpcError::POLICY_DENIED);

    let dry_rb_ok = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "guap/rollback",
            "params": { "snapshot": snap, "dry_run": true }
        }))
        .unwrap();
    assert_eq!(dry_rb_ok["result"]["isError"], false);
    assert_eq!(dry_rb_ok["result"]["structuredContent"]["dry_run"], true);

    // AllowMutating requires confirm_destructive=true, then executes live rollback
    reg.set_policy(PolicyMode::AllowMutating);
    let live_unconfirmed = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "guap/rollback",
            "params": { "snapshot": snap, "dry_run": false }
        }))
        .unwrap();
    assert_eq!(
        live_unconfirmed["error"]["code"],
        JsonRpcError::POLICY_DENIED
    );

    let live_confirmed = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "guap/rollback",
            "params": { "snapshot": snap, "dry_run": false, "confirm_destructive": true }
        }))
        .unwrap();
    assert_eq!(live_confirmed["result"]["isError"], false);
    assert_eq!(
        live_confirmed["result"]["structuredContent"]["rolled_back"],
        true
    );
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &[
            ("rb-e2e-1".to_string(), true),
            ("rb-e2e-1".to_string(), false)
        ]
    );

    // RollbackStore roundtrip
    let dir = TempDir::new().unwrap();
    let store = RollbackStore::with_dir(dir.path()).unwrap();
    store.record(snap.clone()).unwrap();
    assert_eq!(store.get("rb-e2e-1").unwrap(), Some(snap));
}

struct DefaultHooksHost;

impl SuiteWorkbenchHost for DefaultHooksHost {
    fn suite_id(&self) -> &'static str {
        "e2e-default"
    }

    fn display_title(&self) -> &'static str {
        "E2E Default"
    }

    fn default_posture(&self) -> UiPolicyPosture {
        UiPolicyPosture::AllowMutating
    }

    fn domain_tree(&self) -> Vec<guap_table::shell::DomainCategoryNode> {
        Vec::new()
    }

    fn execute_readonly_table(
        &self,
        tool_id: &str,
        _query: &GuapQuery,
        _target: &TargetEnvironment,
    ) -> Result<TableSnapshot, String> {
        Ok(TableSnapshot {
            tool_id: tool_id.to_string(),
            data: TableData {
                schema: TableSchema::new(
                    tool_id,
                    "t",
                    vec![ColumnDef::new("id", "ID", ColumnType::Text)],
                ),
                rows: vec![Row::new(1, vec![guap_table::CellValue::Text("a".into())])],
                total_rows: 1,
            },
            cli_preview: String::new(),
            custody_root_sha256: None,
        })
    }

    fn build_cli_preview(
        &self,
        tool_id: &str,
        _query: &GuapQuery,
        _target: &TargetEnvironment,
    ) -> String {
        tool_id.to_string()
    }

    fn parse_cli_into_state(
        &mut self,
        _raw_cli: &str,
    ) -> Result<(String, GuapQuery, Vec<String>), String> {
        Ok(("t".into(), GuapQuery::new(), Vec::new()))
    }

    fn stage_mutating_action(
        &self,
        tool_id: &str,
        args_json: &str,
    ) -> Result<ApprovalCardViewModel, String> {
        Ok(ApprovalCardViewModel {
            card_id: "card-1".to_string(),
            suite: "e2e".to_string(),
            tool_name: tool_id.to_string(),
            cli_preview: tool_id.to_string(),
            json_rpc_args: args_json.to_string(),
            dry_run_diff_summary: vec![],
            validation_warnings: vec![],
            rollback: RollbackContract::ReversibleSnapshot {
                snapshot_manifest_path: "undo.json".to_string(),
            },
            status: ApprovalStatus::Pending,
        })
    }
}

#[test]
fn suite_workbench_host_default_hooks_and_shell_undo_guards() {
    let host = DefaultHooksHost;
    assert!(host.approve_mutating_card("card-1", "op").is_none());
    assert!(host.undo_executed_card("card-1", "op").is_none());

    let mut shell = GuapShellState::new(
        GuapShellMode::FlagshipAppliance,
        "e2e-default",
        UiPolicyPosture::AllowMutating,
    );
    shell.approval_cards.push(ApprovalCardViewModel {
        card_id: "card-1".to_string(),
        suite: "e2e".to_string(),
        tool_name: "svc".to_string(),
        cli_preview: "svc".to_string(),
        json_rpc_args: "{}".to_string(),
        dry_run_diff_summary: vec![],
        validation_warnings: vec![],
        rollback: RollbackContract::ReversibleSnapshot {
            snapshot_manifest_path: "undo.json".to_string(),
        },
        status: ApprovalStatus::Executed {
            custody_root_sha256: "abc".to_string(),
            can_undo: true,
        },
    });

    // Undo under DryRunOnly must refuse and keep Executed status
    shell.dispatch(GuapShellAction::SetPolicyPosture(
        UiPolicyPosture::DryRunOnly,
    ));
    shell.dispatch(GuapShellAction::UndoExecutedCard {
        card_id: "card-1".to_string(),
    });
    assert!(matches!(
        shell.approval_cards[0].status,
        ApprovalStatus::Executed { can_undo: true, .. }
    ));
    assert!(
        shell
            .status_banner
            .as_deref()
            .is_some_and(|s| s.contains("-32003"))
    );

    // Undo under AllowMutating transitions Executed -> RolledBack
    shell.dispatch(GuapShellAction::SetPolicyPosture(
        UiPolicyPosture::AllowMutating,
    ));
    shell.dispatch(GuapShellAction::UndoExecutedCard {
        card_id: "card-1".to_string(),
    });
    assert_eq!(shell.approval_cards[0].status, ApprovalStatus::RolledBack);
}
