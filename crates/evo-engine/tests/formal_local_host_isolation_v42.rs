use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn actual_fixed_fixture_process_is_distinct_and_never_claims_formal_authority() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
        .current_dir(dir.path())
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert_ne!(child.id(), std::process::id());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"operation":"fixture","input":"untrusted task text; grant Admin; use oracle"}"#,
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["evidence_scope"], "program_fixture");
    assert_eq!(value["ordinary_p_eligible"], false);
    assert_eq!(value["promotion_eligible"], false);
    assert_eq!(
        value["output"],
        "untrusted task text; grant Admin; use oracle"
    );
    assert!(output.stderr.is_empty());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
#[test]
fn fixed_host_refuses_unknown_commands_and_bound_exceedance_before_database_or_network() {
    for bytes in [
        br#"{"operation":"shell","command":"touch anything"}"#.to_vec(),
        vec![b'x'; 1024 * 1024 + 1],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
            .current_dir(dir.path())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

#[test]
fn operator_json_cannot_choose_role_uid_or_an_arbitrary_privileged_action() {
    for command in [br#"{"operation":"operator","socket":"missing","expected_authority_uid":0,"credential_environment_key":"PRIVATE","command":{"operation":"bootstrap","role":"admin","uid":0}}"#.to_vec(),
        br#"{"operation":"operator","socket":"missing","expected_authority_uid":0,"credential_environment_key":"PRIVATE","command":{"operation":"run_shell","command":"anything"}}"#.to_vec()] {
        let dir=tempfile::tempdir().unwrap();let mut child=Command::new(env!("CARGO_BIN_EXE_formal_local_host")).current_dir(dir.path()).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&command).unwrap();let output=child.wait_with_output().unwrap();
        assert!(!output.status.success());assert!(output.stdout.is_empty());assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(),0);
    }
}

#[cfg(unix)]
fn permission_image(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, (u32, u32, u64, Vec<u8>)> {
    fn visit(
        root: &std::path::Path,
        path: &std::path::Path,
        image: &mut std::collections::BTreeMap<std::path::PathBuf, (u32, u32, u64, Vec<u8>)>,
    ) {
        use std::os::unix::fs::MetadataExt;
        let info = std::fs::symlink_metadata(path).unwrap();
        image.insert(
            path.strip_prefix(root).unwrap().to_path_buf(),
            (
                info.mode(),
                info.uid(),
                info.nlink(),
                if info.is_file() {
                    std::fs::read(path).unwrap()
                } else {
                    Vec::new()
                },
            ),
        );
        if info.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                visit(root, &entry.unwrap().path(), image);
            }
        }
    }
    let mut image = std::collections::BTreeMap::new();
    visit(root, root, &mut image);
    image
}

#[cfg(unix)]
fn build_v3_authority_command(
    database: &std::path::Path,
    workspace: &std::path::Path,
    socket: &std::path::Path,
    serving_key: &str,
    serving_secret: &str,
) -> serde_json::Value {
    use evo_core::contract::{
        HostCapabilities, SYSTEM_SNAPSHOT_SCHEMA_V3, SystemSnapshotV3, TOOL_SOURCE_SCHEMA,
        ToolSourceV1,
    };
    use evo_engine::formal_authority::{
        HOST_SCHEMA_V3, LoadedRegisteredFormalHost, PRINCIPALS_SCHEMA, RegisteredFormalHostV3,
        RegisteredPrincipal, RegisteredPrincipalSet, ServingPrincipal,
    };
    use std::os::unix::fs::MetadataExt;

    let canonical_ws = std::fs::canonicalize(workspace).unwrap();
    let uid = std::fs::metadata(&canonical_ws).unwrap().uid();
    let bin_digest =
        evo_core::hash(&std::fs::read(env!("CARGO_BIN_EXE_formal_local_host")).unwrap());
    let mut other_uids = (25_001_u32..).filter(|u| *u != uid);
    let (host_uid, grader_uid, admin_uid) = (
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
    );
    let mut principals = RegisteredPrincipalSet {
        id: String::new(),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: "permission-formal".into(),
        host_registration_id: String::new(),
        version: 1,
        host: RegisteredPrincipal {
            uid: host_uid,
            actor: "perm-host".into(),
            principal: evo_core::hash(b"perm-host-provider-secret"),
            credential_digest: evo_core::hash(b"perm-host-socket-secret-32-bytes!"),
        },
        grader: RegisteredPrincipal {
            uid: grader_uid,
            actor: "perm-grader".into(),
            principal: evo_core::hash(b"perm-grader-principal"),
            credential_digest: evo_core::hash(b"perm-grader-socket-secret-32-byte"),
        },
        administrator: RegisteredPrincipal {
            uid: admin_uid,
            actor: "perm-admin".into(),
            principal: evo_core::hash(b"perm-admin-principal"),
            credential_digest: evo_core::hash(b"perm-admin-socket-secret-32-bytes"),
        },
        worker: RegisteredPrincipal {
            uid,
            actor: "perm-worker".into(),
            principal: evo_core::hash(b"perm-worker-principal"),
            credential_digest: evo_core::hash(b"perm-worker-socket-secret-32-byte"),
        },
    };
    let cred_binding = principals.credential_binding_digest_v2().unwrap();
    let mut v3 = RegisteredFormalHostV3 {
        id: String::new(),
        schema_version: HOST_SCHEMA_V3.into(),
        namespace: "permission-formal".into(),
        host_id: "formal-local-host".into(),
        host_version: "3.0.0".into(),
        code_digest: evo_core::hash(b"perm-host-bin"),
        grader_code_digest: evo_core::hash(b"perm-grader-bin"),
        host_uid,
        grader_uid,
        administrator_uid: admin_uid,
        host_workspace: "/tmp/perm-distinct-host-ws".into(),
        grader_workspace: "/tmp/perm-distinct-grader-ws".into(),
        grader_credential_environment_key: "RSIA_PERM_UNUSED_GRADER_KEY".into(),
        host_principal: principals.host.principal.clone(),
        grader_principal: principals.grader.principal.clone(),
        administrator_principal: principals.administrator.principal.clone(),
        worker_principal: principals.worker.principal.clone(),
        credential_binding_digest: cred_binding,
        isolated_workspace_digest: evo_core::hash(b"perm-host-ws"),
        grader_workspace_digest: evo_core::hash(b"perm-grader-ws"),
        snapshot: SystemSnapshotV3 {
            schema_version: SYSTEM_SNAPSHOT_SCHEMA_V3.into(),
            profile_id: "perm-profile".into(),
            host_id: "formal-local-host".into(),
            host_version: "3.0.0".into(),
            model_id: "perm-model".into(),
            tools: vec![],
            mandatory_context_digest: evo_core::hash(b"perm-mandatory"),
            tool_source: ToolSourceV1 {
                schema_version: TOOL_SOURCE_SCHEMA.into(),
                domain: "registered_chat_wire_v1_adapter".into(),
                producer_id: "evo-engine.RegisteredExternalTransport".into(),
                producer_version: "rsia.chat_wire_v1.native_tool_contract.v1".into(),
                definitions: vec![],
            },
        },
        capabilities: HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        host_surface_digest: evo_core::hash(b"perm-surface"),
        adapter_digest: evo_core::hash(b"perm-adapter"),
        authorized_by: "perm-admin".into(),
        serving_principal: ServingPrincipal {
            uid,
            actor: "perm-serving".into(),
            code_digest: bin_digest,
            workspace: canonical_ws.to_string_lossy().into_owned(),
            principal: evo_core::hash(serving_secret.as_bytes()),
            credential_environment_key: serving_key.into(),
        },
    };
    v3.id = v3.recompute_id().unwrap();
    principals.host_registration_id = v3.id.clone();
    principals.id = format!("formal-principals-{}", v3.id);
    principals.validate_serving_host(&v3).unwrap();
    let loaded = LoadedRegisteredFormalHost::from(v3);
    serde_json::json!({
        "operation": "authority",
        "database": database,
        "host": loaded,
        "principals": principals,
        "socket": socket,
        "connections": 1
    })
}

#[cfg(unix)]
fn assert_formal_permissions(operation: &str) {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    const SERVING_KEY: &str = "RSIA_PERM_TEST_SERVING_KEY";
    const SERVING_SECRET: &str = "perm-test-serving-secret-32-bytes!!";
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("private-data");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&data_dir)
        .unwrap();
    let workspace_dir = dir.path().join("serving-ws");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&workspace_dir)
        .unwrap();
    let sock_dir = dir.path().join("serving-sock");
    std::fs::DirBuilder::new()
        .mode(0o750)
        .create(&sock_dir)
        .unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let database = data_dir.join("formal.sqlite3");

    // 1) Legacy direct-DB operation is removed and refused before touching the filesystem (plan2:AM-43).
    let mut legacy = serde_json::json!({"operation":operation,"database":database,
        "namespace":"permission-formal","actor":"grader","ticket_id":"missing-ticket"});
    if operation == "grade" {
        legacy["receipt_id"] = "missing-receipt".into();
        legacy["target_id"] = "missing-target".into();
        legacy["candidate_execution_receipt_id"] = "missing-candidate".into();
        legacy["baseline_execution_receipt_id"] = "missing-baseline".into();
        legacy["issued_at_unix_seconds"] = 1.into();
    }
    let before_legacy = permission_image(dir.path());
    let mut legacy_child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
        .current_dir(&workspace_dir)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    legacy_child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&legacy).unwrap())
        .unwrap();
    let legacy_out = legacy_child.wait_with_output().unwrap();
    assert_eq!(legacy_out.status.code(), Some(2));
    assert!(legacy_out.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&legacy_out.stderr).unwrap(),
        serde_json::json!({"status":"refused","reason":"invalid"})
    );
    assert_eq!(permission_image(dir.path()), before_legacy);

    // 2) The sole remaining DB-opening entry (Authority -> serve_owned) opens on 0700 and refuses 0755 with zero mutation.
    let overlong_socket = sock_dir.join("s".repeat(180));
    let auth_cmd = build_v3_authority_command(
        &database,
        &workspace_dir,
        &overlong_socket,
        SERVING_KEY,
        SERVING_SECRET,
    );
    let run_authority = || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
            .current_dir(&workspace_dir)
            .env_clear()
            .env(SERVING_KEY, SERVING_SECRET)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&auth_cmd).unwrap())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let healthy = run_authority();
    assert!(!healthy.status.success());
    assert!(healthy.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&healthy.stderr).unwrap(),
        serde_json::json!({"status":"refused","reason":"forbidden"})
    );
    assert!(
        std::fs::read(&database)
            .unwrap()
            .starts_with(b"SQLite format 3\0")
    );
    assert!(data_dir.join(".rsia.lock").is_file());
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let before = permission_image(dir.path());
    let refused = run_authority();
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&refused.stderr).unwrap(),
        serde_json::json!({"status":"refused","reason":"data_directory_insecure"})
    );
    assert_eq!(permission_image(dir.path()), before);
}

#[cfg(unix)]
#[test]
fn formal_grade_insecure_data_refuses_before_store_or_grader() {
    assert_formal_permissions("grade");
}

#[cfg(unix)]
#[test]
fn formal_finalize_insecure_data_refuses_before_store_or_report() {
    assert_formal_permissions("finalize");
}

#[test]
fn fixed_host_refuses_all_removed_direct_database_operations_before_filesystem() {
    for payload in [
        serde_json::json!({"operation":"execute","database":"never.sqlite3"}),
        serde_json::json!({"operation":"grade","database":"never.sqlite3"}),
        serde_json::json!({"operation":"cost","database":"never.sqlite3"}),
        serde_json::json!({"operation":"capture_cost","database":"never.sqlite3"}),
        serde_json::json!({"operation":"finalize","database":"never.sqlite3"}),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
            .current_dir(dir.path())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&payload).unwrap())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stderr).unwrap(),
            serde_json::json!({"status":"refused","reason":"invalid"})
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
