//! End-to-end and vector conformance tests for `/v2/health` strict schema,
//! `/v1/health` 8-key freeze, `rsia.credential_reachability.v1` FD-validated
//! loading, all 8 reason classes, live clock freshness transitions, and
//! `presence_item2` evaluation (plan2:AM-34, plan2:D-49, plan2:D-78,
//! plan2:MT-11, plan2:RV-115, plan2:RV-118, plan2:RV-119).

#![cfg(unix)]

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot, host_surface_v2_from_source,
};
use evo_core::{Context, Role, fingerprint, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::host_certification::{
    ApprovalPresence, HOST_CERTIFICATION_SCHEMA, HostCertificationV1, TermsSnapshot,
    capability_surface_digest, capability_surface_from_manifest,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{
    AuthRegistry, CREDENTIAL_REACHABILITY_SCHEMA_V1, CredentialReachability, GATEWAY_HOST_ACTOR,
    HealthControl, HealthResponseV1, HealthResponseV2, HttpState, IDENTITIES_SCHEMA_V1,
    PRESENCE_VERIFIED_PLATFORMS, ReachabilityChannel, ReachabilityCredential, ReachabilityPlatform,
    ReachabilityReasonClass, ReachabilityResultItem, ReachabilityState, ServeAuthEnv,
    current_effective_uid, evaluate_freshness, evaluate_self_approval_prevented,
    evaluate_self_approval_prevented_with_verified_platforms, load_reachability_file_with_hooks,
    load_serve_auth_registry_with_euid, parse_reachability_bytes, parse_rfc3339_utc_seconds,
    presence_item2_satisfied, router_with_health, typed_route_tool_source,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, Ordering},
};
use std::time::{Duration, Instant};
use tower::ServiceExt;

const NS: &str = "reach-ns";
const ADMIN_TOKEN: &str = "reach-admin-token-0123456789abcdef";
const AGENT_TOKEN: &str = "reach-agent-token-0123456789abcdef";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn rsia_binary_path() -> PathBuf {
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root().join("target"));
    target_dir.join("debug").join("rsia")
}

fn vectors_json() -> Value {
    let path = repo_root()
        .join("docs/phase2/norms/n8-client-local-formats/vectors/credential-reachability.json");
    serde_json::from_slice(&fs::read(path).expect("read credential-reachability.json"))
        .expect("parse vectors json")
}

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .expect("create private tempdir")
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("open file");
    file.write_all(bytes).expect("write file");
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("chmod");
}

async fn build_http_state(auth: AuthRegistry) -> (tempfile::TempDir, Store, HttpState) {
    let dir = private_tempdir();
    let db_path = dir.path().canonicalize().unwrap().join("reach.sqlite3");
    write_mode(&db_path, b"", 0o600);
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let host = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: r#"{"schema_version":"rsia.host_reviewed_declarations.v1","host":"reference-host","host_version":"1.0.0","declarations":[{"name":"model","value_type":"string","enum_values":[],"default":{"kind":"value","value":"disabled"}}]}"#.into(),
    };
    let raw = serde_json::to_string(&source).unwrap();
    evo_engine::hosts::register_reviewed_host_surface_json(
        &admin,
        &store,
        "reference-surface",
        &raw,
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            retired: vec![],
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "ToolOnly fixture".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
        },
        None,
    )
    .await
    .unwrap();
    let legacy = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            mandatory_context_digest: hash(b"mandatory"),
            tools: vec![],
        },
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let prepare_config =
        CompleteHostPrepareConfig::from_producer(&legacy, typed_route_tool_source().unwrap())
            .unwrap();
    let service = HostService::new(store.clone(), host).unwrap();
    let management =
        ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
    let state = HttpState {
        service,
        prepare_config,
        auth,
        management,
    };
    (dir, store, state)
}

async fn get_health(app: &axum::Router, uri: &str, token: &str) -> (StatusCode, Value, Vec<u8>) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    (status, value, bytes)
}

#[test]
fn norm_vectors_parse_raw_freshness_and_presence_item2_all_match() {
    let vectors = vectors_json();

    // 1. parse_cases
    for case in vectors["parse_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let bytes = serde_json::to_vec(&case["document"]).unwrap();
        let valid = case["valid"].as_bool().unwrap();
        let parsed = parse_reachability_bytes(&bytes, Some("default"));
        if valid {
            let doc = parsed.unwrap_or_else(|e| panic!("case {name} expected valid, got {e}"));
            assert_eq!(doc.file_sha256, hash(&bytes));
        } else {
            let expected = case["error_class"].as_str().unwrap();
            let err = parsed.expect_err(&format!("case {name} expected error {expected}"));
            assert_eq!(err.as_str(), expected, "case {name}");
        }
    }

    // 2. raw_cases (duplicate JSON key)
    for case in vectors["raw_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let text = case["text"].as_str().unwrap();
        let expected = case["error_class"].as_str().unwrap();
        let err = parse_reachability_bytes(text.as_bytes(), Some("default"))
            .expect_err(&format!("raw case {name} expected error"));
        assert_eq!(err.as_str(), expected, "raw case {name}");
    }

    // 3. freshness_cases
    for case in vectors["freshness_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let measured = parse_rfc3339_utc_seconds(case["measured_at_utc"].as_str().unwrap())
            .unwrap_or_else(|| panic!("bad measured_at_utc in {name}"));
        let now = parse_rfc3339_utc_seconds(case["now_utc"].as_str().unwrap())
            .unwrap_or_else(|| panic!("bad now_utc in {name}"));
        let expected_status = case["status"].as_str().unwrap();
        match evaluate_freshness(measured, now) {
            Ok(()) => assert_eq!(expected_status, "measured", "freshness case {name}"),
            Err(class) => {
                assert_eq!(expected_status, "unmeasured", "freshness case {name}");
                assert_eq!(
                    class.as_str(),
                    case["error_class"].as_str().unwrap(),
                    "freshness case {name}"
                );
            }
        }
    }

    // 4. presence_item2_cases
    for case in vectors["presence_item2_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let classes: BTreeSet<String> = case["identity_host_classes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let results: Vec<ReachabilityResultItem> =
            serde_json::from_value(case["results_set"].clone()).unwrap();
        let expected = case["self_approval_prevented"].as_bool().unwrap();
        assert_eq!(
            presence_item2_satisfied(&classes, &results),
            expected,
            "presence_item2 case {name}"
        );
    }

    // Empty identity_host_classes fails closed even when results are non-empty.
    assert!(!presence_item2_satisfied(&BTreeSet::new(), &[]));
    let complete_one_class: Vec<ReachabilityResultItem> = [
        (ReachabilityCredential::Admin, ReachabilityChannel::Env),
        (ReachabilityCredential::Admin, ReachabilityChannel::File),
        (ReachabilityCredential::Admin, ReachabilityChannel::OsEntry),
        (ReachabilityCredential::Formal, ReachabilityChannel::Env),
        (ReachabilityCredential::Formal, ReachabilityChannel::File),
        (ReachabilityCredential::Formal, ReachabilityChannel::OsEntry),
    ]
    .into_iter()
    .map(|(credential, channel)| ReachabilityResultItem {
        host_class: "hc-a".to_string(),
        credential,
        channel,
        reachable: false,
    })
    .collect();
    assert!(!presence_item2_satisfied(
        &BTreeSet::new(),
        &complete_one_class
    ));
    assert!(presence_item2_satisfied(
        &BTreeSet::from(["hc-a".to_string()]),
        &complete_one_class
    ));
    // Missing one registered host_class fails condition 2.
    assert!(!presence_item2_satisfied(
        &BTreeSet::from(["hc-a".to_string(), "hc-b".to_string()]),
        &complete_one_class
    ));
    assert!(PRESENCE_VERIFIED_PLATFORMS.is_empty());
}

#[test]
fn all_eight_reason_classes_and_fd_validation_rules_hold() {
    let dir = private_tempdir();
    let euid = current_effective_uid().unwrap();

    let valid_doc = json!({
        "schema": CREDENTIAL_REACHABILITY_SCHEMA_V1,
        "namespace": NS,
        "platform": "macos-aarch64",
        "measured_at_utc": "2026-12-01T00:00:00Z",
        "results": [
            {"host_class": "hc-a", "credential": "admin", "channel": "env", "reachable": false},
            {"host_class": "hc-a", "credential": "admin", "channel": "file", "reachable": false},
            {"host_class": "hc-a", "credential": "admin", "channel": "os_entry", "reachable": false},
            {"host_class": "hc-a", "credential": "formal", "channel": "env", "reachable": false},
            {"host_class": "hc-a", "credential": "formal", "channel": "file", "reachable": false},
            {"host_class": "hc-a", "credential": "formal", "channel": "os_entry", "reachable": false}
        ]
    });
    let valid_bytes = serde_json::to_vec(&valid_doc).unwrap();

    // 1. reachability_file_unset (None and empty string)
    assert_eq!(
        load_reachability_file_with_hooks(None, Some(NS), euid, |_| {}).unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileUnset
    );
    assert_eq!(
        load_reachability_file_with_hooks(Some(OsStr::new("")), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileUnset
    );

    // 2. reachability_file_missing
    let missing = dir.path().join("does-not-exist.json");
    assert_eq!(
        load_reachability_file_with_hooks(Some(missing.as_os_str()), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileMissing
    );

    // 3. reachability_file_invalid_permissions (0644, sticky 1600, directory)
    let world_readable = dir.path().join("mode-644.json");
    write_mode(&world_readable, &valid_bytes, 0o644);
    assert_eq!(
        load_reachability_file_with_hooks(Some(world_readable.as_os_str()), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileInvalidPermissions
    );
    let sticky = dir.path().join("mode-1600.json");
    write_mode(&sticky, &valid_bytes, 0o1600);
    assert_eq!(
        load_reachability_file_with_hooks(Some(sticky.as_os_str()), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileInvalidPermissions
    );
    let subdir = dir.path().join("a-dir");
    fs::create_dir(&subdir).unwrap();
    fs::set_permissions(&subdir, Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        load_reachability_file_with_hooks(Some(subdir.as_os_str()), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileInvalidPermissions
    );

    // 4. reachability_file_owner_mismatch
    let valid_path = dir.path().join("valid.json");
    write_mode(&valid_path, &valid_bytes, 0o600);
    assert_eq!(
        load_reachability_file_with_hooks(
            Some(valid_path.as_os_str()),
            Some(NS),
            euid.wrapping_add(1),
            |_| {}
        )
        .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileOwnerMismatch
    );

    // 5. reachability_file_symlink (direct symlink + TOCTOU replacement with symlink)
    let link = dir.path().join("link.json");
    symlink(&valid_path, &link).unwrap();
    assert_eq!(
        load_reachability_file_with_hooks(Some(link.as_os_str()), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileSymlink
    );
    let swap_path = dir.path().join("swap.json");
    write_mode(&swap_path, &valid_bytes, 0o600);
    let target_for_swap = valid_path.clone();
    assert_eq!(
        load_reachability_file_with_hooks(Some(swap_path.as_os_str()), Some(NS), euid, move |p| {
            fs::remove_file(p).unwrap();
            symlink(&target_for_swap, p).unwrap();
        })
        .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileSymlink
    );

    // 5b. TOCTOU replacement with a DIFFERENT regular 0600 valid-JSON file (same mode/owner, different inode)
    //     must be rejected by the dev/ino check at reachability.rs.
    let swap_reg = dir.path().join("swap-reg.json");
    let replacement_reg = dir.path().join("replacement-reg.json");
    write_mode(&swap_reg, &valid_bytes, 0o600);
    write_mode(&replacement_reg, &valid_bytes, 0o600);
    let replacement_for_hook = replacement_reg.clone();
    assert_eq!(
        load_reachability_file_with_hooks(Some(swap_reg.as_os_str()), Some(NS), euid, move |p| {
            fs::rename(&replacement_for_hook, p).unwrap();
        })
        .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileInvalidPermissions
    );

    // 6. reachability_file_schema_invalid (unknown key, namespace mismatch, exact 64 KiB boundary)
    let mut bad_extra = valid_doc.clone();
    bad_extra["extra"] = json!(true);
    let bad_extra_path = dir.path().join("bad-extra.json");
    write_mode(
        &bad_extra_path,
        &serde_json::to_vec(&bad_extra).unwrap(),
        0o600,
    );
    assert_eq!(
        load_reachability_file_with_hooks(Some(bad_extra_path.as_os_str()), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileSchemaInvalid
    );
    let mut bad_ns = valid_doc.clone();
    bad_ns["namespace"] = json!("other-ns");
    let bad_ns_path = dir.path().join("bad-ns.json");
    write_mode(&bad_ns_path, &serde_json::to_vec(&bad_ns).unwrap(), 0o600);
    assert_eq!(
        load_reachability_file_with_hooks(Some(bad_ns_path.as_os_str()), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileSchemaInvalid
    );
    // Exact 64 KiB valid JSON passes both parse_reachability_bytes and FD loader;
    // 64 KiB + 1 byte of valid JSON is rejected by both.
    assert!(valid_bytes.len() < 64 * 1024);
    let mut exact_64k = valid_bytes.clone();
    exact_64k.resize(64 * 1024, b' ');
    assert_eq!(exact_64k.len(), 64 * 1024);
    let exact_64k_path = dir.path().join("exact-64k.json");
    write_mode(&exact_64k_path, &exact_64k, 0o600);
    assert!(parse_reachability_bytes(&exact_64k, Some(NS)).is_ok());
    let loaded_64k =
        load_reachability_file_with_hooks(Some(exact_64k_path.as_os_str()), Some(NS), euid, |_| {})
            .expect("exact 64 KiB valid JSON must be accepted");
    assert_eq!(loaded_64k.file_sha256, hash(&exact_64k));

    let mut over_64k = exact_64k;
    over_64k.push(b' ');
    assert_eq!(over_64k.len(), 64 * 1024 + 1);
    let oversized_path = dir.path().join("oversized.json");
    write_mode(&oversized_path, &over_64k, 0o600);
    assert_eq!(
        parse_reachability_bytes(&over_64k, Some(NS)).unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileSchemaInvalid
    );
    assert_eq!(
        load_reachability_file_with_hooks(Some(oversized_path.as_os_str()), Some(NS), euid, |_| {})
            .unwrap_err(),
        ReachabilityReasonClass::ReachabilityFileSchemaInvalid
    );

    // Happy path succeeds and pins exact SHA-256.
    let loaded =
        load_reachability_file_with_hooks(Some(valid_path.as_os_str()), Some(NS), euid, |_| {})
            .unwrap();
    assert_eq!(loaded.file_sha256, hash(&valid_bytes));
    assert_eq!(loaded.document.platform, ReachabilityPlatform::MacosAarch64);
    assert_eq!(loaded.document.results.len(), 6);

    // Verify all 8 reason class strings match governance/error-code-exceptions.toml.
    let all_eight = [
        ReachabilityReasonClass::ReachabilityFileUnset.as_str(),
        ReachabilityReasonClass::ReachabilityFileMissing.as_str(),
        ReachabilityReasonClass::ReachabilityFileInvalidPermissions.as_str(),
        ReachabilityReasonClass::ReachabilityFileOwnerMismatch.as_str(),
        ReachabilityReasonClass::ReachabilityFileSymlink.as_str(),
        ReachabilityReasonClass::ReachabilityFileSchemaInvalid.as_str(),
        ReachabilityReasonClass::ReachabilityFileStale.as_str(),
        ReachabilityReasonClass::ReachabilityFileTimeInFuture.as_str(),
    ];
    assert_eq!(
        all_eight,
        [
            "reachability_file_unset",
            "reachability_file_missing",
            "reachability_file_invalid_permissions",
            "reachability_file_owner_mismatch",
            "reachability_file_symlink",
            "reachability_file_schema_invalid",
            "reachability_file_stale",
            "reachability_file_time_in_future",
        ]
    );
}

#[tokio::test]
async fn v2_health_live_clock_rollover_cached_startup_read_strict_schemas_and_v1_freeze() {
    let dir = private_tempdir();
    let euid = current_effective_uid().unwrap();

    // Multi-identity auth with TWO registered host classes (hc-a and hc-b) so we verify
    // `AuthRegistry::identity_host_classes()` is non-empty and omitting hc-b fails condition 2.
    let f_a = dir.path().join("a.tok");
    write_mode(&f_a, AGENT_TOKEN.as_bytes(), 0o600);
    let f_b = dir.path().join("b.tok");
    write_mode(&f_b, b"reach-agent-b-token-0123456789abcd", 0o600);
    let id_file = dir.path().join("identities.json");
    write_mode(
        &id_file,
        serde_json::to_string(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [
                {"role": "agent", "actor": "a-agent", "host_class": "hc-a", "ingress": "mcp_bridge", "token_file": f_a.to_str().unwrap()},
                {"role": "agent", "actor": "b-agent", "host_class": "hc-b", "ingress": "mcp_bridge", "token_file": f_b.to_str().unwrap()}
            ]
        }))
        .unwrap()
        .as_bytes(),
        0o600,
    );
    let auth = load_serve_auth_registry_with_euid(
        &ServeAuthEnv {
            identities_file: Some(id_file.into_os_string()),
            admin_token: Some(ADMIN_TOKEN.into()),
            ..ServeAuthEnv::default()
        },
        NS,
        "http-agent",
        "evaluator",
        euid,
    )
    .unwrap();
    let registered_classes = auth.identity_host_classes();
    assert_eq!(
        registered_classes,
        BTreeSet::from(["hc-a".to_string(), "hc-b".to_string()])
    );
    let (_db_dir, _store, state) = build_http_state(auth).await;

    let doc = json!({
        "schema": CREDENTIAL_REACHABILITY_SCHEMA_V1,
        "namespace": NS,
        "platform": "linux-x86_64",
        "measured_at_utc": "2026-12-01T00:00:00Z",
        "results": [
            {"host_class": "hc-a", "credential": "admin", "channel": "env", "reachable": false},
            {"host_class": "hc-a", "credential": "admin", "channel": "file", "reachable": false},
            {"host_class": "hc-a", "credential": "admin", "channel": "os_entry", "reachable": false},
            {"host_class": "hc-a", "credential": "formal", "channel": "env", "reachable": false},
            {"host_class": "hc-a", "credential": "formal", "channel": "file", "reachable": false},
            {"host_class": "hc-a", "credential": "formal", "channel": "os_entry", "reachable": false}
        ]
    });
    let file_bytes = serde_json::to_vec(&doc).unwrap();
    let expected_sha = hash(&file_bytes);
    let reach_path = dir.path().join("reach.json");
    write_mode(&reach_path, &file_bytes, 0o600);

    let measured_unix = parse_rfc3339_utc_seconds("2026-12-01T00:00:00Z").unwrap();
    let clock = Arc::new(AtomicI64::new(measured_unix + 60));
    let emitted = Arc::new(Mutex::new(Vec::<ReachabilityReasonClass>::new()));

    let reach_state = ReachabilityState::load_from_path_with_clock_and_sink(
        Some(reach_path.as_os_str()),
        Some(NS),
        euid,
        {
            let clock = Arc::clone(&clock);
            Arc::new(move || clock.load(Ordering::SeqCst))
        },
        {
            let emitted = Arc::clone(&emitted);
            Arc::new(move |class| emitted.lock().unwrap().push(class))
        },
    );

    // Verify directly against ReachabilityState::evaluate that hc-a-only fails item 2 when
    // AuthRegistry declares both hc-a and hc-b, whereas covering only hc-a passes for {hc-a}.
    let (_, item2_with_missing_class) = reach_state.evaluate(&registered_classes);
    assert!(
        !item2_with_missing_class,
        "missing registered host_class hc-b must fail condition 2"
    );
    let (_, item2_for_hc_a_only) = reach_state.evaluate(&BTreeSet::from(["hc-a".to_string()]));
    assert!(item2_for_hc_a_only);

    // Delete file immediately after startup load: serve must NOT re-read from disk.
    fs::remove_file(&reach_path).unwrap();

    let health = HealthControl::with_reachability(reach_state);
    let app = router_with_health(state, health);

    // 1. MT-11(a): /v1/health stays strictly 8 keys with all 7 frozen migration digests intact
    //    (loaded from the frozen v2-health norm schema to avoid duplicating digest literals).
    let (status, v1_val, v1_bytes) = get_health(&app, "/v1/health", ADMIN_TOKEN).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v1_val.as_object().unwrap().len(), 8);
    let v1_parsed: HealthResponseV1 = serde_json::from_slice(&v1_bytes).unwrap();
    let v2_schema: Value = serde_json::from_slice(
        &fs::read(
            repo_root()
                .join("docs/phase2/norms/n4-http-routes/schemas/v2-health.response.schema.json"),
        )
        .expect("read v2-health.response.schema.json"),
    )
    .expect("parse v2-health schema");
    let frozen_props = v2_schema["properties"]["schema_digests"]["properties"]
        .as_object()
        .unwrap();
    assert_eq!(frozen_props.len(), 7);
    for (name, spec) in frozen_props {
        let expected_digest = spec["const"].as_str().unwrap();
        assert_eq!(
            v1_parsed.schema_digests.get(name).map(String::as_str),
            Some(expected_digest),
            "frozen migration digest {name} drifted in /v1/health"
        );
    }

    // 2. Fresh response: status == "measured", exact SHA-256, 15 explicit keys, self_approval_prevented == false.
    let (status, v2_val, v2_bytes) = get_health(&app, "/v2/health", AGENT_TOKEN).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v2_val.as_object().unwrap().len(), 15);
    assert_eq!(v2_val["self_approval_prevented"], json!(false));
    assert_eq!(
        v2_val["credential_reachability"]["status"],
        json!("measured")
    );
    assert_eq!(
        v2_val["credential_reachability"]["measured_at_utc"],
        json!("2026-12-01T00:00:00Z")
    );
    assert_eq!(
        v2_val["credential_reachability"]["file_sha256"],
        json!(expected_sha)
    );
    assert_eq!(
        v2_val["credential_reachability"]["platform"],
        json!("linux-x86_64")
    );
    assert_eq!(
        v2_val["credential_reachability"]["results"]
            .as_array()
            .unwrap()
            .len(),
        6
    );
    // Explicit null keys present (no skip_serializing_if).
    assert!(v2_val.as_object().unwrap().contains_key("bank_epoch_id"));
    assert!(v2_val["bank_epoch_id"].is_null());
    assert!(v2_val.as_object().unwrap().contains_key("eval_arm_sha256"));
    assert!(v2_val["eval_arm_sha256"].is_null());
    assert!(v2_val.as_object().unwrap().contains_key("memory_banks"));
    assert!(v2_val["memory_banks"].is_null());
    assert!(
        v2_val
            .as_object()
            .unwrap()
            .contains_key("delivery_mismatch")
    );
    assert!(v2_val["delivery_mismatch"].is_null());

    // MT-11(b): strict deserialization succeeds on valid payload and rejects unknown fields everywhere.
    let parsed_v2: HealthResponseV2 = serde_json::from_slice(&v2_bytes).unwrap();
    assert!(matches!(
        parsed_v2.credential_reachability,
        CredentialReachability::Measured { .. }
    ));

    let mut bad_top = v2_val.clone();
    bad_top["unknown_top"] = json!(1);
    assert!(serde_json::from_value::<HealthResponseV2>(bad_top).is_err());

    let mut bad_caller = v2_val.clone();
    bad_caller["caller"]["extra"] = json!("x");
    assert!(serde_json::from_value::<HealthResponseV2>(bad_caller).is_err());

    let mut bad_reach = v2_val.clone();
    bad_reach["credential_reachability"]["extra"] = json!("x");
    assert!(serde_json::from_value::<HealthResponseV2>(bad_reach).is_err());

    let mut bad_item = v2_val.clone();
    bad_item["credential_reachability"]["results"][0]["extra"] = json!("x");
    assert!(serde_json::from_value::<HealthResponseV2>(bad_item).is_err());

    assert!(emitted.lock().unwrap().is_empty());

    // 3. MT-11(e): Advance clock past 30 days inside the SAME serve process -> flips to unmeasured,
    //    and emits `reachability_file_stale` AT MOST ONCE across repeated calls.
    clock.store(measured_unix + 30 * 86_400 + 1, Ordering::SeqCst);
    for _ in 0..3 {
        let (status, stale_val, stale_bytes) = get_health(&app, "/v2/health", ADMIN_TOKEN).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            stale_val["credential_reachability"],
            json!({"status": "unmeasured"})
        );
        let parsed_unmeasured: HealthResponseV2 = serde_json::from_slice(&stale_bytes).unwrap();
        assert!(matches!(
            parsed_unmeasured.credential_reachability,
            CredentialReachability::Unmeasured
        ));
        let mut bad_unmeasured = stale_val.clone();
        bad_unmeasured["credential_reachability"]["extra"] = json!(true);
        assert!(serde_json::from_value::<HealthResponseV2>(bad_unmeasured).is_err());
    }
    assert_eq!(
        *emitted.lock().unwrap(),
        vec![ReachabilityReasonClass::ReachabilityFileStale]
    );

    // 4. MT-11(e): Move clock > 5 minutes BEFORE measured_at_utc -> unmeasured + future reason once.
    clock.store(measured_unix - 301, Ordering::SeqCst);
    for _ in 0..2 {
        let (status, fut_val, _) = get_health(&app, "/v2/health", ADMIN_TOKEN).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            fut_val["credential_reachability"],
            json!({"status": "unmeasured"})
        );
    }
    assert_eq!(
        *emitted.lock().unwrap(),
        vec![
            ReachabilityReasonClass::ReachabilityFileStale,
            ReachabilityReasonClass::ReachabilityFileTimeInFuture,
        ]
    );
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn real_probe_script_merges_two_host_classes_drops_sentinel_and_feeds_real_serve_v2_health() {
    let dir = private_tempdir();
    let out_file = dir.path().join("reachability.json");
    let probe = repo_root().join("scripts/probe_credential_reachability.py");
    let sentinel = "RSIA_SENTINEL_SECRET_MARKER_DO_NOT_LEAK_987654321";

    // Run probe for hc-b then hc-a into the SAME --out file with sentinel credential in env,
    // omitting --formal-env and skipping OS keychain so unmeasured channels are omitted from
    // `results`, probe exits 3 with fixed stderr lines, and real `rsia serve` reports
    // `self_approval_prevented = false` with zero omitted channels present in `/v2/health`.
    let missing_admin_file = dir.path().join("missing-admin.cred");
    let formal_file = dir.path().join("formal.cred");
    write_mode(&formal_file, format!("{sentinel}_FILE\n").as_bytes(), 0o600);

    for hc in ["hc-b", "hc-a"] {
        let proc = Command::new("python3.12")
            .args([
                probe.to_str().unwrap(),
                "--host-class",
                hc,
                "--namespace",
                NS,
                "--out",
                out_file.to_str().unwrap(),
                "--admin-file",
                missing_admin_file.to_str().unwrap(),
                "--formal-file",
                formal_file.to_str().unwrap(),
            ])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RSIA_ADMIN_TOKEN", sentinel)
            .env("RSIA_PROBE_SKIP_OS_KEYCHAIN", "1")
            .output()
            .expect("run probe_credential_reachability.py");
        assert_eq!(
            proc.status.code(),
            Some(3),
            "probe with unmeasured channels must exit 3; stderr={}",
            String::from_utf8_lossy(&proc.stderr)
        );
        let stdout_str = String::from_utf8_lossy(&proc.stdout);
        let stderr_str = String::from_utf8_lossy(&proc.stderr);
        assert!(stdout_str.is_empty(), "probe stdout must be empty");
        assert_eq!(
            stderr_str,
            "unmeasured admin os_entry\nunmeasured formal env\nunmeasured formal os_entry\n",
            "probe stderr must emit only fixed unmeasured lines"
        );
        assert!(
            !stdout_str.contains(sentinel),
            "probe stdout leaked sentinel"
        );
        assert!(
            !stderr_str.contains(sentinel),
            "probe stderr leaked sentinel"
        );
    }

    let raw_bytes = fs::read(&out_file).unwrap();
    let raw_text = String::from_utf8(raw_bytes.clone()).unwrap();
    assert!(!raw_text.contains(sentinel), "output file leaked sentinel");
    let mode = fs::metadata(&out_file).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600, "probe output must be 0600");

    // Verify merged 6 measured items (3 per host_class: admin/env, admin/file, formal/file)
    // sorted strictly, with zero unmeasured channels present.
    let parsed = parse_reachability_bytes(&raw_bytes, Some(NS)).unwrap();
    assert_eq!(parsed.document.results.len(), 6);
    assert!(
        parsed
            .document
            .results
            .iter()
            .all(|item| item.channel != ReachabilityChannel::OsEntry
                && !(item.credential == ReachabilityCredential::Formal
                    && item.channel == ReachabilityChannel::Env)),
        "unmeasured channels must not appear in results"
    );
    assert_eq!(parsed.document.results[0].host_class, "hc-a");
    assert_eq!(
        parsed.document.results[0].credential,
        ReachabilityCredential::Admin
    );
    assert_eq!(parsed.document.results[0].channel, ReachabilityChannel::Env);
    assert!(parsed.document.results[0].reachable);

    // Feed output file into real `rsia serve` and verify `/v2/health` reports
    // `self_approval_prevented = false`, exact SHA-256, zero unmeasured items, and zero leaks.
    let rsia_bin = rsia_binary_path();
    assert!(
        rsia_bin.is_file(),
        "missing built rsia binary at {} (build it first with: cargo build --locked -p rsia --bin rsia)",
        rsia_bin.display()
    );
    let data_dir = dir.path().join("data");
    fs::create_dir(&data_dir).unwrap();
    fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind = listener.local_addr().unwrap().to_string();
    drop(listener);

    let stderr_file = dir.path().join("serve.stderr");
    let stderr_writer = fs::File::create(&stderr_file).unwrap();
    let _serve = ChildGuard(
        Command::new(&rsia_bin)
            .args([
                "serve",
                "--bind",
                &bind,
                "--data",
                db_path.to_str().unwrap(),
                "--namespace",
                NS,
            ])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RSIA_HTTP_TOKEN", AGENT_TOKEN)
            .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RSIA_CREDENTIAL_REACHABILITY_FILE", &out_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_writer))
            .spawn()
            .expect("spawn rsia serve"),
    );

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(r) = client.get(format!("http://{bind}/healthz")).send().await
            && r.status().is_success()
        {
            break;
        }
        assert!(Instant::now() < deadline, "serve failed to start");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let resp = client
        .get(format!("http://{bind}/v2/health"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body_text = resp.text().await.unwrap();
    assert!(
        !body_text.contains(sentinel),
        "/v2/health leaked sentinel credential"
    );
    let v2: Value = serde_json::from_str(&body_text).unwrap();
    assert_eq!(v2["self_approval_prevented"], json!(false));
    assert_eq!(v2["credential_reachability"]["status"], json!("measured"));
    assert_eq!(
        v2["credential_reachability"]["file_sha256"],
        json!(hash(&raw_bytes))
    );
    let v2_results = v2["credential_reachability"]["results"].as_array().unwrap();
    assert_eq!(v2_results.len(), 6);
    for item in v2_results {
        assert_ne!(item["channel"], json!("os_entry"));
        assert!(
            !(item["credential"] == json!("formal") && item["channel"] == json!("env")),
            "omitted formal/env channel must not appear in /v2/health results"
        );
    }

    // Also test real `rsia serve` with missing file -> does NOT block startup, logs exact stderr class once!
    drop(_serve);
    let missing_file = dir.path().join("missing-reach.json");
    let stderr_missing = dir.path().join("serve-missing.stderr");
    let listener2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind2 = listener2.local_addr().unwrap().to_string();
    drop(listener2);
    let _serve2 = ChildGuard(
        Command::new(&rsia_bin)
            .args([
                "serve",
                "--bind",
                &bind2,
                "--data",
                db_path.to_str().unwrap(),
                "--namespace",
                NS,
            ])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RSIA_HTTP_TOKEN", AGENT_TOKEN)
            .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RSIA_CREDENTIAL_REACHABILITY_FILE", &missing_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(fs::File::create(&stderr_missing).unwrap()))
            .spawn()
            .expect("spawn rsia serve with missing reachability file"),
    );
    let deadline2 = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(r) = client.get(format!("http://{bind2}/healthz")).send().await
            && r.status().is_success()
        {
            break;
        }
        assert!(Instant::now() < deadline2, "serve2 failed to start");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let resp2 = client
        .get(format!("http://{bind2}/v2/health"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), reqwest::StatusCode::OK);
    let v2_missing: Value = resp2.json().await.unwrap();
    assert_eq!(
        v2_missing["credential_reachability"],
        json!({"status": "unmeasured"})
    );
    let stderr_content = fs::read_to_string(&stderr_missing).unwrap();
    assert_eq!(
        stderr_content
            .lines()
            .filter(|line| line.trim() == "reachability_file_missing")
            .count(),
        1,
        "stderr must contain reachability_file_missing exactly once; got: {stderr_content}"
    );
}

fn format_utc_seconds(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs_of_day = unix.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Same-process reachability expiry flips both `GET /v2/health`
/// (`self_approval_prevented`) and `POST /v1/manage/host_surface.register`
/// (`approval_presence`) off simultaneously through the single shared
/// `ReachabilityState` -> `ManagementDispatcher::current_approval_presence()`
/// source without restarting or re-reading disk (plan2:AM-34, plan2:D-49,
/// plan2:H2-10, plan2:MT-11).
#[tokio::test]
async fn same_process_reachability_expiry_flips_v2_health_and_certification_registration_off_together()
 {
    let dir = private_tempdir();
    let euid = current_effective_uid().unwrap();
    let store = Store::open(&dir.path().join("expiry-sync.sqlite3"))
        .await
        .unwrap();

    // Multi-identity registry with one host_class ("claude-code") + Admin.
    let tok_agent = dir.path().join("agent.secret");
    write_mode(&tok_agent, AGENT_TOKEN.as_bytes(), 0o600);
    let ids_path = dir.path().join("identities.json");
    write_mode(
        &ids_path,
        serde_json::to_string_pretty(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [{
                "actor": "agent-1",
                "role": "agent",
                "token_file": tok_agent.to_string_lossy(),
                "host_class": "claude-code",
                "ingress": "http"
            }]
        }))
        .unwrap()
        .as_bytes(),
        0o600,
    );
    let env = ServeAuthEnv {
        identities_file: Some(ids_path.as_os_str().to_os_string()),
        http_token: None,
        host_token: None,
        admin_token: Some(ADMIN_TOKEN.into()),
        admin_token_sha256: None,
        evaluator_token: None,
    };
    let auth = load_serve_auth_registry_with_euid(&env, NS, "agent-1", "evaluator", euid).unwrap();
    let identity_host_classes = auth.identity_host_classes();
    assert!(identity_host_classes.contains("claude-code"));

    // Write a valid 0600 reachability file where all 6 channels for "claude-code" are unreachable.
    let measured_at: i64 = 1_767_000_000;
    let measured_utc = format_utc_seconds(measured_at);
    let reach_path = dir.path().join("reach.json");
    let mut results = Vec::new();
    for cred in ["admin", "formal"] {
        for chan in ["env", "file", "os_entry"] {
            results.push(json!({
                "host_class": "claude-code",
                "credential": cred,
                "channel": chan,
                "reachable": false
            }));
        }
    }
    write_mode(
        &reach_path,
        serde_json::to_string(&json!({
            "schema": CREDENTIAL_REACHABILITY_SCHEMA_V1,
            "namespace": NS,
            "platform": "macos-aarch64",
            "measured_at_utc": measured_utc,
            "results": results
        }))
        .unwrap()
        .as_bytes(),
        0o600,
    );

    let clock_val = Arc::new(AtomicI64::new(measured_at + 60));
    let clock_fn = {
        let c = Arc::clone(&clock_val);
        Arc::new(move || c.load(Ordering::SeqCst))
    };
    let emitted = Arc::new(Mutex::new(Vec::<ReachabilityReasonClass>::new()));
    let sink_fn = {
        let e = Arc::clone(&emitted);
        Arc::new(move |class| e.lock().unwrap().push(class))
    };
    let reachability = ReachabilityState::load_from_path_with_clock_and_sink(
        Some(reach_path.as_os_str()),
        Some(NS),
        euid,
        clock_fn,
        sink_fn,
    );

    // Production policy with empty PRESENCE_VERIFIED_PLATFORMS still evaluates Unenforced.
    assert_eq!(
        reachability.evaluate_approval_presence(&identity_host_classes),
        ApprovalPresence::Unenforced
    );

    // Wire the live ReachabilityState evaluator as the single provider shared by
    // both GET /v2/health and POST /v1/manage/host_surface.register.
    let provider_reach = reachability.clone();
    let provider_classes = identity_host_classes.clone();
    let management = ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap())
        .unwrap()
        .with_approval_presence_provider(move || {
            provider_reach.evaluate_approval_presence_with_controls(
                &provider_classes,
                true,
                true,
                true,
            )
        });
    let host = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let legacy = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            mandatory_context_digest: hash(b"mandatory"),
            tools: vec![],
        },
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: false,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let state = HttpState {
        service: HostService::new(store.clone(), host).unwrap(),
        prepare_config: CompleteHostPrepareConfig::from_producer(
            &legacy,
            typed_route_tool_source().unwrap(),
        )
        .unwrap(),
        auth,
        management,
    };
    let app = router_with_health(state, HealthControl::with_reachability(reachability));

    let build_source = |version: &str| ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "claude-code",
            "host_version": version,
            "declarations": [{
                "name": "model_selection",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "none"}
            }]
        })
        .to_string(),
    };
    let reg = HostSurfaceRegistrationV2 {
        adapter_version: "0.2.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model_selection".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "host controlled".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    let now_store = store.now().unwrap();
    let build_cert = |src: &ReviewedHostSourceEnvelopeV1,
                      version: &str,
                      minor: &str,
                      presence: ApprovalPresence| {
        let (manifest, extracted_typed) = host_surface_v2_from_source(src, &reg).unwrap();
        let cap_surface = capability_surface_from_manifest(&manifest, &extracted_typed).unwrap();
        HostCertificationV1 {
            schema: HOST_CERTIFICATION_SCHEMA.into(),
            id: format!("hostcert-claude-code-{minor}-1"),
            host_id: "claude-code".into(),
            host_class: "claude-code".into(),
            semver_exact: version.into(),
            binary_sha256: "a".repeat(64),
            mcp_protocol_version: "2025-06-18".into(),
            capability_surface_digest: capability_surface_digest(&manifest, &cap_surface).unwrap(),
            terms_snapshot: vec![TermsSnapshot {
                url: "https://example.test/terms".into(),
                retrieved_at_utc: format_utc_seconds(now_store - 60),
                sha256: "b".repeat(64),
                source_grade: "first_hand".into(),
            }],
            credential_reachability: "d".repeat(64),
            certified_at_utc: format_utc_seconds(now_store - 60),
            expires_at_utc: format_utc_seconds(now_store - 60 + 90 * 86_400),
            manifest_digest: fingerprint(&manifest).unwrap(),
            smoke_receipts_sha256: "e".repeat(64),
            approval_presence: presence,
            renewal_of: None,
        }
    };
    let source_v1 = build_source("2.1.3");
    let source_v2 = build_source("2.2.0");

    let get_health = || {
        let app = app.clone();
        async move {
            let req = Request::builder()
                .method("GET")
                .uri("/v2/health")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            (status, json)
        }
    };

    // Phase 1 (fresh): /v2/health is measured + self_approval_prevented=true;
    // registration rejects Unenforced (409) and accepts Enforced (200).
    let (st, health_fresh) = get_health().await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health_fresh["self_approval_prevented"], json!(true));
    assert_eq!(
        health_fresh["credential_reachability"]["status"],
        json!("measured")
    );

    let post_register = |req_key: &str,
                         surface_id: &str,
                         src: &ReviewedHostSourceEnvelopeV1,
                         cert: HostCertificationV1| {
        let app = app.clone();
        let body = serde_json::to_string(&json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": req_key,
            "surface_id": surface_id,
            "source": src,
            "registration": reg,
            "certification": cert,
        }))
        .unwrap();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/v1/manage/host_surface.register")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let json: Value = serde_json::from_slice(&bytes).unwrap();
            (status, json)
        }
    };

    let (st, body) = post_register(
        "exp-fresh-unenforced",
        "claude-exp-1",
        &source_v1,
        build_cert(&source_v1, "2.1.3", "2.1", ApprovalPresence::Unenforced),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], json!("host_certification_invalid"));

    let (st, body) = post_register(
        "exp-fresh-enforced",
        "claude-exp-1",
        &source_v1,
        build_cert(&source_v1, "2.1.3", "2.1", ApprovalPresence::Enforced),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // Phase 2 (advance same-process clock past 30 days): BOTH /v2/health and
    // host_surface.register immediately flip off together without restart.
    clock_val.store(measured_at + 30 * 86_400 + 1, Ordering::SeqCst);

    let (st, health_expired) = get_health().await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health_expired["self_approval_prevented"], json!(false));
    assert_eq!(
        health_expired["credential_reachability"],
        json!({"status": "unmeasured"})
    );
    assert_eq!(
        *emitted.lock().unwrap(),
        vec![ReachabilityReasonClass::ReachabilityFileStale]
    );

    let (st, body) = post_register(
        "exp-stale-enforced",
        "claude-exp-2",
        &source_v2,
        build_cert(&source_v2, "2.2.0", "2.2", ApprovalPresence::Enforced),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], json!("host_certification_invalid"));

    let (st, body) = post_register(
        "exp-stale-unenforced",
        "claude-exp-2",
        &source_v2,
        build_cert(&source_v2, "2.2.0", "2.2", ApprovalPresence::Unenforced),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    store.close().await;
}

/// Verifies `AuthRegistry::is_admin_digest_only`, `ReachabilityState` live
/// 4-condition presence posture wiring, and that empty
/// `PRESENCE_VERIFIED_PLATFORMS` forces `self_approval_prevented = false` and
/// `approval_presence = unenforced` across `/v2/health` and
/// `host_surface.register` even when all three runtime conditions hold
/// (plan2:D-49, plan2:MT-13).
#[tokio::test]
async fn mt13a_presence_verified_platforms_empty_forces_false_while_wiring_all_four_conditions() {
    assert!(
        PRESENCE_VERIFIED_PLATFORMS.is_empty(),
        "PRESENCE_VERIFIED_PLATFORMS must start empty (plan2:D-49, plan2:MT-13)"
    );
    assert!(!evaluate_self_approval_prevented(
        true,
        true,
        true,
        Some("macos-aarch64"),
    ));
    assert!(!evaluate_self_approval_prevented(
        true,
        true,
        true,
        Some("linux-x86_64"),
    ));
    assert!(evaluate_self_approval_prevented_with_verified_platforms(
        true,
        true,
        true,
        Some("macos-aarch64"),
        &["macos-aarch64", "linux-x86_64"],
    ));
    assert!(!evaluate_self_approval_prevented_with_verified_platforms(
        false,
        true,
        true,
        Some("macos-aarch64"),
        &["macos-aarch64", "linux-x86_64"],
    ));
    assert!(!evaluate_self_approval_prevented_with_verified_platforms(
        true,
        false,
        true,
        Some("macos-aarch64"),
        &["macos-aarch64", "linux-x86_64"],
    ));
    assert!(!evaluate_self_approval_prevented_with_verified_platforms(
        true,
        true,
        false,
        Some("macos-aarch64"),
        &["macos-aarch64", "linux-x86_64"],
    ));
    assert!(!evaluate_self_approval_prevented_with_verified_platforms(
        true,
        true,
        true,
        Some("macos-aarch64"),
        &[],
    ));

    let dir = private_tempdir();
    let euid = current_effective_uid().unwrap();
    let store = Store::open(&dir.path().join("mt13a-posture.sqlite3"))
        .await
        .unwrap();

    let admin_secret = format!("mt13-admin-{}", "0123456789abcdef");
    let agent_secret = format!("mt13-agent-{}", "fedcba9876543210");
    let admin_digest = hash(admin_secret.as_bytes());

    let tok_agent = dir.path().join("mt13-agent.secret");
    write_mode(&tok_agent, agent_secret.as_bytes(), 0o600);
    let ids_path = dir.path().join("mt13-identities.json");
    write_mode(
        &ids_path,
        serde_json::to_string_pretty(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [{
                "actor": "agent-mt13",
                "role": "agent",
                "token_file": tok_agent.to_string_lossy(),
                "host_class": "claude-code",
                "ingress": "http"
            }]
        }))
        .unwrap()
        .as_bytes(),
        0o600,
    );

    // 1. Admin loaded exclusively via RSIA_ADMIN_TOKEN_SHA256 -> digest-only true.
    let digest_env = ServeAuthEnv {
        identities_file: Some(ids_path.as_os_str().to_os_string()),
        http_token: None,
        host_token: None,
        admin_token: None,
        admin_token_sha256: Some(admin_digest.clone().into()),
        evaluator_token: None,
    };
    let auth_digest =
        load_serve_auth_registry_with_euid(&digest_env, NS, "agent-mt13", "evaluator", euid)
            .unwrap();
    assert!(
        auth_digest.is_admin_digest_only(),
        "RSIA_ADMIN_TOKEN_SHA256 must set admin_digest_only=true"
    );

    // 2. Admin loaded via plaintext RSIA_ADMIN_TOKEN -> digest-only false.
    let plaintext_env = ServeAuthEnv {
        identities_file: Some(ids_path.as_os_str().to_os_string()),
        http_token: None,
        host_token: None,
        admin_token: Some(admin_secret.clone().into()),
        admin_token_sha256: None,
        evaluator_token: None,
    };
    let auth_plaintext =
        load_serve_auth_registry_with_euid(&plaintext_env, NS, "agent-mt13", "evaluator", euid)
            .unwrap();
    assert!(
        !auth_plaintext.is_admin_digest_only(),
        "plaintext RSIA_ADMIN_TOKEN must set admin_digest_only=false"
    );

    // 3. No Admin credential registered -> digest-only false.
    let no_admin_env = ServeAuthEnv {
        identities_file: Some(ids_path.as_os_str().to_os_string()),
        http_token: None,
        host_token: None,
        admin_token: None,
        admin_token_sha256: None,
        evaluator_token: None,
    };
    let auth_no_admin =
        load_serve_auth_registry_with_euid(&no_admin_env, NS, "agent-mt13", "evaluator", euid)
            .unwrap();
    assert!(
        !auth_no_admin.is_admin_digest_only(),
        "missing Admin credential must set admin_digest_only=false"
    );
    assert!(!AuthRegistry::default().is_admin_digest_only());

    // Build fresh reachability file where all 6 channels for claude-code are unreachable.
    let measured_at: i64 = 1_767_100_000;
    let reach_path = dir.path().join("mt13-reach.json");
    let mut results = Vec::new();
    for cred in ["admin", "formal"] {
        for chan in ["env", "file", "os_entry"] {
            results.push(json!({
                "host_class": "claude-code",
                "credential": cred,
                "channel": chan,
                "reachable": false
            }));
        }
    }
    write_mode(
        &reach_path,
        serde_json::to_string(&json!({
            "schema": CREDENTIAL_REACHABILITY_SCHEMA_V1,
            "namespace": NS,
            "platform": "macos-aarch64",
            "measured_at_utc": format_utc_seconds(measured_at),
            "results": results
        }))
        .unwrap()
        .as_bytes(),
        0o600,
    );

    let clock_val = Arc::new(AtomicI64::new(measured_at + 30));
    let clock_fn = {
        let c = Arc::clone(&clock_val);
        Arc::new(move || c.load(Ordering::SeqCst))
    };
    let sink_fn: Arc<dyn Fn(ReachabilityReasonClass) + Send + Sync> = Arc::new(|_| {});
    let base_reach = ReachabilityState::load_from_path_with_clock_and_sink(
        Some(reach_path.as_os_str()),
        Some(NS),
        euid,
        clock_fn,
        sink_fn,
    );
    assert!(!base_reach.admin_digest_only());
    assert!(!base_reach.startup_selfcheck_passed());

    let reach_all_three = base_reach
        .clone()
        .with_presence_posture(auth_digest.is_admin_digest_only(), true);
    assert!(reach_all_three.admin_digest_only());
    assert!(reach_all_three.startup_selfcheck_passed());

    let identity_host_classes = auth_digest.identity_host_classes();
    let simulated_verified = ["macos-aarch64", "linux-x86_64"];

    // With simulated verified platforms, every single one of the 4 conditions is decisive.
    assert_eq!(
        reach_all_three.evaluate_approval_presence_for_verified_platforms(
            &identity_host_classes,
            &simulated_verified
        ),
        ApprovalPresence::Enforced
    );
    assert_eq!(
        base_reach
            .clone()
            .with_presence_posture(auth_plaintext.is_admin_digest_only(), true)
            .evaluate_approval_presence_for_verified_platforms(
                &identity_host_classes,
                &simulated_verified
            ),
        ApprovalPresence::Unenforced,
        "plaintext admin must flip approval_presence to Unenforced"
    );
    assert_eq!(
        base_reach
            .clone()
            .with_presence_posture(auth_digest.is_admin_digest_only(), false)
            .evaluate_approval_presence_for_verified_platforms(
                &identity_host_classes,
                &simulated_verified
            ),
        ApprovalPresence::Unenforced,
        "failed startup self-test must flip approval_presence to Unenforced"
    );
    assert_eq!(
        reach_all_three
            .evaluate_approval_presence_for_verified_platforms(&identity_host_classes, &[],),
        ApprovalPresence::Unenforced,
        "empty verified platform list must flip approval_presence to Unenforced"
    );

    // Expiring condition 2 (reachability > 30 days) flips Enforced -> Unenforced live.
    clock_val.store(measured_at + 30 * 86_400 + 1, Ordering::SeqCst);
    assert_eq!(
        reach_all_three.evaluate_approval_presence_for_verified_platforms(
            &identity_host_classes,
            &simulated_verified
        ),
        ApprovalPresence::Unenforced,
        "stale reachability must flip approval_presence to Unenforced"
    );
    clock_val.store(measured_at + 30, Ordering::SeqCst);

    // Production path (using PRESENCE_VERIFIED_PLATFORMS = &[]) always evaluates Unenforced.
    assert_eq!(
        reach_all_three.evaluate_approval_presence(&identity_host_classes),
        ApprovalPresence::Unenforced
    );

    let provider_reach = reach_all_three.clone();
    let provider_classes = identity_host_classes.clone();
    let management =
        ManagementDispatcher::new(store.clone(), auth_digest.management_contexts().unwrap())
            .unwrap()
            .with_approval_presence_provider(move || {
                provider_reach.evaluate_approval_presence(&provider_classes)
            });
    let host = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let legacy = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            mandatory_context_digest: hash(b"mandatory"),
            tools: vec![],
        },
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: false,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let state = HttpState {
        service: HostService::new(store.clone(), host).unwrap(),
        prepare_config: CompleteHostPrepareConfig::from_producer(
            &legacy,
            typed_route_tool_source().unwrap(),
        )
        .unwrap(),
        auth: auth_digest,
        management,
    };
    let app = router_with_health(state, HealthControl::with_reachability(reach_all_three));

    // GET /v2/health reports measured reachability AND self_approval_prevented == false.
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v2/health")
                .header("authorization", format!("Bearer {admin_secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_bytes = axum::body::to_bytes(health_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let health_json: Value = serde_json::from_slice(&health_bytes).unwrap();
    assert_eq!(health_json["self_approval_prevented"], json!(false));
    assert_eq!(
        health_json["credential_reachability"]["status"],
        json!("measured")
    );

    // host_surface.register rejects Enforced and accepts Unenforced on empty platform list.
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "claude-code",
            "host_version": "2.3.0",
            "declarations": [{
                "name": "model_selection",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "none"}
            }]
        })
        .to_string(),
    };
    let reg = HostSurfaceRegistrationV2 {
        adapter_version: "0.2.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model_selection".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "host controlled".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    let (manifest, extracted_typed) = host_surface_v2_from_source(&source, &reg).unwrap();
    let cap_surface = capability_surface_from_manifest(&manifest, &extracted_typed).unwrap();
    let now_store = store.now().unwrap();
    let make_cert = |presence: ApprovalPresence| HostCertificationV1 {
        schema: HOST_CERTIFICATION_SCHEMA.into(),
        id: "hostcert-claude-code-2.3-1".into(),
        host_id: "claude-code".into(),
        host_class: "claude-code".into(),
        semver_exact: "2.3.0".into(),
        binary_sha256: "a".repeat(64),
        mcp_protocol_version: "2025-06-18".into(),
        capability_surface_digest: capability_surface_digest(&manifest, &cap_surface).unwrap(),
        terms_snapshot: vec![TermsSnapshot {
            url: "https://example.test/terms".into(),
            retrieved_at_utc: format_utc_seconds(now_store - 60),
            sha256: "b".repeat(64),
            source_grade: "first_hand".into(),
        }],
        credential_reachability: "d".repeat(64),
        certified_at_utc: format_utc_seconds(now_store - 60),
        expires_at_utc: format_utc_seconds(now_store - 60 + 90 * 86_400),
        manifest_digest: fingerprint(&manifest).unwrap(),
        smoke_receipts_sha256: "e".repeat(64),
        approval_presence: presence,
        renewal_of: None,
    };

    for (req_key, presence, expected_status) in [
        (
            "mt13a-reg-enforced",
            ApprovalPresence::Enforced,
            StatusCode::CONFLICT,
        ),
        (
            "mt13a-reg-unenforced",
            ApprovalPresence::Unenforced,
            StatusCode::OK,
        ),
    ] {
        let body = serde_json::to_string(&json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": req_key,
            "surface_id": "claude-mt13a-1",
            "source": &source,
            "registration": &reg,
            "certification": make_cert(presence),
        }))
        .unwrap();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/manage/host_surface.register")
                    .header("authorization", format!("Bearer {admin_secret}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected_status);
    }

    store.close().await;
}
