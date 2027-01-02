//! Integration tests for `rsia.identities.v1` loading, strict validation,
//! FD-based file checks, SHA-256 admin credentials, Host gateway mapping,
//! and Observer route gating (plan2:AM-22, plan2:D-51, plan2:D-97, plan2:D-112).

#![cfg(unix)]

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{Context, Role, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{
    AuthCredential, AuthIdentity, AuthRegistry, AuthRole, GATEWAY_HOST_ACTOR, HttpState,
    IDENTITIES_SCHEMA_V1, IdentityErrorClass, MAX_IDENTITIES_FILE_BYTES, ServeAuthEnv,
    current_effective_uid, load_serve_auth_registry_with_euid, parse_identities_document,
    parse_token_file_bytes, router, typed_route_tool_source, validate_admin_token_sha256,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use tower::ServiceExt;

const NS: &str = "default";
const EVALUATOR_ACTOR: &str = "fake-evaluator";

fn norm_vectors_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/phase2/norms/n8-client-local-formats/vectors/identity.json")
}

fn load_vectors() -> Value {
    let raw = fs::read_to_string(norm_vectors_path()).expect("read vectors/identity.json");
    serde_json::from_str(&raw).expect("parse vectors/identity.json")
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex string must have even length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .expect("create private tempdir")
}

fn write_mode_file(path: &Path, bytes: &[u8], mode: u32) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .expect("create fixture file");
    file.write_all(bytes).expect("write fixture file");
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("set fixture mode");
}

fn valid_identities_json(token_file: &Path) -> String {
    json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [
            {
                "role": "agent",
                "actor": "claude-code",
                "token_file": token_file.to_str().expect("utf8 token path"),
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            }
        ]
    })
    .to_string()
}

fn env_with_identities_file(path: &Path) -> ServeAuthEnv {
    ServeAuthEnv {
        identities_file: Some(path.as_os_str().to_owned()),
        ..ServeAuthEnv::default()
    }
}

async fn build_gateway_state(
    namespace: &str,
    auth: AuthRegistry,
) -> (tempfile::TempDir, Store, HttpState) {
    let dir = private_tempdir();
    let db_path = dir.path().join("identities.sqlite3");
    write_mode_file(&db_path, b"", 0o600);
    let store = Store::open(
        &dir.path()
            .canonicalize()
            .unwrap()
            .join("identities.sqlite3"),
    )
    .await
    .unwrap();
    let host = Context::new(namespace, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let admin = Context::new(namespace, "service-admin", Role::Admin).unwrap();
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: r#"{"schema_version":"rsia.host_reviewed_declarations.v1","host":"reference-host","host_version":"1.0.0","declarations":[{"name":"model","value_type":"string","enum_values":[],"default":{"kind":"value","value":"disabled"}}]}"#.into(),
    };
    evo_engine::hosts::register_reviewed_host_surface_json(
        &admin,
        &store,
        "reference-surface",
        &serde_json::to_string(&source).unwrap(),
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            retired: vec![],
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "ToolOnly protocol fixture has no native model slot".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
        },
        None,
    )
    .await
    .unwrap();
    let legacy_config = HostPrepareConfig {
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
            available: ["fs_read".into()].into_iter().collect::<BTreeSet<_>>(),
            granted: ["fs_read".into()].into_iter().collect::<BTreeSet<_>>(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let prepare_config = CompleteHostPrepareConfig::from_producer(
        &legacy_config,
        typed_route_tool_source().unwrap(),
    )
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

async fn read_json(resp: axum::response::Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    (status, value)
}

#[test]
fn all_norm_identity_vectors_pass() {
    let vectors = load_vectors();
    let serve_ns = vectors["context"]["serve_namespace"].as_str().unwrap();
    let eval_actor = vectors["context"]["evaluator_actor"].as_str().unwrap();
    let euid = current_effective_uid().expect("current euid");

    // 1. token_cases
    let token_cases = vectors["token_cases"].as_array().unwrap();
    assert!(!token_cases.is_empty());
    for case in token_cases {
        let name = case["name"].as_str().unwrap();
        let bytes = decode_hex(case["file_content_hex"].as_str().unwrap());
        let expected_valid = case["valid"].as_bool().unwrap();
        let got = parse_token_file_bytes(&bytes);
        if expected_valid {
            assert!(got.is_ok(), "token case `{name}` should succeed: {got:?}");
        } else {
            let expected_class = case["error_class"].as_str().unwrap();
            let err = got.expect_err(&format!("token case `{name}` must fail"));
            assert_eq!(err.as_str(), expected_class, "token case `{name}`");
        }
    }

    // 2. document_cases
    let doc_cases = vectors["document_cases"].as_array().unwrap();
    assert!(!doc_cases.is_empty());
    for case in doc_cases {
        let name = case["name"].as_str().unwrap();
        let raw = serde_json::to_vec(&case["document"]).unwrap();
        let expected_valid = case["valid"].as_bool().unwrap();
        let got = parse_identities_document(&raw, serve_ns, eval_actor);
        if expected_valid {
            assert!(
                got.is_ok(),
                "document case `{name}` should succeed: {got:?}"
            );
        } else {
            let expected_class = case["error_class"].as_str().unwrap();
            let err = got.expect_err(&format!("document case `{name}` must fail"));
            assert_eq!(
                err.class().as_str(),
                expected_class,
                "document case `{name}`: got {err}"
            );
        }
    }

    // 3. raw_cases (duplicate JSON keys)
    let raw_cases = vectors["raw_cases"].as_array().unwrap();
    assert!(!raw_cases.is_empty());
    for case in raw_cases {
        let name = case["name"].as_str().unwrap();
        let text = case["text"].as_str().unwrap();
        let expected_valid = case["valid"].as_bool().unwrap();
        let got = parse_identities_document(text.as_bytes(), serve_ns, eval_actor);
        assert!(!expected_valid, "raw case `{name}`");
        let err = got.expect_err(&format!("raw case `{name}` must fail"));
        assert_eq!(
            err.class().as_str(),
            case["error_class"].as_str().unwrap(),
            "raw case `{name}`"
        );
    }

    // 4. token_duplicate_cases
    let dup_cases = vectors["token_duplicate_cases"].as_array().unwrap();
    assert!(!dup_cases.is_empty());
    for case in dup_cases {
        let name = case["name"].as_str().unwrap();
        let tokens = case["tokens"].as_array().unwrap();
        let dir = private_tempdir();
        let mut identities = Vec::new();
        for (idx, tok) in tokens.iter().enumerate() {
            let tok_path = dir.path().join(format!("tok-{idx}"));
            write_mode_file(&tok_path, tok.as_str().unwrap().as_bytes(), 0o600);
            identities.push(json!({
                "role": "agent",
                "actor": format!("agent-{idx}"),
                "token_file": tok_path.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            }));
        }
        let id_path = dir.path().join("identities.json");
        let doc = json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": serve_ns,
            "identities": identities
        })
        .to_string();
        write_mode_file(&id_path, doc.as_bytes(), 0o600);
        let env = env_with_identities_file(&id_path);
        let got =
            load_serve_auth_registry_with_euid(&env, serve_ns, "http-agent", eval_actor, euid);
        if let Some(expected_class) = case["error_class"].as_str() {
            let err = got.expect_err(&format!("duplicate case `{name}` must fail"));
            assert_eq!(
                err.class().as_str(),
                expected_class,
                "duplicate case `{name}`"
            );
            assert_eq!(
                err.entry_index(),
                Some(1),
                "duplicate entry index for `{name}`"
            );
        } else {
            assert!(
                got.is_ok(),
                "duplicate case `{name}` should succeed: {got:?}"
            );
        }
    }

    // 5. env_cases
    let env_cases = vectors["env_cases"].as_array().unwrap();
    assert!(!env_cases.is_empty());
    for case in env_cases {
        let expected_class = case["error_class"].as_str().unwrap();
        let dir = private_tempdir();
        let tok_path = dir.path().join("tok");
        write_mode_file(&tok_path, b"FAKE-TOKEN-0001!\n", 0o600);
        let id_path = dir.path().join("identities.json");
        write_mode_file(&id_path, valid_identities_json(&tok_path).as_bytes(), 0o600);

        let mut env = ServeAuthEnv::default();
        for key in case["env_set"].as_array().unwrap() {
            match key.as_str().unwrap() {
                "RSIA_AGENT_IDENTITIES_FILE" => {
                    env.identities_file = Some(id_path.as_os_str().to_owned());
                }
                "RSIA_HTTP_TOKEN" => {
                    env.http_token = Some(OsString::from("FAKE-HTTP-TOKEN-0001"));
                }
                "RSIA_HOST_TOKEN" => {
                    env.host_token = Some(OsString::from("FAKE-HOST-TOKEN-0001"));
                }
                "RSIA_ADMIN_TOKEN" => {
                    env.admin_token = Some(OsString::from("FAKE-ADMIN-TOKEN-001"));
                }
                "RSIA_ADMIN_TOKEN_SHA256" => {
                    env.admin_token_sha256 = Some(OsString::from(
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    ));
                }
                other => panic!("unexpected env key in vector: {other}"),
            }
        }
        let err =
            load_serve_auth_registry_with_euid(&env, serve_ns, "http-agent", eval_actor, euid)
                .expect_err(&format!("env case {expected_class} must fail"));
        assert_eq!(err.class().as_str(), expected_class);
    }

    // 6. admin_digest_cases
    let digest_cases = vectors["admin_digest_cases"].as_array().unwrap();
    assert!(!digest_cases.is_empty());
    for case in digest_cases {
        let value = case["value"].as_str().unwrap();
        let got = validate_admin_token_sha256(value);
        if let Some(expected_class) = case["error_class"].as_str() {
            let err = got.expect_err(&format!("admin digest `{value}` must fail"));
            assert_eq!(err.as_str(), expected_class);
        } else {
            assert!(got.is_ok(), "admin digest `{value}` should succeed");
        }
    }
}

#[test]
fn fd_file_checks_enforce_symlink_permissions_type_owner_and_size_caps() {
    let dir = private_tempdir();
    let euid = current_effective_uid().expect("current euid");

    let good_tok = dir.path().join("good.tok");
    write_mode_file(&good_tok, b"VALID-TOKEN-VALUE-0001\n", 0o600);
    let good_id = dir.path().join("good.json");
    write_mode_file(&good_id, valid_identities_json(&good_tok).as_bytes(), 0o600);

    // Baseline succeeds.
    assert!(
        load_serve_auth_registry_with_euid(
            &env_with_identities_file(&good_id),
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .is_ok()
    );

    // 1. Regular symlink for identities file -> identity_file_symlink.
    let id_symlink = dir.path().join("id-link.json");
    symlink(&good_id, &id_symlink).unwrap();
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&id_symlink),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityFileSymlink);
    assert_eq!(err.entry_index(), None);

    // 2. Dangling symlink for identities file -> identity_file_symlink.
    let dangling_id = dir.path().join("dangling.json");
    symlink(dir.path().join("does-not-exist"), &dangling_id).unwrap();
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&dangling_id),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityFileSymlink);

    // 3. Token file symlink -> identity_file_symlink with entry_index = Some(0).
    let tok_symlink = dir.path().join("tok-link");
    symlink(&good_tok, &tok_symlink).unwrap();
    let id_pointing_to_tok_link = dir.path().join("id-tok-link.json");
    write_mode_file(
        &id_pointing_to_tok_link,
        valid_identities_json(&tok_symlink).as_bytes(),
        0o600,
    );
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&id_pointing_to_tok_link),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityFileSymlink);
    assert_eq!(err.entry_index(), Some(0));
    assert_eq!(err.to_string(), "identity_file_symlink entry=0");

    // 4. Wrong permissions on identities file and token file -> identity_file_invalid_permissions.
    for bad_mode in [0o644, 0o640, 0o400, 0o700, 0o660] {
        let bad_id = dir.path().join(format!("id-{bad_mode:o}.json"));
        write_mode_file(
            &bad_id,
            valid_identities_json(&good_tok).as_bytes(),
            bad_mode,
        );
        let err = load_serve_auth_registry_with_euid(
            &env_with_identities_file(&bad_id),
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err();
        assert_eq!(
            err.class(),
            IdentityErrorClass::IdentityFileInvalidPermissions,
            "mode {bad_mode:o}"
        );

        let bad_tok = dir.path().join(format!("tok-{bad_mode:o}"));
        write_mode_file(&bad_tok, b"VALID-TOKEN-VALUE-0001\n", bad_mode);
        let id_for_bad_tok = dir.path().join(format!("id-badtok-{bad_mode:o}.json"));
        write_mode_file(
            &id_for_bad_tok,
            valid_identities_json(&bad_tok).as_bytes(),
            0o600,
        );
        let err = load_serve_auth_registry_with_euid(
            &env_with_identities_file(&id_for_bad_tok),
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err();
        assert_eq!(
            err.class(),
            IdentityErrorClass::IdentityFileInvalidPermissions,
            "token mode {bad_mode:o}"
        );
        assert_eq!(err.entry_index(), Some(0));
    }

    // 5. Directory instead of regular file -> identity_file_invalid_permissions.
    let sub_dir = dir.path().join("not-a-file");
    fs::DirBuilder::new().mode(0o600).create(&sub_dir).unwrap();
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&sub_dir),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(
        err.class(),
        IdentityErrorClass::IdentityFileInvalidPermissions
    );

    // 6. FIFO (named pipe) with no writer -> must NOT block (O_NONBLOCK) and must fail with identity_file_invalid_permissions.
    let fifo = dir.path().join("fifo-tok");
    let mkfifo = Command::new("mkfifo")
        .args(["-m", "0600"])
        .arg(&fifo)
        .status()
        .expect("invoke mkfifo");
    assert!(mkfifo.success(), "mkfifo must create test pipe");
    let id_fifo = dir.path().join("id-fifo.json");
    write_mode_file(&id_fifo, valid_identities_json(&fifo).as_bytes(), 0o600);
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&id_fifo),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(
        err.class(),
        IdentityErrorClass::IdentityFileInvalidPermissions
    );
    assert_eq!(err.entry_index(), Some(0));

    // 7. Owner mismatch (simulated different expected_euid) -> identity_file_owner_mismatch.
    let wrong_euid = euid.wrapping_add(1);
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&good_id),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        wrong_euid,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityFileOwnerMismatch);

    // 8. Identities file > 64 KiB -> identity_schema_invalid.
    let big_id = dir.path().join("big.json");
    let mut big_bytes = vec![b' '; MAX_IDENTITIES_FILE_BYTES + 1];
    big_bytes[0] = b'{';
    big_bytes[MAX_IDENTITIES_FILE_BYTES] = b'}';
    write_mode_file(&big_id, &big_bytes, 0o600);
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&big_id),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentitySchemaInvalid);

    // 9. Token file > 4097 bytes -> identity_token_invalid with entry_index = Some(0).
    let big_tok = dir.path().join("big.tok");
    write_mode_file(&big_tok, &vec![b'A'; 4098], 0o600);
    let id_big_tok = dir.path().join("id-big-tok.json");
    write_mode_file(
        &id_big_tok,
        valid_identities_json(&big_tok).as_bytes(),
        0o600,
    );
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&id_big_tok),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityTokenInvalid);
    assert_eq!(err.entry_index(), Some(0));

    // 10. Relative path rejected.
    let rel_env = ServeAuthEnv {
        identities_file: Some(OsString::from("relative/identities.json")),
        ..ServeAuthEnv::default()
    };
    let err = load_serve_auth_registry_with_euid(&rel_env, NS, "http-agent", EVALUATOR_ACTOR, euid)
        .unwrap_err();
    assert_eq!(
        err.class(),
        IdentityErrorClass::IdentityFileInvalidPermissions
    );

    // 11. Explicit null on optional fields (`host_class: null` / `ingress: null`) rejected.
    for raw_doc in [
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [
                {"role": "agent", "actor": "a1", "token_file": good_tok.to_str().unwrap(), "host_class": "claude-code", "ingress": "http"},
                {"role": "host", "actor": "h1", "token_file": good_tok.to_str().unwrap(), "host_class": "claude-code", "ingress": null}
            ]
        }),
        json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [
                {"role": "agent", "actor": "a1", "token_file": good_tok.to_str().unwrap(), "host_class": "claude-code", "ingress": "http"},
                {"role": "observer", "actor": "obs", "token_file": good_tok.to_str().unwrap(), "host_class": null}
            ]
        }),
    ] {
        let err = parse_identities_document(raw_doc.to_string().as_bytes(), NS, EVALUATOR_ACTOR)
            .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentitySchemaInvalid);
        assert_eq!(err.entry_index(), Some(1));
    }
}

#[test]
fn cross_source_duplicate_tokens_including_admin_sha256_and_evaluator_are_rejected() {
    let dir = private_tempdir();
    let euid = current_effective_uid().expect("current euid");
    let shared_secret = "SHARED-SECRET-TOKEN-VALUE-0001";
    let shared_digest = hash(shared_secret.as_bytes());
    let tok_path = dir.path().join("agent.tok");
    write_mode_file(&tok_path, format!("{shared_secret}\n").as_bytes(), 0o600);
    let id_path = dir.path().join("identities.json");
    write_mode_file(&id_path, valid_identities_json(&tok_path).as_bytes(), 0o600);

    // Collides with RSIA_ADMIN_TOKEN.
    let mut env = env_with_identities_file(&id_path);
    env.admin_token = Some(OsString::from(shared_secret));
    let err = load_serve_auth_registry_with_euid(&env, NS, "http-agent", EVALUATOR_ACTOR, euid)
        .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityTokenDuplicate);
    assert_eq!(err.entry_index(), Some(0));
    assert!(!err.to_string().contains(shared_secret));

    // Collides with RSIA_ADMIN_TOKEN_SHA256.
    let mut env = env_with_identities_file(&id_path);
    env.admin_token_sha256 = Some(OsString::from(&shared_digest));
    let err = load_serve_auth_registry_with_euid(&env, NS, "http-agent", EVALUATOR_ACTOR, euid)
        .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityTokenDuplicate);
    assert_eq!(err.entry_index(), Some(0));

    // Collides with RSIA_EVALUATOR_TOKEN.
    let mut env = env_with_identities_file(&id_path);
    env.evaluator_token = Some(OsString::from(shared_secret));
    let err = load_serve_auth_registry_with_euid(&env, NS, "http-agent", EVALUATOR_ACTOR, euid)
        .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityTokenDuplicate);
    assert_eq!(err.entry_index(), Some(0));

    // Admin and Evaluator collide with each other (even when agent token is distinct).
    let distinct_tok = dir.path().join("distinct.tok");
    write_mode_file(&distinct_tok, b"DISTINCT-AGENT-TOKEN-0002", 0o600);
    let id_distinct = dir.path().join("id-distinct.json");
    write_mode_file(
        &id_distinct,
        valid_identities_json(&distinct_tok).as_bytes(),
        0o600,
    );
    let mut env = env_with_identities_file(&id_distinct);
    env.admin_token_sha256 = Some(OsString::from(&shared_digest));
    env.evaluator_token = Some(OsString::from(shared_secret));
    let err = load_serve_auth_registry_with_euid(&env, NS, "http-agent", EVALUATOR_ACTOR, euid)
        .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityTokenDuplicate);
    assert_eq!(err.entry_index(), None);
}

#[tokio::test]
async fn multi_identity_observer_host_mapping_and_admin_sha256_work_over_http() {
    let dir = private_tempdir();
    let euid = current_effective_uid().expect("current euid");

    let agent_tok = "AGENT-MULTI-TOKEN-0123456789";
    let host_tok = "HOST-MULTI-TOKEN-0123456789";
    let observer_tok = "OBSERVER-MULTI-TOKEN-0123456789";
    let admin_tok = "ADMIN-SHA256-TOKEN-0123456789";
    let eval_tok = "EVAL-MULTI-TOKEN-0123456789";

    let agent_file = dir.path().join("agent.tok");
    let host_file = dir.path().join("host.tok");
    let obs_file = dir.path().join("obs.tok");
    write_mode_file(&agent_file, format!("{agent_tok}\n").as_bytes(), 0o600);
    write_mode_file(&host_file, host_tok.as_bytes(), 0o600);
    write_mode_file(&obs_file, format!("{observer_tok}\n").as_bytes(), 0o600);

    let id_path = dir.path().join("identities.json");
    let doc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [
            {
                "role": "agent",
                "actor": "claude-code",
                "token_file": agent_file.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            },
            {
                "role": "host",
                "actor": "claude-code-host",
                "token_file": host_file.to_str().unwrap(),
                "host_class": "claude-code"
            },
            {
                "role": "observer",
                "actor": "hub",
                "token_file": obs_file.to_str().unwrap()
            }
        ]
    })
    .to_string();
    write_mode_file(&id_path, doc.as_bytes(), 0o600);

    let env = ServeAuthEnv {
        identities_file: Some(id_path.as_os_str().to_owned()),
        admin_token_sha256: Some(OsString::from(hash(admin_tok.as_bytes()))),
        evaluator_token: Some(OsString::from(eval_tok)),
        ..ServeAuthEnv::default()
    };
    let auth = load_serve_auth_registry_with_euid(&env, NS, "http-agent", EVALUATOR_ACTOR, euid)
        .expect("load multi-identity auth registry");

    let (_db_dir, _store, state) = build_gateway_state(NS, auth).await;
    let app = router(state);

    // 1. /v2/health reports exact caller fields for Agent, Host, Observer, Admin (via SHA256), Evaluator.
    for (token, expected_caller) in [
        (
            agent_tok,
            json!({
                "actor": "claude-code",
                "role": "agent",
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            }),
        ),
        (
            host_tok,
            json!({
                "actor": "claude-code-host",
                "role": "host",
                "host_class": "claude-code",
                "ingress": null
            }),
        ),
        (
            observer_tok,
            json!({
                "actor": "hub",
                "role": "observer",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            admin_tok,
            json!({
                "actor": "service-admin",
                "role": "admin",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            eval_tok,
            json!({
                "actor": EVALUATOR_ACTOR,
                "role": "evaluator",
                "host_class": null,
                "ingress": null
            }),
        ),
    ] {
        let (s1, v1) = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/health")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(s1, StatusCode::OK, "v1 health for {expected_caller}");
        assert_eq!(v1.as_object().unwrap().len(), 8);

        let (s2, v2) = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/v2/health")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(s2, StatusCode::OK, "v2 health for {expected_caller}");
        assert_eq!(v2["caller"], expected_caller);
    }

    // 2. Observer gets 403 forbidden on EVERY non-health route.
    let non_health_routes = [
        (
            "POST",
            "/v1/tools/prepare",
            r#"{"request_key":"obs-p","goal":"x","capabilities":[]}"#,
        ),
        (
            "POST",
            "/v1/tools/feedback",
            r#"{"request_key":"obs-f","run_id":"r","outcome":"success","details":"ok"}"#,
        ),
        ("POST", "/v1/tools/propose", r#"{}"#),
        ("POST", "/v1/tools/inspect", r#"{"kind":"run","id":"r"}"#),
        (
            "POST",
            "/v1/manage/control.review",
            r#"{"kind":"typed_candidate","id":"c","detail":"metadata"}"#,
        ),
        ("POST", "/v1/host/trace", r#"{}"#),
        ("POST", "/v1/host/snapshot", r#"{"run_id":"r"}"#),
        ("POST", "/v1/host/application", r#"{}"#),
        ("POST", "/v1/host/memory/ingest_trace", r#"{}"#),
        ("POST", "/v1/manage/view.runs.list", r#"{}"#),
        ("POST", "/v1/manage/budget.root.amend", r#"{}"#),
        ("GET", "/v1/manage/jobs/missing", ""),
        ("POST", "/v1/manage/jobs/missing/cancel", r#"{}"#),
    ];
    for (method, uri, body) in non_health_routes {
        let (status, payload) = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("authorization", format!("Bearer {observer_tok}"))
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "observer must get 403 on {method} {uri}, got {payload}"
        );
        assert_eq!(
            payload,
            json!({"error": {"code": "forbidden"}}),
            "observer error body on {method} {uri}"
        );
    }

    // 3. Host entry ("claude-code-host") maps to kernel actor "reference-host-gateway" and succeeds on /v1/host/trace & /v1/host/snapshot.
    let (status, prep) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tools/prepare")
                    .header("authorization", format!("Bearer {agent_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"request_key": "agent-prep-1", "goal": "hello", "capabilities": []})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "agent prepare failed: {prep}");
    let run_id = prep["run"]["id"].as_str().unwrap();
    assert_eq!(prep["run"]["owner"].as_str().unwrap(), "claude-code");

    let (status, snap) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/host/snapshot")
                    .header("authorization", format!("Bearer {host_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"run_id": run_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "multi-identity host must map to reference-host-gateway on /v1/host/snapshot: {snap}"
    );

    let body_bytes = b"multi-identity host trace payload".to_vec();
    let trace_req = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: "trace-host-map-1".into(),
            body: body_bytes.clone(),
            parent_family: "fam-map".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: "trace-host-map-1".into(),
            parent_family: "fam-map".into(),
            source_digest: hash(&body_bytes),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: String::from_utf8(body_bytes).unwrap(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: 33,
    };
    let (status, trace_resp) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/host/trace")
                    .header("authorization", format!("Bearer {host_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_string(&trace_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "multi-identity host must map to reference-host-gateway on /v1/host/trace: {trace_resp}"
    );
    assert_eq!(trace_resp["stored"], json!(true));

    // 4. Admin authenticated via RSIA_ADMIN_TOKEN_SHA256 reaches management endpoints.
    let (status, body) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/manage/jobs/missing-job-id")
                    .header("authorization", format!("Bearer {admin_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "admin via sha256: {body}");
    assert_eq!(body, json!({"error": {"code": "not_found"}}));

    // Wrong admin token is rejected with 401 invalid_bearer_token.
    let (status, body) = read_json(
        app.oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/manage/jobs/missing-job-id")
                .header("authorization", "Bearer WRONG-ADMIN-TOKEN-0123456789")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({"error": {"code": "invalid_bearer_token"}}));

    // 5. AuthRegistry::from_credentials rejects invalid control chars (e.g. tab) and bad digests.
    let ident = AuthIdentity::new(NS, "agent-ctrl", Role::Agent).unwrap();
    assert!(
        AuthRegistry::from_credentials(vec![(
            AuthCredential::Plaintext("0123456789abcdef\t".into()),
            ident.clone()
        )])
        .is_err()
    );
    assert!(
        AuthRegistry::from_credentials(vec![(
            AuthCredential::Sha256Hex("A".repeat(64)),
            ident.clone()
        )])
        .is_err()
    );
    let reg = AuthRegistry::from_credentials(vec![
        (
            AuthCredential::Plaintext("0123456789abcdef".into()),
            AuthIdentity::observer(NS, "hub-direct").unwrap(),
        ),
        (AuthCredential::Sha256Hex(hash(b"fedcba9876543210")), ident),
    ])
    .unwrap();
    assert!(reg.is_configured());
    assert_eq!(AuthRole::Observer.as_str(), "observer");
    assert_eq!(AuthRole::from(Role::Agent).as_str(), "agent");
}

#[test]
fn boundary_counts_nested_duplicate_keys_sticky_bit_and_secret_redaction() {
    let dir = private_tempdir();
    let euid = current_effective_uid().expect("current euid");

    // 1. Maximum valid roster: 8 agents across 8 distinct host classes + 8 hosts + 1 observer.
    let mut max_entries = Vec::new();
    for i in 0..8 {
        let hc = format!("hc-{i}");
        let a_tok = dir.path().join(format!("a-{i}.tok"));
        let h_tok = dir.path().join(format!("h-{i}.tok"));
        write_mode_file(
            &a_tok,
            format!("AGENT-MAX-TOKEN-{i:04}\n").as_bytes(),
            0o600,
        );
        write_mode_file(
            &h_tok,
            format!("HOST-MAX-TOKEN--{i:04}\n").as_bytes(),
            0o600,
        );
        max_entries.push(json!({
            "role": "agent",
            "actor": format!("agent-{i}"),
            "token_file": a_tok.to_str().unwrap(),
            "host_class": hc,
            "ingress": if i % 2 == 0 { "http" } else { "mcp_bridge" }
        }));
        max_entries.push(json!({
            "role": "host",
            "actor": format!("host-{i}"),
            "token_file": h_tok.to_str().unwrap(),
            "host_class": format!("hc-{i}")
        }));
    }
    let obs_tok = dir.path().join("obs.tok");
    write_mode_file(&obs_tok, b"OBSERVER-MAX-TOKEN-0001\n", 0o600);
    max_entries.push(json!({
        "role": "observer",
        "actor": "hub",
        "token_file": obs_tok.to_str().unwrap()
    }));
    let max_id = dir.path().join("max.json");
    let max_doc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": max_entries
    })
    .to_string();
    write_mode_file(&max_id, max_doc.as_bytes(), 0o600);
    assert!(
        load_serve_auth_registry_with_euid(
            &env_with_identities_file(&max_id),
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .is_ok()
    );

    // 2. Sticky bit (0o1600) is rejected by 0o7777 permission mask.
    let sticky_tok = dir.path().join("sticky.tok");
    write_mode_file(&sticky_tok, b"STICKY-TOKEN-VALUE-0001\n", 0o1600);
    let sticky_id = dir.path().join("sticky.json");
    write_mode_file(
        &sticky_id,
        valid_identities_json(&sticky_tok).as_bytes(),
        0o600,
    );
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&sticky_id),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(
        err.class(),
        IdentityErrorClass::IdentityFileInvalidPermissions
    );
    assert_eq!(err.entry_index(), Some(0));

    // 3. Nested duplicate key inside an entry object -> identity_schema_invalid.
    let nested_dup = r#"{"schema":"rsia.identities.v1","namespace":"default","identities":[{"role":"agent","role":"agent","actor":"a","token_file":"/x","host_class":"codex","ingress":"http"}]}"#;
    let err = parse_identities_document(nested_dup.as_bytes(), NS, EVALUATOR_ACTOR).unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentitySchemaInvalid);

    // 4. Invalid actor syntax and 32-char vs empty host_class boundary.
    let long_actor = "a".repeat(129);
    for bad_actor in ["", "bad actor!", "line\nbreak", long_actor.as_str()] {
        let doc = json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [{
                "role": "agent",
                "actor": bad_actor,
                "token_file": "/x",
                "host_class": "codex",
                "ingress": "http"
            }]
        })
        .to_string();
        let err = parse_identities_document(doc.as_bytes(), NS, EVALUATOR_ACTOR).unwrap_err();
        assert_eq!(
            err.class(),
            IdentityErrorClass::IdentitySchemaInvalid,
            "bad actor {bad_actor:?}"
        );
        assert_eq!(err.entry_index(), Some(0));
    }

    let hc_32 = "a".repeat(32);
    let ok_32 = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [{
            "role": "agent",
            "actor": "a32",
            "token_file": "/x",
            "host_class": hc_32,
            "ingress": "http"
        }]
    })
    .to_string();
    assert!(parse_identities_document(ok_32.as_bytes(), NS, EVALUATOR_ACTOR).is_ok());

    let empty_hc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [{
            "role": "agent",
            "actor": "a0",
            "token_file": "/x",
            "host_class": "",
            "ingress": "http"
        }]
    })
    .to_string();
    let err = parse_identities_document(empty_hc.as_bytes(), NS, EVALUATOR_ACTOR).unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityHostClassInvalid);
    assert_eq!(err.entry_index(), Some(0));

    // 5. Single-identity mode with RSIA_ADMIN_TOKEN_SHA256 detects duplicate tokens.
    let admin_secret = "SINGLE-MODE-ADMIN-SECRET-0003";
    let admin_digest = hash(admin_secret.as_bytes());
    let single_dup_env = ServeAuthEnv {
        http_token: Some(OsString::from(admin_secret)),
        admin_token_sha256: Some(OsString::from(&admin_digest)),
        ..ServeAuthEnv::default()
    };
    let err = load_serve_auth_registry_with_euid(
        &single_dup_env,
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityTokenDuplicate);

    // 6. Debug formatting of AuthCredential and ALL 6 ServeAuthEnv fields never leaks secrets.
    let s_id = "SENTINEL-ID-FILE-PATH-987654321";
    let s_http = "SENTINEL-HTTP-TOKEN---987654321";
    let s_host = "SENTINEL-HOST-TOKEN---987654321";
    let s_admin = "SENTINEL-ADMIN-TOKEN--987654321";
    let s_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let s_eval = "SENTINEL-EVAL-TOKEN---987654321";
    let cred_dbg = format!("{:?}", AuthCredential::Plaintext(s_admin.into()));
    assert!(!cred_dbg.contains(s_admin));
    let sha_dbg = format!("{:?}", AuthCredential::Sha256Hex(s_sha.into()));
    assert!(!sha_dbg.contains(s_sha));
    let env_dbg = format!(
        "{:?}",
        ServeAuthEnv {
            identities_file: Some(OsString::from(s_id)),
            http_token: Some(OsString::from(s_http)),
            host_token: Some(OsString::from(s_host)),
            admin_token: Some(OsString::from(s_admin)),
            admin_token_sha256: Some(OsString::from(s_sha)),
            evaluator_token: Some(OsString::from(s_eval)),
        }
    );
    for secret in [s_id, s_http, s_host, s_admin, s_sha, s_eval] {
        assert!(
            !env_dbg.contains(secret),
            "ServeAuthEnv Debug leaked `{secret}` in `{env_dbg}`"
        );
    }

    // 7. Public AuthRegistry::from_plaintext rejects all control characters (e.g. tab, LF, CR, NUL).
    for bad_ctrl in [
        "0123456789abcdef\t",
        "0123456789abcdef\n",
        "0123456789abcdef\r",
        "0123456789abcdef\0",
    ] {
        let ident = AuthIdentity::new(NS, "ctrl-agent", Role::Agent).unwrap();
        assert!(
            AuthRegistry::from_plaintext(vec![(bad_ctrl.to_owned(), ident)]).is_err(),
            "from_plaintext must reject control char in {bad_ctrl:?}"
        );
    }
}

#[test]
fn owner_mismatch_before_open_missing_files_entry_indices_host_class_and_bad_env_tokens() {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::MetadataExt;

    let dir = private_tempdir();
    let euid = current_effective_uid().expect("current euid");
    let wrong_euid = euid.wrapping_add(1);

    let good_tok = dir.path().join("good.tok");
    write_mode_file(&good_tok, b"VALID-EDGE-CASE-TOKEN-0001\n", 0o600);
    let good_id = dir.path().join("good.json");
    write_mode_file(&good_id, valid_identities_json(&good_tok).as_bytes(), 0o600);

    // 1. Unreadable regular file (mode 0000 -> open() fails with EACCES for non-root) owned by a
    //    different UID must report identity_file_owner_mismatch, NOT identity_file_invalid_permissions.
    let unreadable_other = dir.path().join("unreadable-other.json");
    write_mode_file(
        &unreadable_other,
        valid_identities_json(&good_tok).as_bytes(),
        0o000,
    );
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&unreadable_other),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        wrong_euid,
    )
    .unwrap_err();
    assert_eq!(
        err.class(),
        IdentityErrorClass::IdentityFileOwnerMismatch,
        "other-owner unreadable file must report owner mismatch before open()"
    );
    assert_eq!(err.entry_index(), None);

    // Real other-owner 0600/unreadable file check without depending on runner UID:
    if euid == 0 {
        let foreign = dir.path().join("foreign-0600.json");
        write_mode_file(&foreign, valid_identities_json(&good_tok).as_bytes(), 0o600);
        if std::os::unix::fs::chown(&foreign, Some(65534), None).is_err() {
            std::os::unix::fs::chown(&foreign, Some(1), None)
                .expect("root must chown foreign fixture");
        }
        assert_ne!(fs::symlink_metadata(&foreign).unwrap().uid(), 0);
        let err = load_serve_auth_registry_with_euid(
            &env_with_identities_file(&foreign),
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            0,
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityFileOwnerMismatch);
    } else if let Some(real_other) = ["/etc/master.passwd", "/etc/shadow"]
        .into_iter()
        .map(Path::new)
        .find(|p| {
            fs::symlink_metadata(p)
                .map(|m| m.file_type().is_file() && m.uid() != euid)
                .unwrap_or(false)
        })
    {
        let err = load_serve_auth_registry_with_euid(
            &env_with_identities_file(real_other),
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err();
        assert_eq!(
            err.class(),
            IdentityErrorClass::IdentityFileOwnerMismatch,
            "real other-owner restricted file {} must report owner mismatch",
            real_other.display()
        );
    }

    // 2. Missing or unreadable self-owned file must report identity_file_invalid_permissions, NOT symlink.
    let missing_id = dir.path().join("does-not-exist.json");
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&missing_id),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(
        err.class(),
        IdentityErrorClass::IdentityFileInvalidPermissions
    );
    assert_eq!(err.entry_index(), None);

    let missing_tok = dir.path().join("does-not-exist.tok");
    let id_missing_tok = dir.path().join("id-missing-tok.json");
    write_mode_file(
        &id_missing_tok,
        valid_identities_json(&missing_tok).as_bytes(),
        0o600,
    );
    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&id_missing_tok),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(
        err.class(),
        IdentityErrorClass::IdentityFileInvalidPermissions
    );
    assert_eq!(err.entry_index(), Some(0));

    let err = load_serve_auth_registry_with_euid(
        &env_with_identities_file(&unreadable_other),
        NS,
        "http-agent",
        EVALUATOR_ACTOR,
        euid,
    )
    .unwrap_err();
    assert_eq!(
        err.class(),
        IdentityErrorClass::IdentityFileInvalidPermissions
    );
    assert_eq!(err.entry_index(), None);

    // 3. Invalid host_class on a `host` entry -> identity_host_class_invalid at exact entry index 1.
    let bad_host_hc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [
            {
                "role": "agent",
                "actor": "a1",
                "token_file": good_tok.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            },
            {
                "role": "host",
                "actor": "h1",
                "token_file": good_tok.to_str().unwrap(),
                "host_class": "Bad_Host_Class"
            }
        ]
    })
    .to_string();
    let err = parse_identities_document(bad_host_hc.as_bytes(), NS, EVALUATOR_ACTOR).unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityHostClassInvalid);
    assert_eq!(err.entry_index(), Some(1));
    assert_eq!(err.to_string(), "identity_host_class_invalid entry=1");

    // 4. Exact entry indices on 9th Agent (entry=8), duplicate Host host_class (entry=2),
    //    2nd Observer (entry=2), and 9th Host (entry=16).
    let nine_agents: Vec<Value> = (0..9)
        .map(|i| {
            json!({
                "role": "agent",
                "actor": format!("agent-{i}"),
                "token_file": "/abs/tok",
                "host_class": "claude-code",
                "ingress": "http"
            })
        })
        .collect();
    let err = parse_identities_document(
        json!({"schema": IDENTITIES_SCHEMA_V1, "namespace": NS, "identities": nine_agents})
            .to_string()
            .as_bytes(),
        NS,
        EVALUATOR_ACTOR,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityCountOutOfRange);
    assert_eq!(err.entry_index(), Some(8));
    assert_eq!(err.to_string(), "identity_count_out_of_range entry=8");

    let dup_host_hc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [
            {"role": "agent", "actor": "a1", "token_file": "/abs/t0", "host_class": "claude-code", "ingress": "http"},
            {"role": "host", "actor": "h1", "token_file": "/abs/t1", "host_class": "claude-code"},
            {"role": "host", "actor": "h2", "token_file": "/abs/t2", "host_class": "claude-code"}
        ]
    })
    .to_string();
    let err = parse_identities_document(dup_host_hc.as_bytes(), NS, EVALUATOR_ACTOR).unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityCountOutOfRange);
    assert_eq!(err.entry_index(), Some(2));
    assert_eq!(err.to_string(), "identity_count_out_of_range entry=2");

    let two_observers = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [
            {"role": "agent", "actor": "a1", "token_file": "/abs/t0", "host_class": "claude-code", "ingress": "http"},
            {"role": "observer", "actor": "o1", "token_file": "/abs/t1"},
            {"role": "observer", "actor": "o2", "token_file": "/abs/t2"}
        ]
    })
    .to_string();
    let err = parse_identities_document(two_observers.as_bytes(), NS, EVALUATOR_ACTOR).unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityCountOutOfRange);
    assert_eq!(err.entry_index(), Some(2));

    let mut nine_hosts = Vec::new();
    for i in 0..8 {
        nine_hosts.push(json!({
            "role": "agent",
            "actor": format!("a-{i}"),
            "token_file": "/abs/t",
            "host_class": format!("hc-{i}"),
            "ingress": "http"
        }));
        nine_hosts.push(json!({
            "role": "host",
            "actor": format!("h-{i}"),
            "token_file": "/abs/t",
            "host_class": format!("hc-{i}")
        }));
    }
    nine_hosts.push(json!({
        "role": "host",
        "actor": "h-extra",
        "token_file": "/abs/t",
        "host_class": "hc-8"
    }));
    let err = parse_identities_document(
        json!({"schema": IDENTITIES_SCHEMA_V1, "namespace": NS, "identities": nine_hosts})
            .to_string()
            .as_bytes(),
        NS,
        EVALUATOR_ACTOR,
    )
    .unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentityCountOutOfRange);
    assert_eq!(err.entry_index(), Some(16));

    // 5. Empty token_file string -> identity_schema_invalid at entry=0.
    let empty_tok_file = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [{
            "role": "agent",
            "actor": "a1",
            "token_file": "",
            "host_class": "claude-code",
            "ingress": "http"
        }]
    })
    .to_string();
    let err =
        parse_identities_document(empty_tok_file.as_bytes(), NS, EVALUATOR_ACTOR).unwrap_err();
    assert_eq!(err.class(), IdentityErrorClass::IdentitySchemaInvalid);
    assert_eq!(err.entry_index(), Some(0));
    assert_eq!(err.to_string(), "identity_schema_invalid entry=0");

    // 6. Invalid RSIA_ADMIN_TOKEN, RSIA_EVALUATOR_TOKEN, RSIA_HTTP_TOKEN, RSIA_HOST_TOKEN,
    //    empty env vars, and non-UTF-8 env values fail closed with exact error classes.
    let valid_sha = hash(b"VALID-ADMIN-DIGEST-TOKEN-0001");
    let non_utf8 = OsString::from_vec(vec![b'A'; 16].into_iter().chain([0xFF]).collect());
    for bad_tok in [
        OsString::from("short"),
        OsString::from("BAD-ENV-TOKEN-TAB\t0123456789"),
        non_utf8.clone(),
    ] {
        let mut env_bad_admin = env_with_identities_file(&good_id);
        env_bad_admin.admin_token = Some(bad_tok.clone());
        let err = load_serve_auth_registry_with_euid(
            &env_bad_admin,
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityTokenInvalid);
        assert_eq!(err.entry_index(), None);

        let mut env_bad_eval = env_with_identities_file(&good_id);
        env_bad_eval.evaluator_token = Some(bad_tok.clone());
        let err = load_serve_auth_registry_with_euid(
            &env_bad_eval,
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityTokenInvalid);
        assert_eq!(err.entry_index(), None);

        let env_sha_bad_eval = ServeAuthEnv {
            admin_token_sha256: Some(OsString::from(&valid_sha)),
            evaluator_token: Some(bad_tok.clone()),
            ..ServeAuthEnv::default()
        };
        let err = load_serve_auth_registry_with_euid(
            &env_sha_bad_eval,
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityTokenInvalid);
        assert_eq!(err.entry_index(), None);

        let env_sha_bad_http = ServeAuthEnv {
            admin_token_sha256: Some(OsString::from(&valid_sha)),
            http_token: Some(bad_tok.clone()),
            ..ServeAuthEnv::default()
        };
        let err = load_serve_auth_registry_with_euid(
            &env_sha_bad_http,
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityTokenInvalid);

        let env_sha_bad_host = ServeAuthEnv {
            admin_token_sha256: Some(OsString::from(&valid_sha)),
            host_token: Some(bad_tok),
            ..ServeAuthEnv::default()
        };
        let err = load_serve_auth_registry_with_euid(
            &env_sha_bad_host,
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err();
        assert_eq!(err.class(), IdentityErrorClass::IdentityTokenInvalid);
    }

    // Empty new env vars and non-UTF8 SHA256 digest.
    let empty_id_alone = ServeAuthEnv {
        identities_file: Some(OsString::from("")),
        ..ServeAuthEnv::default()
    };
    assert!(empty_id_alone.uses_phase2_auth());
    assert_eq!(
        load_serve_auth_registry_with_euid(
            &empty_id_alone,
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid
        )
        .unwrap_err()
        .class(),
        IdentityErrorClass::IdentityFileInvalidPermissions
    );

    let empty_id_with_http = ServeAuthEnv {
        identities_file: Some(OsString::from("")),
        http_token: Some(OsString::from("VALID-HTTP-TOKEN-0123456789")),
        ..ServeAuthEnv::default()
    };
    assert_eq!(
        load_serve_auth_registry_with_euid(
            &empty_id_with_http,
            NS,
            "http-agent",
            EVALUATOR_ACTOR,
            euid,
        )
        .unwrap_err()
        .class(),
        IdentityErrorClass::IdentitySourceConflict
    );

    for bad_digest in [OsString::from(""), non_utf8] {
        let env_bad_sha = ServeAuthEnv {
            admin_token_sha256: Some(bad_digest),
            ..ServeAuthEnv::default()
        };
        assert!(env_bad_sha.uses_phase2_auth());
        assert_eq!(
            load_serve_auth_registry_with_euid(
                &env_bad_sha,
                NS,
                "http-agent",
                EVALUATOR_ACTOR,
                euid,
            )
            .unwrap_err()
            .class(),
            IdentityErrorClass::AdminTokenDigestInvalid
        );
    }
}

#[tokio::test]
async fn single_identity_with_admin_sha256_maps_every_role_and_rejects_raw_digest_over_http() {
    let euid = current_effective_uid().expect("current euid");
    let http_secret = "SINGLE-HTTP-ACTOR-SECRET-0001";
    let host_secret = "SINGLE-HOST-GATE--SECRET-0002";
    let admin_secret = "SINGLE-ADMIN-SHA--SECRET-0003";
    let eval_secret = "SINGLE-EVAL-ROLE--SECRET-0004";
    let admin_digest = hash(admin_secret.as_bytes());

    let env = ServeAuthEnv {
        http_token: Some(OsString::from(http_secret)),
        host_token: Some(OsString::from(host_secret)),
        admin_token_sha256: Some(OsString::from(&admin_digest)),
        evaluator_token: Some(OsString::from(eval_secret)),
        ..ServeAuthEnv::default()
    };
    assert!(env.uses_phase2_auth());
    let auth = load_serve_auth_registry_with_euid(
        &env,
        NS,
        "custom-single-agent",
        "custom-single-eval",
        euid,
    )
    .expect("load single-identity sha256 registry");
    let (_db_dir, _store, state) = build_gateway_state(NS, auth).await;
    let app = router(state);

    for (token, expected_caller) in [
        (
            http_secret,
            json!({
                "actor": "custom-single-agent",
                "role": "agent",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            host_secret,
            json!({
                "actor": GATEWAY_HOST_ACTOR,
                "role": "host",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            admin_secret,
            json!({
                "actor": "service-admin",
                "role": "admin",
                "host_class": null,
                "ingress": null
            }),
        ),
        (
            eval_secret,
            json!({
                "actor": "custom-single-eval",
                "role": "evaluator",
                "host_class": null,
                "ingress": null
            }),
        ),
    ] {
        let (status, body) = read_json(
            app.clone()
                .oneshot(
                    Request::builder()
                        .uri("/v2/health")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "v2/health for {expected_caller}");
        assert_eq!(body["caller"], expected_caller);
    }

    // Presenting the raw SHA-256 hex digest as a bearer token must fail with 401.
    let (status, body) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/v2/health")
                    .header("authorization", format!("Bearer {admin_digest}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({"error": {"code": "invalid_bearer_token"}}));

    // Confirm role enforcement: http_secret -> agent (prepare ok, manage 403), host_secret -> host (snapshot ok),
    // admin_secret -> admin (manage ok), eval_secret -> evaluator (manage job get ok, admin-only backup 403).
    let (status, prep) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/tools/prepare")
                    .header("authorization", format!("Bearer {http_secret}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"request_key": "single-sha-prep", "goal": "check actor", "capabilities": []})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "prepare: {prep}");
    assert_eq!(prep["run"]["owner"], "custom-single-agent");
    let run_id = prep["run"]["id"].as_str().unwrap();

    let (status, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/host/snapshot")
                    .header("authorization", format!("Bearer {host_secret}"))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"run_id": run_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/manage/jobs/nonexistent")
                    .header("authorization", format!("Bearer {http_secret}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/manage/jobs/nonexistent")
                    .header("authorization", format!("Bearer {admin_secret}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = read_json(
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/manage/backup.create")
                .header("authorization", format!("Bearer {eval_secret}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "schema_version": "rsia.management.backup_create.v1",
                        "request_key": "eval-denied-backup",
                        "relative_name": "should-fail"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
