//! `host_surface.register` over `POST /v1/manage` and `approval_presence`
//! alignment with `GET /v2/health` (plan2:D-57, plan2:AM-41, plan2:H2-10,
//! plan2:D-121).
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot, host_surface_upgrade_diff_v2,
    host_surface_v2_from_source,
};
use evo_core::{Context, Role, canonical_fingerprint, fingerprint, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::host_certification::{
    ApprovalPresence, HOST_CERTIFICATION_SCHEMA, HostCertificationV1, TermsSnapshot,
    capability_surface_digest, capability_surface_from_manifest,
};
use evo_engine::hosts::{
    HTTP_GATEWAY_HOST_ID, HTTP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID, MCP_GATEWAY_SURFACE_ID,
    REFERENCE_MANDATORY_CONTEXT_INPUT, register_certified_host_surface_json,
    register_reviewed_host_surface_json,
};
use evo_engine::release_store::{HOST_SURFACE_RECORD_SCHEMA_V2, HostSurfaceRecordV2};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{
    AuthIdentity, AuthRegistry, GATEWAY_HOST_ACTOR, HealthControl, HttpState, IDENTITIES_SCHEMA_V1,
    PrepareConfigTable, ServeAuthEnv, current_effective_uid, load_serve_auth_registry_with_euid,
    router, router_with_health_and_prepare_configs, typed_route_tool_source,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;
use tower::ServiceExt;

const NS: &str = "host-cert-tenant";
const ADMIN_TOKEN: &str = "host-cert-admin-token-0123456789";
const AGENT_TOKEN: &str = "host-cert-agent-token-0123456789";
const DAY: i64 = 86_400;

fn hex(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn utc_from_unix_seconds(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(DAY);
    let secs = unix_seconds.rem_euclid(DAY);
    let hour = secs / 3_600;
    let minute = (secs % 3_600) / 60;
    let second = secs % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn source_envelope(host: &str, version: &str) -> ReviewedHostSourceEnvelopeV1 {
    ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": host,
            "host_version": version,
            "declarations": [{
                "name": "model_selection",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "none"}
            }]
        })
        .to_string(),
    }
}

fn registration() -> HostSurfaceRegistrationV2 {
    HostSurfaceRegistrationV2 {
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
    }
}

fn certification(
    source: &ReviewedHostSourceEnvelopeV1,
    reg: &HostSurfaceRegistrationV2,
    n: u64,
    now_unix: i64,
    approval_presence: ApprovalPresence,
) -> HostCertificationV1 {
    let (manifest, extracted_typed) = host_surface_v2_from_source(source, reg).unwrap();
    let cap_surface = capability_surface_from_manifest(&manifest, &extracted_typed).unwrap();
    let minor = manifest.host_version.rsplit_once('.').unwrap().0;
    let certified = utc_from_unix_seconds(now_unix - 60);
    let expires = utc_from_unix_seconds(now_unix - 60 + 90 * DAY);
    HostCertificationV1 {
        schema: HOST_CERTIFICATION_SCHEMA.into(),
        id: format!("hostcert-{}-{minor}-{n}", manifest.host),
        host_id: manifest.host.clone(),
        host_class: manifest.host.clone(),
        semver_exact: manifest.host_version.clone(),
        binary_sha256: hex('a'),
        mcp_protocol_version: "2025-06-18".into(),
        capability_surface_digest: capability_surface_digest(&manifest, &cap_surface).unwrap(),
        terms_snapshot: vec![TermsSnapshot {
            url: "https://example.test/terms".into(),
            retrieved_at_utc: certified.clone(),
            sha256: hex('b'),
            source_grade: "first_hand".into(),
        }],
        credential_reachability: hex('d'),
        certified_at_utc: certified,
        expires_at_utc: expires,
        manifest_digest: fingerprint(&manifest).unwrap(),
        smoke_receipts_sha256: hex('e'),
        approval_presence,
        renewal_of: None,
    }
}

async fn app_with_presence(presence: ApprovalPresence) -> (tempfile::TempDir, Store, axum::Router) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("http-cert.sqlite3"))
        .await
        .unwrap();
    let auth = AuthRegistry::from_plaintext(
        [
            (ADMIN_TOKEN, "admin", Role::Admin),
            (AGENT_TOKEN, "agent-1", Role::Agent),
        ]
        .map(|(token, actor, role)| (token.into(), AuthIdentity::new(NS, actor, role).unwrap()))
        .into(),
    )
    .unwrap();
    let prepare = HostPrepareConfig {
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
        host_surface_id: "unused-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: false,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let management = ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap())
        .unwrap()
        .with_approval_presence(presence);
    let state = HttpState {
        service: HostService::new(store.clone(), host).unwrap(),
        prepare_config: CompleteHostPrepareConfig::from_producer(
            &prepare,
            typed_route_tool_source().unwrap(),
        )
        .unwrap(),
        management,
        auth,
    };
    (dir, store, router(state))
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: &str,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1,
    )));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn poll_job(app: &axum::Router, job_id: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (status, body) = send(
                app,
                "GET",
                &format!("/v1/manage/jobs/{job_id}"),
                ADMIN_TOKEN,
                "",
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            if matches!(
                body["state"].as_str(),
                Some("succeeded" | "failed" | "blocked" | "cancelled")
            ) {
                break body;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("HTTP host_surface.register job must finish")
}

/// H2-10(2)(3)(4)(7): `POST /v1/manage/host_surface.register` enforces exact
/// HTTP 409 codes (`host_surface_rejected`, `host_certification_invalid`),
/// 400 `invalid_input` for string `source`/nulls, 403 `forbidden` for
/// non-Admin, and aligns `approval_presence` strictly with `GET /v2/health`.
#[tokio::test]
async fn http_host_surface_register_enforces_status_codes_and_v2_health_approval_presence() {
    let source = source_envelope("claude-code", "2.1.3");
    let reg = registration();

    for (presence, expected_health_bool, matching, mismatched) in [
        (
            ApprovalPresence::Unenforced,
            false,
            ApprovalPresence::Unenforced,
            ApprovalPresence::Enforced,
        ),
        (
            ApprovalPresence::Enforced,
            true,
            ApprovalPresence::Enforced,
            ApprovalPresence::Unenforced,
        ),
    ] {
        let (_dir, store, app) = app_with_presence(presence).await;
        let now_unix = store.now().unwrap();

        // 1. GET /v2/health reports the exact self_approval_prevented value.
        let (h_status, health) = send(&app, "GET", "/v2/health", ADMIN_TOKEN, "").await;
        assert_eq!(h_status, StatusCode::OK);
        assert_eq!(
            health["self_approval_prevented"],
            json!(expected_health_bool)
        );

        // 2. Uncertified claude-code -> 409 host_surface_rejected.
        let uncert_body = json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "http-uncert-claude",
            "surface_id": "claude-uncert",
            "source": source,
            "registration": reg,
        })
        .to_string();
        let (status, body) = send(
            &app,
            "POST",
            "/v1/manage/host_surface.register",
            ADMIN_TOKEN,
            &uncert_body,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "host_surface_rejected");

        // 3. Mismatched approval_presence vs GET /v2/health -> 409 host_certification_invalid (H2-10(7)).
        let bad_cert = certification(&source, &reg, 1, now_unix, mismatched);
        let bad_body = json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "http-cert-mismatch",
            "surface_id": "claude-cert-bad",
            "source": source,
            "registration": reg,
            "certification": bad_cert,
        })
        .to_string();
        let (status, body) = send(
            &app,
            "POST",
            "/v1/manage/host_surface.register",
            ADMIN_TOKEN,
            &bad_body,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "host_certification_invalid");

        // 4. String source -> 400 invalid_input; non-Admin -> 403 forbidden.
        let str_source_body = json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "http-str-source",
            "surface_id": "claude-str",
            "source": serde_json::to_string(&source).unwrap(),
            "registration": reg,
        })
        .to_string();
        let (status, body) = send(
            &app,
            "POST",
            "/v1/manage/host_surface.register",
            ADMIN_TOKEN,
            &str_source_body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "invalid_input");

        let (status, body) = send(
            &app,
            "POST",
            "/v1/manage/host_surface.register",
            AGENT_TOKEN,
            &uncert_body,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "forbidden");

        // 5. Matching approval_presence -> 200 OK -> job Succeeded with certification_id.
        let ok_cert = certification(&source, &reg, 1, now_unix, matching);
        let ok_body = json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "http-cert-ok",
            "surface_id": "claude-cert-ok",
            "source": source,
            "registration": reg,
            "certification": ok_cert,
        })
        .to_string();
        let (status, accepted) = send(
            &app,
            "POST",
            "/v1/manage/host_surface.register",
            ADMIN_TOKEN,
            &ok_body,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{accepted}");
        let job_id = accepted["id"].as_str().unwrap();
        let finished = poll_job(&app, job_id).await;
        assert_eq!(finished["state"], "succeeded", "{finished}");
        assert_eq!(
            finished["result"]["certification_id"],
            "hostcert-claude-code-2.1-1"
        );

        // 6. MT-07: uncertified- host prefix is refused at submit with 409 host_surface_rejected.
        let uncert_prefix_source = source_envelope("uncertified-demo", "1.0.0");
        let uncert_prefix_body = json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "http-uncert-prefix",
            "surface_id": "uncert-prefix-surf",
            "source": uncert_prefix_source,
            "registration": reg,
        })
        .to_string();
        let (status, body) = send(
            &app,
            "POST",
            "/v1/manage/host_surface.register",
            ADMIN_TOKEN,
            &uncert_prefix_body,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "host_surface_rejected");
    }
}

fn write_0600(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

async fn seed_admin_witnessed_expired_certified_surface(
    admin: &Context,
    store: &Store,
    surface_id: &str,
    host: &str,
    version: &str,
    now_unix: i64,
) {
    let source = source_envelope(host, version);
    let reg = registration();
    let (manifest, extracted_typed) = host_surface_v2_from_source(&source, &reg).unwrap();
    let cap_surface = capability_surface_from_manifest(&manifest, &extracted_typed).unwrap();
    let minor = version.rsplit_once('.').unwrap().0;
    let certified_utc = utc_from_unix_seconds(now_unix - 91 * DAY);
    let expires_utc = utc_from_unix_seconds(now_unix - DAY);
    let expired_cert = HostCertificationV1 {
        schema: HOST_CERTIFICATION_SCHEMA.into(),
        id: format!("hostcert-{host}-{minor}-1"),
        host_id: host.into(),
        host_class: host.into(),
        semver_exact: version.into(),
        binary_sha256: hex('a'),
        mcp_protocol_version: "2025-06-18".into(),
        capability_surface_digest: capability_surface_digest(&manifest, &cap_surface).unwrap(),
        terms_snapshot: vec![TermsSnapshot {
            url: "https://example.test/terms".into(),
            retrieved_at_utc: certified_utc.clone(),
            sha256: hex('b'),
            source_grade: "first_hand".into(),
        }],
        credential_reachability: hex('d'),
        certified_at_utc: certified_utc,
        expires_at_utc: expires_utc,
        manifest_digest: fingerprint(&manifest).unwrap(),
        smoke_receipts_sha256: hex('e'),
        approval_presence: ApprovalPresence::Unenforced,
        renewal_of: None,
    };
    let upgrade_diff = host_surface_upgrade_diff_v2(&manifest, None).unwrap();
    let record = HostSurfaceRecordV2 {
        id: surface_id.into(),
        schema_version: HOST_SURFACE_RECORD_SCHEMA_V2.into(),
        manifest_digest: fingerprint(&manifest).unwrap(),
        source,
        extracted: extracted_typed
            .iter()
            .map(|item| item.name.clone())
            .collect(),
        extracted_typed,
        manifest,
        predecessor_surface_id: None,
        upgrade_diff,
    };
    let mut session = store.session().await.unwrap();
    session
        .put(
            admin,
            "artifact",
            &expired_cert.id,
            admin.actor(),
            &expired_cert,
        )
        .await
        .unwrap();
    let cert_op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(admin.namespace(), "artifact", &expired_cert.id)).unwrap()
    );
    let cert_entity = fingerprint(&(
        admin.namespace(),
        "artifact",
        &expired_cert.id,
        canonical_fingerprint(&expired_cert).unwrap(),
    ))
    .unwrap();
    session.audit(admin, &cert_op, &cert_entity).await.unwrap();
    session
        .audit(admin, "host_certification.register", &expired_cert.id)
        .await
        .unwrap();
    session
        .put(admin, "artifact", &record.id, admin.actor(), &record)
        .await
        .unwrap();
    let surf_op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(admin.namespace(), "artifact", &record.id)).unwrap()
    );
    let surf_entity = fingerprint(&(
        admin.namespace(),
        "artifact",
        &record.id,
        canonical_fingerprint(&record).unwrap(),
    ))
    .unwrap();
    session.audit(admin, &surf_op, &surf_entity).await.unwrap();
    session
        .audit(admin, "host_surface.register", &record.id)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// plan2:D-59 item 2 & 3 through `PrepareConfigTable` + HTTP `/v1/tools/prepare`:
/// valid certifications beat higher-audit-seq uncertified surfaces, expired
/// certifications fall back to uncertified non-claude surfaces or gateway,
/// expired `claude-code` surfaces are never selected, and the audit scan
/// counter remains 1 per build/refresh and 0 on the prepare hot path.
#[tokio::test]
async fn prepare_config_table_wires_certifications_and_never_selects_expired_claude() {
    const TOK_HCA_HTTP: &str = "tok_cert_tbl_hca_http_0123456789abcdef";
    const TOK_CLAUDE_HTTP: &str = "tok_cert_tbl_claude_http_0123456789abc";
    const TOK_CLAUDE_MCP: &str = "tok_cert_tbl_claude_mcp_0123456789abcd";

    let reg = registration();
    let build_auth = |dir: &Path, ns: &str| {
        let f_hca = dir.join("hca-http.tok");
        let f_cl_http = dir.join("claude-http.tok");
        let f_cl_mcp = dir.join("claude-mcp.tok");
        write_0600(&f_hca, TOK_HCA_HTTP.as_bytes());
        write_0600(&f_cl_http, TOK_CLAUDE_HTTP.as_bytes());
        write_0600(&f_cl_mcp, TOK_CLAUDE_MCP.as_bytes());
        let id_file = dir.join("identities.json");
        write_0600(
            &id_file,
            serde_json::to_string(&json!({
                "schema": IDENTITIES_SCHEMA_V1,
                "namespace": ns,
                "identities": [
                    {"role": "agent", "actor": "hca-http", "host_class": "hc-a", "ingress": "http", "token_file": f_hca.to_str().unwrap()},
                    {"role": "agent", "actor": "claude-http", "host_class": "claude-code", "ingress": "http", "token_file": f_cl_http.to_str().unwrap()},
                    {"role": "agent", "actor": "claude-mcp", "host_class": "claude-code", "ingress": "mcp_bridge", "token_file": f_cl_mcp.to_str().unwrap()},
                ]
            }))
            .unwrap()
            .as_bytes(),
        );
        let env = ServeAuthEnv {
            identities_file: Some(id_file.into_os_string()),
            admin_token: Some(ADMIN_TOKEN.into()),
            ..ServeAuthEnv::default()
        };
        load_serve_auth_registry_with_euid(
            &env,
            ns,
            "http-agent",
            "evaluator",
            current_effective_uid().unwrap(),
        )
        .unwrap()
    };

    let make_state = |store: &Store, auth: AuthRegistry, ns: &str| {
        let fs_read = BTreeSet::from(["fs_read".to_string()]);
        let legacy = HostPrepareConfig {
            profile_id: "default".into(),
            system_snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v2".into(),
                profile_id: "default".into(),
                host_id: HTTP_GATEWAY_HOST_ID.into(),
                host_version: "1.0.0".into(),
                model_id: "disabled".into(),
                tools: vec![],
                mandatory_context_digest: hash(REFERENCE_MANDATORY_CONTEXT_INPUT),
            },
            host_surface_id: HTTP_GATEWAY_SURFACE_ID.into(),
            host_capabilities: HostCapabilities {
                available: fs_read.clone(),
                granted: fs_read,
            },
            evolution_enabled: true,
            capability_level: CapabilityLevel::ToolOnly,
        };
        let host = Context::new(ns, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
        let management =
            ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
        HttpState {
            service: HostService::new(store.clone(), host).unwrap(),
            prepare_config: CompleteHostPrepareConfig::from_producer(
                &legacy,
                typed_route_tool_source().unwrap(),
            )
            .unwrap(),
            management,
            auth,
        }
    };

    // Case 1: Active certified surfaces win over higher-seq uncertified surfaces.
    let dir_active = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db_active = dir_active
        .path()
        .canonicalize()
        .unwrap()
        .join("active.sqlite3");
    write_0600(&db_active, b"");
    let store_active = Store::open(&db_active).await.unwrap();
    let ns_active = "cert-table-active";
    let admin_active = Context::new(ns_active, "service-admin", Role::Admin).unwrap();
    let now_active = store_active.now().unwrap();
    for (surf_id, host_id) in [
        (HTTP_GATEWAY_SURFACE_ID, HTTP_GATEWAY_HOST_ID),
        (MCP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID),
    ] {
        register_reviewed_host_surface_json(
            &admin_active,
            &store_active,
            surf_id,
            &serde_json::to_string(&source_envelope(host_id, "1.0.0")).unwrap(),
            reg.clone(),
            None,
        )
        .await
        .unwrap();
    }
    let hca_cert_src = source_envelope("hc-a", "1.0.0");
    let hca_cert = certification(
        &hca_cert_src,
        &reg,
        1,
        now_active,
        ApprovalPresence::Unenforced,
    );
    register_certified_host_surface_json(
        &admin_active,
        &store_active,
        "hc-a-certified-first",
        &serde_json::to_string(&hca_cert_src).unwrap(),
        reg.clone(),
        None,
        &serde_json::to_string(&hca_cert).unwrap(),
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap();
    // Register uncertified hc-a AFTER certified so uncertified has higher audit seq.
    register_reviewed_host_surface_json(
        &admin_active,
        &store_active,
        "hc-a-uncertified-later",
        &serde_json::to_string(&source_envelope("hc-a", "2.0.0")).unwrap(),
        reg.clone(),
        None,
    )
    .await
    .unwrap();
    let claude_src = source_envelope("claude-code", "2.1.3");
    let claude_cert = certification(
        &claude_src,
        &reg,
        1,
        now_active,
        ApprovalPresence::Unenforced,
    );
    register_certified_host_surface_json(
        &admin_active,
        &store_active,
        "claude-certified-active",
        &serde_json::to_string(&claude_src).unwrap(),
        reg.clone(),
        None,
        &serde_json::to_string(&claude_cert).unwrap(),
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap();

    let auth_active = build_auth(dir_active.path(), ns_active);
    let pairs_active = auth_active.agent_host_ingress_pairs();
    assert_eq!(store_active.host_surface_audit_scan_count(), 0);
    let table_active = PrepareConfigTable::build_from_store(
        &admin_active,
        &store_active,
        "default",
        &pairs_active,
    )
    .await
    .unwrap();
    assert_eq!(store_active.host_surface_audit_scan_count(), 1);
    let app_active = router_with_health_and_prepare_configs(
        make_state(&store_active, auth_active, ns_active),
        HealthControl::new(),
        Some(table_active),
    );
    let prep_body = json!({
        "request_key": "active-cert-prep",
        "goal": "verify certified selection",
        "capabilities": ["fs_read"]
    })
    .to_string();
    let (status, resp) = send(
        &app_active,
        "POST",
        "/v1/tools/prepare",
        TOK_HCA_HTTP,
        &prep_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let snap: Value = {
        let mut s = store_active.session().await.unwrap();
        let v = s
            .need(
                &admin_active,
                "artifact",
                resp["run"]["snapshot_id"].as_str().unwrap(),
            )
            .await
            .unwrap();
        s.commit().await.unwrap();
        v
    };
    assert_eq!(snap["host_surface_id"], "hc-a-certified-first");
    assert_eq!(snap["system_snapshot"]["host_version"], "1.0.0");
    assert!(
        !resp["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "MT-07: certified hc-a must NOT emit uncertified_host: {resp}"
    );

    let (status, resp) = send(
        &app_active,
        "POST",
        "/v1/tools/prepare",
        TOK_CLAUDE_HTTP,
        &prep_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert!(
        !resp["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "MT-07: certified claude-code must NOT emit uncertified_host: {resp}"
    );
    let snap: Value = {
        let mut s = store_active.session().await.unwrap();
        let v = s
            .need(
                &admin_active,
                "artifact",
                resp["run"]["snapshot_id"].as_str().unwrap(),
            )
            .await
            .unwrap();
        s.commit().await.unwrap();
        v
    };
    assert_eq!(snap["host_surface_id"], "claude-certified-active");
    assert_eq!(snap["system_snapshot"]["host_id"], "claude-code");
    assert_eq!(store_active.host_surface_audit_scan_count(), 1);
    store_active.close().await;

    // Case 2: Expired certifications fall back to uncertified non-claude surface
    // and gateway for claude-code (never selecting expired claude-code surface).
    let dir_expired = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db_expired = dir_expired
        .path()
        .canonicalize()
        .unwrap()
        .join("expired.sqlite3");
    write_0600(&db_expired, b"");
    let store_expired = Store::open(&db_expired).await.unwrap();
    let ns_expired = "cert-table-expired";
    let admin_expired = Context::new(ns_expired, "service-admin", Role::Admin).unwrap();
    let now_expired = store_expired.now().unwrap();
    for (surf_id, host_id) in [
        (HTTP_GATEWAY_SURFACE_ID, HTTP_GATEWAY_HOST_ID),
        (MCP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID),
    ] {
        register_reviewed_host_surface_json(
            &admin_expired,
            &store_expired,
            surf_id,
            &serde_json::to_string(&source_envelope(host_id, "1.0.0")).unwrap(),
            reg.clone(),
            None,
        )
        .await
        .unwrap();
    }
    seed_admin_witnessed_expired_certified_surface(
        &admin_expired,
        &store_expired,
        "hc-a-expired-cert",
        "hc-a",
        "1.0.0",
        now_expired,
    )
    .await;
    register_reviewed_host_surface_json(
        &admin_expired,
        &store_expired,
        "hc-a-uncertified-fallback",
        &serde_json::to_string(&source_envelope("hc-a", "2.0.0")).unwrap(),
        reg.clone(),
        None,
    )
    .await
    .unwrap();
    seed_admin_witnessed_expired_certified_surface(
        &admin_expired,
        &store_expired,
        "claude-expired-cert",
        "claude-code",
        "2.1.3",
        now_expired,
    )
    .await;

    let auth_expired = build_auth(dir_expired.path(), ns_expired);
    let pairs_expired = auth_expired.agent_host_ingress_pairs();
    let table_expired = PrepareConfigTable::build_from_store(
        &admin_expired,
        &store_expired,
        "default",
        &pairs_expired,
    )
    .await
    .unwrap();
    assert_eq!(store_expired.host_surface_audit_scan_count(), 1);
    let app_expired = router_with_health_and_prepare_configs(
        make_state(&store_expired, auth_expired, ns_expired),
        HealthControl::new(),
        Some(table_expired),
    );
    let (status, resp) = send(
        &app_expired,
        "POST",
        "/v1/tools/prepare",
        TOK_HCA_HTTP,
        &prep_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let snap: Value = {
        let mut s = store_expired.session().await.unwrap();
        let v = s
            .need(
                &admin_expired,
                "artifact",
                resp["run"]["snapshot_id"].as_str().unwrap(),
            )
            .await
            .unwrap();
        s.commit().await.unwrap();
        v
    };
    assert_eq!(snap["host_surface_id"], "hc-a-uncertified-fallback");
    assert_eq!(snap["system_snapshot"]["host_version"], "2.0.0");
    assert!(
        resp["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "MT-07: registered-only uncertified hc-a fallback must emit uncertified_host: {resp}"
    );

    for (tok, expected_surf, expected_host) in [
        (
            TOK_CLAUDE_HTTP,
            HTTP_GATEWAY_SURFACE_ID,
            HTTP_GATEWAY_HOST_ID,
        ),
        (TOK_CLAUDE_MCP, MCP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID),
    ] {
        let (status, resp) = send(&app_expired, "POST", "/v1/tools/prepare", tok, &prep_body).await;
        assert_eq!(status, StatusCode::OK, "{resp}");
        assert!(
            resp["limitations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "uncertified_host"),
            "MT-07: expired claude-code gateway fallback must emit uncertified_host: {resp}"
        );
        let snap: Value = {
            let mut s = store_expired.session().await.unwrap();
            let v = s
                .need(
                    &admin_expired,
                    "artifact",
                    resp["run"]["snapshot_id"].as_str().unwrap(),
                )
                .await
                .unwrap();
            s.commit().await.unwrap();
            v
        };
        assert_eq!(
            snap["host_surface_id"], expected_surf,
            "expired claude-code surface must fall back to structural gateway"
        );
        assert_eq!(snap["system_snapshot"]["host_id"], expected_host);
    }
    store_expired.close().await;
}

/// Short-TTL certification expiry on an isolated disposable DB automatically
/// reverts `PrepareConfig` from the certified registered surface back to the
/// unregistered gateway column and re-emits `uncertified_host` in-process with
/// zero hot-path audit scans (plan2:MT-07, plan2:B0-07, plan2:MT-21).
#[tokio::test]
async fn mt07_short_ttl_certification_expiry_reverts_prepare_config_and_reemits_uncertified_host_in_process()
 {
    const TOK_HCA_HTTP: &str = "tok_short_ttl_hca_http_0123456789abcdef";
    const TOK_CLAUDE_HTTP: &str = "tok_short_ttl_claude_http_0123456789abc";

    let dir = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db = dir.path().canonicalize().unwrap().join("short-ttl.sqlite3");
    write_0600(&db, b"");
    let store = Store::open(&db).await.unwrap();
    let ns = "mt07-short-ttl";
    let admin = Context::new(ns, "service-admin", Role::Admin).unwrap();
    let reg = registration();

    for (surf_id, host_id) in [
        (HTTP_GATEWAY_SURFACE_ID, HTTP_GATEWAY_HOST_ID),
        (MCP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID),
    ] {
        register_reviewed_host_surface_json(
            &admin,
            &store,
            surf_id,
            &serde_json::to_string(&source_envelope(host_id, "1.0.0")).unwrap(),
            reg.clone(),
            None,
        )
        .await
        .unwrap();
    }

    // Register a genuine 90-day Admin-witnessed certification whose validity
    // window began 90 days ago minus 2 seconds, so it is active right now and
    // expires in 2 seconds in the SAME process without clock or DB tampering.
    let now = store.now().unwrap();
    let expires_unix = now + 2;
    let claude_src = source_envelope("claude-code", "2.1.3");
    let cert = certification(
        &claude_src,
        &reg,
        1,
        expires_unix - 90 * DAY + 60,
        ApprovalPresence::Unenforced,
    );
    register_certified_host_surface_json(
        &admin,
        &store,
        "claude-short-ttl",
        &serde_json::to_string(&claude_src).unwrap(),
        reg.clone(),
        None,
        &serde_json::to_string(&cert).unwrap(),
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap();

    // Also register an uncertified non-claude surface (no certification record at all).
    register_reviewed_host_surface_json(
        &admin,
        &store,
        "hc-a-uncertified-only",
        &serde_json::to_string(&source_envelope("hc-a", "1.0.0")).unwrap(),
        reg.clone(),
        None,
    )
    .await
    .unwrap();

    let f_hca = dir.path().join("hca-http.tok");
    let f_claude = dir.path().join("claude-http.tok");
    write_0600(&f_hca, TOK_HCA_HTTP.as_bytes());
    write_0600(&f_claude, TOK_CLAUDE_HTTP.as_bytes());
    let id_file = dir.path().join("identities.json");
    write_0600(
        &id_file,
        serde_json::to_string(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": ns,
            "identities": [
                {"role": "agent", "actor": "hca-http", "host_class": "hc-a", "ingress": "http", "token_file": f_hca.to_str().unwrap()},
                {"role": "agent", "actor": "claude-http", "host_class": "claude-code", "ingress": "http", "token_file": f_claude.to_str().unwrap()},
            ]
        }))
        .unwrap()
        .as_bytes(),
    );
    let auth = load_serve_auth_registry_with_euid(
        &ServeAuthEnv {
            identities_file: Some(id_file.into_os_string()),
            admin_token: Some(ADMIN_TOKEN.into()),
            ..ServeAuthEnv::default()
        },
        ns,
        "http-agent",
        "evaluator",
        current_effective_uid().unwrap(),
    )
    .unwrap();
    let pairs = auth.agent_host_ingress_pairs();
    let table = PrepareConfigTable::build_from_store(&admin, &store, "default", &pairs)
        .await
        .unwrap();
    let scans_after_build = store.host_surface_audit_scan_count();
    let fs_read = BTreeSet::from(["fs_read".to_string()]);
    let legacy = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: HTTP_GATEWAY_HOST_ID.into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            tools: vec![],
            mandatory_context_digest: hash(REFERENCE_MANDATORY_CONTEXT_INPUT),
        },
        host_surface_id: HTTP_GATEWAY_SURFACE_ID.into(),
        host_capabilities: HostCapabilities {
            available: fs_read.clone(),
            granted: fs_read,
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let host = Context::new(ns, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let management =
        ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
    let state = HttpState {
        service: HostService::new(store.clone(), host).unwrap(),
        prepare_config: CompleteHostPrepareConfig::from_producer(
            &legacy,
            typed_route_tool_source().unwrap(),
        )
        .unwrap(),
        management,
        auth,
    };
    let app =
        router_with_health_and_prepare_configs(state, HealthControl::new(), Some(table.clone()));

    // 1. Registered uncertified non-claude host_class emits uncertified_host immediately.
    let (status, resp_hca) = send(
        &app,
        "POST",
        "/v1/tools/prepare",
        TOK_HCA_HTTP,
        &json!({
            "request_key": "short-ttl-hca-uncert",
            "goal": "uncertified non-claude host",
            "capabilities": ["fs_read"]
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp_hca}");
    assert_eq!(resp_hca["run"]["host_registration"], "registered");
    assert!(
        resp_hca["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "registered-only uncertified hc-a must carry uncertified_host: {resp_hca}"
    );

    // 2. Before TTL expiry: certified claude-code uses registered surface and omits uncertified_host.
    let (status, resp_before) = send(
        &app,
        "POST",
        "/v1/tools/prepare",
        TOK_CLAUDE_HTTP,
        &json!({
            "request_key": "short-ttl-before-expiry",
            "goal": "certified before expiry",
            "capabilities": ["fs_read"]
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp_before}");
    assert_eq!(resp_before["run"]["host_registration"], "registered");
    assert!(
        !resp_before["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "certified claude-code before expiry must NOT emit uncertified_host: {resp_before}"
    );
    let snap_before: Value = {
        let mut s = store.session().await.unwrap();
        let v = s
            .need(
                &admin,
                "artifact",
                resp_before["run"]["snapshot_id"].as_str().unwrap(),
            )
            .await
            .unwrap();
        s.commit().await.unwrap();
        v
    };
    assert_eq!(snap_before["host_surface_id"], "claude-short-ttl");
    assert_eq!(snap_before["system_snapshot"]["host_id"], "claude-code");
    let snap_map_before = table.entries_snapshot();
    assert_eq!(
        snap_map_before
            .get(&("claude-code".to_owned(), "http".to_owned()))
            .unwrap()
            .host_surface_id,
        "claude-short-ttl"
    );
    assert_eq!(
        table.get_entry("claude-code", "http").unwrap().1,
        evo_core::HostRegistration::Registered
    );

    // 3. Wait past the 2-second TTL in the SAME process (zero restart, zero refresh calls).
    while store.now().unwrap() < expires_unix {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }

    let (status, resp_after) = send(
        &app,
        "POST",
        "/v1/tools/prepare",
        TOK_CLAUDE_HTTP,
        &json!({
            "request_key": "short-ttl-after-expiry",
            "goal": "reverted after expiry",
            "capabilities": ["fs_read"]
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp_after}");
    assert_eq!(resp_after["run"]["host_registration"], "unregistered");
    assert!(
        resp_after["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "expired claude-code must automatically re-emit uncertified_host: {resp_after}"
    );
    let snap_after: Value = {
        let mut s = store.session().await.unwrap();
        let v = s
            .need(
                &admin,
                "artifact",
                resp_after["run"]["snapshot_id"].as_str().unwrap(),
            )
            .await
            .unwrap();
        s.commit().await.unwrap();
        v
    };
    assert_eq!(snap_after["host_surface_id"], HTTP_GATEWAY_SURFACE_ID);
    assert_eq!(
        snap_after["system_snapshot"]["host_id"],
        HTTP_GATEWAY_HOST_ID
    );
    let snap_map_after = table.entries_snapshot();
    assert_eq!(
        snap_map_after
            .get(&("claude-code".to_owned(), "http".to_owned()))
            .unwrap()
            .host_surface_id,
        HTTP_GATEWAY_SURFACE_ID,
        "entries_snapshot must align with prepare after in-process certification expiry"
    );
    assert_eq!(
        table.get_entry("claude-code", "http").unwrap().1,
        evo_core::HostRegistration::Unregistered,
        "get_entry must align with prepare after in-process certification expiry"
    );
    // Hot path performed ZERO additional audit table scans (MT-21(5)).
    assert_eq!(store.host_surface_audit_scan_count(), scans_after_build);
    store.close().await;
}

/// Both `GET /v2/health` (`self_approval_prevented`) and
/// `POST /v1/manage/host_surface.register` evaluate the single shared
/// `approval_presence` provider on demand without freezing its value outside
/// the startup dispatcher (plan2:AM-41, plan2:H2-10).
#[tokio::test]
async fn dynamic_approval_presence_provider_updates_v2_health_and_register_together() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("dynamic-presence.sqlite3"))
        .await
        .unwrap();
    let auth = AuthRegistry::from_plaintext(
        [
            (ADMIN_TOKEN, "admin", Role::Admin),
            (AGENT_TOKEN, "agent-1", Role::Agent),
        ]
        .map(|(token, actor, role)| (token.into(), AuthIdentity::new(NS, actor, role).unwrap()))
        .into(),
    )
    .unwrap();
    let prepare = HostPrepareConfig {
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
        host_surface_id: "unused-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: false,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let enforced_flag = Arc::new(AtomicBool::new(false));
    let provider_flag = Arc::clone(&enforced_flag);
    let management = ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap())
        .unwrap()
        .with_approval_presence_provider(move || {
            evo_engine::host_certification::approval_presence_from_health(
                provider_flag.load(Ordering::SeqCst),
            )
        });
    let app = router(HttpState {
        service: HostService::new(store.clone(), host).unwrap(),
        prepare_config: CompleteHostPrepareConfig::from_producer(
            &prepare,
            typed_route_tool_source().unwrap(),
        )
        .unwrap(),
        management,
        auth,
    });

    let now_unix = store.now().unwrap();
    let reg = registration();

    // Initially false -> /v2/health is false, unenforced accepted, enforced rejected.
    let (h_status, health) = send(&app, "GET", "/v2/health", ADMIN_TOKEN, "").await;
    assert_eq!(h_status, StatusCode::OK);
    assert_eq!(health["self_approval_prevented"], json!(false));

    let src1 = source_envelope("claude-code", "2.1.3");
    let enforced_bad = certification(&src1, &reg, 1, now_unix, ApprovalPresence::Enforced);
    let (status, body) = send(
        &app,
        "POST",
        "/v1/manage/host_surface.register",
        ADMIN_TOKEN,
        &json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "dyn-enforced-before-flip",
            "surface_id": "claude-dyn-1",
            "source": src1,
            "registration": reg,
            "certification": enforced_bad,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "host_certification_invalid");

    // Flip the live provider flag to true on the same running router.
    enforced_flag.store(true, Ordering::SeqCst);

    let (h_status, health) = send(&app, "GET", "/v2/health", ADMIN_TOKEN, "").await;
    assert_eq!(h_status, StatusCode::OK);
    assert_eq!(health["self_approval_prevented"], json!(true));

    // Now unenforced is rejected and enforced succeeds without rebuilding the server.
    let unenforced_bad = certification(&src1, &reg, 1, now_unix, ApprovalPresence::Unenforced);
    let (status, body) = send(
        &app,
        "POST",
        "/v1/manage/host_surface.register",
        ADMIN_TOKEN,
        &json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "dyn-unenforced-after-flip",
            "surface_id": "claude-dyn-2",
            "source": src1,
            "registration": reg,
            "certification": unenforced_bad,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "host_certification_invalid");

    let enforced_ok = certification(&src1, &reg, 1, now_unix, ApprovalPresence::Enforced);
    let (status, accepted) = send(
        &app,
        "POST",
        "/v1/manage/host_surface.register",
        ADMIN_TOKEN,
        &json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "dyn-enforced-after-flip",
            "surface_id": "claude-dyn-ok",
            "source": src1,
            "registration": reg,
            "certification": enforced_ok,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    let finished = poll_job(&app, accepted["id"].as_str().unwrap()).await;
    assert_eq!(finished["state"], "succeeded", "{finished}");
    assert_eq!(
        finished["result"]["certification_id"],
        "hostcert-claude-code-2.1-1"
    );
}
