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
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot, host_surface_v2_from_source,
};
use evo_core::{Context, Role, fingerprint, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::host_certification::{
    ApprovalPresence, HOST_CERTIFICATION_SCHEMA, HostCertificationV1, TermsSnapshot,
    capability_surface_digest, capability_surface_from_manifest,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
    }
}
