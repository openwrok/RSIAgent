//! Real-process `rsia serve` tests verifying plan2:D-59 item 2 two-surface selection
//! across restarts (plan2:D-59, plan2:MT-20, plan2:MT-21).

#![cfg(unix)]

use evo_core::contract::{
    HostSurfaceClassificationV2, HostSurfaceRegistrationV2, ReviewedHostSourceEnvelopeV1,
    SurfaceCoverage, host_surface_upgrade_diff_v2, host_surface_v2_from_source,
};
use evo_core::{Context, Role, canonical_fingerprint, fingerprint};
use evo_engine::host_certification::{
    ApprovalPresence, HOST_CERTIFICATION_SCHEMA, HostCertificationV1, TermsSnapshot,
    capability_surface_digest, capability_surface_from_manifest,
};
use evo_engine::hosts::{
    HTTP_GATEWAY_HOST_ID, HTTP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID, MCP_GATEWAY_SURFACE_ID,
};
use evo_engine::release_store::{HOST_SURFACE_RECORD_SCHEMA_V2, HostSurfaceRecordV2};
use evo_http::IDENTITIES_SCHEMA_V1;
use evo_storage::Store;
use serde_json::{Value, json};
use std::fs::{self, Permissions};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const NS: &str = "dual-serve-ns";
const TOK_HCA_HTTP: &str = "tok_serve_hca_http_secret_0123456789abcd";
const TOK_HCA_MCP: &str = "tok_serve_hca_mcp_secret_0123456789abcde";
const TOK_HCB_HTTP: &str = "tok_serve_hcb_http_secret_0123456789abcd";
const TOK_HCB_MCP: &str = "tok_serve_hcb_mcp_secret_0123456789abcde";
const TOK_ADMIN: &str = "tok_serve_admin_secret_0123456789abcdef0";

struct TempScratch(PathBuf);

impl TempScratch {
    fn new(tag: &str) -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-dual-surface-{tag}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        Self(path.canonicalize().unwrap())
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn rsia_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rsia"))
}

fn free_loopback_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn write_0600(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

async fn register_surface(admin: &Context, store: &Store, id: &str, host: &str, version: &str) {
    let original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": host,
        "host_version": version,
        "declarations": [{
            "name": "model",
            "value_type": "string",
            "enum_values": [],
            "default": {"kind": "value", "value": "disabled"}
        }]
    });
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: serde_json::to_string(&original).unwrap(),
    };
    let raw_source = serde_json::to_string(&source).unwrap();
    evo_engine::hosts::register_reviewed_host_surface_json(
        admin,
        store,
        id,
        &raw_source,
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "ToolOnly real-serve fixture".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
            retired: vec![],
        },
        None,
    )
    .await
    .unwrap();
}

async fn spawn_multi_serve(db_path: &Path, identities_file: &Path) -> (ChildGuard, String) {
    let bind = free_loopback_addr();
    let mut cmd = Command::new(rsia_bin());
    cmd.args([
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
    .env("RSIA_AGENT_IDENTITIES_FILE", identities_file)
    .env("RSIA_ADMIN_TOKEN", TOK_ADMIN)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let child = ChildGuard(cmd.spawn().expect("spawn rsia serve"));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(resp) = client.get(format!("http://{bind}/healthz")).send().await
            && resp.status().is_success()
        {
            return (child, format!("http://{bind}"));
        }
        assert!(
            Instant::now() < deadline,
            "rsia serve failed to become ready"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn count_host_surfaces(db_path: &Path) -> usize {
    let store = Store::open(db_path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    let mut count = 0usize;
    let mut after = None;
    loop {
        let page = session
            .object_rows_page(&admin, "artifact", after)
            .await
            .unwrap();
        if page.is_empty() {
            break;
        }
        for row in page {
            after = Some(row.rowid);
            if let Ok(val) = serde_json::from_str::<Value>(&row.body)
                && val.get("schema_version").and_then(Value::as_str)
                    == Some(HOST_SURFACE_RECORD_SCHEMA_V2)
            {
                count += 1;
            }
        }
    }
    session.commit().await.unwrap();
    store.close().await;
    count
}

async fn read_snapshot(db_path: &Path, snapshot_id: &str) -> Value {
    let store = Store::open(db_path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    let val: Value = session.need(&admin, "artifact", snapshot_id).await.unwrap();
    session.commit().await.unwrap();
    store.close().await;
    val
}

#[tokio::test]
async fn mt21_two_registered_surfaces_pick_latest_audit_seq_and_persist_across_three_restarts() {
    let scratch = TempScratch::new("mt21-restarts");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::set_permissions(&data_dir, Permissions::from_mode(0o700)).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    // Seed two valid HostSurfaceRecordV2 records for hc-a (first v1.0.0, then v2.0.0).
    {
        let store = Store::open(&db_path).await.unwrap();
        let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
        register_surface(&admin, &store, "hc-a-surf-older", "hc-a", "1.0.0").await;
        register_surface(&admin, &store, "hc-a-surf-newer", "hc-a", "2.0.0").await;
        store.close().await;
    }

    let tok_dir = scratch.path().join("tokens");
    fs::create_dir_all(&tok_dir).unwrap();
    fs::set_permissions(&tok_dir, Permissions::from_mode(0o700)).unwrap();
    let f_hca_http = tok_dir.join("hca-http.tok");
    let f_hca_mcp = tok_dir.join("hca-mcp.tok");
    let f_hcb_http = tok_dir.join("hcb-http.tok");
    let f_hcb_mcp = tok_dir.join("hcb-mcp.tok");
    write_0600(&f_hca_http, TOK_HCA_HTTP.as_bytes());
    write_0600(&f_hca_mcp, TOK_HCA_MCP.as_bytes());
    write_0600(&f_hcb_http, TOK_HCB_HTTP.as_bytes());
    write_0600(&f_hcb_mcp, TOK_HCB_MCP.as_bytes());
    let id_file = scratch.path().join("identities.json");
    write_0600(
        &id_file,
        serde_json::to_string(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [
                {"role": "agent", "actor": "hca-http", "host_class": "hc-a", "ingress": "http", "token_file": f_hca_http.to_str().unwrap()},
                {"role": "agent", "actor": "hca-mcp", "host_class": "hc-a", "ingress": "mcp_bridge", "token_file": f_hca_mcp.to_str().unwrap()},
                {"role": "agent", "actor": "hcb-http", "host_class": "hc-b", "ingress": "http", "token_file": f_hcb_http.to_str().unwrap()},
                {"role": "agent", "actor": "hcb-mcp", "host_class": "hc-b", "ingress": "mcp_bridge", "token_file": f_hcb_mcp.to_str().unwrap()},
            ]
        }))
        .unwrap()
        .as_bytes(),
    );

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut expected_surface_count = None;

    // MT-21(3) & MT-21(4): 3 consecutive restarts succeed, surface record count
    // never grows, and selected surface for hc-a stays `hc-a-surf-newer`.
    for boot in 1..=3 {
        let (serve, base_url) = spawn_multi_serve(&db_path, &id_file).await;
        let mut snap_ids = Vec::new();
        for (tok, key_suffix) in [
            (TOK_HCA_HTTP, "hca-http"),
            (TOK_HCA_MCP, "hca-mcp"),
            (TOK_HCB_HTTP, "hcb-http"),
            (TOK_HCB_MCP, "hcb-mcp"),
        ] {
            let resp = client
                .post(format!("{base_url}/v1/tools/prepare"))
                .bearer_auth(tok)
                .json(&json!({
                    "request_key": format!("boot-{boot}-{key_suffix}"),
                    "goal": "verify selected surface stability",
                    "capabilities": ["fs_read"]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
            let body: Value = resp.json().await.unwrap();
            snap_ids.push(body["run"]["snapshot_id"].as_str().unwrap().to_string());
        }
        drop(serve);

        let surface_count = count_host_surfaces(&db_path).await;
        match expected_surface_count {
            None => {
                // 2 seeded hc-a surfaces + 2 gateway surfaces (HTTP + MCP) = 4.
                assert_eq!(surface_count, 4);
                expected_surface_count = Some(surface_count);
            }
            Some(prev) => assert_eq!(
                surface_count, prev,
                "boot {boot} must not increase host surface record count"
            ),
        }

        // hc-a:http & hc-a:mcp_bridge selected `hc-a-surf-newer` (v2.0.0).
        for (snap_id, expected_profile, expected_domain) in [
            (&snap_ids[0], "default:hc-a:http", "http_protocol"),
            (&snap_ids[1], "default:hc-a:mcp_bridge", "mcp_protocol"),
        ] {
            let snap = read_snapshot(&db_path, snap_id).await;
            assert_eq!(snap["profile_id"], expected_profile);
            assert_eq!(snap["host_surface_id"], "hc-a-surf-newer");
            assert_eq!(snap["system_snapshot"]["host_id"], "hc-a");
            assert_eq!(snap["system_snapshot"]["host_version"], "2.0.0");
            assert_eq!(
                snap["system_snapshot"]["tool_source"]["domain"],
                expected_domain
            );
        }
        // hc-b:http & hc-b:mcp_bridge remain unregistered -> gateway surfaces.
        let snap_hcb_http = read_snapshot(&db_path, &snap_ids[2]).await;
        assert_eq!(snap_hcb_http["host_surface_id"], HTTP_GATEWAY_SURFACE_ID);
        assert_eq!(
            snap_hcb_http["system_snapshot"]["host_id"],
            HTTP_GATEWAY_HOST_ID
        );
        let snap_hcb_mcp = read_snapshot(&db_path, &snap_ids[3]).await;
        assert_eq!(snap_hcb_mcp["host_surface_id"], MCP_GATEWAY_SURFACE_ID);
        assert_eq!(
            snap_hcb_mcp["system_snapshot"]["host_id"],
            MCP_GATEWAY_HOST_ID
        );
    }
}

fn utc_from_unix_seconds(unix_seconds: i64) -> String {
    const DAY: i64 = 86_400;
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

fn surface_source_and_reg(
    host: &str,
    version: &str,
) -> (ReviewedHostSourceEnvelopeV1, HostSurfaceRegistrationV2) {
    let original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": host,
        "host_version": version,
        "declarations": [{
            "name": "model",
            "value_type": "string",
            "enum_values": [],
            "default": {"kind": "value", "value": "disabled"}
        }]
    });
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: serde_json::to_string(&original).unwrap(),
    };
    let reg = HostSurfaceRegistrationV2 {
        adapter_version: "1.0.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "ToolOnly real-serve fixture".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    (source, reg)
}

fn make_cert(
    source: &ReviewedHostSourceEnvelopeV1,
    reg: &HostSurfaceRegistrationV2,
    certified_at_unix: i64,
    expires_at_unix: i64,
) -> HostCertificationV1 {
    let (manifest, extracted_typed) = host_surface_v2_from_source(source, reg).unwrap();
    let cap_surface = capability_surface_from_manifest(&manifest, &extracted_typed).unwrap();
    let minor = manifest.host_version.rsplit_once('.').unwrap().0;
    let certified_utc = utc_from_unix_seconds(certified_at_unix);
    let expires_utc = utc_from_unix_seconds(expires_at_unix);
    let hex = |c: char| std::iter::repeat_n(c, 64).collect::<String>();
    HostCertificationV1 {
        schema: HOST_CERTIFICATION_SCHEMA.into(),
        id: format!("hostcert-{}-{minor}-1", manifest.host),
        host_id: manifest.host.clone(),
        host_class: manifest.host.clone(),
        semver_exact: manifest.host_version.clone(),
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
    }
}

async fn seed_expired_certified_surface(
    admin: &Context,
    store: &Store,
    surface_id: &str,
    host: &str,
    version: &str,
    now_unix: i64,
) {
    const DAY: i64 = 86_400;
    let (source, reg) = surface_source_and_reg(host, version);
    let (manifest, extracted_typed) = host_surface_v2_from_source(&source, &reg).unwrap();
    let cert = make_cert(&source, &reg, now_unix - 91 * DAY, now_unix - DAY);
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
        .put(admin, "artifact", &cert.id, admin.actor(), &cert)
        .await
        .unwrap();
    let cert_op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(admin.namespace(), "artifact", &cert.id)).unwrap()
    );
    let cert_entity = fingerprint(&(
        admin.namespace(),
        "artifact",
        &cert.id,
        canonical_fingerprint(&cert).unwrap(),
    ))
    .unwrap();
    session.audit(admin, &cert_op, &cert_entity).await.unwrap();
    session
        .audit(admin, "host_certification.register", &cert.id)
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

/// Real `rsia serve` process test for plan2:D-59 item 2 & 3:
/// 1. Active certified surfaces beat higher-audit-seq uncertified surfaces and
///    enable certified `claude-code` selection.
/// 2. Expired certifications fall back to uncertified non-claude surfaces or
///    structural gateway, NEVER selecting an expired `claude-code` surface.
#[tokio::test]
async fn d59_real_serve_certified_beats_uncertified_and_expired_never_selects_claude() {
    const DAY: i64 = 86_400;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let write_identities = |scratch: &TempScratch| -> PathBuf {
        let tok_dir = scratch.path().join("tokens");
        fs::create_dir_all(&tok_dir).unwrap();
        fs::set_permissions(&tok_dir, Permissions::from_mode(0o700)).unwrap();
        let f_hca_http = tok_dir.join("hca-http.tok");
        let f_hca_mcp = tok_dir.join("hca-mcp.tok");
        let f_cl_http = tok_dir.join("claude-http.tok");
        let f_cl_mcp = tok_dir.join("claude-mcp.tok");
        write_0600(&f_hca_http, TOK_HCA_HTTP.as_bytes());
        write_0600(&f_hca_mcp, TOK_HCA_MCP.as_bytes());
        write_0600(&f_cl_http, TOK_HCB_HTTP.as_bytes());
        write_0600(&f_cl_mcp, TOK_HCB_MCP.as_bytes());
        let id_file = scratch.path().join("identities.json");
        write_0600(
            &id_file,
            serde_json::to_string(&json!({
                "schema": IDENTITIES_SCHEMA_V1,
                "namespace": NS,
                "identities": [
                    {"role": "agent", "actor": "hca-http", "host_class": "hc-a", "ingress": "http", "token_file": f_hca_http.to_str().unwrap()},
                    {"role": "agent", "actor": "hca-mcp", "host_class": "hc-a", "ingress": "mcp_bridge", "token_file": f_hca_mcp.to_str().unwrap()},
                    {"role": "agent", "actor": "claude-http", "host_class": "claude-code", "ingress": "http", "token_file": f_cl_http.to_str().unwrap()},
                    {"role": "agent", "actor": "claude-mcp", "host_class": "claude-code", "ingress": "mcp_bridge", "token_file": f_cl_mcp.to_str().unwrap()},
                ]
            }))
            .unwrap()
            .as_bytes(),
        );
        id_file
    };

    // 1. Active certifications: certified beats higher-audit-seq uncertified and enables claude-code.
    let scratch_active = TempScratch::new("d59-cert-active");
    let data_active = scratch_active.path().join("data");
    fs::create_dir_all(&data_active).unwrap();
    fs::set_permissions(&data_active, Permissions::from_mode(0o700)).unwrap();
    let db_active = data_active.join("rsia.sqlite3");
    {
        let store = Store::open(&db_active).await.unwrap();
        let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
        let now = store.now().unwrap();
        let (hca_src, hca_reg) = surface_source_and_reg("hc-a", "1.0.0");
        let hca_cert = make_cert(&hca_src, &hca_reg, now - 60, now - 60 + 90 * DAY);
        evo_engine::hosts::register_certified_host_surface_json(
            &admin,
            &store,
            "hc-a-certified-v1",
            &serde_json::to_string(&hca_src).unwrap(),
            hca_reg,
            None,
            &serde_json::to_string(&hca_cert).unwrap(),
            ApprovalPresence::Unenforced,
        )
        .await
        .unwrap();
        // Register uncertified hc-a AFTER certified so uncertified has higher audit seq.
        register_surface(&admin, &store, "hc-a-uncertified-v2", "hc-a", "2.0.0").await;

        let (cl_src, cl_reg) = surface_source_and_reg("claude-code", "2.1.3");
        let cl_cert = make_cert(&cl_src, &cl_reg, now - 60, now - 60 + 90 * DAY);
        evo_engine::hosts::register_certified_host_surface_json(
            &admin,
            &store,
            "claude-certified-v213",
            &serde_json::to_string(&cl_src).unwrap(),
            cl_reg,
            None,
            &serde_json::to_string(&cl_cert).unwrap(),
            ApprovalPresence::Unenforced,
        )
        .await
        .unwrap();
        store.close().await;
    }
    let id_active = write_identities(&scratch_active);
    let (serve_active, base_active) = spawn_multi_serve(&db_active, &id_active).await;
    let mut active_snaps = Vec::new();
    for (tok, key) in [
        (TOK_HCA_HTTP, "active-hca-http"),
        (TOK_HCA_MCP, "active-hca-mcp"),
        (TOK_HCB_HTTP, "active-claude-http"),
        (TOK_HCB_MCP, "active-claude-mcp"),
    ] {
        let resp = client
            .post(format!("{base_active}/v1/tools/prepare"))
            .bearer_auth(tok)
            .json(&json!({
                "request_key": key,
                "goal": "verify active certified surface selection in real serve",
                "capabilities": ["fs_read"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        active_snaps.push(body["run"]["snapshot_id"].as_str().unwrap().to_string());
    }
    drop(serve_active);
    for snap_id in &active_snaps[0..2] {
        let snap = read_snapshot(&db_active, snap_id).await;
        assert_eq!(snap["host_surface_id"], "hc-a-certified-v1");
        assert_eq!(snap["system_snapshot"]["host_id"], "hc-a");
        assert_eq!(snap["system_snapshot"]["host_version"], "1.0.0");
    }
    for snap_id in &active_snaps[2..4] {
        let snap = read_snapshot(&db_active, snap_id).await;
        assert_eq!(snap["host_surface_id"], "claude-certified-v213");
        assert_eq!(snap["system_snapshot"]["host_id"], "claude-code");
        assert_eq!(snap["system_snapshot"]["host_version"], "2.1.3");
    }

    // 2. Expired certifications: non-claude falls back to uncertified surface;
    //    claude-code falls back to structural gateway and NEVER selects expired claude-code.
    let scratch_expired = TempScratch::new("d59-cert-expired");
    let data_expired = scratch_expired.path().join("data");
    fs::create_dir_all(&data_expired).unwrap();
    fs::set_permissions(&data_expired, Permissions::from_mode(0o700)).unwrap();
    let db_expired = data_expired.join("rsia.sqlite3");
    {
        let store = Store::open(&db_expired).await.unwrap();
        let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
        let now = store.now().unwrap();
        seed_expired_certified_surface(&admin, &store, "hc-a-expired-v1", "hc-a", "1.0.0", now)
            .await;
        register_surface(&admin, &store, "hc-a-uncertified-v2", "hc-a", "2.0.0").await;
        seed_expired_certified_surface(
            &admin,
            &store,
            "claude-expired-v213",
            "claude-code",
            "2.1.3",
            now,
        )
        .await;
        store.close().await;
    }
    let id_expired = write_identities(&scratch_expired);
    let (serve_expired, base_expired) = spawn_multi_serve(&db_expired, &id_expired).await;
    let mut expired_snaps = Vec::new();
    for (tok, key) in [
        (TOK_HCA_HTTP, "expired-hca-http"),
        (TOK_HCA_MCP, "expired-hca-mcp"),
        (TOK_HCB_HTTP, "expired-claude-http"),
        (TOK_HCB_MCP, "expired-claude-mcp"),
    ] {
        let resp = client
            .post(format!("{base_expired}/v1/tools/prepare"))
            .bearer_auth(tok)
            .json(&json!({
                "request_key": key,
                "goal": "verify expired certification fallback in real serve",
                "capabilities": ["fs_read"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        expired_snaps.push(body["run"]["snapshot_id"].as_str().unwrap().to_string());
    }
    drop(serve_expired);
    for snap_id in &expired_snaps[0..2] {
        let snap = read_snapshot(&db_expired, snap_id).await;
        assert_eq!(snap["host_surface_id"], "hc-a-uncertified-v2");
        assert_eq!(snap["system_snapshot"]["host_id"], "hc-a");
        assert_eq!(snap["system_snapshot"]["host_version"], "2.0.0");
    }
    let snap_cl_http = read_snapshot(&db_expired, &expired_snaps[2]).await;
    assert_eq!(snap_cl_http["host_surface_id"], HTTP_GATEWAY_SURFACE_ID);
    assert_eq!(
        snap_cl_http["system_snapshot"]["host_id"],
        HTTP_GATEWAY_HOST_ID
    );
    let snap_cl_mcp = read_snapshot(&db_expired, &expired_snaps[3]).await;
    assert_eq!(snap_cl_mcp["host_surface_id"], MCP_GATEWAY_SURFACE_ID);
    assert_eq!(
        snap_cl_mcp["system_snapshot"]["host_id"],
        MCP_GATEWAY_HOST_ID
    );
}
