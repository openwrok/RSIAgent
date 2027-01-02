//! Host surface registration, atomic certification persistence, chain re-read,
//! patch renewal, plan2:D-59 item 2 selection, and revocation cleanup preservation
//! (plan2:D-57, plan2:D-59, plan2:AM-41, plan2:H2-10, plan2:D-121).
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot, host_surface_v2_from_source,
};
use evo_core::{Context, Error, Role, fingerprint, hash};
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementHostSurfaceResultV2, ManagementJobState, ManagementResultV2,
};
use evo_engine::host_certification::{
    ApprovalPresence, HOST_CERTIFICATION_INVALID, HOST_CERTIFICATION_SCHEMA, HOST_SURFACE_REJECTED,
    HostCertificationV1, TermsSnapshot, capability_surface_digest,
    capability_surface_from_manifest,
};
use evo_engine::hosts::{
    SelectedHostSurface, collect_certified_surface_ranks_for_classes,
    register_certified_host_surface_json, register_certified_host_surface_json_with_fault,
    register_reviewed_host_surface_json, resolve_host_surfaces_for_classes,
};
use evo_engine::release_store::{PrepareRunRequest, ReleaseStore};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use sqlx::Connection as _;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

const DAY: i64 = 86_400;

fn hex(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn admin_ctx() -> Context {
    Context::new("tenant-cert", "admin", Role::Admin).unwrap()
}

fn host_ctx() -> Context {
    Context::new("tenant-cert", "gateway", Role::Host).unwrap()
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

fn term(ch: char, retrieved_at_utc: &str) -> TermsSnapshot {
    TermsSnapshot {
        url: format!("https://example.test/terms/{ch}"),
        retrieved_at_utc: retrieved_at_utc.into(),
        sha256: hex(ch),
        source_grade: "first_hand".into(),
    }
}

fn build_cert(
    source: &ReviewedHostSourceEnvelopeV1,
    reg: &HostSurfaceRegistrationV2,
    n: u64,
    certified_at_unix: i64,
    approval_presence: ApprovalPresence,
    renewal_of: Option<String>,
) -> HostCertificationV1 {
    let (manifest, extracted_typed) = host_surface_v2_from_source(source, reg).unwrap();
    let cap_surface = capability_surface_from_manifest(&manifest, &extracted_typed).unwrap();
    let minor = manifest.host_version.rsplit_once('.').unwrap().0;
    let certified_utc = utc_from_unix_seconds(certified_at_unix);
    let expires_utc = utc_from_unix_seconds(certified_at_unix + 90 * DAY);
    HostCertificationV1 {
        schema: HOST_CERTIFICATION_SCHEMA.into(),
        id: format!("hostcert-{}-{minor}-{n}", manifest.host),
        host_id: manifest.host.clone(),
        host_class: manifest.host.clone(),
        semver_exact: manifest.host_version.clone(),
        binary_sha256: hex('a'),
        mcp_protocol_version: "2025-06-18".into(),
        capability_surface_digest: capability_surface_digest(&manifest, &cap_surface).unwrap(),
        terms_snapshot: vec![term('b', &certified_utc), term('c', &certified_utc)],
        credential_reachability: hex('d'),
        certified_at_utc: certified_utc,
        expires_at_utc: expires_utc,
        manifest_digest: fingerprint(&manifest).unwrap(),
        smoke_receipts_sha256: hex('e'),
        approval_presence,
        renewal_of: renewal_of.map(Some),
    }
}

fn register_payload(
    request_key: &str,
    surface_id: &str,
    source: &ReviewedHostSourceEnvelopeV1,
    reg: &HostSurfaceRegistrationV2,
    predecessor: Option<&str>,
    cert: Option<&HostCertificationV1>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("schema".into(), json!("rsia.host_surface_register.v1"));
    obj.insert("request_key".into(), json!(request_key));
    obj.insert("surface_id".into(), json!(surface_id));
    obj.insert("source".into(), serde_json::to_value(source).unwrap());
    obj.insert("registration".into(), serde_json::to_value(reg).unwrap());
    if let Some(pred) = predecessor {
        obj.insert("predecessor_surface_id".into(), json!(pred));
    }
    if let Some(cert) = cert {
        obj.insert("certification".into(), serde_json::to_value(cert).unwrap());
    }
    Value::Object(obj)
}

async fn wait_terminal(
    dispatcher: &ManagementDispatcher,
    ctx: &Context,
    job_id: &str,
) -> evo_storage::VersionedManagementJob {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let job = dispatcher.status(ctx, job_id).await.unwrap();
            if matches!(
                job.identity().state,
                ManagementJobState::Succeeded
                    | ManagementJobState::Failed
                    | ManagementJobState::Blocked
                    | ManagementJobState::Cancelled
            ) {
                break job;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("host_surface.register job must reach a terminal state")
}

async fn sqlite_snapshot(path: &Path) -> Vec<(String, Vec<String>)> {
    use sqlx::Row;
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::SqliteConnection::connect_with(&opts).await.unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    let mut out = Vec::new();
    for table in tables {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{table}\"")))
            .fetch_all(&mut conn)
            .await
            .unwrap();
        let mut rendered = Vec::new();
        for row in rows {
            let mut cols = Vec::new();
            for i in 0..row.len() {
                let text = row
                    .try_get::<Option<String>, _>(i)
                    .ok()
                    .flatten()
                    .or_else(|| {
                        row.try_get::<Option<i64>, _>(i)
                            .ok()
                            .flatten()
                            .map(|n| n.to_string())
                    })
                    .unwrap_or_else(|| "<null>".into());
                cols.push(text);
            }
            rendered.push(cols.join("|"));
        }
        rendered.sort();
        out.push((table, rendered));
    }
    out
}

/// H2-10(1): Non-claude manifest registers without certification, keeps the
/// exact HostSurfaceRecordV2 field set from main@df5fc78, and succeeds across
/// three consecutive restarts on the same data directory without growing count.
#[tokio::test]
async fn non_claude_registers_without_certification_keeps_v2_field_set_and_three_restarts_succeed()
{
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("non-claude.sqlite3");
    let admin = admin_ctx();
    let source = source_envelope("reference-host", "1.0.0");
    let reg = registration();

    for restart in 1..=3 {
        let store = Store::open(&db_path).await.unwrap();
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let queued = dispatcher
            .submit(
                &admin,
                "host_surface.register",
                register_payload(
                    &format!("req-ref-{restart}"),
                    "reference-surface",
                    &source,
                    &reg,
                    None,
                    None,
                ),
            )
            .await
            .unwrap();
        let finished = wait_terminal(&dispatcher, &admin, queued.identity().id).await;
        assert_eq!(finished.identity().state, ManagementJobState::Succeeded);
        assert!(finished.finished_at().is_some());
        assert!(matches!(
            finished.result(),
            Some(ManagementResultV2::HostSurface(
                ManagementHostSurfaceResultV2::HostSurfaceRegistered {
                    ref surface_id,
                    ref host,
                    ref host_version,
                    certification_id: None,
                    ..
                }
            )) if surface_id == "reference-surface" && host == "reference-host" && host_version == "1.0.0"
        ));
        let mut session = store.session().await.unwrap();
        let raw = session
            .object_row(&admin, "artifact", "reference-surface")
            .await
            .unwrap()
            .expect("surface stored");
        let parsed: Value = serde_json::from_str(&raw.body).unwrap();
        let keys: BTreeSet<&str> = parsed
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "extracted",
                "extracted_typed",
                "id",
                "manifest",
                "manifest_digest",
                "predecessor_surface_id",
                "schema_version",
                "source",
                "upgrade_diff",
            ]),
            "HostSurfaceRecordV2 field set must remain unchanged"
        );
        assert_eq!(
            session
                .capacity_used(evo_core::capacity::CapacityItem::HostSurface)
                .await
                .unwrap(),
            1
        );
        session.commit().await.unwrap();
    }
}

/// H2-10(2) + strict parsing + role gate: uncertified claude-code returns
/// host_surface_rejected with zero writes; string source / illegal null /
/// extra key return 400 invalid_input with zero writes; non-Admin returns 403.
#[tokio::test]
async fn uncertified_claude_code_and_malformed_requests_refuse_at_submit_with_zero_writes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("reject.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let evaluator = Context::new("tenant-cert", "eval", Role::Evaluator).unwrap();
    let host = host_ctx();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), evaluator.clone()]).unwrap();
    let before = sqlite_snapshot(&db_path).await;

    // 1. claude-code without certification -> host_surface_rejected (409), 0 writes.
    let claude_source = source_envelope("claude-code", "2.1.3");
    let reg = registration();
    let error = dispatcher
        .submit(
            &admin,
            "host_surface.register",
            register_payload(
                "req-claude-uncert",
                "claude-uncert-1",
                &claude_source,
                &reg,
                None,
                None,
            ),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::Conflict(code) if code == HOST_SURFACE_REJECTED),
        "expected {HOST_SURFACE_REJECTED}, got {error:?}"
    );

    // 2. source as JSON string (forbidden per plan2:D-121 item 13) -> Invalid (400), 0 writes.
    let ref_source = source_envelope("reference-host", "1.0.0");
    for bad in [
        json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "req-bad-str-source",
            "surface_id": "s-1",
            "source": serde_json::to_string(&ref_source).unwrap(),
            "registration": reg,
        }),
        json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "req-bad-extra",
            "surface_id": "s-1",
            "source": ref_source,
            "registration": reg,
            "extra": true,
        }),
        json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "req-bad-null-pred",
            "surface_id": "s-1",
            "source": ref_source,
            "registration": reg,
            "predecessor_surface_id": null,
        }),
        json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "req-bad-null-cert",
            "surface_id": "s-1",
            "source": ref_source,
            "registration": reg,
            "certification": null,
        }),
        json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "req-bad-str-cert",
            "surface_id": "s-1",
            "source": ref_source,
            "registration": reg,
            "certification": "not-an-object",
        }),
        json!({
            "schema": "rsia.host_surface_register.v99",
            "request_key": "req-bad-schema",
            "surface_id": "s-1",
            "source": ref_source,
            "registration": reg,
        }),
        // The id of the instance kind record (plan2:D-36).
        json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "req-reserved-id",
            "surface_id": "rsia-instance-kind",
            "source": ref_source,
            "registration": reg,
        }),
    ] {
        let err = dispatcher
            .submit(&admin, "host_surface.register", bad.clone())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "bad={bad} got {err:?}");
    }

    // 3. Non-Admin roles refused with Forbidden, 0 writes.
    let valid_ref = register_payload("req-role", "s-role", &ref_source, &reg, None, None);
    for caller in [&evaluator, &host] {
        let err = dispatcher
            .submit(caller, "host_surface.register", valid_ref.clone())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Forbidden), "{err:?}");
    }

    assert_eq!(
        sqlite_snapshot(&db_path).await,
        before,
        "every submit refusal must leave SQLite byte-for-byte unchanged"
    );
}

/// H2-10(3): Valid 9-condition certification writes hostcert-<host>-<minor>-1
/// and HostSurfaceRecordV2 atomically in one transaction; fault injection after
/// writing the certification rolls back BOTH records cleanly; same-key replay
/// precedes check.
#[tokio::test]
async fn certified_claude_code_writes_atomically_and_fault_injection_rolls_back_both() {
    // Part A: successful atomic certified registration + same-key replay.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atomic-ok.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let now_unix = store.now().unwrap();
    let source = source_envelope("claude-code", "2.1.3");
    let reg = registration();
    let cert = build_cert(
        &source,
        &reg,
        1,
        now_unix - 60,
        ApprovalPresence::Unenforced,
        None,
    );
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let payload = register_payload(
        "req-claude-1",
        "claude-surface-2-1-3",
        &source,
        &reg,
        None,
        Some(&cert),
    );
    let queued = dispatcher
        .submit(&admin, "host_surface.register", payload.clone())
        .await
        .unwrap();
    let finished = wait_terminal(&dispatcher, &admin, queued.identity().id).await;
    assert_eq!(finished.identity().state, ManagementJobState::Succeeded);
    assert!(finished.finished_at().is_some());
    assert!(matches!(
        finished.result(),
        Some(ManagementResultV2::HostSurface(
            ManagementHostSurfaceResultV2::HostSurfaceRegistered {
                ref surface_id,
                ref certification_id,
                ..
            }
        )) if surface_id == "claude-surface-2-1-3"
            && certification_id.as_deref() == Some("hostcert-claude-code-2.1-1")
    ));

    // Same-key identical replay succeeds BEFORE check even though n=1 is now taken!
    let snap_after_first = sqlite_snapshot(&db_path).await;
    let replayed = dispatcher
        .submit(&admin, "host_surface.register", payload)
        .await
        .unwrap();
    assert_eq!(replayed.identity().id, finished.identity().id);
    assert_eq!(replayed.identity().state, ManagementJobState::Succeeded);
    assert_eq!(
        sqlite_snapshot(&db_path).await,
        snap_after_first,
        "idempotent replay must perform zero writes"
    );

    // Same-key different payload -> conflict, zero writes.
    let diff_payload = register_payload(
        "req-claude-1",
        "claude-surface-other",
        &source,
        &reg,
        None,
        Some(&cert),
    );
    let diff_err = dispatcher
        .submit(&admin, "host_surface.register", diff_payload)
        .await
        .unwrap_err();
    assert!(matches!(diff_err, Error::Conflict(_)), "{diff_err:?}");
    assert_eq!(sqlite_snapshot(&db_path).await, snap_after_first);

    // Part B: fault injection rolls back BOTH certification AND host surface.
    let fault_dir = tempfile::tempdir().unwrap();
    let fault_path = fault_dir.path().join("atomic-fault.sqlite3");
    let fault_store = Store::open(&fault_path).await.unwrap();
    let before_fault = sqlite_snapshot(&fault_path).await;
    let source_json = serde_json::to_string(&source).unwrap();
    let cert_json = serde_json::to_string(&cert).unwrap();
    let err = register_certified_host_surface_json_with_fault(
        &admin,
        &fault_store,
        "claude-surface-fault",
        &source_json,
        reg,
        None,
        &cert_json,
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(msg) if msg == "injected_fault_after_certification_write"),
        "{err:?}"
    );
    assert_eq!(
        sqlite_snapshot(&fault_path).await,
        before_fault,
        "fault after writing certification must roll back certification, witness, audit, and surface"
    );
}

/// H2-10(4)(7) + plan2:D-121 item 2: Every single one of the 12 conditions (9 base +
/// 3 renewal) rejects at submit time with host_certification_invalid and zero
/// writes; in-job write-transaction re-check failures end Failed with the exact
/// same error_code and zero surface/certification writes.
#[tokio::test]
async fn all_twelve_certification_conditions_reject_zero_write_and_in_job_recheck_fails_same_code()
{
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("twelve.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let now_unix = store.now().unwrap();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    let source_1 = source_envelope("claude-code", "2.1.3");
    let reg = registration();
    let base_cert = build_cert(
        &source_1,
        &reg,
        1,
        now_unix - 120,
        ApprovalPresence::Unenforced,
        None,
    );

    // 9 base condition violations on a clean store (0 writes each).
    let before_base = sqlite_snapshot(&db_path).await;
    let base_cases: Vec<(
        &str,
        ReviewedHostSourceEnvelopeV1,
        HostSurfaceRegistrationV2,
        HostCertificationV1,
    )> = vec![
        ("cond1_host_id", source_1.clone(), reg.clone(), {
            let mut c = base_cert.clone();
            c.host_id = "codex".into();
            c
        }),
        ("cond2_semver_exact", source_1.clone(), reg.clone(), {
            let mut c = base_cert.clone();
            c.semver_exact = "2.1.4".into();
            c
        }),
        ("cond3_manifest_digest", source_1.clone(), reg.clone(), {
            let mut c = base_cert.clone();
            c.manifest_digest = hex('f');
            c
        }),
        ("cond4_surface_digest", source_1.clone(), reg.clone(), {
            let mut c = base_cert.clone();
            c.capability_surface_digest = hex('f');
            c
        }),
        ("cond5_terms_second_hand", source_1.clone(), reg.clone(), {
            let mut c = base_cert.clone();
            c.terms_snapshot[0].source_grade = "second_hand".into();
            c
        }),
        ("cond6_not_yet_valid", source_1.clone(), reg.clone(), {
            build_cert(
                &source_1,
                &reg,
                1,
                now_unix + 3_600,
                ApprovalPresence::Unenforced,
                None,
            )
        }),
        ("cond7_not_90_days", source_1.clone(), reg.clone(), {
            let mut c = base_cert.clone();
            c.expires_at_utc = utc_from_unix_seconds(now_unix - 120 + 89 * DAY);
            c
        }),
        (
            "cond8_wrong_approval_presence",
            source_1.clone(),
            reg.clone(),
            {
                let mut c = base_cert.clone();
                c.approval_presence = ApprovalPresence::Enforced;
                c
            },
        ),
        ("cond8_wrong_id_n", source_1.clone(), reg.clone(), {
            let mut c = base_cert.clone();
            c.id = "hostcert-claude-code-2.1-2".into();
            c
        }),
        (
            "cond9_tool_only_violated",
            source_1.clone(),
            {
                let mut bad_reg = reg.clone();
                bad_reg.classifications[0].coverage = SurfaceCoverage::Supported;
                bad_reg.classifications[0].mapped_field = Some("skill.content".into());
                bad_reg.classifications[0].consumer = Some("compiler".into());
                bad_reg.classifications[0].test_ref =
                    Some("tests/host_surface_register.rs::cond9".into());
                bad_reg.classifications[0].capability = Some("fs_read".into());
                bad_reg
            },
            {
                let mut bad_reg = reg.clone();
                bad_reg.classifications[0].coverage = SurfaceCoverage::Supported;
                bad_reg.classifications[0].mapped_field = Some("skill.content".into());
                bad_reg.classifications[0].consumer = Some("compiler".into());
                bad_reg.classifications[0].test_ref =
                    Some("tests/host_surface_register.rs::cond9".into());
                bad_reg.classifications[0].capability = Some("fs_read".into());
                build_cert(
                    &source_1,
                    &bad_reg,
                    1,
                    now_unix - 120,
                    ApprovalPresence::Unenforced,
                    None,
                )
            },
        ),
    ];

    for (label, src, r, cert) in base_cases {
        let err = dispatcher
            .submit(
                &admin,
                "host_surface.register",
                register_payload(
                    &format!("req-{label}"),
                    "claude-bad",
                    &src,
                    &r,
                    None,
                    Some(&cert),
                ),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Conflict(code) if code == HOST_CERTIFICATION_INVALID),
            "{label}: expected {HOST_CERTIFICATION_INVALID}, got {err:?}"
        );
    }
    assert_eq!(
        sqlite_snapshot(&db_path).await,
        before_base,
        "all 9 base condition violations must leave SQLite unchanged"
    );

    // Admit valid first certification so we can test renewal conditions 10, 11, 12.
    let first = dispatcher
        .submit(
            &admin,
            "host_surface.register",
            register_payload(
                "req-first-ok",
                "claude-2-1-3",
                &source_1,
                &reg,
                None,
                Some(&base_cert),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        wait_terminal(&dispatcher, &admin, first.identity().id)
            .await
            .identity()
            .state,
        ManagementJobState::Succeeded
    );

    // Also insert an expired-beyond-7-day Admin-witnessed certification on minor 2.2
    // to test condition 12 directly.
    let source_old_minor = source_envelope("claude-code", "2.2.0");
    let old_expired_cert = build_cert(
        &source_old_minor,
        &reg,
        1,
        now_unix - 98 * DAY, // expired 8 days ago (> 7-day grace)
        ApprovalPresence::Unenforced,
        None,
    );
    {
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                &old_expired_cert.id,
                admin.actor(),
                &old_expired_cert,
            )
            .await
            .unwrap();
        session
            .audit(&admin, "host_certification.register", &old_expired_cert.id)
            .await
            .unwrap();
        // Stored without a formal Admin body witness to verify condition 10
        // refuses renewing an unwitnessed record.
        session.commit().await.unwrap();
    }

    // Condition 10 (missing renewal_of & unwitnessed renewal_of & different minor),
    // Condition 11 (terms mismatch & surface mismatch).
    let before_renew = sqlite_snapshot(&db_path).await;
    let source_2 = source_envelope("claude-code", "2.1.4");
    let renew_cases = vec![
        ("cond10_missing_prev", source_2.clone(), {
            build_cert(
                &source_2,
                &reg,
                2,
                now_unix - 60,
                ApprovalPresence::Unenforced,
                Some("hostcert-claude-code-2.1-99".into()),
            )
        }),
        ("cond10_unwitnessed_prev", source_old_minor.clone(), {
            build_cert(
                &source_old_minor,
                &reg,
                2,
                now_unix - 60,
                ApprovalPresence::Unenforced,
                Some(old_expired_cert.id.clone()),
            )
        }),
        ("cond11_terms_changed", source_2.clone(), {
            let mut c = build_cert(
                &source_2,
                &reg,
                2,
                now_unix - 60,
                ApprovalPresence::Unenforced,
                Some(base_cert.id.clone()),
            );
            c.terms_snapshot = vec![term('b', &c.certified_at_utc)];
            c
        }),
        (
            "cond11_surface_changed",
            source_envelope("claude-code", "2.1.4"),
            {
                let mut alt_reg = reg.clone();
                alt_reg.adapter_version = "0.3.0".into();
                build_cert(
                    &source_2,
                    &alt_reg,
                    2,
                    now_unix - 60,
                    ApprovalPresence::Unenforced,
                    Some(base_cert.id.clone()),
                )
            },
        ),
    ];
    for (label, src, cert) in renew_cases {
        let r = if label == "cond11_surface_changed" {
            let mut alt = reg.clone();
            alt.adapter_version = "0.3.0".into();
            alt
        } else {
            reg.clone()
        };
        let err = dispatcher
            .submit(
                &admin,
                "host_surface.register",
                register_payload(
                    &format!("req-{label}"),
                    "claude-renew-bad",
                    &src,
                    &r,
                    None,
                    Some(&cert),
                ),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Conflict(code) if code == HOST_CERTIFICATION_INVALID),
            "{label}: expected {HOST_CERTIFICATION_INVALID}, got {err:?}"
        );
    }
    assert_eq!(
        sqlite_snapshot(&db_path).await,
        before_renew,
        "renewal condition 10 & 11 violations must leave SQLite unchanged"
    );

    // Condition 12: Admin-witnessed previous certification expired 8 days ago
    // (> 7-day grace) fails at submit with host_certification_invalid and zero
    // writes; an Admin-witnessed previous certification expired 3 days ago
    // (<= 7-day grace) renews cleanly.
    {
        let dir12 = tempfile::tempdir().unwrap();
        let path12 = dir12.path().join("cond12.sqlite3");
        let store12 = Store::open(&path12).await.unwrap();
        let now12 = store12.now().unwrap();
        let disp12 = ManagementDispatcher::new(store12.clone(), vec![admin.clone()]).unwrap();

        let src_23 = source_envelope("claude-code", "2.3.0");
        let expired_8d = build_cert(
            &src_23,
            &reg,
            1,
            now12 - 98 * DAY,
            ApprovalPresence::Unenforced,
            None,
        );
        let src_24 = source_envelope("claude-code", "2.4.0");
        let expired_3d = build_cert(
            &src_24,
            &reg,
            1,
            now12 - 93 * DAY,
            ApprovalPresence::Unenforced,
            None,
        );
        {
            let mut session = store12.session().await.unwrap();
            for cert in [&expired_8d, &expired_3d] {
                session
                    .put(&admin, "artifact", &cert.id, admin.actor(), cert)
                    .await
                    .unwrap();
                let op = format!(
                    "formal.admin.content.v1.{}",
                    fingerprint(&(admin.namespace(), "artifact", &cert.id)).unwrap()
                );
                let ent = fingerprint(&(
                    admin.namespace(),
                    "artifact",
                    &cert.id,
                    evo_core::canonical_fingerprint(cert).unwrap(),
                ))
                .unwrap();
                session.audit(&admin, &op, &ent).await.unwrap();
            }
            session.commit().await.unwrap();
        }
        let before12 = sqlite_snapshot(&path12).await;
        let src_23_patch = source_envelope("claude-code", "2.3.1");
        let late_renew = build_cert(
            &src_23_patch,
            &reg,
            2,
            now12 - 60,
            ApprovalPresence::Unenforced,
            Some(expired_8d.id.clone()),
        );
        let err12 = disp12
            .submit(
                &admin,
                "host_surface.register",
                register_payload(
                    "req-cond12-late",
                    "claude-2-3-1",
                    &src_23_patch,
                    &reg,
                    None,
                    Some(&late_renew),
                ),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err12, Error::Conflict(code) if code == HOST_CERTIFICATION_INVALID),
            "cond12_grace_exceeded: expected {HOST_CERTIFICATION_INVALID}, got {err12:?}"
        );
        assert_eq!(
            sqlite_snapshot(&path12).await,
            before12,
            "condition 12 violation must leave SQLite unchanged"
        );

        let src_24_patch = source_envelope("claude-code", "2.4.1");
        let grace_renew = build_cert(
            &src_24_patch,
            &reg,
            2,
            now12 - 60,
            ApprovalPresence::Unenforced,
            Some(expired_3d.id.clone()),
        );
        let ok_grace = disp12
            .submit(
                &admin,
                "host_surface.register",
                register_payload(
                    "req-cond12-grace-ok",
                    "claude-2-4-1",
                    &src_24_patch,
                    &reg,
                    None,
                    Some(&grace_renew),
                ),
            )
            .await
            .unwrap();
        assert_eq!(
            wait_terminal(&disp12, &admin, ok_grace.identity().id)
                .await
                .identity()
                .state,
            ManagementJobState::Succeeded
        );
    }

    // In-job write-transaction re-check failure (plan2:D-121 item 2):
    // Queue two host_surface.register jobs before recovering:
    //  (a) certified job whose n=1 is already taken -> Failed / host_certification_invalid
    //  (b) uncertified claude-code job -> Failed / host_surface_rejected
    let recheck_dir = tempfile::tempdir().unwrap();
    let recheck_path = recheck_dir.path().join("recheck.sqlite3");
    let recheck_store = Store::open(&recheck_path).await.unwrap();
    let now_r = recheck_store.now().unwrap();
    let cert_r = build_cert(
        &source_1,
        &reg,
        1,
        now_r - 60,
        ApprovalPresence::Unenforced,
        None,
    );
    // Persist cert_r first so the queued job's in-tx re-check hits condition 8.
    let _ = register_certified_host_surface_json(
        &admin,
        &recheck_store,
        "claude-already-there",
        &serde_json::to_string(&source_1).unwrap(),
        reg.clone(),
        None,
        &serde_json::to_string(&cert_r).unwrap(),
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap();

    // Seed two Queued management jobs directly into SQLite (representing jobs
    // accepted before state changed / before worker execution), then run
    // `recover_pending` to execute them through the real worker path.
    let stable_id = |prefix: &str, req_key: &str| {
        let digest = hash(
            format!(
                "{}\0{}\0host_surface.register\0{req_key}",
                admin.namespace(),
                admin.actor()
            )
            .as_bytes(),
        );
        format!("{prefix}-{}", &digest[..24])
    };
    let job_cases = [
        (
            stable_id("management-job", "req-recheck-cert"),
            stable_id("management-input", "req-recheck-cert"),
            "req-recheck-cert",
            "claude-recheck-cert-surf",
            Some(serde_json::to_value(&cert_r).unwrap()),
            HOST_CERTIFICATION_INVALID,
        ),
        (
            stable_id("management-job", "req-recheck-uncert"),
            stable_id("management-input", "req-recheck-uncert"),
            "req-recheck-uncert",
            "claude-recheck-uncert-surf",
            None,
            HOST_SURFACE_REJECTED,
        ),
    ];
    #[derive(serde::Serialize)]
    struct WireHostSurfaceRegister<'a> {
        operation: &'static str,
        schema: &'static str,
        request_key: &'a str,
        surface_id: &'a str,
        source: &'a ReviewedHostSourceEnvelopeV1,
        registration: &'a HostSurfaceRegistrationV2,
        #[serde(skip_serializing_if = "Option::is_none")]
        predecessor_surface_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        certification: Option<&'a Value>,
    }
    {
        let mut session = recheck_store.session().await.unwrap();
        for (job_id, input_id, req_key, surf_id, cert_opt, _) in &job_cases {
            let wire = WireHostSurfaceRegister {
                operation: "host_surface_register",
                schema: "rsia.host_surface_register.v1",
                request_key: req_key,
                surface_id: surf_id,
                source: &source_1,
                registration: &reg,
                predecessor_surface_id: None,
                certification: cert_opt.as_ref(),
            };
            let payload_digest = fingerprint(&wire).unwrap();
            let private = json!({
                "id": input_id,
                "schema_version": "rsia.management_private_input.v1",
                "operation": "host_surface.register",
                "payload_digest": payload_digest,
                "payload": serde_json::to_value(&wire).unwrap(),
            });
            let job = evo_storage::ManagementJobV2 {
                id: job_id.clone(),
                schema_version: evo_storage::MANAGEMENT_JOB_V2_SCHEMA.into(),
                operation: "host_surface.register".into(),
                request_key: (*req_key).into(),
                payload_digest,
                owner_actor: admin.actor().into(),
                owner_role: Role::Admin,
                private_input_ref: input_id.clone(),
                state: ManagementJobState::Queued,
                step: "accepted".into(),
                created_at: now_r,
                finished_at: None,
                generation: 0,
                lease_token: None,
                lease_until: 0,
                cancel_requested: false,
                cancel_arrival: None,
                result: None,
                error_code: None,
                pending_terminal_state: None,
                diagnostics: Vec::new(),
                optimization: None,
                backup: None,
                routing_policy_digest: None,
                routing_model_digest: None,
                development_control_id: None,
            };
            session
                .put(&admin, "artifact", input_id, admin.actor(), &private)
                .await
                .unwrap();
            session
                .put(&admin, "job", job_id, admin.actor(), &job)
                .await
                .unwrap();
            session
                .put_edge(&admin, "job", job_id, "artifact", input_id)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();
    }
    let recheck_disp =
        ManagementDispatcher::new(recheck_store.clone(), vec![admin.clone()]).unwrap();
    recheck_disp.recover_pending().await.unwrap();
    for (job_id, _, _, surf_id, _, expected_code) in &job_cases {
        let finished = wait_terminal(&recheck_disp, &admin, job_id).await;
        assert_eq!(finished.identity().state, ManagementJobState::Failed);
        assert_eq!(finished.error_code(), Some(*expected_code));
        assert!(finished.finished_at().is_some());
        let mut session = recheck_store.session().await.unwrap();
        assert!(
            session
                .object_row(&admin, "artifact", surf_id)
                .await
                .unwrap()
                .is_none(),
            "failed in-job re-check must not persist {surf_id}"
        );
        session.commit().await.unwrap();
    }
}

/// H2-10(5): Chain re-read (`release_store.rs:929, 2252`) accepts a certified
/// claude-code surface for Role::Host prepare_run, and refuses when the
/// prefix-matching Admin-witnessed certification is absent, unwitnessed,
/// under another prefix, or has a mismatched manifest_digest.
#[tokio::test]
async fn chain_reread_requires_prefix_matching_admin_witnessed_certification() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("reread.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let host = host_ctx();
    let now_unix = store.now().unwrap();
    let source = source_envelope("claude-code", "2.1.3");
    let reg = registration();
    let cert = build_cert(
        &source,
        &reg,
        1,
        now_unix - 60,
        ApprovalPresence::Unenforced,
        None,
    );
    let (record, stored_cert) = register_certified_host_surface_json(
        &admin,
        &store,
        "claude-surface-reread",
        &serde_json::to_string(&source).unwrap(),
        reg.clone(),
        None,
        &serde_json::to_string(&cert).unwrap(),
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap();
    assert_eq!(stored_cert.id, "hostcert-claude-code-2.1-1");

    // 1. Positive: Role::Host prepare_run succeeds via chain re-read.
    let prepare_req = |run_id: &str| PrepareRunRequest {
        run_id: run_id.into(),
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: "claude-code".into(),
            host_version: "2.1.3".into(),
            model_id: "disabled".into(),
            tools: vec!["evo_prepare".into()],
            mandatory_context_digest: hash(b"mandatory"),
        },
        host_surface_id: record.id.clone(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::from(["fs_read".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        },
        task_input_digest: hash(b"task"),
        evolution_enabled: false,
        capability_level: CapabilityLevel::ToolOnly,
    };
    ReleaseStore::prepare_run(&host, &store, prepare_req("run-certified-ok"))
        .await
        .expect("certified claude-code surface must pass chain re-read during prepare_run");

    // 2. Positive: idempotent re-registration via register_host_surface_from_source
    // passes release_store.rs:929 (validate_registerable_or_certified_host_v2).
    let re_registered = ReleaseStore::register_host_surface_from_source(
        &admin,
        &store,
        &record.id,
        source.clone(),
        reg.clone(),
        None,
    )
    .await
    .expect("already-certified claude-code manifest passes release_store.rs:929");
    assert_eq!(re_registered.manifest_digest, record.manifest_digest);

    // 3. Negative A: deleting the certification refuses chain re-read.
    {
        let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path);
        let mut conn = sqlx::SqliteConnection::connect_with(&opts).await.unwrap();
        sqlx::query("DELETE FROM objects WHERE namespace=? AND kind='artifact' AND id=?")
            .bind(admin.namespace())
            .bind("hostcert-claude-code-2.1-1")
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let err_missing = ReleaseStore::prepare_run(&host, &store, prepare_req("run-missing-cert"))
        .await
        .unwrap_err();
    assert!(
        matches!(err_missing, Error::Invalid(_)),
        "deleted certification must refuse chain re-read: {err_missing:?}"
    );

    // 4. Negative B: re-inserting certification WITHOUT Admin witness refuses.
    {
        let mut unwitnessed_cert = cert.clone();
        unwitnessed_cert.id = "hostcert-claude-code-2.1-2".into();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                &unwitnessed_cert.id,
                admin.actor(),
                &unwitnessed_cert,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let err_unwitnessed =
        ReleaseStore::prepare_run(&host, &store, prepare_req("run-unwitnessed-cert"))
            .await
            .unwrap_err();
    assert!(
        matches!(err_unwitnessed, Error::Invalid(_)),
        "unwitnessed certification must refuse chain re-read: {err_unwitnessed:?}"
    );

    // 5. Negative C: Admin-witnessed certification with mismatched manifest_digest refuses.
    {
        let dir_mm = tempfile::tempdir().unwrap();
        let path_mm = dir_mm.path().join("reread-mm.sqlite3");
        let store_mm = Store::open(&path_mm).await.unwrap();
        let _ = register_certified_host_surface_json(
            &admin,
            &store_mm,
            "claude-surface-mm",
            &serde_json::to_string(&source).unwrap(),
            reg.clone(),
            None,
            &serde_json::to_string(&cert).unwrap(),
            ApprovalPresence::Unenforced,
        )
        .await
        .unwrap();
        // Tamper the certification's manifest_digest in place in SQLite.
        let mut tampered = cert.clone();
        tampered.manifest_digest = hex('f');
        let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(&path_mm);
        let mut conn = sqlx::SqliteConnection::connect_with(&opts).await.unwrap();
        sqlx::query("UPDATE objects SET body=? WHERE namespace=? AND kind='artifact' AND id=?")
            .bind(serde_json::to_string(&tampered).unwrap())
            .bind(admin.namespace())
            .bind("hostcert-claude-code-2.1-1")
            .execute(&mut conn)
            .await
            .unwrap();
        let mut req = prepare_req("run-tampered-digest");
        req.host_surface_id = "claude-surface-mm".into();
        let err_mm = ReleaseStore::prepare_run(&host, &store_mm, req)
            .await
            .unwrap_err();
        assert!(
            matches!(err_mm, Error::Invalid(_)),
            "mismatched manifest_digest must refuse chain re-read: {err_mm:?}"
        );
    }
}

/// H2-10(6): Patch renewal keeps capability_surface_digest invariant to
/// host_version, increments id to hostcert-<host>-<minor>-2, leaves the old
/// record immutable, and exercises both plan2:D-59 item 2 selection cases (certified
/// max (certified_at_utc, n) AND uncertified max first register audit.seq).
#[tokio::test]
async fn patch_renewal_and_d59_item2_selection_both_cases() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("renew-d59.sqlite3"))
        .await
        .unwrap();
    let admin = admin_ctx();
    let now_unix = store.now().unwrap();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let reg = registration();

    // 1. Register 2.1.3 -> hostcert-claude-code-2.1-1.
    let src_1 = source_envelope("claude-code", "2.1.3");
    let cert_1 = build_cert(
        &src_1,
        &reg,
        1,
        now_unix - 3_600,
        ApprovalPresence::Unenforced,
        None,
    );
    let j1 = dispatcher
        .submit(
            &admin,
            "host_surface.register",
            register_payload("req-p1", "claude-2-1-3", &src_1, &reg, None, Some(&cert_1)),
        )
        .await
        .unwrap();
    assert_eq!(
        wait_terminal(&dispatcher, &admin, j1.identity().id)
            .await
            .identity()
            .state,
        ManagementJobState::Succeeded
    );
    let cert_1_raw_before = {
        let mut s = store.session().await.unwrap();
        let row = s
            .object_row(&admin, "artifact", "hostcert-claude-code-2.1-1")
            .await
            .unwrap()
            .unwrap();
        s.commit().await.unwrap();
        row.body
    };

    // 2. Patch renewal 2.1.4 -> same capability_surface_digest, id ends in -2,
    //    same certified_at_utc as cert_1 so n=2 beats n=1 under plan2:D-59 item 2.
    let src_2 = source_envelope("claude-code", "2.1.4");
    let cert_2 = build_cert(
        &src_2,
        &reg,
        2,
        now_unix - 3_600,
        ApprovalPresence::Unenforced,
        Some(cert_1.id.clone()),
    );
    assert_eq!(
        cert_1.capability_surface_digest, cert_2.capability_surface_digest,
        "patch host_version bump must keep capability_surface_digest identical"
    );
    assert_eq!(cert_2.id, "hostcert-claude-code-2.1-2");
    let j2 = dispatcher
        .submit(
            &admin,
            "host_surface.register",
            register_payload(
                "req-p2",
                "claude-2-1-4",
                &src_2,
                &reg,
                Some("claude-2-1-3"),
                Some(&cert_2),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        wait_terminal(&dispatcher, &admin, j2.identity().id)
            .await
            .identity()
            .state,
        ManagementJobState::Succeeded
    );

    // Old certification record is strictly immutable.
    let cert_1_raw_after = {
        let mut s = store.session().await.unwrap();
        let row = s
            .object_row(&admin, "artifact", "hostcert-claude-code-2.1-1")
            .await
            .unwrap()
            .unwrap();
        s.commit().await.unwrap();
        row.body
    };
    assert_eq!(cert_1_raw_after, cert_1_raw_before);

    let select_for = |host_class: &'static str| {
        let admin = admin.clone();
        let store = store.clone();
        async move {
            let classes = BTreeSet::from([host_class.to_string()]);
            let now = store.now().unwrap();
            let certs = collect_certified_surface_ranks_for_classes(&admin, &store, &classes, now)
                .await
                .unwrap();
            let resolved = resolve_host_surfaces_for_classes(&admin, &store, &classes, &certs, now)
                .await
                .unwrap();
            match resolved.get(host_class).unwrap() {
                SelectedHostSurface::Registered(surface) => Some((**surface).clone()),
                SelectedHostSurface::UnregisteredGateway => None,
            }
        }
    };

    // plan2:D-59 item 2 tie-break: same certified_at_utc -> larger n (2) wins.
    let selected_tie = select_for("claude-code")
        .await
        .expect("certified surface selected");
    assert_eq!(selected_tie.id, "claude-2-1-4");

    // 3. Patch renewal 2.1.5 with later certified_at_utc (now - 60) -> wins by time.
    let src_3 = source_envelope("claude-code", "2.1.5");
    let cert_3 = build_cert(
        &src_3,
        &reg,
        3,
        now_unix - 60,
        ApprovalPresence::Unenforced,
        Some(cert_2.id.clone()),
    );
    let j3 = dispatcher
        .submit(
            &admin,
            "host_surface.register",
            register_payload(
                "req-p3",
                "claude-2-1-5",
                &src_3,
                &reg,
                Some("claude-2-1-4"),
                Some(&cert_3),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        wait_terminal(&dispatcher, &admin, j3.identity().id)
            .await
            .identity()
            .state,
        ManagementJobState::Succeeded
    );
    let selected_latest = select_for("claude-code")
        .await
        .expect("latest certified surface selected");
    assert_eq!(selected_latest.id, "claude-2-1-5");

    // 4. plan2:D-59 item 2 uncertified case: two uncertified surfaces for reference-host;
    //    re-registering the earlier one must NOT overtake the second surface's
    //    higher first-registration audit.seq.
    let ref_1 = source_envelope("reference-host", "1.0.0");
    let ref_2 = source_envelope("reference-host", "1.1.0");
    for (req_key, surf_id, src) in [
        ("req-u1", "ref-surf-1", &ref_1),
        ("req-u2", "ref-surf-2", &ref_2),
        ("req-u1-again", "ref-surf-1", &ref_1),
    ] {
        let job = dispatcher
            .submit(
                &admin,
                "host_surface.register",
                register_payload(req_key, surf_id, src, &reg, None, None),
            )
            .await
            .unwrap();
        assert_eq!(
            wait_terminal(&dispatcher, &admin, job.identity().id)
                .await
                .identity()
                .state,
            ManagementJobState::Succeeded
        );
    }
    let selected_uncert = select_for("reference-host")
        .await
        .expect("uncertified surface selected");
    assert_eq!(selected_uncert.id, "ref-surf-2");
}

/// Revocation cleanup preserves `rsia.host_certification.v1` under
/// `keep_metadata` (never `blocked_unknown_scope`), confirming the registration
/// in `lifecycle.rs` works on `$.schema` (plan2:D-81, plan2:AM-41).
#[tokio::test]
async fn revocation_cleanup_preserves_host_certification_without_unknown_scope() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("cleanup-cert.sqlite3"))
        .await
        .unwrap();
    let admin = admin_ctx();
    let now_unix = store.now().unwrap();
    let source = source_envelope("claude-code", "2.1.3");
    let reg = registration();
    let cert = build_cert(
        &source,
        &reg,
        1,
        now_unix - 60,
        ApprovalPresence::Unenforced,
        None,
    );
    let (_, stored_cert) = register_certified_host_surface_json(
        &admin,
        &store,
        "claude-cleanup-surface",
        &serde_json::to_string(&source).unwrap(),
        reg,
        None,
        &serde_json::to_string(&cert).unwrap(),
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap();

    // Create a revocable run and link the certification artifact to it.
    let mut session = store.session().await.unwrap();
    session
        .put(
            &admin,
            "run",
            "run-rev-source",
            admin.actor(),
            &json!({
                "schema_version": "rsia.optimization.source.v1",
                "record": {
                    "id": "run-rev-source",
                    "body": b"trace-bytes".to_vec(),
                    "parent_family": "fam",
                    "task_origin": "trusted_run",
                    "execution_attestation": "trusted_host",
                    "purpose": "development"
                },
                "trace": {
                    "run_id": "run-rev-source",
                    "parent_family": "fam",
                    "source_digest": hash(b"trace-bytes"),
                    "purpose": "development",
                    "outcome": "success",
                    "diagnosis": null,
                    "excerpt": "trace-bytes",
                    "seed": 1
                },
                "excerpt_start": 0,
                "excerpt_end": 11
            }),
        )
        .await
        .unwrap();
    session
        .put_edge(&admin, "artifact", &stored_cert.id, "run", "run-rev-source")
        .await
        .unwrap();
    session.commit().await.unwrap();

    let status = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-rev-source".into(),
        },
        "cleanup host certification check",
        now_unix,
    )
    .await
    .unwrap();
    let final_status =
        LifecycleStore::cleanup_step(&admin, &store, &status.job_id, 100, now_unix + 1)
            .await
            .unwrap();
    assert_eq!(
        final_status.state,
        CleanupState::Complete,
        "host certification artifact must be preserved, not blocked_unknown_scope"
    );

    let mut session = store.session().await.unwrap();
    let preserved = session
        .object_row(&admin, "artifact", &stored_cert.id)
        .await
        .unwrap()
        .expect("host certification must remain stored");
    let reparsed = HostCertificationV1::parse(&preserved.body).unwrap();
    assert_eq!(reparsed, stored_cert);
    session.commit().await.unwrap();
}

/// Formal dependency closure (`read_typed_closure`) recognizes a valid,
/// Admin-witnessed `rsia.host_certification.v1` artifact, and refuses aliased,
/// malformed, or unwitnessed ones (plan2:D-57, plan2:AM-41).
#[tokio::test]
async fn formal_dependency_closure_recognizes_host_certification_v1_and_refuses_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("formal-dep-cert.sqlite3"))
        .await
        .unwrap();
    let admin = admin_ctx();
    let now_unix = store.now().unwrap();
    let source = source_envelope("claude-code", "2.1.3");
    let reg = registration();
    let cert = build_cert(
        &source,
        &reg,
        1,
        now_unix - 60,
        ApprovalPresence::Unenforced,
        None,
    );
    let (_, stored_cert) = register_certified_host_surface_json(
        &admin,
        &store,
        "claude-formal-dep-surface",
        &serde_json::to_string(&source).unwrap(),
        reg,
        None,
        &serde_json::to_string(&cert).unwrap(),
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap();

    // 1. Valid Admin-witnessed host certification is recognized in formal closure.
    let mut session = store.session().await.unwrap();
    let closure = evo_engine::formal_authority::read_typed_closure(
        &mut session,
        &admin,
        &[("artifact".into(), stored_cert.id.clone())],
    )
    .await
    .unwrap();
    assert_eq!(closure.nodes.len(), 1);
    assert_eq!(closure.nodes[0].id, stored_cert.id);
    assert_eq!(closure.nodes[0].schema_version, HOST_CERTIFICATION_SCHEMA);

    // 2. Malformed certification JSON with `schema == rsia.host_certification.v1` is refused.
    session
        .put(
            &admin,
            "artifact",
            "hostcert-malformed-1",
            admin.actor(),
            &json!({"schema": HOST_CERTIFICATION_SCHEMA, "id": "hostcert-malformed-1"}),
        )
        .await
        .unwrap();
    let malformed_err = evo_engine::formal_authority::read_typed_closure(
        &mut session,
        &admin,
        &[("artifact".into(), "hostcert-malformed-1".into())],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&malformed_err, Error::Conflict(msg) if msg == "invalid host certification dependency"),
        "expected invalid certification refusal, got: {malformed_err:?}"
    );

    // 3. Valid certification shape WITHOUT Admin witness is refused.
    let mut unwitnessed = stored_cert.clone();
    unwitnessed.id = "hostcert-claude-code-2.1-99".into();
    session
        .put(
            &admin,
            "artifact",
            &unwitnessed.id,
            admin.actor(),
            &unwitnessed,
        )
        .await
        .unwrap();
    let unwitnessed_err = evo_engine::formal_authority::read_typed_closure(
        &mut session,
        &admin,
        &[("artifact".into(), unwitnessed.id.clone())],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(unwitnessed_err, Error::Conflict(_)),
        "expected unwitnessed certification refusal, got: {unwitnessed_err:?}"
    );
    session.commit().await.unwrap();
}

/// MT-07: `host_surface.register` and direct registration helpers must refuse
/// any `uncertified-` host prefix (case-insensitive) at admission with
/// `host_surface_rejected` and zero database writes.
#[tokio::test]
async fn host_surface_register_rejects_uncertified_host_prefix_with_zero_writes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("uncertified-prefix.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let now_unix = store.now().unwrap();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let reg = registration();
    let before = sqlite_snapshot(&db_path).await;

    for (idx, host) in ["uncertified-host", "Uncertified-Host"]
        .into_iter()
        .enumerate()
    {
        let source = source_envelope(host, "1.0.0");

        // Uncertified submit -> Conflict(host_surface_rejected), zero writes.
        let err = dispatcher
            .submit(
                &admin,
                "host_surface.register",
                register_payload(
                    &format!("req-uncert-prefix-{idx}"),
                    &format!("surf-uncert-{idx}"),
                    &source,
                    &reg,
                    None,
                    None,
                ),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Conflict(code) if code == HOST_SURFACE_REJECTED),
            "expected host_surface_rejected for {host}, got: {err:?}"
        );

        // Direct uncertified registration -> Conflict(host_surface_rejected).
        let direct_err = register_reviewed_host_surface_json(
            &admin,
            &store,
            &format!("surf-direct-uncert-{idx}"),
            &serde_json::to_string(&source).unwrap(),
            reg.clone(),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&direct_err, Error::Conflict(code) if code == HOST_SURFACE_REJECTED),
            "expected direct host_surface_rejected for {host}, got: {direct_err:?}"
        );

        // Certified submit -> Conflict(host_surface_rejected), zero writes.
        let cert = build_cert(
            &source,
            &reg,
            1,
            now_unix - 60,
            ApprovalPresence::Unenforced,
            None,
        );
        let cert_err = dispatcher
            .submit(
                &admin,
                "host_surface.register",
                register_payload(
                    &format!("req-cert-prefix-{idx}"),
                    &format!("surf-cert-uncert-{idx}"),
                    &source,
                    &reg,
                    None,
                    Some(&cert),
                ),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&cert_err, Error::Conflict(code) if code == HOST_SURFACE_REJECTED),
            "expected certified host_surface_rejected for {host}, got: {cert_err:?}"
        );

        // Direct certified registration -> Conflict(host_surface_rejected).
        let direct_cert_err = register_certified_host_surface_json(
            &admin,
            &store,
            &format!("surf-direct-cert-uncert-{idx}"),
            &serde_json::to_string(&source).unwrap(),
            reg.clone(),
            None,
            &serde_json::to_string(&cert).unwrap(),
            ApprovalPresence::Unenforced,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&direct_cert_err, Error::Conflict(code) if code == HOST_SURFACE_REJECTED),
            "expected direct certified host_surface_rejected for {host}, got: {direct_cert_err:?}"
        );
    }

    let after = sqlite_snapshot(&db_path).await;
    assert_eq!(
        before, after,
        "uncertified- prefix refusal must make zero writes"
    );
}

/// Audit-chain corruption (`audit chain or payload mismatch`) must propagate
/// out of `collect_certified_surface_ranks_for_classes` rather than being
/// swallowed into an empty certification map (plan2:D-59).
#[tokio::test]
async fn certification_collection_propagates_audit_chain_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("cert-audit-corrupt.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = admin_ctx();
    let now_unix = store.now().unwrap();
    let source = source_envelope("claude-code", "2.1.3");
    let reg = registration();
    let cert = build_cert(
        &source,
        &reg,
        1,
        now_unix - 60,
        ApprovalPresence::Unenforced,
        None,
    );
    register_certified_host_surface_json(
        &admin,
        &store,
        "claude-audit-surf",
        &serde_json::to_string(&source).unwrap(),
        reg,
        None,
        &serde_json::to_string(&cert).unwrap(),
        ApprovalPresence::Unenforced,
    )
    .await
    .unwrap();
    store.close().await;

    // Tamper audit digest so walk_audit_in_tx returns
    // Error::Conflict("audit chain or payload mismatch") inside has_admin_body_witness.
    let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(&db_path);
    let mut conn = sqlx::SqliteConnection::connect_with(&opts).await.unwrap();
    sqlx::query("UPDATE audit SET digest = ? WHERE namespace = ?")
        .bind(hex('0'))
        .bind(admin.namespace())
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();

    let reopened = Store::open(&db_path).await.unwrap();
    let classes = BTreeSet::from(["claude-code".to_string()]);
    let err = collect_certified_surface_ranks_for_classes(&admin, &reopened, &classes, now_unix)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(msg) if msg == "audit chain or payload mismatch"),
        "audit chain corruption must propagate out of certification collection, got: {err:?}"
    );
    reopened.close().await;
}
