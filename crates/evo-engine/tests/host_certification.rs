//! Admission conditions for a host certification record (plan2:D-57,
//! plan2:AM-41, plan2:H2-10).
use evo_core::contract::{
    HostSurfaceDefaultV2, HostSurfaceItemV2, HostSurfaceManifestV2, HostSurfaceValueTypeV2,
    SURFACE_SCHEMA_V2, SurfaceCoverage,
};
use evo_engine::host_certification::*;
use serde_json::{Value, json};

const CERTIFIED: &str = "2027-03-01T00:00:00Z";
const EXPIRES: &str = "2027-05-30T00:00:00Z";
// 2027-03-01T00:00:00Z
const CERTIFIED_S: i64 = 1_803_859_200;
const DAY: i64 = 86_400;

fn hex(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn manifest(version: &str) -> HostSurfaceManifestV2 {
    HostSurfaceManifestV2 {
        schema_version: SURFACE_SCHEMA_V2.into(),
        host: "claude-code".into(),
        host_version: version.into(),
        adapter_version: "0.2.0".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        source_envelope_digest: hex('1'),
        source_digest: hex('2'),
        items: vec![HostSurfaceItemV2 {
            name: "model_selection".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "host controlled".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
            value_type: HostSurfaceValueTypeV2::String,
            enum_values: vec![],
            default: HostSurfaceDefaultV2::None,
        }],
        retired: vec![],
    }
}

fn surface() -> CapabilitySurface {
    CapabilitySurface {
        protocol: json!("mcp"),
        tools: json!(["evo_prepare", "evo_feedback"]),
        capabilities: json!(["fs_read"]),
        hooks: json!([]),
    }
}

fn term(sha: char) -> TermsSnapshot {
    TermsSnapshot {
        url: format!("https://example.test/{sha}"),
        retrieved_at_utc: CERTIFIED.into(),
        sha256: hex(sha),
        source_grade: "first_hand".into(),
    }
}

fn certification(manifest: &HostSurfaceManifestV2, n: u32) -> HostCertificationV1 {
    let minor = manifest.host_version.rsplit_once('.').unwrap().0;
    HostCertificationV1 {
        schema: HOST_CERTIFICATION_SCHEMA.into(),
        id: format!("hostcert-claude-code-{minor}-{n}"),
        host_id: "claude-code".into(),
        host_class: "claude-code".into(),
        semver_exact: manifest.host_version.clone(),
        binary_sha256: hex('a'),
        mcp_protocol_version: "2025-06-18".into(),
        capability_surface_digest: capability_surface_digest(manifest, &surface()).unwrap(),
        terms_snapshot: vec![term('b'), term('c')],
        credential_reachability: hex('d'),
        certified_at_utc: CERTIFIED.into(),
        expires_at_utc: EXPIRES.into(),
        manifest_digest: evo_core::fingerprint(manifest).unwrap(),
        smoke_receipts_sha256: hex('e'),
        approval_presence: ApprovalPresence::Unenforced,
        renewal_of: None,
    }
}

fn check(
    record: &HostCertificationV1,
    manifest: &HostSurfaceManifestV2,
    now: i64,
    prior: &[PriorCertification<'_>],
) -> Option<u8> {
    check_host_certification(&CertificationInput {
        certification: record,
        manifest,
        surface: &surface(),
        now_unix_seconds: now,
        approval_presence: ApprovalPresence::Unenforced,
        prior,
    })
    .err()
    .map(|unmet| unmet.item())
}

fn first_violation(change: impl FnOnce(&mut HostCertificationV1)) -> Option<u8> {
    let manifest = manifest("2.1.3");
    let mut record = certification(&manifest, 1);
    change(&mut record);
    check(&record, &manifest, CERTIFIED_S, &[])
}

/// A witnessed `…-1` for 2.1.3 and a `…-2` for 2.1.4 that renews it.
struct Renewal {
    previous: HostCertificationV1,
    manifest: HostSurfaceManifestV2,
    record: HostCertificationV1,
}

fn renewal() -> Renewal {
    let previous = certification(&manifest("2.1.3"), 1);
    let manifest = manifest("2.1.4");
    let mut record = certification(&manifest, 2);
    record.renewal_of = Some(Some(previous.id.clone()));
    Renewal {
        previous,
        manifest,
        record,
    }
}

impl Renewal {
    fn check(&self, now: i64, witnessed: bool) -> Option<u8> {
        check(
            &self.record,
            &self.manifest,
            now,
            &[PriorCertification {
                record: &self.previous,
                admin_witnessed: witnessed,
            }],
        )
    }
}

#[test]
fn a_first_certification_and_a_patch_renewal_are_admitted() {
    assert_eq!(first_violation(|_| {}), None);
    let renewal = renewal();
    assert!(renewal.record.id.ends_with("-2.1-2"));
    assert_eq!(renewal.check(CERTIFIED_S, true), None);
}

#[test]
fn item_1_host_keys() {
    assert_eq!(first_violation(|r| r.host_id = "codex".into()), Some(1));
    assert_eq!(first_violation(|r| r.host_class = "codex".into()), Some(1));
    for bad in [
        "",
        "Claude",
        "claude_code",
        "claude-code\n",
        &"a".repeat(33),
    ] {
        let mut manifest = manifest("2.1.3");
        manifest.host = bad.into();
        let mut record = certification(&manifest, 1);
        record.host_id = bad.into();
        record.host_class = bad.into();
        assert_eq!(
            check(&record, &manifest, CERTIFIED_S, &[]),
            Some(1),
            "{bad}"
        );
    }
}

#[test]
fn item_2_exact_version() {
    assert_eq!(
        first_violation(|r| r.semver_exact = "2.1.4".into()),
        Some(2)
    );
    for bad in [
        "unverified-no-fixed-version",
        "2.1",
        "2.1.3.4",
        "02.1.3",
        "2.01.3",
        "2.1.03",
        "v2.1.3",
        "2.1.3-rc.1",
        "2.1.3+build",
        "2.1.3\n",
        "2..3",
        "2.1.-3",
        "18446744073709551616.1.3",
    ] {
        let manifest = manifest(bad);
        let mut record = certification(&self::manifest("2.1.3"), 1);
        record.semver_exact = bad.into();
        record.manifest_digest = evo_core::fingerprint(&manifest).unwrap();
        assert_eq!(
            check(&record, &manifest, CERTIFIED_S, &[]),
            Some(2),
            "{bad}"
        );
    }
}

#[test]
fn item_3_manifest_digest() {
    assert_eq!(first_violation(|r| r.manifest_digest = hex('f')), Some(3));
}

#[test]
fn item_4_surface_digest() {
    assert_eq!(
        first_violation(|r| r.capability_surface_digest = hex('f')),
        Some(4)
    );
}

#[test]
fn item_5_terms_snapshot() {
    assert_eq!(first_violation(|r| r.terms_snapshot.clear()), Some(5));
    assert_eq!(
        first_violation(|r| r.terms_snapshot[1].source_grade = "second_hand".into()),
        Some(5)
    );
    for bad in [
        String::new(),
        "a".repeat(63),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        assert_eq!(
            first_violation(|r| r.terms_snapshot[1].sha256 = bad.clone()),
            Some(5),
            "{bad}"
        );
    }
}

#[test]
fn item_6_validity_window() {
    let manifest = manifest("2.1.3");
    let record = certification(&manifest, 1);
    let expires = CERTIFIED_S + 90 * DAY;
    assert_eq!(check(&record, &manifest, CERTIFIED_S, &[]), None);
    assert_eq!(check(&record, &manifest, CERTIFIED_S - 1, &[]), Some(6));
    assert_eq!(check(&record, &manifest, expires - 1, &[]), None);
    assert_eq!(check(&record, &manifest, expires, &[]), Some(6));
    for bad in [
        "2027-03-01T00:00:00+00:00",
        "2027-03-01T00:00:00.000Z",
        "2027-03-01 00:00:00Z",
        "2027-03-01T00:00:00z",
        "2027-02-29T00:00:00Z",
        "2027-13-01T00:00:00Z",
        "2027-03-01T24:00:00Z",
        "2027-03-01T00:00:60Z",
        "2027-03-01T00:00:00Z\n",
    ] {
        assert_eq!(
            first_violation(|r| r.certified_at_utc = bad.into()),
            Some(6),
            "{bad}"
        );
        assert_eq!(
            first_violation(|r| r.expires_at_utc = bad.into()),
            Some(6),
            "{bad}"
        );
    }
}

#[test]
fn item_7_ninety_days() {
    for bad in ["2027-05-29T23:59:59Z", "2027-05-30T00:00:01Z"] {
        assert_eq!(first_violation(|r| r.expires_at_utc = bad.into()), Some(7));
    }
    // A leap day counts as one of the ninety days.
    let manifest = manifest("2.1.3");
    let mut record = certification(&manifest, 1);
    record.certified_at_utc = "2028-02-01T00:00:00Z".into();
    record.expires_at_utc = "2028-05-01T00:00:00Z".into();
    // 2028-02-01T00:00:00Z
    assert_eq!(check(&record, &manifest, 1_832_976_000, &[]), None);
}

#[test]
fn item_8_digests_id_and_presence() {
    for bad in [
        String::new(),
        "a".repeat(63),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        assert_eq!(first_violation(|r| r.binary_sha256 = bad.clone()), Some(8));
        assert_eq!(
            first_violation(|r| r.credential_reachability = bad.clone()),
            Some(8)
        );
        assert_eq!(
            first_violation(|r| r.smoke_receipts_sha256 = bad.clone()),
            Some(8)
        );
    }
    for bad in [
        "hostcert-claude-code-2.1-2",
        "hostcert-claude-code-2.1-0",
        "hostcert-claude-code-2.1-01",
        "hostcert-claude-code-2.2-1",
        "hostcert-codex-2.1-1",
        "hostcert-claude-code-2.1-1\n",
    ] {
        assert_eq!(first_violation(|r| r.id = bad.into()), Some(8), "{bad}");
    }
    assert_eq!(
        first_violation(|r| r.approval_presence = ApprovalPresence::Enforced),
        Some(8)
    );
}

#[test]
fn item_8_next_n_counts_every_stored_record_of_the_pair() {
    let case = renewal();
    let check_with = |other_n: u32, id_n: u32| {
        let other = certification(&manifest("2.1.3"), other_n);
        let mut record = case.record.clone();
        record.id = format!("hostcert-claude-code-2.1-{id_n}");
        check(
            &record,
            &case.manifest,
            CERTIFIED_S,
            &[
                PriorCertification {
                    record: &case.previous,
                    admin_witnessed: true,
                },
                PriorCertification {
                    record: &other,
                    admin_witnessed: false,
                },
            ],
        )
    };
    // Renewing the older `…-1` still numbers after the latest stored record.
    assert_eq!(check_with(3, 4), None);
    assert_eq!(check_with(3, 2), Some(8));
    // An unwitnessed record takes its number too.
    assert_eq!(check_with(2, 3), None);
    assert_eq!(check_with(2, 2), Some(8));
}

#[test]
fn item_9_tool_only_capability_level() {
    let mut manifest = manifest("2.1.3");
    manifest.items[0].coverage = SurfaceCoverage::Supported;
    let record = certification(&manifest, 1);
    assert_eq!(check(&record, &manifest, CERTIFIED_S, &[]), Some(9));
}

#[test]
fn item_10_renewed_record() {
    let case = renewal();
    assert_eq!(case.check(CERTIFIED_S, false), Some(10));

    let mut case = renewal();
    case.record.renewal_of = Some(Some("hostcert-claude-code-2.1-7".into()));
    assert_eq!(case.check(CERTIFIED_S, true), Some(10));

    let mut case = renewal();
    case.record.renewal_of = Some(Some(String::new()));
    assert_eq!(case.check(CERTIFIED_S, true), Some(10));

    // Another minor.
    let mut case = renewal();
    case.previous = certification(&manifest("2.0.9"), 1);
    case.record.id = "hostcert-claude-code-2.1-1".into();
    case.record.renewal_of = Some(Some(case.previous.id.clone()));
    assert_eq!(case.check(CERTIFIED_S, true), Some(10));

    // Another host.
    let mut case = renewal();
    case.previous.host_id = "codex".into();
    case.record.id = "hostcert-claude-code-2.1-1".into();
    assert_eq!(case.check(CERTIFIED_S, true), Some(10));
}

#[test]
fn item_11_unchanged_surface_and_terms() {
    let mut case = renewal();
    case.previous.capability_surface_digest = hex('f');
    assert_eq!(case.check(CERTIFIED_S, true), Some(11));

    // Only the set of digests counts: order, repeats and URLs do not.
    let mut case = renewal();
    case.record.terms_snapshot.reverse();
    let mut repeat = term('b');
    repeat.url = "https://example.test/mirror".into();
    case.record.terms_snapshot.push(repeat);
    assert_eq!(case.check(CERTIFIED_S, true), None);

    let mut case = renewal();
    case.record.terms_snapshot.push(term('f'));
    assert_eq!(case.check(CERTIFIED_S, true), Some(11));

    let mut case = renewal();
    case.record.terms_snapshot.pop();
    assert_eq!(case.check(CERTIFIED_S, true), Some(11));
}

#[test]
fn item_12_seven_days_after_expiry() {
    // The previous record expires exactly seven days before the new one starts.
    let mut case = renewal();
    case.previous.expires_at_utc = "2027-02-22T00:00:00Z".into();
    assert_eq!(case.check(CERTIFIED_S, true), None);
    case.previous.expires_at_utc = "2027-02-21T23:59:59Z".into();
    assert_eq!(case.check(CERTIFIED_S, true), Some(12));
    case.previous.expires_at_utc = "soon".into();
    assert_eq!(case.check(CERTIFIED_S, true), Some(12));
}

#[test]
fn next_id_counts_per_host_and_minor() {
    let next = |prior: &[&HostCertificationV1]| {
        next_certification_id("claude-code", "2.1.9", prior.iter().copied())
    };
    assert_eq!(next(&[]).unwrap(), "hostcert-claude-code-2.1-1");
    let ten = certification(&manifest("2.1.3"), 10);
    let two = certification(&manifest("2.1.4"), 2);
    let other_minor = certification(&manifest("2.2.0"), 30);
    let mut other_host = certification(&manifest("2.1.3"), 40);
    other_host.host_id = "codex".into();
    assert_eq!(
        next(&[&ten, &two, &other_minor, &other_host]).unwrap(),
        "hostcert-claude-code-2.1-11"
    );
    let mut full = two.clone();
    full.id = format!("hostcert-claude-code-2.1-{}", u64::MAX);
    assert!(next(&[&full]).is_err());
    for bad in [
        "hostcert-claude-code-2.1-007",
        "hostcert-claude-code-2.1--1",
        "hostcert-claude-code-2.1-+1",
        "hostcert-claude-code-2.1-18446744073709551616",
        "hostcert-claude-code-2.1-3\n",
        "hostcert-claude-code-2.2-3",
        "hostcert-claude-code-2.1-",
    ] {
        let mut record = two.clone();
        record.id = bad.into();
        assert!(next(&[&record]).is_err(), "{bad}");
    }
    assert!(next_certification_id("Claude", "2.1.9", []).is_err());
    assert!(next_certification_id("claude-code", "2.1", []).is_err());
}

#[test]
fn surface_digest_ignores_the_host_version_and_tracks_every_projected_field() {
    let base = manifest("2.1.3");
    let digest = capability_surface_digest(&base, &surface()).unwrap();
    assert_eq!(
        digest,
        evo_core::canonical_fingerprint(&json!({
            "schema": "rsia.host_capability_surface.v1",
            "host": "claude-code",
            "protocol": "mcp",
            "tools": ["evo_prepare", "evo_feedback"],
            "capabilities": ["fs_read"],
            "hooks": [],
            "schema_version": SURFACE_SCHEMA_V2,
        }))
        .unwrap()
    );
    assert_eq!(
        capability_surface_digest(&manifest("2.1.4"), &surface()).unwrap(),
        digest
    );
    let changes: [fn(&mut HostSurfaceManifestV2, &mut CapabilitySurface); 6] = [
        |m, _| m.host = "codex".into(),
        |m, _| m.schema_version = "rsia.host_surface.v3".into(),
        |_, s| s.protocol = json!("http"),
        |_, s| s.tools = json!(["evo_prepare"]),
        |_, s| s.capabilities = json!([]),
        |_, s| s.hooks = json!(["session_start"]),
    ];
    for change in changes {
        let (mut manifest, mut surface) = (base.clone(), surface());
        change(&mut manifest, &mut surface);
        assert_ne!(
            capability_surface_digest(&manifest, &surface).unwrap(),
            digest
        );
    }
}

#[test]
fn selection_takes_the_latest_certification_then_the_largest_n() {
    let record = |n, certified: &str| {
        let mut record = certification(&manifest("2.1.3"), n);
        record.certified_at_utc = certified.into();
        record
    };
    let later = record(1, "2027-03-02T00:00:00Z");
    let earlier = record(9, CERTIFIED);
    let selected = |records: &[&HostCertificationV1]| {
        select_certification(records.iter().copied()).map(|r| r.id.clone())
    };
    assert_eq!(selected(&[&later, &earlier]), Some(later.id.clone()));
    assert_eq!(selected(&[&earlier, &later]), Some(later.id.clone()));
    // Numeric, not textual, order of n.
    let two = record(2, CERTIFIED);
    let ten = record(10, CERTIFIED);
    assert_eq!(selected(&[&ten, &two]), Some(ten.id.clone()));
    assert_eq!(selected(&[&two, &ten]), Some(ten.id.clone()));
    let unreadable = record(11, "tomorrow");
    assert_eq!(selected(&[&unreadable, &two]), Some(two.id.clone()));
    assert_eq!(selected(&[]), None);
}

fn stored() -> Value {
    serde_json::to_value(certification(&manifest("2.1.3"), 1)).unwrap()
}

#[test]
fn stored_bytes_round_trip_with_the_renewal_key_omitted_null_or_set() {
    let omitted = serde_json::to_string(&certification(&manifest("2.1.3"), 1)).unwrap();
    assert!(!omitted.contains("renewal_of"));
    let stem = omitted.strip_suffix('}').unwrap();
    for bytes in [
        omitted.clone(),
        format!("{stem},\"renewal_of\":null}}"),
        format!("{stem},\"renewal_of\":\"hostcert-claude-code-2.1-1\"}}"),
    ] {
        let record = HostCertificationV1::parse(&bytes).unwrap();
        assert_eq!(serde_json::to_string(&record).unwrap(), bytes);
    }
}

#[test]
fn parsing_refuses_anything_outside_the_record_shape() {
    let parse = |value: &Value| HostCertificationV1::parse(&value.to_string());
    let base = stored();
    assert!(parse(&base).is_ok());
    let schema: Value = serde_json::from_str(include_str!(
        "../../../docs/phase2/norms/n6-control-plane/schemas/host-certification.v1.schema.json"
    ))
    .unwrap();
    let mut declared: Vec<&String> = schema["properties"].as_object().unwrap().keys().collect();
    declared.retain(|key| *key != "renewal_of");
    assert_eq!(
        base.as_object().unwrap().keys().collect::<Vec<_>>(),
        declared
    );
    for key in declared {
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(parse(&missing).is_err(), "missing {key}");
        for bad in [Value::Null, json!(1)] {
            let mut typed = base.clone();
            typed[key] = bad;
            assert!(parse(&typed).is_err(), "type of {key}");
        }
    }
    for (pointer, bad) in [
        ("/extra", json!("x")),
        ("/terms_snapshot/0/extra", json!("x")),
        ("/terms_snapshot/0/url", Value::Null),
        ("/schema", json!("rsia.host_certification.v2")),
        ("/approval_presence", json!("unknown")),
        ("/renewal_of", json!(1)),
    ] {
        let mut value = base.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        value.pointer_mut(parent).unwrap()[key] = bad;
        assert!(parse(&value).is_err(), "{pointer}");
    }
    let duplicate = base
        .to_string()
        .replacen('{', "{\"host_id\":\"claude-code\",", 1);
    assert!(HostCertificationV1::parse(&duplicate).is_err());
}
