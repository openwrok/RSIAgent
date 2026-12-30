//! Admission conditions for `rsia.host_certification.v1` (plan2:D-57,
//! plan2:AM-41). Pure judgments: nothing here reads a clock, writes a record or
//! registers a surface, and the unchanged uncertified gate stays in `hosts`.
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceDeclarationV2, HostSurfaceManifestV2,
    validate_host_capability_level,
};
use evo_core::{Error, Result, canonical_fingerprint, fingerprint};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const HOST_CERTIFICATION_SCHEMA: &str = "rsia.host_certification.v1";
/// The only refusal shown to callers when certification admission fails; the
/// unmet item stays internal.
pub const HOST_CERTIFICATION_INVALID: &str = "host_certification_invalid";
/// Refusal shown when an uncertified host surface fails `validate_registerable_host_v2`.
pub const HOST_SURFACE_REJECTED: &str = "host_surface_rejected";
const SURFACE_PROJECTION_SCHEMA: &str = "rsia.host_capability_surface.v1";
const DAY_SECONDS: i64 = 86_400;
const VALIDITY_SECONDS: i64 = 90 * DAY_SECONDS;
const RENEWAL_GRACE_SECONDS: i64 = 7 * DAY_SECONDS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPresence {
    Enforced,
    Unenforced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermsSnapshot {
    pub url: String,
    pub retrieved_at_utc: String,
    pub sha256: String,
    pub source_grade: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCertificationV1 {
    pub schema: String,
    pub id: String,
    pub host_id: String,
    pub host_class: String,
    pub semver_exact: String,
    pub binary_sha256: String,
    pub mcp_protocol_version: String,
    pub capability_surface_digest: String,
    pub terms_snapshot: Vec<TermsSnapshot>,
    pub credential_reachability: String,
    pub certified_at_utc: String,
    pub expires_at_utc: String,
    pub manifest_digest: String,
    pub smoke_receipts_sha256: String,
    pub approval_presence: ApprovalPresence,
    /// The outer `None` is an omitted key and `Some(None)` an explicit null;
    /// both mean a first certification and each keeps its stored bytes.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub renewal_of: Option<Option<String>>,
}

fn present<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

impl HostCertificationV1 {
    pub fn parse(json: &str) -> Result<Self> {
        serde_json::from_str::<Self>(json)
            .ok()
            .filter(|record| record.schema == HOST_CERTIFICATION_SCHEMA)
            .ok_or_else(|| Error::Invalid(HOST_CERTIFICATION_INVALID.into()))
    }
}

/// The projected fields that [`HostSurfaceManifestV2`] does not carry. `host`
/// and `schema_version` are read from the manifest itself.
///
/// Where the four values come from is not yet decided. It must be decided before
/// anything calls these checks, and they must never be taken from the
/// certification request.
#[derive(Debug, Clone, PartialEq)]
pub struct CapabilitySurface {
    pub protocol: Value,
    pub tools: Value,
    pub capabilities: Value,
    pub hooks: Value,
}

/// Maps `GET /v2/health`'s `self_approval_prevented` boolean to the
/// certification `approval_presence` value (plan2:AM-41, plan2:H2-10).
pub const fn approval_presence_from_health(self_approval_prevented: bool) -> ApprovalPresence {
    if self_approval_prevented {
        ApprovalPresence::Enforced
    } else {
        ApprovalPresence::Unenforced
    }
}

/// Derives the deterministic four-field [`CapabilitySurface`] projection from a
/// validated host surface manifest and its extracted declarations
/// (plan2:D-57, plan2:AM-41). Deliberately excludes `host_version`,
/// `source_digest`, and `source_envelope_digest` so patch-only version bumps
/// keep the same `capability_surface_digest` while any capability change alters
/// it. Never reads any field from a certification request.
pub fn capability_surface_from_manifest(
    manifest: &HostSurfaceManifestV2,
    extracted_typed: &[HostSurfaceDeclarationV2],
) -> Result<CapabilitySurface> {
    Ok(CapabilitySurface {
        protocol: serde_json::json!({
            "adapter_version": manifest.adapter_version,
            "source_kind": manifest.source_kind,
            "source_schema": manifest.source_schema,
            "extractor_version": manifest.extractor_version,
        }),
        tools: serde_json::to_value(extracted_typed).map_err(|_| Error::Internal)?,
        capabilities: serde_json::to_value(&manifest.items).map_err(|_| Error::Internal)?,
        hooks: serde_json::to_value(&manifest.retired).map_err(|_| Error::Internal)?,
    })
}

/// Returns the canonical certification id prefix `hostcert-<host_id>-<minor>-`
/// for a valid host id and exact `<major>.<minor>.<patch>` version
/// (plan2:AM-41).
pub(crate) fn host_certification_prefix(host_id: &str, semver_exact: &str) -> Option<String> {
    let minor = minor_of(semver_exact).filter(|_| is_host_id(host_id))?;
    Some(format!("hostcert-{host_id}-{minor}-"))
}

/// Parses the strictly positive canonical decimal `<n>` suffix after `prefix`.
pub(crate) fn certification_id_n(id: &str, prefix: &str) -> Option<u64> {
    id.strip_prefix(prefix).and_then(decimal).filter(|n| *n > 0)
}

/// Parses `(certified_at_unix, expires_at_unix)` from a certification record.
pub(crate) fn certification_window_seconds(record: &HostCertificationV1) -> Option<(i64, i64)> {
    utc_seconds(&record.certified_at_utc).zip(utc_seconds(&record.expires_at_utc))
}

/// Digest of the six-field projection, which leaves out `host_version`.
pub fn capability_surface_digest(
    manifest: &HostSurfaceManifestV2,
    surface: &CapabilitySurface,
) -> Result<String> {
    canonical_fingerprint(&serde_json::json!({
        "schema": SURFACE_PROJECTION_SCHEMA,
        "host": manifest.host,
        "protocol": surface.protocol,
        "tools": surface.tools,
        "capabilities": surface.capabilities,
        "hooks": surface.hooks,
        "schema_version": manifest.schema_version,
    }))
}

/// A stored certification and whether an Admin witness covers it.
#[derive(Debug, Clone, Copy)]
pub struct PriorCertification<'a> {
    pub record: &'a HostCertificationV1,
    pub admin_witnessed: bool,
}

pub struct CertificationInput<'a> {
    pub certification: &'a HostCertificationV1,
    pub manifest: &'a HostSurfaceManifestV2,
    pub surface: &'a CapabilitySurface,
    pub now_unix_seconds: i64,
    /// What `/v2/health` reports for this registration.
    pub approval_presence: ApprovalPresence,
    /// Every stored certification of this `host_id` and minor, plus the one
    /// named by `renewal_of` if it exists.
    pub prior: &'a [PriorCertification<'a>],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnmetCondition(u8);

impl UnmetCondition {
    /// Condition number, 1 to 12, for tests and logs.
    pub fn item(self) -> u8 {
        self.0
    }
}

/// Nine conditions for every certification and three more for a renewal,
/// reported in that order.
pub fn check_host_certification(
    input: &CertificationInput<'_>,
) -> std::result::Result<(), UnmetCondition> {
    let record = input.certification;
    let renewed = record.renewal_of.iter().flatten().next().map(|id| {
        input
            .prior
            .iter()
            .find(|prior| prior.record.id == *id)
            .copied()
    });
    let mut conditions = vec![
        host_keys(record, input.manifest),
        exact_version(record, input.manifest),
        manifest_digest(record, input.manifest),
        surface_digest(record, input.manifest, input.surface),
        first_hand_terms(record),
        within_validity(record, input.now_unix_seconds),
        ninety_days(record),
        digests_id_and_presence(input),
        tool_only(input.manifest),
    ];
    if let Some(previous) = renewed {
        conditions.push(renews_same_minor(record, previous));
        conditions.push(previous.is_some_and(|p| same_surface_and_terms(record, p.record)));
        conditions.push(previous.is_some_and(|p| within_grace(record, p.record)));
    }
    match conditions.iter().position(|met| !met) {
        Some(index) => Err(UnmetCondition(index as u8 + 1)),
        None => Ok(()),
    }
}

fn host_keys(record: &HostCertificationV1, manifest: &HostSurfaceManifestV2) -> bool {
    is_host_id(&manifest.host)
        && record.host_id == manifest.host
        && record.host_class == manifest.host
}

fn exact_version(record: &HostCertificationV1, manifest: &HostSurfaceManifestV2) -> bool {
    record.semver_exact == manifest.host_version
        && !record.semver_exact.starts_with("unverified-")
        && minor_of(&record.semver_exact).is_some()
}

fn manifest_digest(record: &HostCertificationV1, manifest: &HostSurfaceManifestV2) -> bool {
    fingerprint(manifest).is_ok_and(|digest| record.manifest_digest == digest)
}

fn surface_digest(
    record: &HostCertificationV1,
    manifest: &HostSurfaceManifestV2,
    surface: &CapabilitySurface,
) -> bool {
    capability_surface_digest(manifest, surface)
        .is_ok_and(|digest| record.capability_surface_digest == digest)
}

fn first_hand_terms(record: &HostCertificationV1) -> bool {
    !record.terms_snapshot.is_empty()
        && record
            .terms_snapshot
            .iter()
            .all(|term| term.source_grade == "first_hand" && is_sha256(&term.sha256))
}

fn within_validity(record: &HostCertificationV1, now: i64) -> bool {
    utc_seconds(&record.certified_at_utc)
        .zip(utc_seconds(&record.expires_at_utc))
        .is_some_and(|(certified, expires)| certified <= now && now < expires)
}

fn ninety_days(record: &HostCertificationV1) -> bool {
    utc_seconds(&record.certified_at_utc)
        .zip(utc_seconds(&record.expires_at_utc))
        .is_some_and(|(certified, expires)| expires - certified == VALIDITY_SECONDS)
}

/// The manifest and surface digests are already bound by conditions 3 and 4.
fn digests_id_and_presence(input: &CertificationInput<'_>) -> bool {
    let record = input.certification;
    let prior = input.prior.iter().map(|prior| prior.record);
    [
        &record.binary_sha256,
        &record.credential_reachability,
        &record.smoke_receipts_sha256,
    ]
    .into_iter()
    .all(|digest| is_sha256(digest))
        && next_certification_id(&record.host_id, &record.semver_exact, prior)
            .is_ok_and(|id| record.id == id)
        && record.approval_presence == input.approval_presence
}

fn tool_only(manifest: &HostSurfaceManifestV2) -> bool {
    let fs_read = BTreeSet::from(["fs_read".to_string()]);
    let capabilities = HostCapabilities {
        available: fs_read.clone(),
        granted: fs_read,
    };
    validate_host_capability_level(manifest, &capabilities, CapabilityLevel::ToolOnly).is_ok()
}

fn renews_same_minor(
    record: &HostCertificationV1,
    previous: Option<PriorCertification<'_>>,
) -> bool {
    previous.is_some_and(|previous| {
        previous.admin_witnessed
            && previous.record.host_id == record.host_id
            && minor_of(&previous.record.semver_exact) == minor_of(&record.semver_exact)
    })
}

fn same_surface_and_terms(record: &HostCertificationV1, previous: &HostCertificationV1) -> bool {
    fn digests(record: &HostCertificationV1) -> BTreeSet<&str> {
        record
            .terms_snapshot
            .iter()
            .map(|term| term.sha256.as_str())
            .collect()
    }
    record.capability_surface_digest == previous.capability_surface_digest
        && digests(record) == digests(previous)
}

fn within_grace(record: &HostCertificationV1, previous: &HostCertificationV1) -> bool {
    utc_seconds(&record.certified_at_utc)
        .zip(utc_seconds(&previous.expires_at_utc))
        .is_some_and(|(certified, expired)| certified <= expired + RENEWAL_GRACE_SECONDS)
}

/// `hostcert-<host_id>-<minor>-<n>` for the next `n` of this host and minor.
/// A stored record of the pair whose id cannot be read refuses the count.
pub fn next_certification_id<'a>(
    host_id: &str,
    semver_exact: &str,
    existing: impl IntoIterator<Item = &'a HostCertificationV1>,
) -> Result<String> {
    let invalid = || Error::Invalid(HOST_CERTIFICATION_INVALID.into());
    let minor = minor_of(semver_exact)
        .filter(|_| is_host_id(host_id))
        .ok_or_else(invalid)?;
    let stem = format!("hostcert-{host_id}-{minor}-");
    let mut last = 0;
    for record in existing {
        if record.host_id == host_id && minor_of(&record.semver_exact) == Some(minor) {
            let n = record
                .id
                .strip_prefix(&stem)
                .and_then(decimal)
                .filter(|n| *n > 0)
                .ok_or_else(invalid)?;
            last = last.max(n);
        }
    }
    let next = last.checked_add(1).ok_or_else(invalid)?;
    Ok(format!("{stem}{next}"))
}

/// Among certified records that are all usable, the latest `certified_at_utc`
/// wins and then the largest `n`. Surfaces admitted without a certification are
/// ordered by the audit chain, which the caller that reads it decides.
pub fn select_certification<'a>(
    usable: impl IntoIterator<Item = &'a HostCertificationV1>,
) -> Option<&'a HostCertificationV1> {
    usable
        .into_iter()
        .filter_map(|record| {
            let certified = utc_seconds(&record.certified_at_utc)?;
            let n = decimal(record.id.rsplit_once('-')?.1)?;
            Some(((certified, n), record))
        })
        .max_by_key(|(key, _)| *key)
        .map(|(_, record)| record)
}

fn is_host_id(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Canonical unsigned decimal: digits only, no leading zero, within `u64`.
fn decimal(value: &str) -> Option<u64> {
    let canonical =
        value.bytes().all(|b| b.is_ascii_digit()) && (value.len() == 1 || !value.starts_with('0'));
    canonical.then(|| value.parse().ok()).flatten()
}

/// `<major>.<minor>` of an exact `<major>.<minor>.<patch>`; pre-release and
/// build suffixes are not exact versions here.
fn minor_of(semver_exact: &str) -> Option<&str> {
    let (minor, patch) = semver_exact.rsplit_once('.')?;
    let (major, middle) = minor.split_once('.')?;
    [major, middle, patch]
        .into_iter()
        .all(|part| decimal(part).is_some())
        .then_some(minor)
}

/// Unix seconds of exactly `YYYY-MM-DDTHH:MM:SSZ`.
fn utc_seconds(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    let shaped = bytes.len() == 20
        && bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            10 => *b == b'T',
            13 | 16 => *b == b':',
            19 => *b == b'Z',
            _ => b.is_ascii_digit(),
        });
    if !shaped {
        return None;
    }
    let field = |from: usize, to: usize| value[from..to].parse::<i64>().ok();
    let (year, month, day) = (field(0, 4)?, field(5, 7)?, field(8, 10)?);
    let (hour, minute, second) = (field(11, 13)?, field(14, 16)?, field(17, 19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Days since 1970-01-01, counting years from March so the leap day is last.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * DAY_SECONDS + hour * 3_600 + minute * 60 + second)
}
