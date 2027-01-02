//! Strict parsing, deadlines and refusals of the host memory snapshot routes
//! (plan2:A2-16, plan2:D-64, plan2:AM-26, plan2:RV-61, plan2:RV-68).
//!
//! The caller parses the raw HTTP bytes with duplicate-key rejection and gets a
//! request here, then calls the matching `HostService` method. A request that
//! does not parse is the route's `invalid_memory_*_payload`.

use crate::memory_ingest::HostAttribution;
use evo_core::{Context, Error, canonical_fingerprint, identifier};
use evo_storage::memory::error::{MemoryError, MemoryRefusal};
use evo_storage::memory::snapshots::{
    RenewRequest, RenewResponse, SnapshotRequest, SnapshotResponse,
};
use evo_storage::{Session, Store};
use serde_json::{Map, Value};
use std::future::Future;
use std::time::{Duration, Instant};

pub const SNAPSHOT_SCHEMA_VERSION: &str = "rsia.memory_snapshot_request.v1";
/// Total time of the write phase; past it nothing is committed.
pub const MEMORY_WRITE_DEADLINE: Duration = Duration::from_millis(1_000);

const SNAPSHOT_KEYS: [&str; 7] = [
    "schema_version",
    "bank_id",
    "bank_epoch_id",
    "freeze_request_id",
    "anchor_run_id",
    "scope_chain",
    "lease_secs",
];
const RENEW_KEYS: [&str; 3] = ["snapshot_id", "bank_epoch_id", "extend_secs"];

/// Refusals of the host memory routes.
#[derive(Debug)]
pub enum MemoryHostError {
    /// `400 invalid_memory_*_payload` of the route.
    InvalidPayload,
    /// `400 reserved_scope_prefix`.
    ReservedScopePrefix,
    /// `503 write_deadline_exceeded`, with nothing written.
    DeadlineExceeded,
    /// A registered domain refusal.
    Refused(MemoryRefusal),
    Store(Error),
}

impl From<Error> for MemoryHostError {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

impl From<MemoryError> for MemoryHostError {
    fn from(error: MemoryError) -> Self {
        match error {
            MemoryError::Refused(refusal) => Self::Refused(refusal),
            MemoryError::Store(error) => Self::Store(error),
        }
    }
}

type Parsed<T> = Result<T, MemoryHostError>;

fn exact_keys<'a>(value: &'a Value, expected: &[&str]) -> Parsed<&'a Map<String, Value>> {
    let map = value.as_object().ok_or(MemoryHostError::InvalidPayload)?;
    if map.len() != expected.len() || expected.iter().any(|key| !map.contains_key(*key)) {
        return Err(MemoryHostError::InvalidPayload);
    }
    Ok(map)
}

/// A string of 1 to 128 characters without NUL.
fn bounded(value: &Value) -> Parsed<&str> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.chars().count() <= 128 && !s.contains('\0'))
        .ok_or(MemoryHostError::InvalidPayload)
}

fn id(value: &Value) -> Parsed<&str> {
    let value = bounded(value)?;
    identifier(value).map_err(|_| MemoryHostError::InvalidPayload)?;
    Ok(value)
}

fn seconds(value: &Value) -> Parsed<u64> {
    value
        .as_u64()
        .filter(|secs| (1..=86_400).contains(secs))
        .ok_or(MemoryHostError::InvalidPayload)
}

/// A parsed `rsia.memory_snapshot_request.v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSnapshotRequest {
    pub bank_id: String,
    pub bank_epoch_id: String,
    pub freeze_request_id: String,
    pub anchor_run_id: Option<String>,
    pub scope_chain: Vec<String>,
    pub lease_secs: u64,
    /// Over the seven-key wire object as sent.
    pub request_digest: String,
}

pub fn parse_snapshot_request(raw: &Value) -> Parsed<ParsedSnapshotRequest> {
    let map = exact_keys(raw, &SNAPSHOT_KEYS)?;
    if map["schema_version"] != SNAPSHOT_SCHEMA_VERSION {
        return Err(MemoryHostError::InvalidPayload);
    }
    let scopes = map["scope_chain"]
        .as_array()
        .ok_or(MemoryHostError::InvalidPayload)?;
    // The reserved prefix is refused before any other rule on the scopes.
    if scopes
        .iter()
        .any(|s| s.as_str().is_some_and(|s| s.starts_with("sess:")))
    {
        return Err(MemoryHostError::ReservedScopePrefix);
    }
    let scope_chain = scopes
        .iter()
        .map(|s| bounded(s).map(str::to_owned))
        .collect::<Parsed<Vec<_>>>()?;
    let session_first = scope_chain.first().is_some_and(|s| s == "@session");
    let max = if session_first { 9 } else { 8 };
    if !(1..=max).contains(&scope_chain.len())
        || scope_chain.iter().skip(1).any(|s| s == "@session")
    {
        return Err(MemoryHostError::InvalidPayload);
    }
    let anchor_run_id = match &map["anchor_run_id"] {
        Value::Null => None,
        value => Some(id(value)?.to_owned()),
    };
    Ok(ParsedSnapshotRequest {
        bank_id: bounded(&map["bank_id"])?.to_owned(),
        bank_epoch_id: bounded(&map["bank_epoch_id"])?.to_owned(),
        freeze_request_id: bounded(&map["freeze_request_id"])?.to_owned(),
        anchor_run_id,
        scope_chain,
        lease_secs: seconds(&map["lease_secs"])?,
        request_digest: canonical_fingerprint(raw)?,
    })
}

/// A parsed snapshot renewal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRenewRequest {
    pub snapshot_id: String,
    pub bank_epoch_id: String,
    pub extend_secs: u64,
}

pub fn parse_renew_request(raw: &Value) -> Parsed<ParsedRenewRequest> {
    let map = exact_keys(raw, &RENEW_KEYS)?;
    let snapshot_id = bounded(&map["snapshot_id"])?;
    let derived = snapshot_id.strip_prefix("snap_").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !derived {
        return Err(MemoryHostError::InvalidPayload);
    }
    Ok(ParsedRenewRequest {
        snapshot_id: snapshot_id.to_owned(),
        bank_epoch_id: bounded(&map["bank_epoch_id"])?.to_owned(),
        extend_secs: seconds(&map["extend_secs"])?,
    })
}

/// Runs one write and commits it within [`MEMORY_WRITE_DEADLINE`]; `replayed`
/// results commit nothing.
async fn write<T, F, Fut>(store: &Store, replayed: fn(&T) -> bool, steps: F) -> Parsed<T>
where
    F: FnOnce(Session) -> Fut,
    Fut: Future<Output = (Session, Result<T, MemoryError>)>,
{
    let started = Instant::now();
    let (session, outcome) = tokio::time::timeout(MEMORY_WRITE_DEADLINE, async {
        let session = store.write_session().await?;
        Ok::<_, Error>(steps(session).await)
    })
    .await
    .map_err(|_| MemoryHostError::DeadlineExceeded)??;
    let response = outcome?;
    if !replayed(&response) {
        if started.elapsed() >= MEMORY_WRITE_DEADLINE {
            return Err(MemoryHostError::DeadlineExceeded);
        }
        session.commit().await?;
    }
    Ok(response)
}

pub(crate) async fn create_snapshot(
    store: &Store,
    caller: &Context,
    attribution: &HostAttribution,
    request: ParsedSnapshotRequest,
) -> Parsed<SnapshotResponse> {
    let request = SnapshotRequest {
        bank_id: request.bank_id,
        bank_epoch_id: request.bank_epoch_id,
        freeze_request_id: request.freeze_request_id,
        anchor_run_id: request.anchor_run_id,
        scope_chain: request.scope_chain,
        lease_secs: request.lease_secs,
        request_digest: request.request_digest,
        actor_host_class: attribution.actor_host_class.clone(),
    };
    write(
        store,
        |response: &SnapshotResponse| response.replayed,
        |mut session| async move {
            let outcome = session.create_memory_snapshot(caller, &request).await;
            (session, outcome)
        },
    )
    .await
}

pub(crate) async fn renew_snapshot(
    store: &Store,
    caller: &Context,
    attribution: &HostAttribution,
    request: ParsedRenewRequest,
) -> Parsed<RenewResponse> {
    let request = RenewRequest {
        snapshot_id: request.snapshot_id,
        bank_epoch_id: request.bank_epoch_id,
        extend_secs: request.extend_secs,
        actor_host_class: attribution.actor_host_class.clone(),
    };
    write(
        store,
        |_: &RenewResponse| false,
        |mut session| async move {
            let outcome = session.renew_memory_snapshot(caller, &request).await;
            (session, outcome)
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snapshot(chain: Value) -> Value {
        json!({"schema_version": SNAPSHOT_SCHEMA_VERSION, "bank_id": "b",
            "bank_epoch_id": "e", "freeze_request_id": "f", "anchor_run_id": null,
            "scope_chain": chain, "lease_secs": 600})
    }

    #[test]
    fn request_digest_matches_the_vectors() {
        let file: Value = serde_json::from_str(include_str!(
            "../../../docs/phase2/norms/n4-http-routes/vectors/snapshot-request-digest.json"
        ))
        .unwrap();
        for case in file["groups"][0]["cases"].as_array().unwrap() {
            let parsed = parse_snapshot_request(&case["raw_input"]).unwrap();
            assert_eq!(parsed.request_digest, case["sha256"], "{}", case["name"]);
        }
    }

    #[test]
    fn snapshot_parsing_is_closed() {
        let nine: Vec<String> = std::iter::once("@session".to_string())
            .chain((0..8).map(|i| format!("s{i}")))
            .collect();
        parse_snapshot_request(&snapshot(json!(nine))).unwrap();
        parse_snapshot_request(&snapshot(json!(nine[1..]))).unwrap();
        let mut too_many: Vec<&String> = nine[1..].iter().collect();
        too_many.push(&nine[1]);
        for chain in [
            json!([]),
            json!(too_many),
            json!(["a", "@session"]),
            json!([""]),
            json!([1]),
        ] {
            assert!(
                matches!(
                    parse_snapshot_request(&snapshot(chain.clone())),
                    Err(MemoryHostError::InvalidPayload)
                ),
                "{chain}"
            );
        }
        assert!(matches!(
            parse_snapshot_request(&snapshot(json!(["a", "sess:0"]))),
            Err(MemoryHostError::ReservedScopePrefix)
        ));
        for (key, value) in [
            ("lease_secs", json!(0)),
            ("lease_secs", json!(86_401)),
            ("anchor_run_id", json!("a b")),
            ("schema_version", json!("rsia.memory_snapshot_request.v2")),
            ("extra", json!(1)),
        ] {
            let mut raw = snapshot(json!(["a"]));
            raw[key] = value;
            assert!(parse_snapshot_request(&raw).is_err(), "{key}");
        }
        let mut missing = snapshot(json!(["a"]));
        missing.as_object_mut().unwrap().remove("anchor_run_id");
        assert!(parse_snapshot_request(&missing).is_err());
    }

    #[test]
    fn renew_parsing_is_closed() {
        let raw = json!({"snapshot_id": format!("snap_{}", "0".repeat(32)),
            "bank_epoch_id": "e", "extend_secs": 86_400});
        parse_renew_request(&raw).unwrap();
        for (key, value) in [
            ("snapshot_id", json!("snap_x")),
            ("extend_secs", json!(0)),
            ("extend_secs", json!(86_401)),
            ("extra", json!(1)),
        ] {
            let mut raw = raw.clone();
            raw[key] = value;
            assert!(parse_renew_request(&raw).is_err(), "{key}");
        }
    }

    #[tokio::test]
    async fn the_service_commits_once_and_refuses_another_host() {
        use crate::service::HostService;
        use evo_core::Role;
        use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind};

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("host.sqlite3")).await.unwrap();
        let host = Context::new("n", "reference-host-gateway", Role::Host).unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        let bank = session
            .create_memory_bank(
                &admin,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "create".into(),
                    repo_id: "repo".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        let service = HostService::new(store.clone(), host.clone()).unwrap();
        let attribution = HostAttribution {
            actor_host: "h".into(),
            actor_host_class: "claude-code".into(),
        };
        let mut raw = snapshot(json!(["proj"]));
        raw["bank_id"] = json!(bank.bank_id);
        raw["bank_epoch_id"] = json!(bank.bank_epoch_id);
        let request = parse_snapshot_request(&raw).unwrap();

        let other = Context::new("n", "someone", Role::Host).unwrap();
        assert!(matches!(
            service
                .memory_snapshot(&other, &attribution, request.clone())
                .await,
            Err(MemoryHostError::Store(Error::Forbidden))
        ));
        let first = service
            .memory_snapshot(&host, &attribution, request.clone())
            .await
            .unwrap();
        assert!(!first.replayed);
        let again = service
            .memory_snapshot(&host, &attribution, request)
            .await
            .unwrap();
        assert!(again.replayed);
        assert_eq!(again.snapshot_id, first.snapshot_id);
        let renew = parse_renew_request(&json!({"snapshot_id": first.snapshot_id,
            "bank_epoch_id": bank.bank_epoch_id, "extend_secs": 86_400}))
        .unwrap();
        let renewed = service
            .memory_snapshot_renew(&host, &attribution, renew)
            .await
            .unwrap();
        assert!(renewed.expires_at_ms > first.expires_at_ms);

        // Another writer holds the database past the deadline.
        let mut late = snapshot(json!(["proj"]));
        late["bank_id"] = json!(bank.bank_id);
        late["bank_epoch_id"] = json!(bank.bank_epoch_id);
        late["freeze_request_id"] = json!("late");
        let late = parse_snapshot_request(&late).unwrap();
        let held = store.write_session().await.unwrap();
        assert!(matches!(
            service
                .memory_snapshot(&host, &attribution, late.clone())
                .await,
            Err(MemoryHostError::DeadlineExceeded)
        ));
        drop(held);
        // Nothing was written: the same request is a first one, not a replay.
        let written = service
            .memory_snapshot(&host, &attribution, late)
            .await
            .unwrap();
        assert!(!written.replayed);
    }
}
