//! AG-107 (E03 L1229, E08 L1299; plan §11 L1077, §11.3 L1110, §11.5 L1132,
//! §7.2.1 L831; V096(a) L1766 sub-scope): a legacy budget call whose budget call
//! reference is missing is not checked against an empty source closure.
//!
//! The dispatch gate and the model settlement of a legacy call read the sources of
//! the call from its budget call reference (`budget-ref-<digest>`, written when the
//! call is reserved with a source list). A reference that was lost or deleted used
//! to read as an empty closure, which no revocation matches: a call over a revoked
//! run was dispatched, and its late output was stored as usable. Plan §7.2.1 has a
//! revocation recheck a queued action before dispatch; §11 says a late output forms
//! no usable candidate while its real cost is still booked; §11.5 says the late
//! result of a dispatched call cannot regain validity while its cost is reconciled.
//!
//! With the reference missing, the closure is read from the call's persisted
//! request by the reader the revocation cleanup uses (`budget_request_source_ids`):
//!
//! * a closure that names a revoked run refuses the dispatch (`SourceRevoked`, the
//!   historical `Cancelled`; the reservation is kept) and blocks the late response
//!   (`source_revoked`; the charge is booked and the transport redacted);
//! * a request that cannot be read for a closure (a schema the reader does not
//!   read, a closure that is not a list of ids, a body that is not strict JSON, a
//!   redaction) fails closed: the dispatch is refused with
//!   `Conflict("budget_sources_unverifiable")` and writes nothing, and the late
//!   response is booked and blocked under `budget_sources_unverifiable`, its
//!   transport redacted;
//! * a request that names live runs only, a request that names no source and a
//!   call that carries no request are dispatched as before (guard cases).
//!
//! Real SQLite store and real budget and lifecycle APIs; no model, no provider, and
//! the only money is the fixture charge of a settlement.

use evo_core::{Context, Error, Role, fingerprint, hash};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetArtifact, BudgetCallFence, BudgetCallRecord, BudgetCallReservation, BudgetCallState,
    BudgetExecutionProvenance, BudgetPreDispatchRefusal, BudgetStage, ModelCallSettlementEvidence,
    RootBudgetAuthorization, UsageCharge,
};
use evo_storage::lifecycle::{CleanupState, CleanupStatus, LifecycleStore, TypedObjectRef};
use serde_json::{Value, json};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, SqliteConnection};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SCOPE: &str = "scope-1";
const GROUP: &str = "group-1";
/// The run the tests revoke.
const SOURCE: &str = "source-a";
/// A run that is never revoked.
const LIVE: &str = "run-live";
const REASON: &str = "source revoked";
const MODEL_REQUEST_SCHEMA: &str = "rsia.model_request.artifact.v1";
/// The schema the broker stores a formal task request under; the closure reader
/// does not read it.
const FORMAL_TASK_REQUEST_SCHEMA: &str = "rsia.formal_task_request.v1";
const TRANSPORT_SCHEMA: &str = "rsia.model_transport.artifact.v1";
const RESPONSE_SCHEMA: &str = "rsia.model_response.artifact.v1";
const REDACTED_SCHEMA: &str = "rsia.redacted.v1";
const UNVERIFIABLE: &str = "budget_sources_unverifiable";
/// The model output of the late response. It appears nowhere else.
const OUTPUT: &str = "AG107-LATE-MODEL-OUTPUT-5d2e81c4";

fn admin() -> Context {
    Context::new("n", "admin", Role::Admin).unwrap()
}

fn host() -> Context {
    Context::new("n", "broker", Role::Host).unwrap()
}

async fn database() -> (tempfile::TempDir, PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    (dir, path, store)
}

async fn raw_put(store: &Store, kind: &str, id: &str, body: &Value) {
    let admin = admin();
    let mut session = store.session().await.unwrap();
    session
        .put(&admin, kind, id, admin.actor(), body)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// A trusted run row, as `put_source` in `tests/lifecycle.rs` writes it.
async fn put_run(store: &Store, id: &str) {
    raw_put(
        store,
        "run",
        id,
        &json!({"id": id, "schema_version": "rsia.optimization.source.v1", "body": "run-body"}),
    )
    .await;
}

/// `begin_revoke` only: the tombstone and the watermark are committed, no cleanup
/// step has run.
async fn revoke(store: &Store, kind: &str, id: &str) -> CleanupStatus {
    LifecycleStore::begin_revoke(
        &admin(),
        store,
        TypedObjectRef {
            kind: kind.into(),
            id: id.into(),
        },
        REASON,
        5,
    )
    .await
    .unwrap()
}

/// Steps the cleanup of `job_id` until it is `Complete`.
async fn complete_cleanup(store: &Store, job_id: &str) {
    for now in 6..2_000 {
        let status = LifecycleStore::cleanup_step(&admin(), store, job_id, 8, now)
            .await
            .unwrap();
        match status.state {
            CleanupState::Complete => return,
            CleanupState::Failed => panic!("the cleanup failed: {status:?}"),
            _ => {}
        }
    }
    panic!("the cleanup did not finish");
}

async fn authorize(store: &Store) {
    store
        .authorize_root_budget(
            &admin(),
            &RootBudgetAuthorization {
                root_budget_id: "root-1".into(),
                billing_scope: SCOPE.into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                payment_subject: "payer-1".into(),
                authorization_receipt_digest: hash(b"authorization"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
}

/// A model request whose source closure is `sources`.
fn model_request(call_id: &str, sources: &[&str]) -> BudgetArtifact {
    let closure: Vec<Value> = sources
        .iter()
        .map(|id| json!({"id": id, "digest": hash(id.as_bytes())}))
        .collect();
    BudgetArtifact::from_serializable(
        MODEL_REQUEST_SCHEMA,
        &json!({
            "request_id": call_id,
            "source_closure": closure,
            "input": [{"content": format!("BUDGET-SECRET-{call_id}")}],
        }),
    )
    .unwrap()
}

/// An artifact of exactly `body` (no reserialization).
fn raw_artifact(schema: &str, body: String) -> BudgetArtifact {
    BudgetArtifact {
        schema_version: schema.into(),
        digest: hash(body.as_bytes()),
        body,
    }
}

/// Requests the budget API accepts but whose source closure the closure reader
/// cannot read. Each one names `SOURCE` somewhere.
fn unreadable_requests(call_id: &str) -> Vec<(&'static str, BudgetArtifact)> {
    let digest = hash(SOURCE.as_bytes());
    vec![
        (
            "a schema the reader does not read (the formal task request)",
            BudgetArtifact::from_serializable(
                FORMAL_TASK_REQUEST_SCHEMA,
                &json!({
                    "task": {"request_digest": hash(call_id.as_bytes()), "ticket_id": "ticket-1"},
                    "sources": [{"kind": "run", "id": SOURCE}],
                    "input": "BUDGET-SECRET",
                }),
            )
            .unwrap(),
        ),
        (
            "a model request whose closure is not a list",
            BudgetArtifact::from_serializable(
                MODEL_REQUEST_SCHEMA,
                &json!({
                    "request_id": call_id,
                    "source_closure": SOURCE,
                    "input": "BUDGET-SECRET",
                }),
            )
            .unwrap(),
        ),
        (
            // `serde_json::Value` keeps the last key (an empty closure), so the
            // reservation accepts the body; the strict reader refuses it.
            "a model request whose closure key is repeated",
            raw_artifact(
                MODEL_REQUEST_SCHEMA,
                format!(
                    r#"{{"request_id":"{call_id}","source_closure":[{{"id":"{SOURCE}","digest":"{digest}"}}],"source_closure":[],"input":"BUDGET-SECRET"}}"#
                ),
            ),
        ),
    ]
}

fn reservation(call_id: &str, request: Option<BudgetArtifact>) -> BudgetCallReservation {
    BudgetCallReservation {
        billing_scope: SCOPE.into(),
        call_id: call_id.into(),
        dispatch_group_id: GROUP.into(),
        stage: BudgetStage::Reflection,
        actual_input_digest: hash(format!("input-{call_id}").as_bytes()),
        request_artifact: request,
        max_cost_micros: 20,
        lease_token: format!("lease-{call_id}"),
        lease_until: 100,
        now: 10,
    }
}

fn owned(sources: &[&str]) -> Vec<String> {
    sources.iter().map(|id| (*id).to_string()).collect()
}

/// Reserves `call_id` with `request` and registers `sources` as its closure (a
/// budget call reference with one edge to each run).
async fn reserve(
    store: &Store,
    call_id: &str,
    request: BudgetArtifact,
    sources: &[&str],
) -> BudgetCallRecord {
    store
        .reserve_budget_call_with_sources(
            &host(),
            &reservation(call_id, Some(request)),
            &owned(sources),
        )
        .await
        .unwrap()
}

fn fence(call: &BudgetCallRecord, now: i64) -> BudgetCallFence {
    BudgetCallFence {
        billing_scope: call.billing_scope.clone(),
        call_id: call.call_id.clone(),
        actual_input_digest: call.actual_input_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now,
    }
}

async fn dispatch(store: &Store, call: &BudgetCallRecord, now: i64) -> BudgetCallRecord {
    let decision = store
        .begin_budget_dispatch(&host(), &fence(call, now))
        .await
        .unwrap();
    assert!(decision.new_dispatch);
    assert_eq!(decision.call.state, BudgetCallState::Dispatched);
    decision.call
}

/// The id of the budget call reference of `call_id`, derived as the store derives it.
fn ref_id(call_id: &str) -> String {
    let digest = fingerprint(&("rsia.budget_call_ref.v1", "n", SCOPE, call_id)).unwrap();
    format!("budget-ref-{}", &digest[..32])
}

/// Loses the budget call reference of `call_id`: the object is deleted the way
/// `e16_budget_binding_v42.rs` deletes it (its edges stay).
async fn delete_ref(store: &Store, call_id: &str) {
    let mut session = store.session().await.unwrap();
    assert!(
        session
            .get::<Value>(&admin(), "artifact", &ref_id(call_id))
            .await
            .unwrap()
            .is_some(),
        "{call_id} has no budget call reference to lose"
    );
    session
        .delete(&admin(), "artifact", &ref_id(call_id))
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn call_of(store: &Store, call_id: &str) -> BudgetCallRecord {
    store
        .budget_call(&host(), SCOPE, call_id)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("{call_id} has no budget row"))
}

async fn micros(store: &Store) -> (i64, i64) {
    let root = store.root_budget(&admin(), SCOPE).await.unwrap().unwrap();
    (root.reserved_micros, root.spent_micros)
}

async fn read_only(path: &Path) -> sqlx::SqliteConnection {
    let options = SqliteConnectOptions::new().filename(path).read_only(true);
    sqlx::SqliteConnection::connect_with(&options)
        .await
        .unwrap()
}

/// Every row of every table (the FTS shadow tables and the migration ledger
/// included), as text, through a second read-only connection.
async fn all_rows(path: &Path) -> BTreeMap<String, Vec<String>> {
    let mut connection = read_only(path).await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
    )
    .fetch_all(&mut connection)
    .await
    .unwrap();
    let mut out = BTreeMap::new();
    for table in tables {
        let columns: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
        )))
        .fetch_all(&mut connection)
        .await
        .unwrap();
        let row = columns
            .iter()
            .map(|column| format!("quote(\"{column}\")"))
            .collect::<Vec<_>>()
            .join(" || '|' || ");
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {row} FROM \"{table}\" ORDER BY 1"
        )))
        .fetch_all(&mut connection)
        .await
        .unwrap();
        out.insert(table, rows);
    }
    connection.close().await.unwrap();
    out
}

fn assert_nothing_written(
    before: &BTreeMap<String, Vec<String>>,
    after: &BTreeMap<String, Vec<String>>,
    what: &str,
) {
    let changed: Vec<&String> = before
        .keys()
        .chain(after.keys())
        .filter(|table| before.get(*table) != after.get(*table))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert!(changed.is_empty(), "{what}: tables written: {changed:?}");
}

/// Where `needle` can be read in the database at `path`: in a row of a table, or
/// in the raw bytes of the database file or its write-ahead log (which also hold
/// pages that were written and overwritten). Empty when it is nowhere.
async fn found_in(path: &Path, needle: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (table, rows) in all_rows(path).await {
        let hits = rows.iter().filter(|row| row.contains(needle)).count();
        if hits > 0 {
            found.push(format!("table {table}: {hits} row(s)"));
        }
    }
    for (suffix, label) in [("", "file: database"), ("-wal", "file: write-ahead log")] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        if let Ok(bytes) = std::fs::read(PathBuf::from(name))
            && bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        {
            found.push(label.to_string());
        }
    }
    found
}

/// The `details` of the events of `call_id` of one kind, in write order.
async fn events_of(path: &Path, call_id: &str, kind: &str) -> Vec<Value> {
    let mut connection = read_only(path).await;
    let details: Vec<String> = sqlx::query_scalar(
        "SELECT details FROM root_budget_events WHERE call_id=? AND event_kind=? ORDER BY seq",
    )
    .bind(call_id)
    .bind(kind)
    .fetch_all(&mut connection)
    .await
    .unwrap();
    connection.close().await.unwrap();
    details
        .iter()
        .map(|text| serde_json::from_str(text).unwrap())
        .collect()
}

/// The charge of the late response of `call_id`: what the provider billed.
fn late_charge(call_id: &str, amount: i64) -> UsageCharge {
    UsageCharge {
        amount_micros: amount,
        currency: "USD".into(),
        pricing_version: "price-v1".into(),
        provider_request_id: format!("provider-{call_id}"),
        usage_record_id: format!("usage-{call_id}"),
        output_digest: Some(hash(OUTPUT.as_bytes())),
    }
}

/// A late response in the shapes the persistent broker stores: a transport body
/// and a usable response that both carry the model output, and a blocked response
/// that names none.
fn late_evidence(call_id: &str) -> ModelCallSettlementEvidence {
    ModelCallSettlementEvidence {
        provenance: BudgetExecutionProvenance::Fixture,
        actual_model_digest: Some(hash(b"model")),
        transport_artifact: BudgetArtifact::from_serializable(
            TRANSPORT_SCHEMA,
            &json!({
                "response_id": format!("response-{call_id}"),
                "provider_request_id": format!("provider-{call_id}"),
                "usage_record_id": format!("usage-{call_id}"),
                "actual_model_digest": hash(b"model"),
                "output": OUTPUT,
                "actual_cost_micros": 9,
                "currency": "USD",
                "pricing_version": "price-v1",
            }),
        )
        .unwrap(),
        usable_response: Some(
            BudgetArtifact::from_serializable(
                RESPONSE_SCHEMA,
                &json!({
                    "status": "completed",
                    "request_id": call_id,
                    "output": OUTPUT,
                    "output_digest": hash(OUTPUT.as_bytes()),
                }),
            )
            .unwrap(),
        ),
        blocked_response: BudgetArtifact::from_serializable(
            RESPONSE_SCHEMA,
            &json!({
                "status": "cancelled_after_dispatch",
                "request_id": call_id,
                "reason": "dispatch became ineligible after provider execution",
            }),
        )
        .unwrap(),
        forced_block_reason: None,
    }
}

/// The stored transport is the `rsia.redacted.v1` redaction of the transport the
/// provider sent, made for `reason`.
fn assert_transport_redacted(
    call: &BudgetCallRecord,
    evidence: &ModelCallSettlementEvidence,
    reason: &str,
    what: &str,
) {
    let transport = call
        .transport_artifact
        .as_ref()
        .unwrap_or_else(|| panic!("{what}: no transport stored"));
    assert_eq!(transport.schema_version, REDACTED_SCHEMA, "{what}");
    assert!(!transport.body.contains(OUTPUT), "{what}");
    let body: Value = serde_json::from_str(&transport.body).unwrap();
    assert_eq!(body["state"], "source_revoked", "{what}: {body}");
    assert_eq!(body["reason"], reason, "{what}: {body}");
    assert_eq!(body["original_schema"], TRANSPORT_SCHEMA, "{what}: {body}");
    assert_eq!(
        body["original_digest"], evidence.transport_artifact.digest,
        "{what}: {body}"
    );
}

fn assert_unverifiable<T: std::fmt::Debug>(result: evo_core::Result<T>, what: &str) {
    assert!(
        matches!(&result, Err(Error::Conflict(code)) if code == UNVERIFIABLE),
        "{what}: expected Conflict({UNVERIFIABLE}), got {result:?}"
    );
}

// ---------------------------------------------------------------------------
// T1/T2: the dispatch gate
// ---------------------------------------------------------------------------

/// T1. Reserved over `source-a` with a registered closure; the reference is then
/// lost and `source-a` revoked (`begin_revoke`, no cleanup step). The dispatch reads
/// the closure the persisted request names and refuses the call with the decision a
/// caller releases on (`SourceRevoked`; `Cancelled` on the historical API and in a
/// caller's transaction); nothing is written and the reservation is kept until it is
/// released. Baseline: dispatched (`new_dispatch: true`).
#[tokio::test]
async fn t1_dispatch_over_a_revoked_source_is_refused_when_the_reference_is_lost() {
    let (_dir, path, store) = database().await;
    put_run(&store, SOURCE).await;
    authorize(&store).await;
    let call = reserve(
        &store,
        "call-1",
        model_request("call-1", &[SOURCE]),
        &[SOURCE],
    )
    .await;
    delete_ref(&store, "call-1").await;
    revoke(&store, "run", SOURCE).await;
    let before = all_rows(&path).await;

    let typed = store
        .begin_budget_dispatch_typed(&host(), &fence(&call, 11))
        .await
        .unwrap();
    assert_eq!(
        typed,
        Err(BudgetPreDispatchRefusal::SourceRevoked),
        "a lost reference dispatched a call over a revoked source"
    );
    let historical = store
        .begin_budget_dispatch(&host(), &fence(&call, 11))
        .await;
    assert!(
        matches!(historical, Err(Error::Cancelled)),
        "historical API: {historical:?}"
    );
    let mut session = store.session().await.unwrap();
    let in_session = session
        .begin_budget_dispatch(&host(), &fence(&call, 11))
        .await;
    assert!(
        matches!(in_session, Err(Error::Cancelled)),
        "session: {in_session:?}"
    );
    drop(session);
    assert_nothing_written(&before, &all_rows(&path).await, "refused dispatch");
    let still = call_of(&store, "call-1").await;
    assert_eq!(still.state, BudgetCallState::Reserved);
    assert_eq!(still.dispatch_id, None);
    assert_eq!(still.dispatched_at, None);
    assert_eq!(micros(&store).await, (20, 0));

    let released = store
        .release_undispatched_budget_call(&host(), &fence(&call, 12), "source_revoked")
        .await
        .unwrap();
    assert_eq!(released.state, BudgetCallState::Released);
    assert_eq!(released.dispatch_id, None);
    assert_eq!(micros(&store).await, (0, 0));
}

/// T2. Reserved over the live `source-a` with a registered closure and a request the
/// closure reader cannot read; the reference is then lost. Whether the call is free
/// of a revoked source cannot be told, so the dispatch fails closed with
/// `Conflict("budget_sources_unverifiable")` on every entry point, writes nothing,
/// and the reservation is kept until it is released. Baseline: dispatched.
#[tokio::test]
async fn t2_dispatch_fails_closed_when_the_reference_is_lost_and_the_request_cannot_be_read() {
    for (case, request) in unreadable_requests("call-1") {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        authorize(&store).await;
        let call = reserve(&store, "call-1", request, &[SOURCE]).await;
        delete_ref(&store, "call-1").await;
        let before = all_rows(&path).await;

        assert_unverifiable(
            store
                .begin_budget_dispatch_typed(&host(), &fence(&call, 11))
                .await,
            case,
        );
        assert_unverifiable(
            store
                .begin_budget_dispatch(&host(), &fence(&call, 11))
                .await,
            case,
        );
        let mut session = store.session().await.unwrap();
        assert_unverifiable(
            session
                .begin_budget_dispatch(&host(), &fence(&call, 11))
                .await,
            case,
        );
        drop(session);
        assert_nothing_written(&before, &all_rows(&path).await, case);
        let still = call_of(&store, "call-1").await;
        assert_eq!(still.state, BudgetCallState::Reserved, "{case}");
        assert_eq!(still.dispatch_id, None, "{case}");
        assert_eq!(micros(&store).await, (20, 0), "{case}");

        let released = store
            .release_undispatched_budget_call(&host(), &fence(&call, 12), UNVERIFIABLE)
            .await
            .unwrap();
        assert_eq!(released.state, BudgetCallState::Released, "{case}");
        assert_eq!(micros(&store).await, (0, 0), "{case}");
    }
}

/// T2, after the cleanup. The cleanup of `source-a` completes: it redacts the request
/// of the reserved call and keeps its reference, so the dispatch is refused. The
/// reference is then lost. A redaction names no closure, so the dispatch still fails
/// closed and writes nothing. Baseline: the revoked call is dispatched.
#[tokio::test]
async fn t2_dispatch_fails_closed_after_the_cleanup_when_the_reference_is_lost() {
    let (_dir, path, store) = database().await;
    put_run(&store, SOURCE).await;
    authorize(&store).await;
    let call = reserve(
        &store,
        "call-1",
        model_request("call-1", &[SOURCE]),
        &[SOURCE],
    )
    .await;
    let status = revoke(&store, "run", SOURCE).await;
    complete_cleanup(&store, &status.job_id).await;
    let redacted = call_of(&store, "call-1").await;
    assert_eq!(
        redacted.request_artifact.as_ref().unwrap().schema_version,
        REDACTED_SCHEMA
    );
    assert!(matches!(
        store
            .begin_budget_dispatch(&host(), &fence(&call, 20))
            .await,
        Err(Error::Cancelled)
    ));
    delete_ref(&store, "call-1").await;
    let before = all_rows(&path).await;

    assert_unverifiable(
        store
            .begin_budget_dispatch(&host(), &fence(&call, 21))
            .await,
        "redacted request",
    );
    assert_nothing_written(&before, &all_rows(&path).await, "redacted request");
    let still = call_of(&store, "call-1").await;
    assert_eq!(still.state, BudgetCallState::Reserved);
    assert_eq!(still.dispatch_id, None);
    assert_eq!(micros(&store).await, (20, 0));
}

// ---------------------------------------------------------------------------
// T3: the settlement twin
// ---------------------------------------------------------------------------

/// T3. Dispatched over `source-a` while it was live; the reference is then lost and
/// `source-a` revoked; then the late response arrives. The settlement reads the
/// closure the persisted request names: the charge is booked (finalized, spent),
/// the response is blocked as `source_revoked`, the transport is stored as its
/// redaction and the output is stored nowhere. Once the execution is closed, as the
/// broker closes it after a settlement, the root dispatches its next call.
/// Baseline: the late output is stored as usable.
#[tokio::test]
async fn t3_late_response_over_a_revoked_source_is_booked_and_blocked_when_the_ref_is_lost() {
    let (_dir, path, store) = database().await;
    put_run(&store, SOURCE).await;
    put_run(&store, LIVE).await;
    authorize(&store).await;
    let call = reserve(
        &store,
        "call-1",
        model_request("call-1", &[SOURCE]),
        &[SOURCE],
    )
    .await;
    let dispatched = dispatch(&store, &call, 11).await;
    delete_ref(&store, "call-1").await;
    revoke(&store, "run", SOURCE).await;
    let evidence = late_evidence("call-1");

    let settled = store
        .settle_model_budget_call(
            &host(),
            &fence(&dispatched, 20),
            &late_charge("call-1", 9),
            &evidence,
        )
        .await
        .unwrap();
    assert!(
        !settled.response_usable,
        "a lost reference left a late output over a revoked source usable"
    );
    assert_eq!(
        settled.response_block_reason.as_deref(),
        Some("source_revoked")
    );
    let stored = call_of(&store, "call-1").await;
    assert_eq!(settled.call, stored);
    assert_eq!(stored.state, BudgetCallState::Finalized);
    assert_eq!(stored.actual_cost_micros, Some(9));
    assert_eq!(stored.usage_record_id.as_deref(), Some("usage-call-1"));
    assert_eq!(stored.dispatch_id, dispatched.dispatch_id);
    assert_eq!(micros(&store).await, (0, 9));
    assert_eq!(
        stored.response_artifact.as_ref(),
        Some(&evidence.blocked_response)
    );
    assert_transport_redacted(&stored, &evidence, "source_revoked", "T3");
    assert!(
        found_in(&path, OUTPUT).await.is_empty(),
        "the output is readable in {:?}",
        found_in(&path, OUTPUT).await
    );
    let persisted = events_of(&path, "call-1", "model_response_persisted").await;
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0]["source_revoked"], true);
    assert_eq!(persisted[0]["response_usable"], false);

    store
        .close_budget_call_execution(
            &host(),
            SCOPE,
            "call-1",
            dispatched.dispatch_id.as_deref().unwrap(),
            "transport_completion_persisted",
            21,
        )
        .await
        .unwrap();
    let next = reserve(&store, "call-2", model_request("call-2", &[LIVE]), &[LIVE]).await;
    let decision = store
        .begin_budget_dispatch(&host(), &fence(&next, 22))
        .await
        .unwrap();
    assert!(decision.new_dispatch);
    assert_eq!(decision.call.state, BudgetCallState::Dispatched);
}

/// T3, unverifiable closure. Dispatched over the live `source-a` (its reference was
/// intact) with a request the closure reader cannot read; the reference is then
/// lost; then the late response arrives. The charge is booked, the response is
/// blocked as `budget_sources_unverifiable`, the transport is stored as its
/// redaction and the output is stored nowhere. A replay of the same settlement is
/// the same settlement and writes nothing. Baseline: the late output is usable.
#[tokio::test]
async fn t3_late_response_with_a_lost_ref_and_an_unreadable_request_is_booked_and_blocked() {
    for (case, request) in unreadable_requests("call-1") {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        authorize(&store).await;
        let call = reserve(&store, "call-1", request, &[SOURCE]).await;
        let dispatched = dispatch(&store, &call, 11).await;
        delete_ref(&store, "call-1").await;
        let evidence = late_evidence("call-1");

        let settled = store
            .settle_model_budget_call(
                &host(),
                &fence(&dispatched, 20),
                &late_charge("call-1", 9),
                &evidence,
            )
            .await
            .unwrap();
        assert!(!settled.response_usable, "{case}");
        assert_eq!(
            settled.response_block_reason.as_deref(),
            Some(UNVERIFIABLE),
            "{case}"
        );
        let stored = call_of(&store, "call-1").await;
        assert_eq!(settled.call, stored, "{case}");
        assert_eq!(stored.state, BudgetCallState::Finalized, "{case}");
        assert_eq!(stored.actual_cost_micros, Some(9), "{case}");
        assert_eq!(micros(&store).await, (0, 9), "{case}");
        assert_eq!(
            stored.response_artifact.as_ref(),
            Some(&evidence.blocked_response),
            "{case}"
        );
        assert_transport_redacted(&stored, &evidence, UNVERIFIABLE, case);
        assert!(
            found_in(&path, OUTPUT).await.is_empty(),
            "{case}: the output is readable in {:?}",
            found_in(&path, OUTPUT).await
        );
        let persisted = events_of(&path, "call-1", "model_response_persisted").await;
        assert_eq!(persisted.len(), 1, "{case}");
        assert_eq!(persisted[0][UNVERIFIABLE], true, "{case}");
        assert_eq!(persisted[0]["response_usable"], false, "{case}");

        let before = all_rows(&path).await;
        let replayed = store
            .settle_model_budget_call(
                &host(),
                &fence(&dispatched, 21),
                &late_charge("call-1", 9),
                &evidence,
            )
            .await
            .unwrap();
        assert_eq!(replayed, settled, "{case}: replay");
        assert_nothing_written(&before, &all_rows(&path).await, case);
    }
}

// ---------------------------------------------------------------------------
// T4: guard cases (they pass at the baseline and after the change)
// ---------------------------------------------------------------------------

/// T4 guard. The reference is intact and every source is live: the call is
/// dispatched and its response is usable and stored as sent.
#[tokio::test]
async fn t4_guard_an_intact_reference_over_live_sources_dispatches_and_settles_usable() {
    let (_dir, _path, store) = database().await;
    put_run(&store, SOURCE).await;
    authorize(&store).await;
    let call = reserve(
        &store,
        "call-1",
        model_request("call-1", &[SOURCE]),
        &[SOURCE],
    )
    .await;
    let dispatched = dispatch(&store, &call, 11).await;
    let evidence = late_evidence("call-1");
    let settled = store
        .settle_model_budget_call(
            &host(),
            &fence(&dispatched, 20),
            &late_charge("call-1", 9),
            &evidence,
        )
        .await
        .unwrap();
    assert!(settled.response_usable);
    assert_eq!(settled.response_block_reason, None);
    assert_eq!(
        settled.call.transport_artifact.as_ref(),
        Some(&evidence.transport_artifact)
    );
    assert_eq!(micros(&store).await, (0, 9));
}

/// T4 guard. The reference is lost but the request names live runs only: nothing
/// is revoked, so the call is dispatched and its response is usable.
#[tokio::test]
async fn t4_guard_a_lost_reference_over_live_sources_dispatches_and_settles_usable() {
    let (_dir, _path, store) = database().await;
    put_run(&store, SOURCE).await;
    put_run(&store, LIVE).await;
    authorize(&store).await;
    let call = reserve(
        &store,
        "call-1",
        model_request("call-1", &[LIVE, SOURCE]),
        &[LIVE, SOURCE],
    )
    .await;
    delete_ref(&store, "call-1").await;
    let dispatched = dispatch(&store, &call, 11).await;
    let settled = store
        .settle_model_budget_call(
            &host(),
            &fence(&dispatched, 20),
            &late_charge("call-1", 9),
            &late_evidence("call-1"),
        )
        .await
        .unwrap();
    assert!(settled.response_usable);
    assert_eq!(settled.response_block_reason, None);
    assert_eq!(micros(&store).await, (0, 9));
}

/// T4 guard. A call reserved without a source list whose request is of a schema
/// the reader reads and names no source (a library-level call with no closure;
/// production reservations always carry one) is dispatched and settled as before,
/// even with a revocation in its namespace.
#[tokio::test]
async fn t4_guard_a_bare_call_whose_readable_request_names_no_source_is_dispatched() {
    let (_dir, _path, store) = database().await;
    put_run(&store, SOURCE).await;
    authorize(&store).await;
    revoke(&store, "run", SOURCE).await;
    let call = store
        .reserve_budget_call(
            &host(),
            &reservation("call-1", Some(model_request("call-1", &[]))),
        )
        .await
        .unwrap();
    let dispatched = dispatch(&store, &call, 11).await;
    let settled = store
        .settle_model_budget_call(
            &host(),
            &fence(&dispatched, 20),
            &late_charge("call-1", 9),
            &late_evidence("call-1"),
        )
        .await
        .unwrap();
    assert!(settled.response_usable);
    assert_eq!(micros(&store).await, (0, 9));
}

/// T4 guard. A call reserved without a source list and without a request (the
/// library-level bare reservation, e.g. `budget_revoke_gate.rs`) carries no
/// closure to read and is dispatched as before.
#[tokio::test]
async fn t4_guard_a_bare_call_without_a_request_is_dispatched() {
    let (_dir, _path, store) = database().await;
    put_run(&store, SOURCE).await;
    authorize(&store).await;
    revoke(&store, "run", SOURCE).await;
    let call = store
        .reserve_budget_call(&host(), &reservation("call-1", None))
        .await
        .unwrap();
    dispatch(&store, &call, 11).await;
    assert_eq!(micros(&store).await, (20, 0));
}

/// A legacy unindexed budget call reserved via bare `reserve_budget_call` whose
/// persisted request closure contains > 256 KiB of sources (2,801 ~100-byte run
/// IDs naming the revoked source) must NOT abort `cleanup_step` with `Invalid`
/// or leave its raw request body unredacted. Instead, cleanup skips writing an
/// oversized `rsia.budget_call_ref.v1` object, redacts the call's request body
/// to `rsia.redacted.v1`, marks the cleanup job `Failed`
/// (`blocked_unknown_scope:budget_call_ref_binding`), and stays `Failed` and
/// redacted across both worker and admin retries (`plan2:D-124`).
#[tokio::test]
async fn unindexed_call_with_oversized_source_closure_redacts_body_fails_cleanup_and_stays_failed_on_rerun()
 {
    fn oversized_sources() -> Vec<String> {
        let mut ids = Vec::with_capacity(2_801);
        ids.push(SOURCE.to_owned());
        for i in 1..2_801 {
            ids.push(format!("run-oversized-closure-{i:04}-{}", "z".repeat(73)));
        }
        assert_eq!(ids.len(), 2_801);
        assert!(ids[1].len() >= 100);
        ids
    }

    async fn read_call_request(path: &Path, call_id: &str) -> (String, String) {
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new().filename(path).read_only(true),
        )
        .await
        .unwrap();
        let row: (String, String) = sqlx::query_as(
            "SELECT request_artifact_schema, request_artifact_body
             FROM root_budget_calls
             WHERE namespace='n' AND billing_scope=? AND call_id=?",
        )
        .bind(SCOPE)
        .bind(call_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        row
    }

    async fn count_budget_ref_rows(path: &Path) -> (i64, i64) {
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new().filename(path).read_only(true),
        )
        .await
        .unwrap();
        let obj_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM objects WHERE namespace='n' AND kind='artifact' AND id LIKE 'budget-ref-%'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let dep_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM dependencies WHERE namespace='n' AND src_kind='artifact' AND src_id LIKE 'budget-ref-%'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        (obj_count, dep_count)
    }

    async fn count_secret_occurrences(path: &Path, secret: &str) -> (i64, i64) {
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new().filename(path).read_only(true),
        )
        .await
        .unwrap();
        let in_calls: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM root_budget_calls WHERE instr(COALESCE(request_artifact_body, ''), ?) > 0",
        )
        .bind(secret)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let in_objects: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE instr(body, ?) > 0")
                .bind(secret)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        conn.close().await.unwrap();
        (in_calls, in_objects)
    }

    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let owned_sources = oversized_sources();
    let source_refs: Vec<&str> = owned_sources.iter().map(String::as_str).collect();

    // Case 1: initial `__budget_scan` path (`expand_budget_scan`).
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        authorize(&store).await;
        let call_id = "call-oversized-2801-initial";
        let secret = format!("BUDGET-SECRET-{call_id}");
        let req = model_request(call_id, &source_refs);
        let call = store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .expect("bare reserve_budget_call accepts legacy unindexed oversized request");
        assert_eq!(call.state, BudgetCallState::Reserved);
        assert_eq!(count_budget_ref_rows(&path).await, (0, 0));
        assert_eq!(count_secret_occurrences(&path, &secret).await, (1, 0));

        let job = revoke(&store, "run", SOURCE).await;
        let status = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, 10)
            .await
            .expect("cleanup_step must not return Err(Invalid) on oversized unindexed closure");
        assert_eq!(status.state, CleanupState::Failed);
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:budget_call_ref_binding")
        );
        assert_eq!(status.pending_nodes, 0);

        let (schema_after, body_after) = read_call_request(&path, call_id).await;
        assert_eq!(schema_after, REDACTED_SCHEMA);
        assert!(!body_after.contains(&secret), "raw prompt must be erased");
        assert_eq!(count_secret_occurrences(&path, &secret).await, (0, 0));
        assert_eq!(
            count_budget_ref_rows(&path).await,
            (0, 0),
            "cleanup must not write an oversized budget_call_ref object or edges"
        );

        // Re-running cleanup_step as Worker keeps Failed and redacted unchanged.
        let rerun_worker = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 64, 11)
            .await
            .expect("worker rerun succeeds");
        assert_eq!(rerun_worker.state, CleanupState::Failed);
        assert_eq!(rerun_worker.last_error, status.last_error);
        assert_eq!(rerun_worker.pending_nodes, 0);

        // Re-running cleanup_step as Admin triggers prepare_failed_cleanup_retry
        // and must STILL remain Failed with the exact same error and redacted body.
        let rerun_admin = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, 12)
            .await
            .expect("admin rerun succeeds");
        assert_eq!(rerun_admin.state, CleanupState::Failed);
        assert_eq!(rerun_admin.last_error, status.last_error);
        assert_eq!(rerun_admin.pending_nodes, 0);
        let (schema_rerun, body_rerun) = read_call_request(&path, call_id).await;
        assert_eq!(schema_rerun, REDACTED_SCHEMA);
        assert_eq!(body_rerun, body_after);
        assert_eq!(count_budget_ref_rows(&path).await, (0, 0));
    }

    // Case 2: late-call fixpoint path (`redact_late_budget_calls`) when the
    // bare oversized call arrives after `__budget_scan` already expanded.
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let job = revoke(&store, "run", SOURCE).await;
        // Advance just enough for `__budget_scan` to expand (limit=1 processes
        // source + __world_scan or __budget_scan; step until __budget_scan is
        // expanded while another node keeps the job unfinished, OR reserve
        // before calling cleanup_step after resetting a pending frontier node).
        // Seed a redactable dependent artifact so step 1 expands `source` +
        // `__budget_scan` while keeping the job open before the late call arrives.
        let dep_art = "art-late-oversized-anchor";
        raw_put(
            &store,
            "artifact",
            dep_art,
            &json!({"schema_version": "rsia.optimization.stage_fact.v1", "kind": "step_completed"}),
        )
        .await;
        {
            let mut session = store.session().await.unwrap();
            session
                .put_edge(&admin(), "artifact", dep_art, "run", SOURCE)
                .await
                .unwrap();
            session.commit().await.unwrap();
        }
        // Step with edge_page_limit=1 until `__budget_scan` is expanded while
        // `art-late-oversized-anchor` has not completed the job yet.
        let mut t = 10_i64;
        loop {
            let step = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 1, t)
                .await
                .unwrap();
            t += 1;
            let mut conn = SqliteConnection::connect_with(
                &SqliteConnectOptions::new().filename(&path).read_only(true),
            )
            .await
            .unwrap();
            let scan_done: i64 = sqlx::query_scalar(
                "SELECT expanded FROM revoke_cleanup_frontier
                 WHERE namespace='n' AND job_id=? AND node_kind='__budget_scan'",
            )
            .bind(&job.job_id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            conn.close().await.unwrap();
            if scan_done == 1 {
                assert_ne!(
                    step.state,
                    CleanupState::Complete,
                    "job should still be open before late call arrives"
                );
                break;
            }
            assert!(t < 30, "expected __budget_scan to expand");
        }

        // Now insert the bare unindexed 2,801-source call after `__budget_scan`
        // finished so `redact_late_budget_calls` handles it on the final pass.
        let call_id = "call-oversized-2801-late";
        let secret = format!("BUDGET-SECRET-{call_id}");
        let req = model_request(call_id, &source_refs);
        let call = store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .expect("late bare reserve_budget_call succeeds");
        assert_eq!(call.state, BudgetCallState::Reserved);

        let mut final_status = None;
        for step_now in t..t + 20 {
            let st = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, step_now)
                .await
                .expect("late-call cleanup_step must not return Err(Invalid)");
            if st.state == CleanupState::Failed && st.pending_nodes == 0 {
                final_status = Some(st);
                break;
            }
            assert_ne!(
                st.state,
                CleanupState::Complete,
                "oversized unindexed late call must fail cleanup, never complete"
            );
        }
        let status = final_status.expect("late-call cleanup should settle to Failed");
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:budget_call_ref_binding")
        );
        let (schema_after, body_after) = read_call_request(&path, call_id).await;
        assert_eq!(schema_after, REDACTED_SCHEMA);
        assert!(!body_after.contains(&secret));
        assert_eq!(count_secret_occurrences(&path, &secret).await, (0, 0));
        assert_eq!(count_budget_ref_rows(&path).await, (0, 0));

        // Admin rerun stays Failed and redacted.
        let rerun = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, t + 30)
            .await
            .expect("late-call admin rerun succeeds");
        assert_eq!(rerun.state, CleanupState::Failed);
        assert_eq!(rerun.last_error, status.last_error);
        assert_eq!(rerun.pending_nodes, 0);
        let (schema_rerun, _) = read_call_request(&path, call_id).await;
        assert_eq!(schema_rerun, REDACTED_SCHEMA);
        assert_eq!(count_budget_ref_rows(&path).await, (0, 0));
    }
}

fn oversized_2801_sources() -> Vec<String> {
    let mut ids = Vec::with_capacity(2_801);
    ids.push(SOURCE.to_owned());
    for i in 1..2_801 {
        ids.push(format!(
            "run-oversized-preexisting-{i:04}-{}",
            "z".repeat(69)
        ));
    }
    assert_eq!(ids.len(), 2_801);
    assert!(ids[1].len() >= 100);
    ids
}

async fn read_call_request_row(path: &Path, call_id: &str) -> (String, String) {
    let mut conn =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path).read_only(true))
            .await
            .unwrap();
    let row: (String, String) = sqlx::query_as(
        "SELECT request_artifact_schema, request_artifact_body
         FROM root_budget_calls
         WHERE namespace='n' AND billing_scope=? AND call_id=?",
    )
    .bind(SCOPE)
    .bind(call_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    row
}

async fn count_secret_in_db(path: &Path, secret: &str) -> (i64, i64) {
    let mut conn =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path).read_only(true))
            .await
            .unwrap();
    let in_calls: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM root_budget_calls WHERE instr(COALESCE(request_artifact_body, ''), ?) > 0",
    )
    .bind(secret)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let in_objects: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE instr(body, ?) > 0")
            .bind(secret)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    conn.close().await.unwrap();
    (in_calls, in_objects)
}

async fn insert_preexisting_oversized_budget_ref_only(
    path: &Path,
    call_id: &str,
    sources: &[String],
) -> String {
    let digest = fingerprint(&("rsia.budget_call_ref.v1", "n", SCOPE, call_id)).unwrap();
    let ref_id = format!("budget-ref-{}", &digest[..32]);
    let mut sorted = sources.to_vec();
    sorted.sort();
    let body = serde_json::to_string(&json!({
        "id": ref_id,
        "schema_version": "rsia.budget_call_ref.v1",
        "namespace": "n",
        "billing_scope": SCOPE,
        "call_id": call_id,
        "source_ids": sorted,
    }))
    .unwrap();
    assert!(
        body.len() > 262_144,
        "pre-existing budget_call_ref must exceed 256 KiB (got {} bytes)",
        body.len()
    );
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact',?,'broker',?)",
    )
    .bind(&ref_id)
    .bind(&body)
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    ref_id
}

async fn insert_preexisting_oversized_budget_ref(
    path: &Path,
    call_id: &str,
    sources: &[String],
) -> String {
    let ref_id = insert_preexisting_oversized_budget_ref_only(path, call_id, sources).await;
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT OR IGNORE INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id)
         VALUES('n','artifact',?,'run',?)",
    )
    .bind(&ref_id)
    .bind(SOURCE)
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    ref_id
}

async fn count_cleanup_events(path: &Path, job_id: &str) -> (i64, i64) {
    let mut conn = read_only(path).await;
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM revoke_cleanup_events WHERE namespace='n' AND job_id=?",
    )
    .bind(job_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let blocked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM revoke_cleanup_events
         WHERE namespace='n' AND job_id=? AND event_kind='blocked_unknown_scope'",
    )
    .bind(job_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    (total, blocked)
}

async fn advance_past_budget_scan(store: &Store, path: &Path, job_id: &str) -> i64 {
    let dep_art = "art-late-anchor-node";
    raw_put(
        store,
        "artifact",
        dep_art,
        &json!({"schema_version": "rsia.optimization.stage_fact.v1", "kind": "step_completed"}),
    )
    .await;
    {
        let mut session = store.session().await.unwrap();
        session
            .put_edge(&admin(), "artifact", dep_art, "run", SOURCE)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let mut t = 10_i64;
    loop {
        let step = LifecycleStore::cleanup_step(&admin(), store, job_id, 1, t)
            .await
            .unwrap();
        t += 1;
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new().filename(path).read_only(true),
        )
        .await
        .unwrap();
        let scan_done: i64 = sqlx::query_scalar(
            "SELECT expanded FROM revoke_cleanup_frontier
             WHERE namespace='n' AND job_id=? AND node_kind='__budget_scan'",
        )
        .bind(job_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        if scan_done == 1 {
            assert_ne!(
                step.state,
                CleanupState::Complete,
                "job should stay open before late calls arrive"
            );
            return t;
        }
        assert!(t < 40, "expected __budget_scan to expand");
    }
}

/// A legacy database that already holds an oversized (> 256 KiB)
/// `rsia.budget_call_ref.v1` row and `dependencies` edge to the revoked run
/// must still fall back to the request body's own source list, redact the
/// request body to `rsia.redacted.v1`, and settle the cleanup job as `Failed`
/// (`blocked_unknown_scope:budget_call_ref_binding`) on both the initial
/// `__budget_scan` path and the late `redact_late_budget_calls` path (`plan2:D-124`).
#[tokio::test]
async fn preexisting_oversized_budget_call_ref_redacts_body_and_fails_on_initial_and_late_paths() {
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let sources = oversized_2801_sources();
    let source_refs: Vec<&str> = sources.iter().map(String::as_str).collect();

    // Subcase A: initial `__budget_scan` path with pre-existing 288 KiB `budget-ref-*` + edge.
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let call_id = "call-preexisting-oversized-scan";
        let secret = format!("BUDGET-SECRET-{call_id}");
        let req = model_request(call_id, &source_refs);
        let call = store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .expect("bare reservation succeeds");
        assert_eq!(call.state, BudgetCallState::Reserved);
        let _ref_id = insert_preexisting_oversized_budget_ref(&path, call_id, &sources).await;

        let job = revoke(&store, "run", SOURCE).await;
        let mut status = None;
        for step_now in 10..20 {
            let st = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 1, step_now)
                .await
                .expect("cleanup_step must not error on pre-existing oversized ref");
            if st.state == CleanupState::Failed && st.pending_nodes == 0 {
                status = Some(st);
                break;
            }
            assert_ne!(st.state, CleanupState::Complete);
        }
        let status = status.expect("initial scan must settle to Failed");
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:budget_call_ref_binding")
        );
        let (schema_after, body_after) = read_call_request_row(&path, call_id).await;
        assert_eq!(schema_after, REDACTED_SCHEMA);
        assert!(!body_after.contains(&secret));
        assert_eq!(count_secret_in_db(&path, &secret).await, (0, 0));

        // Worker and Admin reruns keep Failed and redacted unchanged.
        let w_rerun = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 64, 30)
            .await
            .unwrap();
        assert_eq!(w_rerun.state, CleanupState::Failed);
        assert_eq!(w_rerun.last_error, status.last_error);
        let a_rerun = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, 31)
            .await
            .unwrap();
        assert_eq!(a_rerun.state, CleanupState::Failed);
        assert_eq!(a_rerun.last_error, status.last_error);
        let (schema_rerun, _) = read_call_request_row(&path, call_id).await;
        assert_eq!(schema_rerun, REDACTED_SCHEMA);
    }

    // Subcase B: late `redact_late_budget_calls` path with pre-existing 288 KiB `budget-ref-*` + edge.
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let job = revoke(&store, "run", SOURCE).await;
        let t = advance_past_budget_scan(&store, &path, &job.job_id).await;

        let call_id = "call-preexisting-oversized-late";
        let secret = format!("BUDGET-SECRET-{call_id}");
        let req = model_request(call_id, &source_refs);
        store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .expect("late bare reservation succeeds");
        let _ref_id = insert_preexisting_oversized_budget_ref(&path, call_id, &sources).await;

        let mut status = None;
        for step_now in t..t + 25 {
            let st = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 1, step_now)
                .await
                .expect("late cleanup_step must not error on pre-existing oversized ref");
            if st.state == CleanupState::Failed && st.pending_nodes == 0 {
                status = Some(st);
                break;
            }
            assert_ne!(st.state, CleanupState::Complete);
        }
        let status = status.expect("late path must settle to Failed");
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:budget_call_ref_binding")
        );
        let (schema_after, body_after) = read_call_request_row(&path, call_id).await;
        assert_eq!(schema_after, REDACTED_SCHEMA);
        assert!(!body_after.contains(&secret));
        assert_eq!(count_secret_in_db(&path, &secret).await, (0, 0));

        // Admin rerun stays Failed and redacted.
        let a_rerun = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, t + 40)
            .await
            .unwrap();
        assert_eq!(a_rerun.state, CleanupState::Failed);
        assert_eq!(a_rerun.last_error, status.last_error);
        let (schema_rerun, _) = read_call_request_row(&path, call_id).await;
        assert_eq!(schema_rerun, REDACTED_SCHEMA);
    }
}

/// A legacy unindexed budget call whose `source_closure` repeats the same
/// valid source ID with identical digest must deduplicate cleanly during
/// revocation cleanup without failing with `Conflict` or leaving batch
/// neighbors unredacted (`plan2:D-124`).
#[tokio::test]
async fn legacy_request_with_duplicate_identical_source_ids_redacts_and_completes() {
    let (_dir, path, store) = database().await;
    put_run(&store, SOURCE).await;
    put_run(&store, LIVE).await;
    authorize(&store).await;

    let dup_call_id = "call-dup-sources-1";
    let dup_secret = format!("BUDGET-SECRET-{dup_call_id}");
    let dup_req = model_request(dup_call_id, &[SOURCE, LIVE, SOURCE]);
    store
        .reserve_budget_call(&host(), &reservation(dup_call_id, Some(dup_req)))
        .await
        .expect("bare reservation with repeated identical source succeeds");

    let neighbor_call_id = "call-dup-neighbor-2";
    let neighbor_secret = format!("BUDGET-SECRET-{neighbor_call_id}");
    let neighbor_req = model_request(neighbor_call_id, &[SOURCE]);
    store
        .reserve_budget_call(&host(), &reservation(neighbor_call_id, Some(neighbor_req)))
        .await
        .expect("neighbor bare reservation succeeds");

    let job = revoke(&store, "run", SOURCE).await;
    let mut final_status = None;
    for step_now in 10..30 {
        let st = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, step_now)
            .await
            .expect("duplicate identical sources in legacy closure must not abort with Conflict");
        if st.state == CleanupState::Complete {
            final_status = Some(st);
            break;
        }
        assert_ne!(st.state, CleanupState::Failed, "unexpected failure: {st:?}");
    }
    let status = final_status.expect("cleanup must reach Complete");
    assert_eq!(status.state, CleanupState::Complete);
    assert_eq!(status.pending_nodes, 0);

    for (cid, secret) in [
        (dup_call_id, &dup_secret),
        (neighbor_call_id, &neighbor_secret),
    ] {
        let (schema_after, body_after) = read_call_request_row(&path, cid).await;
        assert_eq!(schema_after, REDACTED_SCHEMA);
        assert!(!body_after.contains(secret));
        assert_eq!(count_secret_in_db(&path, secret).await, (0, 0));
    }

    let digest = fingerprint(&("rsia.budget_call_ref.v1", "n", SCOPE, dup_call_id)).unwrap();
    let ref_id = format!("budget-ref-{}", &digest[..32]);
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new().filename(&path).read_only(true),
    )
    .await
    .unwrap();
    let ref_body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
    )
    .bind(&ref_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    let parsed: Value = serde_json::from_str(&ref_body).unwrap();
    assert_eq!(parsed["source_ids"], json!([LIVE, SOURCE]));
}

/// On the late-call path with `edge_page_limit = 1`, encountering an oversized
/// call must NOT mark the cleanup job `Failed` prematurely while remaining late
/// calls still need redaction: `Role::Worker` stepping alone with `limit = 1`
/// must redact all 5 late calls before transitioning the job to `Failed`
/// (`plan2:D-124`).
#[tokio::test]
async fn late_oversized_calls_at_limit_one_let_worker_redact_all_five_late_calls_before_failing() {
    let (_dir, path, store) = database().await;
    put_run(&store, SOURCE).await;
    put_run(&store, LIVE).await;
    authorize(&store).await;

    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let sources = oversized_2801_sources();
    let source_refs: Vec<&str> = sources.iter().map(String::as_str).collect();

    let job = revoke(&store, "run", SOURCE).await;
    let mut t = advance_past_budget_scan(&store, &path, &job.job_id).await;

    let late_specs = [
        ("call-late-1-oversized-unindexed", true, false),
        ("call-late-2-normal", false, false),
        ("call-late-3-oversized-preindexed", true, true),
        ("call-late-4-normal", false, false),
        ("call-late-5-oversized-unindexed", true, false),
    ];
    for (call_id, is_oversized, preindex) in late_specs {
        let req = if is_oversized {
            model_request(call_id, &source_refs)
        } else {
            model_request(call_id, &[SOURCE, LIVE])
        };
        store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .expect("late reservation succeeds");
        if preindex {
            let _ = insert_preexisting_oversized_budget_ref(&path, call_id, &sources).await;
        }
    }

    // Drive exclusively as Role::Worker with edge_page_limit = 1.
    let mut final_status = None;
    for _ in 0..40 {
        let st = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 1, t)
            .await
            .expect("worker limit=1 step succeeds");
        t += 1;
        if st.state == CleanupState::Failed && st.pending_nodes == 0 {
            final_status = Some(st);
            break;
        }
        assert_ne!(
            st.state,
            CleanupState::Complete,
            "oversized late calls must never complete cleanly"
        );
    }
    let status = final_status.expect("worker must finish all 5 late calls and settle to Failed");
    assert_eq!(status.state, CleanupState::Failed);
    assert_eq!(
        status.last_error.as_deref(),
        Some("blocked_unknown_scope:budget_call_ref_binding")
    );

    for (call_id, _, _) in late_specs {
        let secret = format!("BUDGET-SECRET-{call_id}");
        let (schema_after, body_after) = read_call_request_row(&path, call_id).await;
        assert_eq!(
            schema_after, REDACTED_SCHEMA,
            "late call {call_id} must be redacted by Worker without Admin retry"
        );
        assert!(!body_after.contains(&secret));
        assert_eq!(count_secret_in_db(&path, &secret).await, (0, 0));
    }
}

/// Rerunning an already-`Failed` cleanup job as `Role::Worker` must NOT re-run
/// the end-of-sweep `__oversized_budget_ref` failure loop or append unbounded
/// `blocked_unknown_scope` events (`plan2:D-124`).
#[tokio::test]
async fn failed_oversized_cleanup_worker_rerun_does_not_append_events() {
    let (_dir, path, store) = database().await;
    put_run(&store, SOURCE).await;
    put_run(&store, LIVE).await;
    authorize(&store).await;

    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let sources = oversized_2801_sources();
    let source_refs: Vec<&str> = sources.iter().map(String::as_str).collect();
    let call_id = "call-failed-rerun-bounded";
    let req = model_request(call_id, &source_refs);
    store
        .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
        .await
        .expect("bare reservation succeeds");
    let _ref_id = insert_preexisting_oversized_budget_ref(&path, call_id, &sources).await;

    let job = revoke(&store, "run", SOURCE).await;
    let mut settled = None;
    for step_now in 10..30 {
        let st = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 8, step_now)
            .await
            .unwrap();
        if st.state == CleanupState::Failed && st.pending_nodes == 0 {
            settled = Some(st);
            break;
        }
        assert_ne!(st.state, CleanupState::Complete);
    }
    let settled = settled.expect("job must settle to Failed");
    assert_eq!(
        settled.last_error.as_deref(),
        Some("blocked_unknown_scope:budget_call_ref_binding")
    );

    let (total_before, blocked_before) = count_cleanup_events(&path, &job.job_id).await;
    assert!(
        blocked_before > 0,
        "initial failure must record at least one blocked_unknown_scope event"
    );

    for step_now in 40..45 {
        let rerun = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 64, step_now)
            .await
            .unwrap();
        assert_eq!(rerun.state, CleanupState::Failed);
        assert_eq!(rerun.last_error, settled.last_error);
        let (total_after, blocked_after) = count_cleanup_events(&path, &job.job_id).await;
        assert_eq!(
            (total_after, blocked_after),
            (total_before, blocked_before),
            "worker rerun at t={step_now} must not append cleanup events to an already-Failed job"
        );
    }
}

/// When another failure (such as an unreferenced `rsia.formal_task_request.v1`
/// call) already marked the cleanup job `Failed`, the end-of-sweep
/// `__oversized_budget_ref` path must not overwrite the earlier `last_error`
/// regardless of call ordering or subsequent Worker reruns (`plan2:D-124`).
#[tokio::test]
async fn earlier_non_oversized_failure_last_error_is_preserved_alongside_oversized_ref() {
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let sources = oversized_2801_sources();
    let source_refs: Vec<&str> = sources.iter().map(String::as_str).collect();
    let expected_error = format!("unknown_budget_request_schema:{FORMAL_TASK_REQUEST_SCHEMA}");

    for (formal_call_id, oversized_call_id) in [
        ("call-a-formal-first", "call-z-oversized-second"),
        ("call-z-formal-second", "call-a-oversized-first"),
    ] {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let formal_req = BudgetArtifact::from_serializable(
            FORMAL_TASK_REQUEST_SCHEMA,
            &json!({
                "task": {"request_digest": hash(formal_call_id.as_bytes()), "ticket_id": "ticket-1"},
                "sources": [{"kind": "run", "id": SOURCE}],
                "input": "FORMAL-SECRET",
            }),
        )
        .unwrap();
        store
            .reserve_budget_call(&host(), &reservation(formal_call_id, Some(formal_req)))
            .await
            .expect("formal task bare reservation succeeds");

        let oversized_req = model_request(oversized_call_id, &source_refs);
        store
            .reserve_budget_call(
                &host(),
                &reservation(oversized_call_id, Some(oversized_req)),
            )
            .await
            .expect("oversized bare reservation succeeds");
        let _ref_id =
            insert_preexisting_oversized_budget_ref(&path, oversized_call_id, &sources).await;

        let job = revoke(&store, "run", SOURCE).await;
        let mut settled = None;
        for step_now in 10..30 {
            let st = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 64, step_now)
                .await
                .unwrap();
            assert_ne!(st.state, CleanupState::Complete);
            if st.state == CleanupState::Failed {
                assert_eq!(
                    st.last_error.as_deref(),
                    Some(expected_error.as_str()),
                    "earlier failure last_error was overwritten at t={step_now} ({formal_call_id} / {oversized_call_id})"
                );
                if st.pending_nodes == 0 {
                    settled = Some(st);
                    break;
                }
            }
        }
        let settled = settled.expect("job must settle to Failed");
        assert_eq!(settled.last_error.as_deref(), Some(expected_error.as_str()));

        let (total_before, blocked_before) = count_cleanup_events(&path, &job.job_id).await;
        for step_now in 40..44 {
            let rerun = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 64, step_now)
                .await
                .unwrap();
            assert_eq!(rerun.state, CleanupState::Failed);
            assert_eq!(rerun.last_error.as_deref(), Some(expected_error.as_str()));
            assert_eq!(
                count_cleanup_events(&path, &job.job_id).await,
                (total_before, blocked_before),
                "worker reruns must keep event counts unchanged"
            );
        }
    }
}

/// The `MAX_BUDGET_CALL_REF_BYTES` cap blocks new reservations and new
/// dispatches only; an already-`Dispatched` call whose legacy database holds an
/// oversized (> 256 KiB) `budget-ref-*` must still settle (booking its fee and
/// zeroing `reserved_micros`), mark uncertain, reconcile, and allow release on
/// undispatched reservations (`plan2:D-124`).
#[tokio::test]
async fn dispatched_call_with_preexisting_oversized_ref_settles_books_fee_and_clears_reservation() {
    let sources = oversized_2801_sources();

    // Subcase A: Dispatched call + pre-existing oversized ref + live request ->
    // late settlement succeeds fail-closed, books fee, zeroes reserved_micros,
    // blocks response as `budget_sources_unverifiable`, and redacts transport.
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let call_id = "call-dispatched-oversized-live";
        let req = model_request(call_id, &[LIVE]);
        let reserved = store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .unwrap();
        let dispatched = dispatch(&store, &reserved, 11).await;
        assert_eq!(micros(&store).await, (20, 0));

        let _ref_id = insert_preexisting_oversized_budget_ref_only(&path, call_id, &sources).await;

        let evidence = late_evidence(call_id);
        let charge = late_charge(call_id, 9);
        let settlement = store
            .settle_model_budget_call(&host(), &fence(&dispatched, 12), &charge, &evidence)
            .await
            .expect("already-dispatched call with oversized ref must settle without Internal");
        assert_eq!(settlement.call.state, BudgetCallState::Finalized);
        assert_eq!(micros(&store).await, (0, 9));
        assert!(!settlement.response_usable);
        assert_eq!(
            settlement.response_block_reason.as_deref(),
            Some(UNVERIFIABLE)
        );
        assert_eq!(
            settlement
                .call
                .transport_artifact
                .as_ref()
                .unwrap()
                .schema_version,
            REDACTED_SCHEMA
        );
        assert!(found_in(&path, OUTPUT).await.is_empty());

        // Idempotent settlement replay and closing execution both succeed.
        let replay = store
            .settle_model_budget_call(&host(), &fence(&dispatched, 13), &charge, &evidence)
            .await
            .expect("idempotent settlement replay succeeds");
        assert_eq!(replay.call.state, BudgetCallState::Finalized);
        let closed = store
            .close_budget_call_execution(
                &host(),
                SCOPE,
                call_id,
                dispatched.dispatch_id.as_deref().unwrap(),
                "settled",
                14,
            )
            .await
            .expect("closing settled execution succeeds");
        assert!(closed.execution_closed);
    }

    // Subcase B: Dispatched call + pre-existing oversized ref + revoked source
    // named by request -> settles with `source_revoked`, books fee, zeroes
    // `reserved_micros`, and `is_budget_call_source_revoked` returns `Ok(true)`.
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let call_id = "call-dispatched-oversized-revoked";
        let req = model_request(call_id, &[SOURCE]);
        let reserved = store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .unwrap();
        let dispatched = dispatch(&store, &reserved, 11).await;
        let _ref_id = insert_preexisting_oversized_budget_ref(&path, call_id, &sources).await;
        revoke(&store, "run", SOURCE).await;

        let settlement = store
            .settle_model_budget_call(
                &host(),
                &fence(&dispatched, 12),
                &late_charge(call_id, 13),
                &late_evidence(call_id),
            )
            .await
            .expect("dispatched call over revoked source with oversized ref must settle");
        assert_eq!(settlement.call.state, BudgetCallState::Finalized);
        assert_eq!(micros(&store).await, (0, 13));
        assert!(!settlement.response_usable);
        assert_eq!(
            settlement.response_block_reason.as_deref(),
            Some("source_revoked")
        );
        assert!(found_in(&path, OUTPUT).await.is_empty());

        let mut session = store.session().await.unwrap();
        let revoked = session
            .is_budget_call_source_revoked(&host(), SCOPE, call_id)
            .await
            .expect("post-dispatch revocation probe must not error with Internal");
        assert!(revoked);
        session.commit().await.unwrap();
    }

    // Subcase C: Dispatched call + pre-existing oversized ref -> mark uncertain
    // and reconcile cost both succeed cleanly.
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let call_id = "call-dispatched-oversized-uncertain";
        let req = model_request(call_id, &[LIVE]);
        let reserved = store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .unwrap();
        let dispatched = dispatch(&store, &reserved, 11).await;
        let _ref_id = insert_preexisting_oversized_budget_ref_only(&path, call_id, &sources).await;

        let uncertain = store
            .mark_budget_call_uncertain(&host(), &fence(&dispatched, 12), "provider_timeout")
            .await
            .expect("mark_budget_call_uncertain must succeed with oversized ref");
        assert_eq!(uncertain.state, BudgetCallState::Uncertain);

        let reconciled = store
            .reconcile_budget_call_cost(&admin(), SCOPE, call_id, &late_charge(call_id, 11), 13)
            .await
            .expect("reconcile_budget_call_cost must succeed with oversized ref");
        assert_eq!(reconciled.state, BudgetCallState::Finalized);
        assert_eq!(micros(&store).await, (0, 11));
    }

    // Subcase D: Undispatched `Reserved` call + pre-existing oversized ref ->
    // new dispatch is STILL refused with `Err(Error::Internal)`, while release
    // succeeds and zeroes `reserved_micros`.
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let call_id = "call-reserved-oversized-blocked";
        let req = model_request(call_id, &[LIVE]);
        let reserved = store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .unwrap();
        let _ref_id = insert_preexisting_oversized_budget_ref_only(&path, call_id, &sources).await;

        assert!(
            matches!(
                store
                    .begin_budget_dispatch(&host(), &fence(&reserved, 11))
                    .await,
                Err(Error::Internal)
            ),
            "new dispatch of Reserved call with oversized ref must remain refused"
        );
        assert!(
            matches!(
                store
                    .begin_budget_dispatch_typed(&host(), &fence(&reserved, 11))
                    .await,
                Err(Error::Internal)
            ),
            "typed new dispatch of Reserved call with oversized ref must remain refused"
        );
        let released = store
            .release_undispatched_budget_call(&host(), &fence(&reserved, 12), "oversized_ref")
            .await
            .expect("release of undispatched call with oversized ref must succeed");
        assert_eq!(released.state, BudgetCallState::Released);
        assert_eq!(micros(&store).await, (0, 0));
    }
}

/// When a pre-existing `budget-ref-*` exceeds `MAX_BUDGET_CALL_REF_BYTES` and
/// names the revoked `SOURCE` (without a `dependencies` edge to `SOURCE`) while
/// the persisted request body only names `[LIVE]`, cleanup must NEVER reach
/// `Complete` and must settle to `Failed` on both the initial `__budget_scan`
/// path and the late `redact_late_budget_calls` path (`plan2:D-124`).
#[tokio::test]
async fn oversized_ref_naming_revoked_source_omitted_from_request_fails_on_initial_and_late_paths()
{
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let sources = oversized_2801_sources();

    // Subcase A: initial `__budget_scan` path (no `dependencies` edge to SOURCE).
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let call_id = "call-oversized-omitted-initial";
        let req = model_request(call_id, &[LIVE]);
        store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .unwrap();
        let _ref_id = insert_preexisting_oversized_budget_ref_only(&path, call_id, &sources).await;

        let job = revoke(&store, "run", SOURCE).await;
        let t = advance_past_budget_scan(&store, &path, &job.job_id).await;
        // Before `closure_is_open` / `redact_late_budget_calls` ever runs,
        // `__budget_scan` itself must already have persisted the sentinel.
        let mut conn = read_only(&path).await;
        let initial_sentinels: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoke_cleanup_frontier
             WHERE namespace='n' AND job_id=?
               AND node_kind='__oversized_budget_ref' AND node_id=?",
        )
        .bind(&job.job_id)
        .bind(call_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        assert_eq!(
            initial_sentinels, 1,
            "initial __budget_scan must record __oversized_budget_ref sentinel before late recheck runs"
        );

        let mut final_status = None;
        for step_now in t..t + 30 {
            let st = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 8, step_now)
                .await
                .unwrap();
            assert_ne!(
                st.state,
                CleanupState::Complete,
                "initial scan with oversized ref omitting SOURCE from request must never Complete"
            );
            if st.state == CleanupState::Failed && st.pending_nodes == 0 {
                final_status = Some(st);
                break;
            }
        }
        let status = final_status.expect("initial scan must settle to Failed");
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:budget_call_ref_binding")
        );
    }

    // Subcase B: late `redact_late_budget_calls` path (no `dependencies` edge to SOURCE).
    {
        let (_dir, path, store) = database().await;
        put_run(&store, SOURCE).await;
        put_run(&store, LIVE).await;
        authorize(&store).await;

        let job = revoke(&store, "run", SOURCE).await;
        let t = advance_past_budget_scan(&store, &path, &job.job_id).await;

        let call_id = "call-oversized-omitted-late";
        let req = model_request(call_id, &[LIVE]);
        store
            .reserve_budget_call(&host(), &reservation(call_id, Some(req)))
            .await
            .unwrap();
        let _ref_id = insert_preexisting_oversized_budget_ref_only(&path, call_id, &sources).await;

        let mut final_status = None;
        for step_now in t..t + 30 {
            let st = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 8, step_now)
                .await
                .unwrap();
            assert_ne!(
                st.state,
                CleanupState::Complete,
                "late recheck with oversized ref omitting SOURCE from request must never Complete"
            );
            if st.state == CleanupState::Failed && st.pending_nodes == 0 {
                final_status = Some(st);
                break;
            }
        }
        let status = final_status.expect("late recheck must settle to Failed");
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:budget_call_ref_binding")
        );
    }
}

/// When a call has both a pre-existing oversized `budget-ref-*` (without a
/// `dependencies` edge) and a request body whose closure cannot be decoded
/// (duplicate JSON key rejected by strict parsing or non-list `source_closure`),
/// cleanup must NEVER reach `Complete` and must settle to `Failed` on both the
/// initial `__budget_scan` path and the late `redact_late_budget_calls` path
/// (`plan2:D-124`).
#[tokio::test]
async fn oversized_ref_with_undecodable_request_body_fails_on_initial_and_late_paths() {
    let worker = Context::new("n", "worker", Role::Worker).unwrap();
    let sources = oversized_2801_sources();
    let expected_error = format!("unreadable_budget_call_ref:{MODEL_REQUEST_SCHEMA}");
    let digest = hash(SOURCE.as_bytes());
    let cases = [
        (
            "duplicate-key",
            raw_artifact(
                MODEL_REQUEST_SCHEMA,
                format!(
                    r#"{{"request_id":"call-corrupt","source_closure":[{{"id":"{SOURCE}","digest":"{digest}"}}],"source_closure":[],"input":"BUDGET-SECRET"}}"#
                ),
            ),
        ),
        (
            "non-list-closure",
            BudgetArtifact::from_serializable(
                MODEL_REQUEST_SCHEMA,
                &json!({
                    "request_id": "call-corrupt",
                    "source_closure": SOURCE,
                    "input": "BUDGET-SECRET",
                }),
            )
            .unwrap(),
        ),
    ];

    for (label, req) in cases {
        // Subcase A: initial `__budget_scan` path.
        {
            let (_dir, path, store) = database().await;
            put_run(&store, SOURCE).await;
            put_run(&store, LIVE).await;
            authorize(&store).await;

            let call_id = format!("call-oversized-corrupt-initial-{label}");
            store
                .reserve_budget_call(&host(), &reservation(&call_id, Some(req.clone())))
                .await
                .unwrap();
            let _ref_id =
                insert_preexisting_oversized_budget_ref_only(&path, &call_id, &sources).await;

            let job = revoke(&store, "run", SOURCE).await;
            let mut final_status = None;
            for step_now in 10..30 {
                let st = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 8, step_now)
                    .await
                    .unwrap();
                assert_ne!(
                    st.state,
                    CleanupState::Complete,
                    "initial scan ({label}) with oversized ref and undecodable request must never Complete"
                );
                if st.state == CleanupState::Failed && st.pending_nodes == 0 {
                    final_status = Some(st);
                    break;
                }
            }
            let status = final_status.expect("initial scan must settle to Failed");
            assert_eq!(status.last_error.as_deref(), Some(expected_error.as_str()));
            let admin_retry = LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, 40)
                .await
                .unwrap();
            assert_eq!(admin_retry.state, CleanupState::Failed);
            assert_eq!(
                admin_retry.last_error.as_deref(),
                Some(expected_error.as_str())
            );
        }

        // Subcase B: late `redact_late_budget_calls` path.
        {
            let (_dir, path, store) = database().await;
            put_run(&store, SOURCE).await;
            put_run(&store, LIVE).await;
            authorize(&store).await;

            let job = revoke(&store, "run", SOURCE).await;
            let t = advance_past_budget_scan(&store, &path, &job.job_id).await;

            let call_id = format!("call-oversized-corrupt-late-{label}");
            store
                .reserve_budget_call(&host(), &reservation(&call_id, Some(req)))
                .await
                .unwrap();
            let _ref_id =
                insert_preexisting_oversized_budget_ref_only(&path, &call_id, &sources).await;

            let mut final_status = None;
            for step_now in t..t + 30 {
                let st = LifecycleStore::cleanup_step(&worker, &store, &job.job_id, 8, step_now)
                    .await
                    .unwrap();
                assert_ne!(
                    st.state,
                    CleanupState::Complete,
                    "late recheck ({label}) with oversized ref and undecodable request must never Complete"
                );
                if st.state == CleanupState::Failed && st.pending_nodes == 0 {
                    final_status = Some(st);
                    break;
                }
            }
            let status = final_status.expect("late recheck must settle to Failed");
            assert_eq!(status.last_error.as_deref(), Some(expected_error.as_str()));
            let admin_retry =
                LifecycleStore::cleanup_step(&admin(), &store, &job.job_id, 64, t + 40)
                    .await
                    .unwrap();
            assert_eq!(admin_retry.state, CleanupState::Failed);
            assert_eq!(
                admin_retry.last_error.as_deref(),
                Some(expected_error.as_str())
            );
        }
    }
}
