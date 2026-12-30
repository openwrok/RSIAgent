//! Per-store clock and capacity limits for tests (plan2:P1-3, plan2:D-104).
use evo_core::capacity::{
    CapacityItem, CapacityLimits, MAX_ACTIVE_SESSION_RECORDS, MAX_ACTIVE_SHARED_RECORDS,
    MAX_CODE_THREADS, MAX_FINDING_ACKS, MAX_MEMORY_DIFF_EVENTS, MAX_RECORD_UPSTREAM_NODES,
};
use evo_core::clock::Clock;
use evo_core::{Context, Error, Result, Role, hash};
use evo_storage::budget::{BudgetCallReservation, BudgetStage, RootBudgetAuthorization};
use evo_storage::lifecycle::BackupName;
use evo_storage::{MANAGEMENT_JOB_V2_SCHEMA, ManagementJobFence, Store};
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DAY: u64 = 86_400;

/// A settable time in Unix seconds, never before the wall clock at creation:
/// a new database records its migrations in wall time.
#[derive(Clone)]
struct Time(Arc<AtomicU64>);
impl Time {
    fn ahead(seconds: u64) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        Self(Arc::new(AtomicU64::new(now.as_secs() + 60 + seconds)))
    }
    fn get(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn set(&self, seconds: u64) {
        self.0.store(seconds, Ordering::SeqCst);
    }
    fn clock(&self) -> Clock {
        let time = self.clone();
        Clock::injected(move || UNIX_EPOCH + Duration::from_secs(time.get()))
    }
    async fn open(&self, path: &Path) -> Result<Store> {
        Store::open_with_seams(path, self.clock(), CapacityLimits::default()).await
    }
}

fn admin() -> Context {
    Context::new("n", "admin", Role::Admin).unwrap()
}

async fn write(store: &Store, id: &str) -> Result<()> {
    let ctx = admin();
    let mut session = store.session().await?;
    session
        .put(&ctx, "artifact", id, ctx.actor(), &json!({"id": id}))
        .await?;
    session.audit(&ctx, "test.write", id).await?;
    session.commit().await
}

fn path(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("rsia.sqlite3")
}

#[tokio::test]
async fn stores_with_clocks_far_apart_do_not_refuse_each_other() {
    let (a_dir, b_dir, c_dir) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (early, late) = (Time::ahead(0), Time::ahead(400 * DAY));
    let a = early.open(&path(&a_dir)).await.unwrap();
    let b = late.open(&path(&b_dir)).await.unwrap();
    let production = Store::open(&path(&c_dir)).await.unwrap();
    for round in 0..3 {
        write(&b, &format!("b{round}")).await.unwrap();
        write(&a, &format!("a{round}")).await.unwrap();
        write(&production, &format!("c{round}")).await.unwrap();
    }
    assert_eq!(a.now().unwrap(), early.get() as i64);
    assert_eq!(b.now_millis().unwrap(), late.get() as i64 * 1000);
    let session = b.session().await.unwrap();
    assert_eq!(session.now().unwrap(), late.get() as i64);
    assert_eq!(session.now_millis().unwrap(), late.get() as i64 * 1000);
}

#[tokio::test]
async fn a_clock_that_goes_back_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let time = Time::ahead(1_000);
    let store = time.open(&path(&dir)).await.unwrap();
    write(&store, "first").await.unwrap();
    time.set(time.get() - 1);
    assert!(matches!(
        write(&store, "second").await,
        Err(Error::ClockRegressed)
    ));
    assert!(matches!(store.now(), Err(Error::ClockRegressed)));
}

#[tokio::test]
async fn restarts_with_an_advancing_clock_are_admitted_and_a_behind_one_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let time = Time::ahead(0);
    for (round, step) in [0, 600, 45 * DAY, 1, 599].into_iter().enumerate() {
        time.set(time.get() + step);
        let store = time.open(&path(&dir)).await.unwrap();
        write(&store, &format!("r{round}")).await.unwrap();
        store.close().await;
    }
    time.set(time.get() - 1);
    assert!(matches!(
        time.open(&path(&dir)).await,
        Err(Error::ClockRegressed)
    ));
}

#[tokio::test]
async fn a_reduced_run_limit_refuses_the_next_run_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let limits = CapacityLimits {
        runs: 3,
        ..CapacityLimits::default()
    };
    let store = Store::open_with_seams(&path(&dir), Clock::process(), limits)
        .await
        .unwrap();
    assert_eq!(store.limits(), limits);
    let ctx = admin();
    for id in ["r1", "r2", "r3"] {
        let mut session = store.session().await.unwrap();
        assert_eq!(session.limits(), limits);
        session
            .put(&ctx, "run", id, ctx.actor(), &json!({"id": id}))
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let mut session = store.session().await.unwrap();
    let refused = session
        .put(&ctx, "run", "r4", ctx.actor(), &json!({"id": "r4"}))
        .await;
    assert!(matches!(
        refused,
        Err(Error::Capacity(conflict))
            if conflict.item == CapacityItem::Run && conflict.limit == 3 && conflict.used == 3
    ));
    assert!(matches!(
        session.admit_capacity(&[(CapacityItem::Run, 1)]).await,
        Err(Error::Capacity(_))
    ));
    session.commit().await.unwrap();
    let mut session = store.session().await.unwrap();
    assert_eq!(session.capacity_used(CapacityItem::Run).await.unwrap(), 3);
    // Rewriting an existing run is not a new run.
    session
        .put(&ctx, "run", "r1", ctx.actor(), &json!({"id": "r1"}))
        .await
        .unwrap();
}

#[tokio::test]
async fn the_default_open_keeps_the_registered_limits() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&path(&dir)).await.unwrap();
    assert_eq!(
        store.limits(),
        CapacityLimits {
            active_shared_records: MAX_ACTIVE_SHARED_RECORDS,
            active_session_records: MAX_ACTIVE_SESSION_RECORDS,
            record_upstream_nodes: MAX_RECORD_UPSTREAM_NODES,
            code_threads: MAX_CODE_THREADS,
            diff_events: MAX_MEMORY_DIFF_EVENTS,
            runs: CapacityItem::Run.limit(),
            finding_acks: MAX_FINDING_ACKS,
        }
    );
}

fn wall_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn running_management_job(id: &str, lease_token: &str, lease_until: i64) -> serde_json::Value {
    json!({
        "id": id,
        "schema_version": MANAGEMENT_JOB_V2_SCHEMA,
        "operation": "backup.create",
        "request_key": format!("req-{id}"),
        "payload_digest": hash(id.as_bytes()),
        "owner_actor": "admin",
        "owner_role": "admin",
        "state": "running",
        "step": "dispatch",
        "private_input_ref": format!("input-{id}"),
        "result": null,
        "error_code": null,
        "cancel_requested": false,
        "lease_token": lease_token,
        "lease_until": lease_until,
        "generation": 1,
        "diagnostics": [],
        "created_at": 1
    })
}

async fn authorize_budget(store: &Store, ctx: &Context) {
    store
        .authorize_root_budget(
            ctx,
            &RootBudgetAuthorization {
                root_budget_id: "root-seam".into(),
                billing_scope: "scope-seam".into(),
                allowed_namespaces: vec![ctx.namespace().into()],
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                payment_subject: "payer".into(),
                authorization_receipt_digest: hash(b"authorized"),
                per_call_cap_micros: 20,
                total_limit_micros: 200,
                created_at: 1,
            },
        )
        .await
        .unwrap();
}

async fn reserve_call(store: &Store, call_id: &str, lease_until: i64) {
    let host = Context::new("n", "host", Role::Host).unwrap();
    store
        .reserve_budget_call(
            &host,
            &BudgetCallReservation {
                billing_scope: "scope-seam".into(),
                call_id: call_id.into(),
                dispatch_group_id: call_id.into(),
                stage: BudgetStage::Reflection,
                actual_input_digest: hash(call_id.as_bytes()),
                request_artifact: None,
                max_cost_micros: 20,
                lease_token: format!("lease-{call_id}"),
                lease_until,
                now: 2,
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn capacity_active_lease_and_management_dispatch_use_the_injected_clock() {
    let dir = tempfile::tempdir().unwrap();
    let wall = wall_seconds() as i64;
    let time = Time::ahead(2_000);
    let injected = time.get() as i64;
    let store = time.open(&path(&dir)).await.unwrap();
    let ctx = admin();

    // Still live under process wall time, already expired under the store clock.
    let expired_under_seam = wall + 500;
    let live_under_seam = injected + 1_000;
    assert!(expired_under_seam > wall && expired_under_seam < injected);

    authorize_budget(&store, &ctx).await;
    reserve_call(&store, "call-expired", expired_under_seam).await;
    reserve_call(&store, "call-live", live_under_seam).await;

    let mut session = store.session().await.unwrap();
    session
        .put(
            &ctx,
            "job",
            "management-job-expired",
            ctx.actor(),
            &running_management_job("management-job-expired", "tok-expired", expired_under_seam),
        )
        .await
        .unwrap();
    session
        .put(
            &ctx,
            "job",
            "management-job-live",
            ctx.actor(),
            &running_management_job("management-job-live", "tok-live", live_under_seam),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    let mut session = store.session().await.unwrap();
    assert_eq!(
        session
            .capacity_used(CapacityItem::ActiveLease)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        session
            .capacity_used(CapacityItem::ConcurrentManagementDispatch)
            .await
            .unwrap(),
        2
    );
    session.commit().await.unwrap();

    // Regressing the store clock must fail closed for both counters instead of
    // silently falling back to the process clock.
    time.set(time.get() - 1);
    let mut session = store.session().await.unwrap();
    assert!(matches!(
        session.capacity_used(CapacityItem::ActiveLease).await,
        Err(Error::ClockRegressed)
    ));
    assert!(matches!(
        session
            .capacity_used(CapacityItem::ConcurrentManagementDispatch)
            .await,
        Err(Error::ClockRegressed)
    ));
}

#[tokio::test]
async fn capacity_concurrent_optimization_job_uses_the_injected_clock() {
    let dir = tempfile::tempdir().unwrap();
    let wall = wall_seconds() as i64;
    let time = Time::ahead(2_000);
    let injected = time.get() as i64;
    let store = time.open(&path(&dir)).await.unwrap();
    let ctx = admin();

    let expired_under_seam = wall + 500;
    let live_under_seam = injected + 1_000;
    assert!(expired_under_seam > wall && expired_under_seam < injected);

    authorize_budget(&store, &ctx).await;
    reserve_call(&store, "opt-expired", expired_under_seam).await;
    reserve_call(&store, "opt-live", live_under_seam).await;

    let mut session = store.session().await.unwrap();
    for (id, request_id) in [("step-expired", "opt-expired"), ("step-live", "opt-live")] {
        let fact = json!({
            "schema_version": "rsia.optimization.stage_fact.v1",
            "id": id,
            "namespace": ctx.namespace(),
            "kind": "step_prepared",
            "episode_id": format!("ep-{id}"),
            "step": 1,
            "attempt": 1,
            "request_id": request_id
        });
        session
            .put(&ctx, "artifact", id, ctx.actor(), &fact)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();

    let mut session = store.session().await.unwrap();
    assert_eq!(
        session
            .capacity_used(CapacityItem::ConcurrentOptimizationJob)
            .await
            .unwrap(),
        1
    );
    session.commit().await.unwrap();

    time.set(time.get() - 1);
    let mut session = store.session().await.unwrap();
    assert!(matches!(
        session
            .capacity_used(CapacityItem::ConcurrentOptimizationJob)
            .await,
        Err(Error::ClockRegressed)
    ));
}

#[tokio::test]
async fn management_job_lease_fence_uses_the_injected_clock() {
    let dir = tempfile::tempdir().unwrap();
    let wall = wall_seconds() as i64;
    let time = Time::ahead(2_000);
    let injected = time.get() as i64;
    let store = time.open(&path(&dir)).await.unwrap();
    let ctx = admin();

    let expired_under_seam = wall + 500;
    let live_under_seam = injected + 1_000;
    assert!(expired_under_seam > wall && expired_under_seam < injected);

    let mut session = store.session().await.unwrap();
    session
        .put(
            &ctx,
            "job",
            "management-job-expired",
            ctx.actor(),
            &running_management_job("management-job-expired", "tok-expired", expired_under_seam),
        )
        .await
        .unwrap();
    session
        .put(
            &ctx,
            "job",
            "management-job-live",
            ctx.actor(),
            &running_management_job("management-job-live", "tok-live", live_under_seam),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    let expired_fence = ManagementJobFence {
        job_id: "management-job-expired",
        operation: "backup.create",
        generation: 1,
        lease_token: "tok-expired",
    };
    let live_fence = ManagementJobFence {
        job_id: "management-job-live",
        operation: "backup.create",
        generation: 1,
        lease_token: "tok-live",
    };
    let mut session = store.session().await.unwrap();
    assert!(matches!(
        session
            .ensure_management_job_fence(&ctx, &expired_fence)
            .await,
        Err(Error::Conflict(_))
    ));
    session
        .ensure_management_job_fence(&ctx, &live_fence)
        .await
        .unwrap();
    session.commit().await.unwrap();

    time.set(time.get() - 1);
    let mut session = store.session().await.unwrap();
    assert!(matches!(
        session.ensure_management_job_fence(&ctx, &live_fence).await,
        Err(Error::ClockRegressed)
    ));
}

#[tokio::test]
async fn backup_manifest_created_at_uses_the_injected_clock() {
    #[cfg(unix)]
    let dir = {
        use std::os::unix::fs::PermissionsExt;
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    };
    #[cfg(not(unix))]
    let dir = tempfile::tempdir().unwrap();
    let time = Time::ahead(400 * DAY);
    let injected = time.get() as i64;
    let db = dir.path().canonicalize().unwrap().join("data/rsia.sqlite3");
    let store = time.open(&db).await.unwrap();
    write(&store, "before-backup").await.unwrap();
    let ctx = admin();
    let mut session = store.session().await.unwrap();
    session
        .bump_watermark(&ctx, &hash(b"initial-watermark"))
        .await
        .unwrap();
    session.commit().await.unwrap();

    let publication = store
        .backup(&ctx, BackupName::parse("seam-snap").unwrap())
        .unwrap()
        .complete()
        .await
        .unwrap();
    let raw =
        std::fs::read_to_string(publication.directory().join("backup-manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(manifest["created_at"].as_i64(), Some(injected));
}

#[tokio::test]
async fn both_open_floor_checks_refuse_a_regressed_clock() {
    // Pre-open floor check (prepare_open): an existing database whose floor is
    // ahead of the injected clock is refused before staging cleanup runs.
    let existing_dir = tempfile::tempdir().unwrap();
    let db = path(&existing_dir);
    let future = Time::ahead(400 * DAY);
    let store = future.open(&db).await.unwrap();
    write(&store, "future-row").await.unwrap();
    store.close().await;

    let sentinel_dir = existing_dir.path().join(".blob-staging/n");
    std::fs::create_dir_all(&sentinel_dir).unwrap();
    let sentinel = sentinel_dir.join("sentinel.tmp");
    std::fs::write(&sentinel, b"must survive refused open").unwrap();

    let behind = Time::ahead(100);
    assert!(matches!(behind.open(&db).await, Err(Error::ClockRegressed)));
    assert!(
        sentinel.exists(),
        "pre-open floor refusal must precede private blob staging cleanup"
    );

    // Post-migration floor check (finish_open): a brand-new database did not
    // exist during prepare_open, so only finish_open sees the wall-time
    // `_sqlx_migrations.installed_on` written by sqlx::migrate!.
    let fresh_dir = tempfile::tempdir().unwrap();
    let past_secs = wall_seconds().saturating_sub(3_600);
    let past_clock = Clock::injected(move || UNIX_EPOCH + Duration::from_secs(past_secs));
    assert!(matches!(
        Store::open_with_seams(&path(&fresh_dir), past_clock, CapacityLimits::default()).await,
        Err(Error::ClockRegressed)
    ));
}
