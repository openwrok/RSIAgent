//! Per-store clock and capacity limits for tests (plan2:P1-3, plan2:D-104).
use evo_core::capacity::{
    CapacityItem, CapacityLimits, MAX_ACTIVE_SESSION_RECORDS, MAX_ACTIVE_SHARED_RECORDS,
    MAX_CODE_THREADS, MAX_FINDING_ACKS, MAX_MEMORY_DIFF_EVENTS, MAX_RECORD_UPSTREAM_NODES,
};
use evo_core::clock::Clock;
use evo_core::{Context, Error, Result, Role};
use evo_storage::Store;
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
