//! The exact capacity count inside the write transaction of an admission
//! (plan2:A1-20), against the rows a cleanup has cleared. Prints the whole table
//! as JSON and, for each item, the most cleared rows whose P99 is within the
//! limit. Fails when even no cleared row, or a bound that fits, is above it.

use evo_core::capacity::CapacityItem;
use evo_core::{Context, Error, Result, Role, hash};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::{Session, Store};
use serde_json::{Value, json};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_millis(10);
const WARMUP: usize = 50;
const SAMPLES: usize = 500;

/// What a scenario holds and what its admission must answer.
#[derive(Clone, Copy)]
struct Scenario {
    item: CapacityItem,
    /// Rows that occupy a place.
    live: usize,
    /// Marked rows that a cleanup freed.
    cleared: usize,
}

/// 10,000 runs may be above the shipped run limit: the admission is then
/// refused, after the same exact count.
const TABLE: [(CapacityItem, usize, &[usize]); 2] = [
    (
        CapacityItem::Run,
        10_000,
        &[0, 1, 100, 200, 500, 1_000, 2_000],
    ),
    (CapacityItem::Skill, 900, &[0, 101, 400, 1_000]),
];

impl Scenario {
    fn name(&self) -> &'static str {
        match self.item {
            CapacityItem::Run => "runs",
            _ => "skills",
        }
    }
}

fn limit(session: &Session, item: CapacityItem) -> u64 {
    match item {
        CapacityItem::Run => session.limits().runs,
        item => item.limit(),
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::Invalid(error.to_string())
}

/// A database of its own that is removed with the directory.
pub(crate) async fn fresh_store() -> Result<(tempfile::TempDir, Store)> {
    let directory = tempfile::tempdir().map_err(failed)?;
    let store = Store::open(&directory.path().join("rsia.sqlite3")).await?;
    Ok((directory, store))
}

fn service_run(id: &str) -> Value {
    json!({"id":id,"owner":"admin","goal":"goal","snapshot_id":"snapshot",
        "improver_version":"i0","capabilities":[],"status":"prepared",
        "source":"trusted_host_snapshot","created_at":1})
}

/// A proposal in the form `propose` stores it.
fn proposal(id: &str, kind: &str) -> Value {
    json!({"id":id,"owner":"admin","digest":hash(id.as_bytes()),"state":"proposed",
        "improver_version":"unavailable","evaluation_id":null,"approved_by":null,"created_at":1,
        "proposal":{"request_key":id,"run_id":"source","kind":kind,"parent_snapshot":"snapshot",
            "hypothesis":"h","applicability":"a","counterexample":"c","content":"content",
            "evidence_refs":[],"required_capabilities":[],"dependencies":[]}})
}

/// The rows of `scenario`; the cleared ones by a real revocation of their source.
async fn populate(ctx: &Context, store: &Store, scenario: &Scenario) -> Result<()> {
    let mut session = store.session().await?;
    let source = json!({"schema_version":"rsia.optimization.source.v1",
      "record":{"id":"source","body":b"source","parent_family":"family","task_origin":"trusted_run","execution_attestation":"trusted_host","purpose":"development"},
      "trace":{"run_id":"source","parent_family":"family","source_digest":hash(b"source"),"purpose":"development","outcome":"success","diagnosis":null,"excerpt":"source","seed":1},"excerpt_start":0,"excerpt_end":6});
    session
        .put(ctx, "run", "source", ctx.actor(), &source)
        .await?;
    let (kind, live_kind) = match scenario.item {
        CapacityItem::Skill => ("candidate", "skill"),
        _ => ("artifact", ""),
    };
    for index in 0..scenario.live + scenario.cleared {
        let id = format!("row-{index}");
        let cleared = index >= scenario.live;
        let body = match scenario.item {
            CapacityItem::Skill => proposal(&id, if cleared { "improver" } else { live_kind }),
            _ => service_run(&id),
        };
        session.put(ctx, kind, &id, ctx.actor(), &body).await?;
        if cleared {
            session.put_edge(ctx, kind, &id, "run", "source").await?;
        }
    }
    session.commit().await?;
    let source = TypedObjectRef {
        kind: "run".into(),
        id: "source".into(),
    };
    let mut status = LifecycleStore::begin_revoke(ctx, store, source, "benchmark", 10).await?;
    let mut now = 11;
    while status.state != CleanupState::Complete {
        if status.state == CleanupState::Failed {
            return Err(failed("cleanup failed"));
        }
        status = LifecycleStore::cleanup_step(ctx, store, &status.job_id, 256, now).await?;
        now += 1;
    }
    Ok(())
}

/// The count the admission of one more decided on.
async fn check(session: &mut Session, scenario: &Scenario) -> Result<()> {
    let limit = limit(session, scenario.item);
    match session.admit_capacity(&[(scenario.item, 1)]).await {
        Ok(()) if (scenario.live as u64) < limit => Ok(()),
        Err(Error::Capacity(conflict)) if conflict.used == scenario.live as u64 => Ok(()),
        other => Err(failed(format!("{}: {other:?}", scenario.name()))),
    }
}

/// Nearest-rank percentile of a sorted, non-empty list.
fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    sorted[(sorted.len() * percent).div_ceil(100).max(1) - 1]
}

async fn measure(scenario: &Scenario, warmup: usize, samples: usize) -> Result<Value> {
    let ctx = Context::new("bench", "admin", Role::Admin)?;
    let (_directory, store) = fresh_store().await?;
    populate(&ctx, &store, scenario).await?;
    let mut session = store.session().await?;
    let used = session.capacity_used(scenario.item).await?;
    // Then the index alone answers, and no cleanup has to be proved.
    let bound_fits = ((scenario.live + scenario.cleared) as u64) < limit(&session, scenario.item);
    drop(session);
    if used != scenario.live as u64 {
        return Err(failed(format!("{}: {used} used", scenario.name())));
    }
    let mut times = Vec::with_capacity(samples);
    for round in 0..warmup + samples {
        // BEGIN IMMEDIATE: the write lock is held before the clock starts.
        let mut session = store.registered_blob_write_session().await?;
        let start = Instant::now();
        check(&mut session, scenario).await?;
        let elapsed = start.elapsed();
        if round >= warmup {
            times.push(elapsed);
        }
    }
    store.close().await;
    times.sort();
    Ok(report(scenario, bound_fits, &times))
}

fn millis(time: Duration) -> f64 {
    time.as_secs_f64() * 1000.0
}

fn report(scenario: &Scenario, bound_fits: bool, sorted: &[Duration]) -> Value {
    let p99 = percentile(sorted, 99);
    json!({"name":scenario.name(),"live":scenario.live,"bound_fits":bound_fits,"cleared":scenario.cleared,"samples":sorted.len(),
        "p50_ms":millis(percentile(sorted, 50)),"p99_ms":millis(p99),
        "max_ms":millis(percentile(sorted, 100)),"limit_ms":millis(LIMIT),"within":p99 <= LIMIT})
}

/// The most cleared rows up to which every row of the table is within the limit.
fn most_cleared_within(rows: &[Value]) -> Option<u64> {
    rows.iter()
        .take_while(|row| row["within"] == true)
        .filter_map(|row| row["cleared"].as_u64())
        .last()
}

async fn table() -> Result<(Value, bool)> {
    let (mut scenarios, mut most, mut within) = (Vec::new(), Vec::new(), true);
    for (item, live, cleared) in TABLE {
        let mut rows = Vec::new();
        for &cleared in cleared {
            let scenario = Scenario {
                item,
                live,
                cleared,
            };
            rows.push(measure(&scenario, WARMUP, SAMPLES).await?);
        }
        let k = most_cleared_within(&rows);
        most.push(json!({"name":rows[0]["name"],"most_cleared_within":k}));
        // The last admission that the bound lets through.
        let (_directory, store) = fresh_store().await?;
        let places = usize::try_from(limit(&store.session().await?, item)).map_err(failed)?;
        store.close().await;
        let fits = Scenario {
            item,
            live: places / 2,
            cleared: places - places / 2 - 1,
        };
        rows.push(measure(&fits, WARMUP, SAMPLES).await?);
        within &= k.is_some() && rows.last().is_some_and(|row| row["within"] == true);
        scenarios.extend(rows);
    }
    Ok((json!({"scenarios":scenarios,"within":most}), within))
}

pub async fn run() -> ExitCode {
    match table().await {
        Ok((table, within)) => {
            println!("{table}");
            if within {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("rsia-bench capacity: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNS: Scenario = Scenario {
        item: CapacityItem::Run,
        live: 5,
        cleared: 3,
    };
    const SKILLS: Scenario = Scenario {
        item: CapacityItem::Skill,
        ..RUNS
    };

    #[tokio::test]
    async fn each_scenario_counts_only_what_still_occupies() {
        for small in [RUNS, SKILLS] {
            for cleared in [0, 3] {
                let report = measure(&Scenario { cleared, ..small }, 1, 4).await.unwrap();
                assert_eq!(report["live"], 5, "{report}");
                assert_eq!(report["samples"], 4, "{report}");
                assert_eq!(report["bound_fits"], true, "{report}");
            }
        }
    }

    #[tokio::test]
    async fn a_bound_at_the_limit_does_not_fit() {
        for (live, fits) in [(996, true), (997, false)] {
            let report = measure(&Scenario { live, ..SKILLS }, 0, 1).await.unwrap();
            assert_eq!(report["bound_fits"], fits, "{report}");
        }
    }

    #[test]
    fn the_most_cleared_rows_stop_at_the_first_that_is_over() {
        let row = |cleared: u64, within: bool| json!({"cleared":cleared,"within":within});
        let rows = [
            row(0, true),
            row(100, true),
            row(200, false),
            row(500, true),
        ];
        assert_eq!(most_cleared_within(&rows), Some(100));
        assert_eq!(most_cleared_within(&rows[2..]), None);
    }

    #[tokio::test]
    async fn an_admission_that_decided_on_another_count_is_refused() {
        let ctx = Context::new("bench", "admin", Role::Admin).unwrap();
        let (_directory, store) = fresh_store().await.unwrap();
        let full = Scenario {
            live: 1_000,
            cleared: 0,
            ..SKILLS
        };
        populate(&ctx, &store, &full).await.unwrap();
        let mut session = store.session().await.unwrap();
        check(&mut session, &full).await.unwrap();
        let wrong = Scenario { live: 999, ..full };
        assert!(check(&mut session, &wrong).await.is_err());
    }

    #[test]
    fn the_verdict_is_on_the_99th_percentile() {
        let mut times = vec![Duration::from_millis(1); 495];
        times.extend([Duration::from_millis(50); 5]);
        assert_eq!(report(&RUNS, true, &times)["within"], true);
        times[494] = Duration::from_millis(11);
        let over = report(&RUNS, true, &times);
        assert_eq!(over["within"], false, "{over}");
        assert_eq!(over["max_ms"], 50.0);
    }
}
