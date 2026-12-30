//! The per-step control record and its pure judgements (plan2:D-123, plan2:AM-49).

use evo_core::hash;
use evo_core::optimization::{SkillFailureKind as Kind, TraceOutcome as Outcome};
use evo_engine::step_control::*;
use serde_json::{Value, json};

fn ids(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn owner(kind: StepOwnerKind, id: &str) -> StepControlOwner {
    StepControlOwner {
        kind,
        id: id.into(),
    }
}

fn parts() -> StepSourceParts {
    StepSourceParts {
        run_ids: ids(&["run-b", "run-a", "run-b"]),
        closure_sources: ids(&["run-c", "run-a"]),
        in_use_sources: ids(&["run-e", "run-d", "run-e"]),
        parent_sources: ids(&["run-f", "run-c"]),
    }
}

fn build(parts: &StepSourceParts) -> evo_core::Result<DevelopmentStepControlV1> {
    DevelopmentStepControlV1::build(
        "default",
        "control-vec",
        &"a".repeat(64),
        owner(StepOwnerKind::Job, "job-vec"),
        parts,
    )
}

#[test]
fn ids_match_the_fixed_samples() {
    for (namespace, kind, owner_id, expected) in [
        (
            "default",
            StepOwnerKind::Job,
            "job-vec",
            "devstepctl-47c8c018af626cb229d5855319d18c0f",
        ),
        (
            "default",
            StepOwnerKind::World,
            "world-vec",
            "devstepctl-e02b6d013939b80e591282da78ca1ae6",
        ),
        (
            "default",
            StepOwnerKind::World,
            "world-vec-2",
            "devstepctl-4d2590d781ca026291f62968038482ce",
        ),
        (
            "other",
            StepOwnerKind::Job,
            "job-vec",
            "devstepctl-0006b81fafb579f7b097217aa322747b",
        ),
    ] {
        let id = step_control_id(namespace, "control-vec", &owner(kind, owner_id)).unwrap();
        assert_eq!(id, expected);
    }
}

#[test]
fn id_preimage_is_the_sorted_key_encoding() {
    let preimage = br#"{"base_control_id":"control-vec","namespace":"default","owner_id":"job-vec","owner_kind":"job","schema":"rsia.development_step_control_id.v1"}"#;
    assert_eq!(
        step_control_id(
            "default",
            "control-vec",
            &owner(StepOwnerKind::Job, "job-vec")
        )
        .unwrap(),
        format!("devstepctl-{}", &hash(preimage)[..32])
    );
}

#[test]
fn build_takes_the_union_and_ignores_order_and_repeats() {
    let record = build(&parts()).unwrap();
    record.validate().unwrap();
    assert_eq!(
        record.source_ids,
        ids(&["run-a", "run-b", "run-c", "run-d", "run-e", "run-f"])
    );
    assert_eq!(record.in_use_source_ids, ids(&["run-d", "run-e"]));

    let mut shuffled = parts();
    shuffled.run_ids = ids(&["run-a", "run-b"]);
    shuffled.closure_sources.reverse();
    shuffled.in_use_sources.reverse();
    shuffled.parent_sources.reverse();
    let again = build(&shuffled).unwrap();
    assert_eq!(again, record);
    again
        .require_stored_bytes(&serde_json::to_string(&record).unwrap())
        .unwrap();
}

#[test]
fn build_refuses_illegal_identifiers() {
    for bad in ["", "run a", " run-a", "run/a"] {
        for slot in 0..4 {
            let mut value = parts();
            [
                &mut value.run_ids,
                &mut value.closure_sources,
                &mut value.in_use_sources,
                &mut value.parent_sources,
            ][slot]
                .push(bad.into());
            assert!(build(&value).is_err(), "{slot} {bad:?}");
        }
        let job = || owner(StepOwnerKind::Job, "job-vec");
        let digest = "a".repeat(64);
        let empty = StepSourceParts::default();
        assert!(DevelopmentStepControlV1::build(bad, "c", &digest, job(), &empty).is_err());
        assert!(DevelopmentStepControlV1::build("n", bad, &digest, job(), &empty).is_err());
        assert!(
            DevelopmentStepControlV1::build(
                "n",
                "c",
                &digest,
                owner(StepOwnerKind::Job, bad),
                &empty
            )
            .is_err()
        );
    }
    let job = owner(StepOwnerKind::Job, "job-vec");
    assert!(DevelopmentStepControlV1::build("n", "c", &"A".repeat(64), job, &parts()).is_err());
}

#[test]
fn stored_form_is_closed() {
    let record = build(&parts()).unwrap();
    let body = serde_json::to_value(&record).unwrap();
    let parse = |value: Value| serde_json::from_value::<DevelopmentStepControlV1>(value);
    assert_eq!(parse(body.clone()).unwrap(), record);
    assert_eq!(body["schema_version"], "rsia.development_step_control.v1");
    assert_eq!(body["owner"], json!({"kind":"job","id":"job-vec"}));

    for key in body.as_object().unwrap().keys() {
        let mut missing = body.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(parse(missing).is_err(), "missing {key}");
    }
    let mut extra = body.clone();
    extra["sources"] = json!([]);
    assert!(parse(extra).is_err());
    let mut extra = body.clone();
    extra["owner"]["extra"] = json!(1);
    assert!(parse(extra).is_err());
    let mut unknown = body.clone();
    unknown["owner"]["kind"] = json!("improver");
    assert!(parse(unknown).is_err());

    let mut none = parts();
    none.in_use_sources.clear();
    let written = serde_json::to_value(build(&none).unwrap()).unwrap();
    assert_eq!(written["in_use_source_ids"], json!([]));
}

type Breakage = fn(&mut DevelopmentStepControlV1);

#[test]
fn validate_refuses_every_broken_field() {
    let record = build(&parts()).unwrap();
    let breakages: [(&str, Breakage); 13] = [
        ("schema", |r| {
            r.schema_version = "rsia.development_step_control.v2".into()
        }),
        ("id", |r| r.id = format!("devstepctl-{}", "0".repeat(32))),
        ("namespace", |r| r.namespace = "a b".into()),
        ("base id", |r| r.base_control_id = String::new()),
        ("digest case", |r| r.base_control_digest = "A".repeat(64)),
        ("digest length", |r| r.base_control_digest = "a".repeat(63)),
        ("owner id", |r| r.owner.id = "a/b".into()),
        ("owner changed", |r| r.owner.kind = StepOwnerKind::World),
        ("source order", |r| r.source_ids.swap(0, 1)),
        ("source repeat", |r| r.source_ids.insert(0, "run-a".into())),
        ("source name", |r| r.source_ids.push("z z".into())),
        ("in use order", |r| r.in_use_source_ids.swap(0, 1)),
        ("in use outside", |r| {
            r.in_use_source_ids.push("run-z".into())
        }),
    ];
    for (name, breakage) in breakages {
        let mut broken = record.clone();
        breakage(&mut broken);
        assert!(broken.validate().is_err(), "{name}");
    }
    let mut repeated = record.clone();
    repeated.in_use_source_ids.push("run-e".into());
    assert!(repeated.validate().is_err());
}

#[test]
fn an_existing_record_must_be_byte_equal() {
    let record = build(&parts()).unwrap();
    let stored = serde_json::to_string(&record).unwrap();
    record.require_stored_bytes(&stored).unwrap();
    // The same content in another key order is other bytes.
    let reordered = serde_json::to_string(&serde_json::to_value(&record).unwrap()).unwrap();
    assert_ne!(reordered, stored);
    assert!(record.require_stored_bytes(&reordered).is_err());
    assert!(record.require_stored_bytes(&format!("{stored} ")).is_err());
}

#[test]
fn observed_sources_must_equal_the_stored_set() {
    let record = build(&parts()).unwrap();
    record.require_same_sources(&parts()).unwrap();
    let mut more = parts();
    more.parent_sources.push("run-g".into());
    assert!(record.require_same_sources(&more).is_err());
    let mut fewer = parts();
    fewer.parent_sources = ids(&["run-c"]);
    assert!(record.require_same_sources(&fewer).is_err());
}

fn refusal(limit_name: StepLimit, limit: u64, actual: u64) -> StepLimitExceeded {
    StepLimitExceeded {
        limit_name,
        limit,
        actual,
    }
}

#[test]
fn lineage_bounds_are_judged_depth_first() {
    use StepLimit::{LineageDepth, LineageSources};
    assert_eq!(judge_lineage(0, 0), Ok(1));
    assert_eq!(judge_lineage(15, 256), Ok(16));
    assert_eq!(judge_lineage(16, 0), Err(refusal(LineageDepth, 16, 17)));
    assert_eq!(
        judge_lineage(15, 257),
        Err(refusal(LineageSources, 256, 257))
    );
    assert_eq!(judge_lineage(16, 257), Err(refusal(LineageDepth, 16, 17)));
    assert_eq!(
        judge_lineage(u64::MAX, 0),
        Err(refusal(LineageDepth, 16, u64::MAX))
    );
    assert_eq!(LineageDepth.as_str(), "lineage_depth");
    assert_eq!(LineageSources.as_str(), "lineage_sources");
}

#[test]
fn step_selection_bounds() {
    use StepLimit::{ReflectionBatchTraces, StepSources};
    let success = (Outcome::Success, None);
    let failure = (Outcome::TaskFailure, Some(Kind::SkillDefect));
    let excluded = (Outcome::Incomplete, None);
    let of = |s: usize, f: usize, x: usize| {
        let mut runs = vec![success; s];
        runs.extend(vec![failure; f]);
        runs.extend(vec![excluded; x]);
        judge_step_sources(&runs)
    };
    assert_eq!(of(0, 0, 0), Err(refusal(StepSources, 16, 0)));
    assert_eq!(of(0, 0, 1), Ok(()));
    assert_eq!(of(8, 8, 0), Ok(()));
    assert_eq!(of(0, 0, 16), Ok(()));
    assert_eq!(of(0, 0, 17), Err(refusal(StepSources, 16, 17)));
    assert_eq!(of(9, 0, 0), Err(refusal(ReflectionBatchTraces, 8, 9)));
    assert_eq!(of(0, 9, 0), Err(refusal(ReflectionBatchTraces, 8, 9)));
    // Two full batches cannot both be over within 16 runs: the run count answers.
    assert_eq!(of(9, 10, 0), Err(refusal(StepSources, 16, 19)));
    assert_eq!(StepSources.as_str(), "step_sources");
    assert_eq!(ReflectionBatchTraces.as_str(), "reflection_batch_traces");
}

/// The source bound is judged where a stored record admits a step. Reading,
/// validating and comparing the record have no such bound.
#[test]
fn a_stored_record_over_the_source_bound_reads_but_admits_nothing() {
    let of = |count: usize| {
        let parts = StepSourceParts {
            run_ids: (0..count).map(|index| format!("run-{index:03}")).collect(),
            ..StepSourceParts::default()
        };
        (build(&parts).unwrap(), parts)
    };
    let (full, _) = of(256);
    assert_eq!(full.judge_admission(), Ok(()));

    let (record, parts) = of(257);
    let stored = serde_json::to_string(&record).unwrap();
    let read: DevelopmentStepControlV1 = serde_json::from_str(&stored).unwrap();
    read.validate().unwrap();
    read.require_stored_bytes(&stored).unwrap();
    read.require_same_sources(&parts).unwrap();
    assert_eq!(read.source_ids.len(), 257);
    assert_eq!(
        read.judge_admission(),
        Err(refusal(StepLimit::LineageSources, 256, 257))
    );
}
