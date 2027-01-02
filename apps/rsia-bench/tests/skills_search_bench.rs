//! Integration tests for `rsia-bench skills-search` 1,000-skill microbenchmark
//! entrypoint (`plan2:D-45`, `plan2:D-60`, `plan2:H1-10`).

use serde_json::{Value, json};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_rsia-bench");

fn parse_stdout_json(output: &std::process::Output) -> Value {
    let text = String::from_utf8(output.stdout.clone()).expect("stdout must be utf-8");
    serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "stdout was not valid JSON ({err}):\nstdout:\n{text}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn skills_search_subcommand_reports_exact_1000_skill_corpus_and_monotone_latencies() {
    let output = Command::new(BIN)
        .args([
            "skills-search",
            "--samples",
            "10",
            "--p99-limit-ms",
            "10000",
        ])
        .output()
        .expect("run rsia-bench skills-search");
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_stdout_json(&output);
    assert_eq!(report["report_kind"], "skills_search_microbenchmark");
    assert_eq!(report["contract_verdict"], "not_evaluated");
    assert_eq!(report["thresholds_met"], true);
    assert_eq!(report["failure_reasons"], json!([]));
    assert_eq!(report["skills"], 1_000);
    assert_eq!(report["content_chars"], 1_365);
    assert_eq!(report["content_bytes"], 4_095);
    assert_eq!(report["distinct_contents"], 1_000);
    assert_eq!(report["query_chars"], 85);
    assert_eq!(report["query_bytes"], 255);
    assert_eq!(report["samples"], 10);
    assert_eq!(report["hits"], 1_000);
    assert_eq!(report["top_score"], 169);
    assert_eq!(report["bottom_score"], 1);

    let p50 = report["p50_ms"].as_f64().unwrap();
    let p95 = report["p95_ms"].as_f64().unwrap();
    let p99 = report["p99_ms"].as_f64().unwrap();
    let max = report["max_ms"].as_f64().unwrap();
    assert!(
        p50 > 0.0 && p50 <= p95 && p95 <= p99 && p99 <= max,
        "non-monotone latencies: p50={p50} p95={p95} p99={p99} max={max}"
    );
}

#[test]
fn skills_search_subcommand_exits_1_when_p99_exceeds_limit() {
    let output = Command::new(BIN)
        .args([
            "skills-search",
            "--samples",
            "5",
            "--p99-limit-ms",
            "0.0001",
        ])
        .output()
        .expect("run rsia-bench skills-search with tiny p99 limit");
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit 1 on p99 violation; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_stdout_json(&output);
    assert_eq!(report["thresholds_met"], false);
    assert_eq!(report["failure_reasons"], json!(["p99_exceeded"]));
    assert_eq!(report["skills"], 1_000);
    assert_eq!(report["samples"], 5);
}

#[test]
fn skills_search_subcommand_rejects_invalid_flags_with_exit_2() {
    for args in [
        &["skills-search", "--samples", "0"][..],
        &["skills-search", "--samples", "abc"][..],
        &["skills-search", "--p99-limit-ms", "nan"][..],
        &["skills-search", "--p99-limit-ms", "0"][..],
        &["skills-search", "--unknown-flag"][..],
    ] {
        let output = Command::new(BIN)
            .args(args)
            .output()
            .expect("run rsia-bench skills-search with bad flag");
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected exit 2 for {args:?}; stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
