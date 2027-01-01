//! In-memory 1,000-skill uncapped tokenization & scoring microbenchmark
//! (`plan2:D-45`, `plan2:D-60`, `plan2:H1-10`).
//!
//! Pure CPU/memory benchmark over `evo_core::search_tokens::search_skill_contents`;
//! opens zero SQLite stores and performs zero network I/O.

use crate::{finite_json_ms, nearest_rank_ms, next_flag_value, parse_positive_finite_f64};
use evo_core::search_tokens::search_skill_contents;
use serde_json::json;
use std::collections::BTreeSet;
use std::process::ExitCode;
use std::time::Instant;

const SKILL_COUNT: usize = 1_000;
const CONTENT_CHARS: usize = 1_365;
const QUERY_CHARS: usize = 85;
const DEFAULT_SAMPLES: usize = 100;
const DEFAULT_P99_LIMIT_MS: f64 = 200.0;
const CJK_BASE: u32 = 0x4E00;
const CJK_SPAN: usize = (0x9FFF - 0x4E00 + 1) as usize;
const NON_QUERY_SPAN: usize = CJK_SPAN - QUERY_CHARS;

pub(crate) fn run_skills_search_cmd(args: &[String]) -> Result<ExitCode, String> {
    let mut samples = DEFAULT_SAMPLES;
    let mut p99_limit_ms = DEFAULT_P99_LIMIT_MS;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--samples" => {
                let raw = next_flag_value(args, &mut i, "--samples")?;
                samples = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --samples: {raw}"))?;
                if samples == 0 {
                    return Err("--samples must be >= 1".to_owned());
                }
            }
            "--p99-limit-ms" => {
                let raw = next_flag_value(args, &mut i, "--p99-limit-ms")?;
                p99_limit_ms = parse_positive_finite_f64("--p99-limit-ms", &raw)?;
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    let query_chars: Vec<char> = (0..QUERY_CHARS)
        .map(|k| char::from_u32(CJK_BASE + k as u32).expect("valid CJK code point"))
        .collect();
    let query: String = query_chars.iter().copied().collect();
    debug_assert_eq!(query.chars().count(), QUERY_CHARS);
    debug_assert_eq!(query.len(), QUERY_CHARS * 3);
    debug_assert_eq!(query.chars().collect::<BTreeSet<_>>().len(), QUERY_CHARS);

    let skills: Vec<(String, String)> = (0..SKILL_COUNT)
        .map(|idx| {
            let id = format!("skill-{idx:04}");
            let overlap = 1 + (idx % QUERY_CHARS);
            let mut content = String::with_capacity(CONTENT_CHARS * 3);
            for &ch in &query_chars[..overlap] {
                content.push(ch);
            }
            let fill_start = (idx * 17) % NON_QUERY_SPAN;
            for k in 0..(CONTENT_CHARS - overlap) {
                let cp = CJK_BASE + QUERY_CHARS as u32 + ((fill_start + k) % NON_QUERY_SPAN) as u32;
                let ch = char::from_u32(cp).expect("valid CJK code point");
                content.push(ch);
            }
            (id, content)
        })
        .collect();
    let skill_refs: Vec<(&str, &str)> = skills
        .iter()
        .map(|(id, content)| (id.as_str(), content.as_str()))
        .collect();

    let warm = search_skill_contents(&query, skill_refs.iter().copied());
    let hits = warm.len();
    let top_score = warm.first().map_or(0, |m| m.score);
    let bottom_score = warm.last().map_or(0, |m| m.score);
    let expected_top_score = QUERY_CHARS + (QUERY_CHARS - 1);
    if hits != SKILL_COUNT || top_score != expected_top_score || bottom_score != 1 {
        return Err(format!(
            "unexpected corpus match shape: hits={hits} top_score={top_score} bottom_score={bottom_score}"
        ));
    }

    let mut latencies_ms = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t0 = Instant::now();
        let matched = search_skill_contents(&query, skill_refs.iter().copied());
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        std::hint::black_box(&matched);
        latencies_ms.push(elapsed_ms);
    }

    let p50_ms = nearest_rank_ms(&latencies_ms, 0, 50);
    let p95_ms = nearest_rank_ms(&latencies_ms, 0, 95);
    let p99_ms = nearest_rank_ms(&latencies_ms, 0, 99);
    let max_ms = latencies_ms.iter().copied().fold(0.0f64, f64::max);

    let mut failure_reasons = Vec::new();
    if !p99_ms.is_finite() || p99_ms > p99_limit_ms {
        failure_reasons.push("p99_exceeded");
    }
    let thresholds_met = failure_reasons.is_empty();

    let report = json!({
        "report_kind": "skills_search_microbenchmark",
        "contract_verdict": "not_evaluated",
        "thresholds_met": thresholds_met,
        "failure_reasons": failure_reasons,
        "skills": SKILL_COUNT,
        "content_chars": CONTENT_CHARS,
        "content_bytes": CONTENT_CHARS * 3,
        "query_chars": QUERY_CHARS,
        "query_bytes": QUERY_CHARS * 3,
        "samples": samples,
        "hits": hits,
        "top_score": top_score,
        "bottom_score": bottom_score,
        "p50_ms": finite_json_ms(p50_ms),
        "p95_ms": finite_json_ms(p95_ms),
        "p99_ms": finite_json_ms(p99_ms),
        "max_ms": finite_json_ms(max_ms),
        "thresholds": {
            "p99_limit_ms": finite_json_ms(p99_limit_ms),
        },
        "environment": {
            "debug_build": cfg!(debug_assertions),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
    });
    println!("{report}");

    Ok(if thresholds_met {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}
