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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CorpusMetrics {
    pub(crate) skills: usize,
    pub(crate) content_chars: usize,
    pub(crate) content_bytes: usize,
    pub(crate) query_chars: usize,
    pub(crate) query_bytes: usize,
    pub(crate) distinct_contents: usize,
}

fn build_corpus() -> (String, Vec<(String, String)>) {
    let query_chars: Vec<char> = (0..QUERY_CHARS)
        .map(|k| char::from_u32(CJK_BASE + k as u32).expect("valid CJK code point"))
        .collect();
    let query: String = query_chars.iter().copied().collect();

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
    (query, skills)
}

pub(crate) fn validate_corpus(
    query: &str,
    skills: &[(String, String)],
) -> Result<CorpusMetrics, String> {
    let actual_skills = skills.len();
    if actual_skills != SKILL_COUNT {
        return Err(format!(
            "corpus skill count mismatch: got {actual_skills}, expected {SKILL_COUNT}"
        ));
    }

    let actual_query_chars = query.chars().count();
    let actual_query_bytes = query.len();
    let distinct_query_chars = query.chars().collect::<BTreeSet<_>>().len();
    if actual_query_chars != QUERY_CHARS
        || actual_query_bytes != QUERY_CHARS * 3
        || distinct_query_chars != QUERY_CHARS
    {
        return Err(format!(
            "query shape mismatch: chars={actual_query_chars} bytes={actual_query_bytes} distinct={distinct_query_chars}"
        ));
    }

    let mut distinct_ids = BTreeSet::new();
    let mut distinct_contents = BTreeSet::new();
    let mut min_chars = usize::MAX;
    let mut max_chars = 0usize;
    let mut min_bytes = usize::MAX;
    let mut max_bytes = 0usize;

    for (idx, (id, content)) in skills.iter().enumerate() {
        let chars = content.chars().count();
        let bytes = content.len();
        let unique_chars = content.chars().collect::<BTreeSet<_>>().len();
        min_chars = min_chars.min(chars);
        max_chars = max_chars.max(chars);
        min_bytes = min_bytes.min(bytes);
        max_bytes = max_bytes.max(bytes);
        if chars != CONTENT_CHARS || bytes != CONTENT_CHARS * 3 || unique_chars != CONTENT_CHARS {
            return Err(format!(
                "skill[{idx}] ({id}) shape mismatch: chars={chars} (expected {CONTENT_CHARS}), bytes={bytes} (expected {}), distinct_chars={unique_chars}",
                CONTENT_CHARS * 3
            ));
        }
        if !distinct_ids.insert(id.as_str()) {
            return Err(format!("duplicate skill id in corpus: {id}"));
        }
        if !distinct_contents.insert(content.as_str()) {
            return Err(format!(
                "duplicate skill content in corpus at index {idx} ({id})"
            ));
        }
    }

    if min_chars != max_chars || min_bytes != max_bytes {
        return Err(format!(
            "inconsistent corpus lengths: chars={min_chars}..={max_chars} bytes={min_bytes}..={max_bytes}"
        ));
    }
    if distinct_contents.len() != actual_skills {
        return Err(format!(
            "expected {actual_skills} mutually distinct skill contents, got {}",
            distinct_contents.len()
        ));
    }

    Ok(CorpusMetrics {
        skills: actual_skills,
        content_chars: min_chars,
        content_bytes: min_bytes,
        query_chars: actual_query_chars,
        query_bytes: actual_query_bytes,
        distinct_contents: distinct_contents.len(),
    })
}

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

    let (query, skills) = build_corpus();
    let metrics = validate_corpus(&query, &skills)?;
    let skill_refs: Vec<(&str, &str)> = skills
        .iter()
        .map(|(id, content)| (id.as_str(), content.as_str()))
        .collect();

    let warm = search_skill_contents(&query, skill_refs.iter().copied());
    let hits = warm.len();
    let top_score = warm.first().map_or(0, |m| m.score);
    let bottom_score = warm.last().map_or(0, |m| m.score);
    let expected_top_score = metrics.query_chars + (metrics.query_chars - 1);
    if hits != metrics.skills || top_score != expected_top_score || bottom_score != 1 {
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
        "skills": metrics.skills,
        "content_chars": metrics.content_chars,
        "content_bytes": metrics.content_bytes,
        "distinct_contents": metrics.distinct_contents,
        "query_chars": metrics.query_chars,
        "query_bytes": metrics.query_bytes,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_corpus_measures_real_lengths_and_rejects_shrunk_or_duplicate_entries() {
        let (query, skills) = build_corpus();
        let metrics = validate_corpus(&query, &skills).expect("default corpus must be valid");
        assert_eq!(metrics.skills, 1_000);
        assert_eq!(metrics.content_chars, 1_365);
        assert_eq!(metrics.content_bytes, 4_095);
        assert_eq!(metrics.distinct_contents, 1_000);
        assert_eq!(metrics.query_chars, 85);
        assert_eq!(metrics.query_bytes, 255);

        // Shrinking entries to 1 char must fail.
        let shrunk: Vec<(String, String)> = skills
            .iter()
            .map(|(id, c)| (id.clone(), c.chars().take(1).collect()))
            .collect();
        assert!(validate_corpus(&query, &shrunk).is_err());

        // Off-by-one char length (1,364 chars) must fail.
        let mut short_one = skills.clone();
        short_one[0].1 = short_one[0].1.chars().take(CONTENT_CHARS - 1).collect();
        assert!(validate_corpus(&query, &short_one).is_err());

        // Two skills sharing identical content must fail distinctness check.
        let mut dup = skills.clone();
        dup[1].1 = dup[0].1.clone();
        assert!(validate_corpus(&query, &dup).is_err());

        // Wrong skill count must fail.
        let fewer = skills[..SKILL_COUNT - 1].to_vec();
        assert!(validate_corpus(&query, &fewer).is_err());
    }
}
