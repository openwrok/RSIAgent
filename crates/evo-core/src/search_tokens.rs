//! Uncapped skill search tokenization and exact intersection scoring
//! (plan2:D-60, plan2:H1-10).
//!
//! Uses the exact tokenization rules of `crate::search_tokens` without its
//! 128-token cap, keeping `crate::search_tokens` untouched.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};

/// One ranked skill match returned by `search_skill_contents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkillSearchMatch<'a> {
    pub skill_id: &'a str,
    pub score: usize,
}

#[inline]
fn is_cjk(c: char) -> bool {
    matches!(c as u32, 0x3400..=0x9fff | 0x20000..=0x2fa1f)
}

/// Visits every token produced by `crate::search_tokens`'s rules without
/// truncating at 128 tokens. CJK unigrams and bigrams are encoded on the stack
/// so live scoring avoids per-token heap allocation.
fn visit_tokens(s: &str, mut visit: impl FnMut(&str)) {
    let mut word = String::new();
    let mut prev: Option<char> = None;
    let mut cjk_buf = [0u8; 8];
    for c in s.chars() {
        if is_cjk(c) {
            if !word.is_empty() {
                visit(&word);
                word.clear();
            }
            let c_len = c.encode_utf8(&mut cjk_buf[..4]).len();
            if let Ok(unigram) = std::str::from_utf8(&cjk_buf[..c_len]) {
                visit(unigram);
            }
            if let Some(p) = prev {
                let p_len = p.encode_utf8(&mut cjk_buf[..4]).len();
                let c_len2 = c.encode_utf8(&mut cjk_buf[p_len..p_len + 4]).len();
                if let Ok(bigram) = std::str::from_utf8(&cjk_buf[..p_len + c_len2]) {
                    visit(bigram);
                }
            }
            prev = Some(c);
        } else {
            prev = None;
            if c.is_ascii_alphanumeric() || c == '_' {
                word.push(c.to_ascii_lowercase());
            } else if !word.is_empty() {
                visit(&word);
                word.clear();
            }
        }
    }
    if !word.is_empty() {
        visit(&word);
    }
}

/// Returns the full set of Unicode word tokens plus CJK unigrams and bigrams
/// using the exact rules of `crate::search_tokens`, without truncating at 128
/// tokens (plan2:D-60, plan2:H1-10).
pub fn search_token_set(s: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    visit_tokens(s, |token| {
        if !out.contains(token) {
            out.insert(token.to_owned());
        }
    });
    out
}

/// Returns the intersection cardinality of two precomputed token sets.
pub fn score_token_sets(query: &BTreeSet<String>, content: &BTreeSet<String>) -> usize {
    query.intersection(content).count()
}

struct CompiledQuery {
    index: HashMap<String, usize>,
}

impl CompiledQuery {
    fn from_query(query: &str) -> Self {
        let tokens = search_token_set(query);
        let index = tokens
            .into_iter()
            .enumerate()
            .map(|(idx, tok)| (tok, idx))
            .collect();
        Self { index }
    }

    fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    fn len(&self) -> usize {
        self.index.len()
    }

    fn score_live(&self, content: &str, seen: &mut [u32], generation: u32) -> usize {
        let mut score = 0usize;
        let max_possible = self.index.len();
        visit_tokens(content, |token| {
            if score < max_possible
                && let Some(&idx) = self.index.get(token)
                && seen[idx] != generation
            {
                seen[idx] = generation;
                score += 1;
            }
        });
        score
    }
}

/// Computes `|search_token_set(query) ∩ search_token_set(content)|` by
/// tokenizing both inputs on the fly.
pub fn score_content(query: &str, content: &str) -> usize {
    let compiled = CompiledQuery::from_query(query);
    if compiled.is_empty() {
        return 0;
    }
    let mut seen = vec![0u32; compiled.len()];
    compiled.score_live(content, &mut seen, 1)
}

/// Ranks `(skill_id, content)` pairs against `query` by `(score DESC, skill_id ASC)`,
/// omitting entries with `score == 0` and returning an empty vector when `query`
/// produces no tokens (plan2:D-60, plan2:H1-10).
pub fn search_skill_contents<'a, I>(query: &str, skills: I) -> Vec<SkillSearchMatch<'a>>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let compiled = CompiledQuery::from_query(query);
    if compiled.is_empty() {
        return Vec::new();
    }
    let mut seen = vec![0u32; compiled.len()];
    let mut generation = 0u32;
    let mut matches = Vec::new();
    for (skill_id, content) in skills {
        generation = generation.wrapping_add(1);
        if generation == 0 {
            seen.fill(0);
            generation = 1;
        }
        let score = compiled.score_live(content, &mut seen, generation);
        if score > 0 {
            matches.push(SkillSearchMatch { skill_id, score });
        }
    }
    matches.sort_unstable_by(|a, b| {
        Reverse(a.score)
            .cmp(&Reverse(b.score))
            .then_with(|| a.skill_id.cmp(b.skill_id))
    });
    matches
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn as_pairs<'a>(hits: &[SkillSearchMatch<'a>]) -> Vec<(&'a str, usize)> {
        hits.iter().map(|h| (h.skill_id, h.score)).collect()
    }

    #[test]
    fn golden_combined_zh_en_mixed_queries_match_exact_scores_and_order() {
        let corpus = [
            ("skill-zh", "预算告警检查规则"),
            ("skill-en", "Budget_Alert check rule"),
            ("skill-mixed", "预算budget_alert告警规则check"),
        ];
        let cases: [(&str, &[(&str, usize)]); 7] = [
            ("预算告警", &[("skill-zh", 7), ("skill-mixed", 6)]),
            (
                "BUDGET_ALERT check rule",
                &[("skill-en", 3), ("skill-mixed", 2)],
            ),
            (
                "预算 check",
                &[("skill-mixed", 4), ("skill-zh", 3), ("skill-en", 1)],
            ),
            ("规则", &[("skill-mixed", 3), ("skill-zh", 3)]),
            ("未命中unmatched", &[]),
            ("", &[]),
            ("   ---!!!   ", &[]),
        ];
        for (query, expected) in cases {
            let hits = search_skill_contents(query, corpus.iter().copied());
            assert_eq!(as_pairs(&hits), expected, "query={query:?}");
            // Cross-check every skill score against direct BTreeSet intersection.
            let q_set = search_token_set(query);
            for (skill_id, content) in corpus {
                let c_set = search_token_set(content);
                let direct = score_token_sets(&q_set, &c_set);
                assert_eq!(
                    score_content(query, content),
                    direct,
                    "{query:?}/{skill_id}"
                );
            }
        }
    }

    #[test]
    fn golden_three_corpora_zh_en_mixed_six_queries_each() {
        let zh_corpus = [
            ("zh-a", "记忆召回预算"),
            ("zh-b", "记忆回执校验"),
            ("zh-c", "预算回执校验"),
        ];
        let zh_cases: [(&str, &[(&str, usize)]); 6] = [
            ("记忆召回", &[("zh-a", 7), ("zh-b", 4), ("zh-c", 1)]),
            ("回执校验", &[("zh-b", 7), ("zh-c", 7), ("zh-a", 1)]),
            ("预算", &[("zh-a", 3), ("zh-c", 3)]),
            ("记忆校验", &[("zh-b", 6), ("zh-a", 3), ("zh-c", 3)]),
            ("归档快照", &[]),
            ("", &[]),
        ];
        for (query, expected) in zh_cases {
            let hits = search_skill_contents(query, zh_corpus.iter().copied());
            assert_eq!(as_pairs(&hits), expected, "zh query={query:?}");
        }

        let en_corpus = [
            ("en-a", "rollback_release pointer epoch"),
            ("en-b", "pointer epoch budget_cap"),
            ("en-c", "budget_cap audit_log"),
        ];
        let en_cases: [(&str, &[(&str, usize)]); 6] = [
            ("ROLLBACK_RELEASE pointer", &[("en-a", 2), ("en-b", 1)]),
            ("pointer epoch", &[("en-a", 2), ("en-b", 2)]),
            ("budget_cap audit_log", &[("en-c", 2), ("en-b", 1)]),
            ("budget_cap epoch", &[("en-b", 2), ("en-a", 1), ("en-c", 1)]),
            ("unknown_token", &[]),
            ("   .,;:()   ", &[]),
        ];
        for (query, expected) in en_cases {
            let hits = search_skill_contents(query, en_corpus.iter().copied());
            assert_eq!(as_pairs(&hits), expected, "en query={query:?}");
        }

        let mixed_corpus = [
            ("mix-a", "撤权cleanup_job清理"),
            ("mix-b", "清理cleanup_job验证"),
            ("mix-c", "撤权验证audit"),
        ];
        let mixed_cases: [(&str, &[(&str, usize)]); 6] = [
            (
                "撤权cleanup_job",
                &[("mix-a", 4), ("mix-c", 3), ("mix-b", 1)],
            ),
            ("清理cleanup_job", &[("mix-a", 4), ("mix-b", 4)]),
            ("验证 AUDIT", &[("mix-c", 4), ("mix-b", 3)]),
            ("撤权验证", &[("mix-c", 7), ("mix-a", 3), ("mix-b", 3)]),
            ("无匹配missing", &[]),
            ("", &[]),
        ];
        for (query, expected) in mixed_cases {
            let hits = search_skill_contents(query, mixed_corpus.iter().copied());
            assert_eq!(as_pairs(&hits), expected, "mixed query={query:?}");
        }
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn gen_range(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }

        fn random_text(&mut self, len_units: usize) -> String {
            let mut s = String::new();
            for _ in 0..len_units {
                match self.gen_range(8) {
                    0..=2 => {
                        // ASCII word characters including uppercase, digits, and underscore.
                        let alphabet = b"abcXYZ0129_defUVW";
                        let word_len = 1 + self.gen_range(8);
                        for _ in 0..word_len {
                            s.push(alphabet[self.gen_range(alphabet.len())] as char);
                        }
                    }
                    3..=4 => {
                        // BMP CJK Unified Ideographs (0x4E00..=0x9FFF) and Extension A (0x3400..=0x4DBF).
                        let cp = 0x3400 + self.gen_range(0x9fff - 0x3400 + 1) as u32;
                        if let Some(ch) = char::from_u32(cp) {
                            s.push(ch);
                        }
                    }
                    5 => {
                        // CJK Extension B (0x20000..=0x2FA1F).
                        let cp = 0x20000 + self.gen_range(0x2fa1f - 0x20000 + 1) as u32;
                        if let Some(ch) = char::from_u32(cp) {
                            s.push(ch);
                        }
                    }
                    6 => {
                        // Separators and ASCII punctuation.
                        let seps = [' ', '\t', '\n', '-', '.', '/', ':', ',', '(', ')'];
                        s.push(seps[self.gen_range(seps.len())]);
                    }
                    _ => {
                        // Non-CJK, non-ASCII Unicode characters (should act as separators).
                        let extras = ['é', 'λ', 'д', '—', '。', '，'];
                        s.push(extras[self.gen_range(extras.len())]);
                    }
                }
            }
            s
        }
    }

    #[test]
    fn random_text_prefix_128_equals_search_tokens_and_uncapped_exceeds_128() {
        let mut rng = SplitMix64(0x5eed_cafe_1234_5678);
        let mut saw_over_128 = false;
        for i in 0..150 {
            let units = if i % 5 == 0 {
                260
            } else {
                1 + rng.gen_range(80)
            };
            let text = rng.random_text(units);
            let set = search_token_set(&text);
            let expected = crate::search_tokens(&text);
            let prefix: Vec<String> = set.iter().take(128).cloned().collect();
            assert_eq!(prefix, expected, "mismatch on random sample #{i}");
            if set.len() > 128 {
                saw_over_128 = true;
            }
            // Verify streaming intersection equals full BTreeSet intersection.
            let q_units = 1 + rng.gen_range(30);
            let query = rng.random_text(q_units);
            let q_set = search_token_set(&query);
            assert_eq!(
                score_content(&query, &text),
                score_token_sets(&q_set, &set),
                "score mismatch on random sample #{i}"
            );
        }
        assert!(
            saw_over_128,
            "random corpus must exercise texts exceeding 128 unique tokens"
        );
    }

    #[test]
    fn cjk_boundary_code_points_match_search_tokens_without_truncation() {
        // Check exact inclusive boundaries of 0x3400..=0x9FFF and 0x20000..=0x2FA1F,
        // plus adjacent non-CJK code points (0x33FF, 0xA000, 0x1FFFF, 0x2FA20).
        let text: String = [
            '\u{33ff}',
            '\u{3400}',
            '\u{9fff}',
            '\u{a000}',
            '\u{1ffff}',
            '\u{20000}',
            '\u{2fa1f}',
            '\u{2fa20}',
        ]
        .into_iter()
        .collect();
        let set = search_token_set(&text);
        let expected: BTreeSet<String> = crate::search_tokens(&text).into_iter().collect();
        assert_eq!(set, expected);
        assert!(set.contains("\u{3400}"));
        assert!(set.contains("\u{9fff}"));
        assert!(set.contains("\u{3400}\u{9fff}"));
        assert!(set.contains("\u{20000}"));
        assert!(set.contains("\u{2fa1f}"));
        assert!(set.contains("\u{20000}\u{2fa1f}"));
        assert!(!set.contains("\u{33ff}"));
        assert!(!set.contains("\u{a000}"));
        assert!(!set.contains("\u{1ffff}"));
        assert!(!set.contains("\u{2fa20}"));

        // Verify a 300-word text is not truncated at 128 tokens.
        let long_words: String = (0..300)
            .map(|i| format!("tok_{i:04}"))
            .collect::<Vec<_>>()
            .join(" ");
        let long_set = search_token_set(&long_words);
        assert_eq!(long_set.len(), 300);
        assert_eq!(
            long_set.iter().take(128).cloned().collect::<Vec<_>>(),
            crate::search_tokens(&long_words)
        );
    }

    #[test]
    fn duplicate_query_tokens_in_content_are_counted_once() {
        // Repeated ASCII words in content must count once per distinct query token,
        // never inflating score above a skill matching more distinct query tokens.
        assert_eq!(score_content("budget", "budget budget budget"), 1);
        assert_eq!(
            score_content("budget alert", "budget budget budget budget"),
            1
        );
        let en_hits = search_skill_contents(
            "budget alert",
            [
                ("skill-repeated", "budget budget budget budget"),
                ("skill-distinct", "budget alert"),
            ],
        );
        assert_eq!(
            as_pairs(&en_hits),
            &[("skill-distinct", 2), ("skill-repeated", 1)]
        );

        // Repeated CJK characters and bigrams in content must also count once each.
        // search_token_set("预算") == {"预", "算", "预算"} (3 tokens).
        assert_eq!(score_content("预算", "预算预算预算"), 3);
        let zh_hits = search_skill_contents(
            "预算告警",
            [
                ("skill-zh-repeat", "预算预算预算预算"),
                ("skill-zh-both", "预算告警"),
            ],
        );
        assert_eq!(
            as_pairs(&zh_hits),
            &[("skill-zh-both", 7), ("skill-zh-repeat", 3)]
        );
        for (q, c) in [
            ("budget alert", "budget budget budget budget"),
            ("预算告警", "预算预算预算预算"),
        ] {
            assert_eq!(
                score_content(q, c),
                score_token_sets(&search_token_set(q), &search_token_set(c))
            );
        }
    }

    /// Pure in-memory 1,000-skill microbenchmark (plan2:D-60, plan2:H1-10):
    /// 1,000 contents of 1,365 distinct 3-byte CJK chars (4,095 bytes each),
    /// query of 85 distinct 3-byte CJK chars (255 bytes), live tokenization of
    /// all 1,000 contents + scoring + sorting per sample, >= 100 samples,
    /// P99 <= 200 ms.
    #[test]
    #[ignore]
    fn bench_1000_skills_p99_under_200ms() {
        const SKILL_COUNT: usize = 1_000;
        const CONTENT_CHARS: usize = 1_365;
        const QUERY_CHARS: usize = 85;
        const SAMPLES: usize = 100;
        const CJK_BASE: u32 = 0x4E00;
        const CJK_SPAN: usize = (0x9FFF - 0x4E00 + 1) as usize; // 20,992 distinct 3-byte CJK chars
        const NON_QUERY_SPAN: usize = CJK_SPAN - QUERY_CHARS;

        let query_chars: Vec<char> = (0..QUERY_CHARS)
            .map(|k| char::from_u32(CJK_BASE + k as u32).unwrap())
            .collect();
        let query: String = query_chars.iter().copied().collect();
        assert_eq!(query.chars().count(), QUERY_CHARS);
        assert_eq!(query.len(), QUERY_CHARS * 3);
        assert_eq!(query.chars().collect::<BTreeSet<_>>().len(), QUERY_CHARS);

        let skills: Vec<(String, String)> = (0..SKILL_COUNT)
            .map(|i| {
                let id = format!("skill-{i:04}");
                // Overlap 1..=85 distinct query characters so all 1,000 skills
                // receive varied non-zero scores and participate in sorting,
                // padded with distinct non-query CJK characters to 1,365 total.
                let overlap = 1 + (i % QUERY_CHARS);
                let mut content = String::with_capacity(CONTENT_CHARS * 3);
                for &ch in &query_chars[..overlap] {
                    debug_assert_eq!(ch.len_utf8(), 3);
                    content.push(ch);
                }
                let fill_start = (i * 17) % NON_QUERY_SPAN;
                for k in 0..(CONTENT_CHARS - overlap) {
                    let cp =
                        CJK_BASE + QUERY_CHARS as u32 + ((fill_start + k) % NON_QUERY_SPAN) as u32;
                    let ch = char::from_u32(cp).unwrap();
                    debug_assert_eq!(ch.len_utf8(), 3);
                    content.push(ch);
                }
                assert_eq!(content.chars().count(), CONTENT_CHARS);
                assert_eq!(content.len(), CONTENT_CHARS * 3);
                assert_eq!(
                    content.chars().collect::<BTreeSet<_>>().len(),
                    CONTENT_CHARS
                );
                (id, content)
            })
            .collect();
        let skill_refs: Vec<(&str, &str)> = skills
            .iter()
            .map(|(id, content)| (id.as_str(), content.as_str()))
            .collect();

        // Warm-up run and sanity check that all 1,000 skills match and are sorted.
        let warm = search_skill_contents(&query, skill_refs.iter().copied());
        assert_eq!(warm.len(), SKILL_COUNT);
        assert_eq!(warm[0].score, QUERY_CHARS + (QUERY_CHARS - 1));
        assert_eq!(warm[SKILL_COUNT - 1].score, 1);

        let mut durations_us = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let t0 = Instant::now();
            let hits = search_skill_contents(&query, skill_refs.iter().copied());
            let elapsed = t0.elapsed();
            std::hint::black_box(&hits);
            durations_us.push(elapsed.as_micros());
        }
        durations_us.sort_unstable();
        let p50_ms = durations_us[SAMPLES / 2] as f64 / 1000.0;
        let p99_idx = ((SAMPLES * 99).div_ceil(100)).saturating_sub(1);
        let p99_ms = durations_us[p99_idx] as f64 / 1000.0;
        let max_ms = durations_us[SAMPLES - 1] as f64 / 1000.0;
        eprintln!(
            "search_token_set 1000-skill bench ({SAMPLES} samples): p50={p50_ms:.2}ms p99={p99_ms:.2}ms max={max_ms:.2}ms hits={}",
            warm.len()
        );
        assert!(
            p99_ms <= 200.0,
            "P99 {p99_ms:.2}ms exceeded 200ms threshold"
        );
    }
}
