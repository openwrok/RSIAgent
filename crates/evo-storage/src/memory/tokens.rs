//! `memory_tokens_v1` (plan2:AM-13): the splitting rules of
//! `evo_core::search_tokens`, keeping term frequencies and every term.
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryTokens {
    /// Occurrences of each term.
    pub terms: BTreeMap<String, u32>,
    /// Total number of tokens, the document length.
    pub doc_len: u32,
}

impl MemoryTokens {
    fn add(&mut self, term: String) {
        let count = self.terms.entry(term).or_default();
        *count = count.saturating_add(1);
        self.doc_len = self.doc_len.saturating_add(1);
    }
}

/// ASCII letters, digits and `_` form lower-cased words; each CJK character
/// yields itself and, after another CJK character, the adjacent pair.
pub fn memory_tokens_v1(text: &str) -> MemoryTokens {
    let mut out = MemoryTokens::default();
    let mut word = String::new();
    let mut previous = None;
    for c in text.chars() {
        if matches!(c as u32, 0x3400..=0x9fff | 0x20000..=0x2fa1f) {
            if !word.is_empty() {
                out.add(std::mem::take(&mut word));
            }
            out.add(c.to_string());
            if let Some(p) = previous {
                out.add(format!("{p}{c}"));
            }
            previous = Some(c);
        } else {
            previous = None;
            if c.is_ascii_alphanumeric() || c == '_' {
                word.push(c.to_ascii_lowercase());
            } else if !word.is_empty() {
                out.add(std::mem::take(&mut word));
            }
        }
    }
    if !word.is_empty() {
        out.add(word);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use evo_core::search_tokens;

    fn terms(tokens: &MemoryTokens) -> Vec<(&str, u32)> {
        tokens.terms.iter().map(|(t, n)| (t.as_str(), *n)).collect()
    }

    #[test]
    fn counts_every_occurrence_of_words_and_cjk_grams() {
        let tokens = memory_tokens_v1("Run_1 run_1, 中文中 é x2");
        assert_eq!(
            terms(&tokens),
            [
                ("run_1", 2),
                ("x2", 1),
                ("中", 2),
                ("中文", 1),
                ("文", 1),
                ("文中", 1),
            ]
        );
        assert_eq!(tokens.doc_len, 8);
        assert_eq!(memory_tokens_v1(" -é ").doc_len, 0);
    }

    #[test]
    fn keeps_more_than_128_distinct_terms() {
        let text: String = (0..300).map(|i| format!("w{i:03} w{i:03} ")).collect();
        let tokens = memory_tokens_v1(&text);
        assert_eq!(tokens.terms.len(), 300);
        assert_eq!(tokens.doc_len, 600);
    }

    #[test]
    fn splits_exactly_like_search_tokens() {
        for text in [
            "Foo_Bar foo-bar a.b:c/d 42",
            "读写 cache 读写",
            "𠀀𠀁 mixed中text",
            "tab\tnew\nline  é café",
            "ㄅ한글かな",
            "",
        ] {
            let ours: Vec<String> = memory_tokens_v1(text).terms.into_keys().collect();
            assert_eq!(ours, search_tokens(text), "{text:?}");
        }
    }

    #[test]
    fn search_tokens_still_deduplicates_sorts_and_stops_at_128() {
        assert_eq!(
            search_tokens("Beta alpha beta 中文"),
            ["alpha", "beta", "中", "中文", "文"]
        );
        let text: String = (0..200).rev().map(|i| format!("w{i:03} ")).collect();
        let tokens = search_tokens(&text);
        assert_eq!(tokens.len(), 128);
        assert_eq!(tokens[0], "w000");
        assert_eq!(tokens[127], "w127");
    }
}
