//! Stripping of echoed wrappers from ingested events (plan2:AM-32, plan2:A1-11).
use evo_engine::memory_extract::echo::{
    EchoField, EchoSpan, StrippedEvent, correction_body_has_wrapper, echo_spans_json, strip_diff,
    strip_event,
};
use evo_engine::memory_extract::prepare::{DiffInput, Prepared, prepare};
use evo_storage::memory::signal::nfkc_folded;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const VECTORS: &str =
    include_str!("../../../docs/phase2/norms/n5-memory-manage-ops/vectors/echo-stripping.json");
const PREFIXES: [&str; 6] = [
    "<rsia_memory_context",
    "<rsia_skill_context",
    "<rsia_notice",
    "</rsia_memory_context",
    "</rsia_skill_context",
    "</rsia_notice",
];

fn group(name: &str) -> Vec<Value> {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let cases = vectors[name].as_array().unwrap().clone();
    assert!(!cases.is_empty(), "{name}");
    cases
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn field(name: &str) -> EchoField {
    serde_json::from_value(json!(name)).unwrap()
}

fn one(input: &str) -> StrippedEvent {
    strip_event(3, &[(EchoField::Content, input)])
}

fn output(input: &str) -> String {
    one(input).fields.remove(0).1
}

fn wrapper(name: &str, body: &str) -> String {
    let digest = evo_core::hash(body.as_bytes());
    format!("<{name} watermark=\"rsia-derived:{digest}\">{body}</{name}>")
}

fn has_tag(value: &str) -> bool {
    let folded: String = nfkc_folded(value).collect();
    PREFIXES.iter().any(|prefix| folded.contains(prefix))
}

fn check(case: &Value, got: &StrippedEvent) {
    let name = &case["name"];
    assert_eq!(json!(got.gap_reasons), case["gap_reasons"], "{name}");
    assert_eq!(json!(got.spans), case["echo_spans_json"], "{name}");
}

#[test]
fn single_field_vectors() {
    for group_name in ["cases", "splice_cases"] {
        for case in group(group_name) {
            let index = case["event_index"].as_u64().unwrap();
            let name = field(text(&case["field"]));
            let got = strip_event(index, &[(name, text(&case["input"]))]);
            assert_eq!(got.fields, [(name, text(&case["output"]).to_owned())]);
            check(&case, &got);
        }
    }
}

#[test]
fn multi_field_vectors() {
    for case in group("multi_field_cases") {
        // The caller's field order must not decide the order of the spans.
        let inputs: Vec<(EchoField, &str)> = case["fields"]
            .as_object()
            .unwrap()
            .iter()
            .rev()
            .map(|(name, value)| (field(name), text(value)))
            .collect();
        let got = strip_event(case["event_index"].as_u64().unwrap(), &inputs);
        for ((name, stripped), (input_name, _)) in got.fields.iter().zip(&inputs) {
            assert_eq!(name, input_name);
            let key = json!(name);
            assert_eq!(stripped, text(&case["output"][text(&key)]));
        }
        assert_eq!(got.fields.len(), inputs.len());
        check(&case, &got);
    }
}

#[test]
fn diff_vectors() {
    for case in group("diff_cases") {
        let name = &case["name"];
        let input = text(&case["input"]);
        let got = strip_diff(input);
        assert_eq!(got.text, text(&case["output"]), "{name}");
        assert_eq!(json!(got.changed), case["changed"], "{name}");
        if got.changed {
            assert_eq!(
                json!(evo_core::hash(input.as_bytes())),
                case["original_patch_sha256"]
            );
            assert_eq!(
                json!(evo_core::hash(got.text.as_bytes())),
                case["redacted_patch_sha256"]
            );
            assert_eq!(case["exact_replayable"], 0);
        }
    }
}

#[test]
fn truncation_vectors() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let cases = vectors["truncation"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let count = case["input_repeat"]["count"].as_u64().unwrap() as usize;
        let input = text(&case["input_repeat"]["unit"]).repeat(count);
        let got = strip_event(
            case["event_index"].as_u64().unwrap(),
            &[(field(text(&case["field"])), &input)],
        );
        assert_eq!(got.fields[0].1, text(&case["output"]));
        let (serialized, truncated) = echo_spans_json(&got.spans).unwrap();
        assert_eq!(json!(truncated), case["echo_spans_truncated"]);
        assert_eq!(json!(serialized.len()), case["serialized_bytes"]);
        assert_eq!(
            json!(evo_core::hash(serialized.as_bytes())),
            case["serialized_sha256"]
        );
        let kept: Vec<Value> = serde_json::from_str(&serialized).unwrap();
        assert_eq!(json!(kept.len()), case["kept_elements"]);
        assert_eq!(kept.first(), Some(&case["first_element"]));
        assert_eq!(kept.last(), Some(&case["last_element"]));
    }
}

#[test]
fn spans_json_limit_is_inclusive() {
    let span = |offset| EchoSpan {
        event_index: 0,
        field: EchoField::Path,
        length: 1,
        offset,
        watermark_sha256: None,
    };
    assert_eq!(echo_spans_json(&[]).unwrap(), ("[]".into(), false));
    let size = |spans: &[EchoSpan]| serde_json::to_string(spans).unwrap().len();
    // Grow one offset digit at a time until the array is exactly at the limit.
    let mut spans = Vec::new();
    while size(&spans) < 16_000 {
        spans.push(span(1));
    }
    spans.push(span(1));
    let mut index = 0;
    while size(&spans) < 16_384 {
        let room = 16_384 - size(&spans);
        spans[index].offset = 10_usize.pow(room.min(9) as u32);
        index += 1;
    }
    let (serialized, truncated) = echo_spans_json(&spans).unwrap();
    assert_eq!((serialized.len(), truncated), (16_384, false));
    spans[0].offset *= 10;
    let (serialized, truncated) = echo_spans_json(&spans).unwrap();
    assert!(serialized.len() < 16_384 && truncated);
}

#[test]
fn correction_body_vectors() {
    for case in group("correction_body") {
        let refused = !case["error_code"].is_null();
        assert_eq!(
            correction_body_has_wrapper(text(&case["input"])),
            refused,
            "{}",
            case["name"]
        );
    }
    assert!(correction_body_has_wrapper("﹤／ＲＳＩＡ＿x"));
    assert!(!correction_body_has_wrapper("<\u{338}rsia_x </ rsia_x"));
}

#[test]
fn normalisation_is_applied_to_the_whole_text() {
    // `<` and a combining solidus compose to one character, so this is no tag.
    let composed = "a <\u{338}rsia_notice> b";
    assert_eq!(output(composed), composed);
    let accented = "<rsia_notice\u{301}";
    assert_eq!(output(accented), accented);
    // A long s and a small less-than sign do normalise into a tag.
    assert_eq!(output("a ﹤rſia_notice> b"), "a ");
    assert_eq!(output("a <／rsia_notice> b"), "a ");
}

#[test]
fn offsets_are_original_bytes_after_length_changing_normalisation() {
    let before = "ﬃ½㍿e\u{301}\u{338}한\u{1100}\u{1161}|";
    let input = format!("{before}＜ｒｓｉａ＿ｎｏｔｉｃｅ> tail");
    let got = one(&input);
    assert_eq!(got.fields[0].1, before);
    assert_eq!(got.spans[0].offset, before.len());
    assert_eq!(got.spans[0].length, input.len() - before.len());
}

#[test]
fn every_character_that_normalises_to_an_angle_bracket_is_seen() {
    for c in '\0'..=char::MAX {
        if nfkc_folded(c.encode_utf8(&mut [0; 4])).any(|f| f == '<') {
            assert_eq!(output(&format!("{c}rsia_notice")), "", "{c:?}");
        }
    }
}

#[test]
fn wrapper_boundaries() {
    let removed = |input: String| {
        let got = one(&format!("a{input}b"));
        assert_eq!(got.fields[0].1, "ab", "{input:?}");
        assert!(got.gap_reasons.is_empty());
    };
    let dropped = |input: String| {
        let got = one(&format!("a{input}b"));
        assert_eq!(got.fields[0].1, "a", "{input:?}");
        assert_eq!(got.gap_reasons, ["echo_residual:3"]);
    };
    // Only the tag format and the digest decide, whatever the body holds.
    removed(wrapper("rsia_notice", "x"));
    removed(wrapper("rsia_notice", ""));
    removed(wrapper("rsia_notice", "\r\nx\r\n"));
    removed(wrapper("rsia_notice", "\n<rsia_notice>\n"));
    removed(wrapper("rsia_memory_context", "\n</rsia_notice>\n"));
    // Line endings rewritten after the digest was taken.
    dropped(wrapper("rsia_notice", "\nx\n").replace('\n', "\r\n"));
    // A closing tag of another kind does not close.
    dropped(wrapper("rsia_notice", "\nx\n").replace("</rsia_notice>", "</rsia_skill_context>"));
    // The first closing tag of the same name closes.
    dropped(wrapper("rsia_notice", "\n</rsia_notice>\n"));
    // The opening tag is matched byte for byte.
    dropped(wrapper("rsia_notice", "\nx\n").replace(" watermark", "  watermark"));
}

#[test]
fn residuals_in_two_fields_give_the_event_one_gap() {
    let got = strip_event(
        3,
        &[
            (EchoField::Content, "a<rsia_notice> b"),
            (EchoField::Command, "c</rsia_notice> d"),
        ],
    );
    // Every residual has its span; the gap names the event, not the field.
    let spans: Vec<_> = got.spans.iter().map(|s| (s.field, s.offset)).collect();
    assert_eq!(spans, [(EchoField::Command, 1), (EchoField::Content, 1)]);
    assert_eq!(got.gap_reasons, ["echo_residual:3"]);
}

#[test]
fn a_residual_right_after_a_wrapper_starts_behind_it() {
    let first = wrapper("rsia_notice", "\nx\n");
    let got = one(&format!("a{first}<rsia_notice> b"));
    assert_eq!(got.fields[0].1, "a");
    assert_eq!(got.spans.len(), 2);
    assert_eq!(got.spans[1].offset, 1 + first.len());
}

#[test]
fn a_lone_close_drops_the_whole_diff_section() {
    let second = "diff --git a/b b/b\n+y\n";
    let paired = wrapper("rsia_notice", "\nx\n");
    let input = format!("diff --git a/a b/a\n{paired}\n </rsia_notice>\n{second}");
    let got = strip_diff(&input);
    assert_eq!((got.text.as_str(), got.changed), (second, true));
    // A removed wrapper alone leaves the section.
    let got = strip_diff(&format!("diff --git a/a b/a\n{paired}\n{second}"));
    assert_eq!(got.text, format!("diff --git a/a b/a\n\n{second}"));
}

#[test]
fn large_inputs_take_linear_work() {
    let digest = "0".repeat(64);
    let open = format!("<rsia_notice watermark=\"rsia-derived:{digest}\">\n");
    let inputs = [
        open.repeat(30_000),
        format!("{}</rsia_notice>", open.repeat(30_000)),
        "<rsia_notice watermark=\"rsia-derived:".repeat(80_000),
        "<rsia_notic ".repeat(250_000),
        wrapper("rsia_notice", "\nx\n").repeat(30_000),
        format!(
            "<<<<<<<<<<<<<<<<<<<<<<<<{}",
            "\u{301}\u{316}".repeat(750_000)
        ),
        "<".repeat(3 << 20),
    ];
    // Quadratic scans of these inputs need far longer than this bound.
    let start = Instant::now();
    for input in &inputs {
        assert!(input.len() > 2 << 20);
        assert!(!has_tag(&output(input)));
        strip_diff(input);
    }
    assert!(start.elapsed() < Duration::from_secs(120));
}

#[test]
fn generated_inputs_never_leave_a_tag() {
    let pieces = [
        "<",
        "＜",
        "﹤",
        "/",
        "／",
        "rsia_",
        "ＲＳＩＡ_",
        "memory_context",
        "skill_context",
        "notice",
        " watermark=\"rsia-derived:",
        "0123456789abcdef",
        "\">",
        ">",
        "\n",
        "\r",
        "\u{338}",
        "\u{301}",
        "ſ",
        "中",
        "😀",
        " ",
        "x",
        "diff --git ",
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    for _ in 0..20_000 {
        let mut input = String::new();
        for _ in 0..next(24) {
            match next(8) {
                0 => input.push_str(&wrapper("rsia_notice", pieces[next(pieces.len())])),
                1 => input.push_str("<rsia_notice"),
                _ => input.push_str(pieces[next(pieces.len())]),
            }
        }
        let got = output(&input);
        assert!(!has_tag(&got), "{input:?} -> {got:?}");
        let diff = strip_diff(&input);
        assert!(!has_tag(&diff.text), "{input:?} -> {:?}", diff.text);
        assert_eq!(diff.changed, diff.text != input);
        if !input.contains(['<', '＜', '﹤']) {
            assert_eq!(got, input);
            assert_eq!(diff.text, input);
        }
    }
}

fn prepared_content(content: &str) -> Prepared {
    let event = json!({"event_index": 0, "kind": "tool_result", "role": null,
        "tool_class": "exec", "call_id": null, "command": null, "path": null,
        "outcome": null, "exit_code": null, "content": content});
    prepare(&[serde_json::from_value(event).unwrap()], None).unwrap()
}

const KEY_LINE: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";

#[test]
fn a_secret_seen_only_before_stripping_does_not_survive_it() {
    // The line that opens the key goes with the echo; the rest alone matches
    // no rule.
    let opening = wrapper("rsia_notice", "-----BEGIN PRIVATE KEY-----");
    let rest = format!("{KEY_LINE}\n-----END PRIVATE KEY-----");
    assert!(prepared_content(&rest).tripwire_hits.is_empty());
    let got = prepared_content(&format!("{opening}\n{rest}"));
    let content = got.events[0].content.as_deref().unwrap();
    assert!(!content.contains(KEY_LINE), "{content}");

    let diff = format!(
        "diff --git a/k b/k\n--- a/k\n+++ b/k\n@@ -0,0 +1,3 @@\n+{opening}\n+{KEY_LINE}\n\
         +-----END PRIVATE KEY-----\n"
    );
    let input = DiffInput {
        diff: &diff,
        exact_replayable: true,
    };
    let got = prepare(&[], Some(input)).unwrap().diff.unwrap().text;
    assert!(!got.contains(KEY_LINE), "{got}");
}

#[test]
fn touching_secrets_stay_two_hits() {
    let got = prepared_content(&format!(
        "-----BEGIN PRIVATE KEY-----\n{KEY_LINE}\n-----END PRIVATE KEY-----AKIA{}",
        "A1".repeat(8)
    ));
    assert_eq!(
        got.events[0].content.as_deref(),
        Some("[REDACTED:private_key][REDACTED:aws_access_key]")
    );
    let hits: Vec<(&str, u32)> = got.tripwire_hits.into_iter().collect();
    assert_eq!(hits, [("aws_access_key", 1), ("private_key", 1)]);
}
