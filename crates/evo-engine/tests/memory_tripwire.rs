//! Tripwire detection and redaction (plan2:AM-11, plan2:D-38, plan2:D-64,
//! plan2:A1-05). Every credential here is assembled at run time.
use evo_engine::memory_extract::prepare::{
    DiffInput, EventKind, Prepared, ToolClass, TraceEvent, prepare,
};
use evo_engine::memory_extract::tripwire::{Class, detect, parse_rules, rules};
use std::time::{Duration, Instant};

/// Mixed characters, so that it passes any length and entropy threshold.
fn random(n: usize) -> String {
    "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz"
        .chars()
        .cycle()
        .take(n)
        .collect()
}

fn upper(n: usize) -> String {
    random(n).to_uppercase()
}

fn pem(end: bool) -> String {
    let dashes = "-".repeat(5);
    let mut out = format!(
        "{dashes}BEGIN RSA PRIVATE {}{dashes}\n{}\n{}==",
        "KEY",
        random(64),
        random(40)
    );
    if end {
        out.push_str(&format!("\n{dashes}END RSA PRIVATE {}{dashes}", "KEY"));
    }
    out
}

/// (rule, text, the part that must not survive)
fn secrets() -> Vec<(&'static str, String, String)> {
    let mut out: Vec<(&str, String, String)> = Vec::new();
    let mut whole = |rule, secret: String| out.push((rule, format!("a {secret} b"), secret));
    whole("private_key", pem(true));
    whole("private_key", pem(false));
    whole("aws_access_key", format!("AKIA{}", upper(16)));
    whole("aws_access_key", format!("ASIA{}", upper(16)));
    whole("google_api_key", format!("AIza{}", random(35)));
    for letter in ["p", "o", "u", "s", "r"] {
        whole("github_token", format!("gh{letter}_{}", random(36)));
    }
    whole("github_token", format!("github_{}_{}", "pat", random(60)));
    for kind in ["pat", "dt", "rt"] {
        whole("gitlab_token", format!("gl{kind}-{}", random(20)));
    }
    let part = |n| format!("ey{}{}", "J", random(n));
    whole("jwt", format!("{}.{}.{}", part(10), part(20), random(30)));

    let value = random(24);
    let mut with = |rule, before: &str, after: &str| {
        out.push((rule, format!("{before}{value}{after}"), value.clone()));
    };
    with("azure_account_key", "x;AccountKey=", ";y");
    for scheme in ["Bearer", "Basic", "token"] {
        with(
            "authorization_header",
            &format!("Authorization: {scheme} "),
            "",
        );
    }
    with(
        "authorization_header",
        "{\"authorization\": \"Bearer ",
        "\"}",
    );
    with(
        "url_password",
        "git clone https://me:",
        "@example.com/r.git",
    );
    with("assignment_unquoted", "export API_KEY=", " && make");
    with("assignment_unquoted", "client_secret: ", "");
    with("assignment_unquoted", "Password = ", "");
    with("assignment_unquoted", "RSIA_HOST_TOKEN=", "");
    with("assignment_double_quoted", "{\"access_token\": \"", "\"}");
    with("assignment_double_quoted", "{\\\"apiKey\\\": \\\"", "\\\"}");
    with("assignment_double_quoted", "env[\"API_KEY\"] = \"", "\"");
    with("assignment_double_quoted", "let token: &str = \"", "\";");
    with("assignment_single_quoted", "password: '", "'");
    out
}

fn rubric() -> Vec<(&'static str, String)> {
    vec![
        ("rubric_f2p", "FAIL_TO_PASS".into()),
        ("rubric_p2p", "pass_to_pass".into()),
        ("rubric_grader_field", "grader_receipt_digest".into()),
        ("rubric_grader_field", "oracle_digest".into()),
        ("rubric_grader_field", "hidden_tests_sha256".into()),
        ("rubric_hidden_test_path", "eval/grader/check.py".into()),
        (
            "rubric_hidden_test_path",
            "eval/tasks/c-a/s1/hidden/t.rs".into(),
        ),
        ("rubric_hidden_test_path", "hidden_tests/test_a.py".into()),
        ("rubric_gold_marker", "oracle_solution:".into()),
        ("rubric_gold_marker", "GROUND_TRUTH:".into()),
        ("rubric_gold_marker", "gold patch".into()),
    ]
}

fn event(kind: EventKind) -> TraceEvent {
    TraceEvent {
        event_index: 0,
        kind,
        role: None,
        tool_class: Some(ToolClass::Exec),
        call_id: Some("a".into()),
        command: None,
        path: None,
        outcome: None,
        exit_code: None,
        content: None,
    }
}

fn run(content: &str) -> Prepared {
    let event = TraceEvent {
        content: Some(content.into()),
        ..event(EventKind::ToolResult)
    };
    prepare(&[event], None).unwrap()
}

fn redacted(content: &str) -> String {
    run(content).events.remove(0).content.unwrap()
}

fn assert_clean(text: &str) {
    assert!(detect(text).unwrap().is_empty(), "{text:?}");
}

#[test]
fn each_secret_is_found_and_replaced_in_all_four_places() {
    for (rule, text, secret) in secrets() {
        let event = TraceEvent {
            content: Some(text.clone()),
            command: Some(text.clone()),
            path: Some(text.clone()),
            ..event(EventKind::ToolResult)
        };
        let diff = DiffInput {
            diff: &text,
            exact_replayable: true,
        };
        let got = prepare(&[event], Some(diff)).unwrap();
        assert_eq!(got.tripwire_hits.get(rule), Some(&4), "{rule}: {text}");
        assert_eq!(got.tripwire_hits.len(), 1, "{rule}: {got:?}");
        let prepared = &got.events[0];
        let diff = got.diff.as_ref().unwrap();
        for out in [
            prepared.content.as_deref().unwrap(),
            prepared.command.as_deref().unwrap(),
            prepared.path.as_deref().unwrap(),
            &diff.text,
        ] {
            assert!(out.contains(&format!("[REDACTED:{rule}]")), "{out}");
            assert!(!out.contains(&secret), "{rule}: {out}");
            assert_clean(out);
        }
        assert!(!format!("{got:?}").contains(&secret), "{rule}");
    }
}

#[test]
fn only_the_value_is_replaced_where_the_rule_names_one() {
    let value = random(24);
    assert_eq!(
        redacted(&format!("Authorization: Bearer {value}!")),
        "Authorization: Bearer [REDACTED:authorization_header]!"
    );
    assert_eq!(
        redacted(&format!("postgres://u:{value}@db/x")),
        "postgres://u:[REDACTED:url_password]@db/x"
    );
}

#[test]
fn a_private_key_is_replaced_through_its_end_or_its_base64_block() {
    for text in [pem(true), pem(false)] {
        assert_eq!(redacted(&text), "[REDACTED:private_key]");
    }
    let in_diff = format!("+{}\n context", pem(true).replace('\n', "\n+"));
    assert_eq!(redacted(&in_diff), "+[REDACTED:private_key]\n context");
    let removed = format!("-{}\n context", pem(false).replace('\n', "\n-"));
    assert_eq!(redacted(&removed), "-[REDACTED:private_key]\n context");
    let escaped = format!("\"{}\" ok", pem(true).replace('\n', "\\n"));
    assert_eq!(redacted(&escaped), "\"[REDACTED:private_key]\" ok");
}

#[test]
fn rubric_material_is_replaced() {
    for (rule, text) in rubric() {
        let hits = detect(&text).unwrap();
        assert_eq!(hits.len(), 1, "{text}");
        assert_eq!((hits[0].rule_id, hits[0].class), (rule, Class::Rubric));
        let out = redacted(&format!("see {text} here"));
        assert!(out.contains(&format!("[REDACTED:{rule}]")), "{out}");
        assert_clean(&out);
    }
}

#[test]
fn every_rule_has_a_hit_and_a_near_miss_that_passes() {
    let dashes = "-".repeat(5);
    let near = [
        ("private_key", format!("{dashes}BEGIN PUBLIC KEY{dashes}")),
        ("aws_access_key", format!("AKIA{}", upper(15))),
        ("google_api_key", format!("AIza{}", random(34))),
        ("azure_account_key", "AccountKey=short".into()),
        ("github_token", format!("ghp_{}", random(35))),
        ("gitlab_token", format!("glpat-{}", random(19))),
        ("jwt", format!("ey{}.{}", "Jhbcdef", random(10))),
        ("authorization_header", "Authorization: Bearer $T".into()),
        (
            "url_password",
            "http://host:8080/a@b and ssh://git@host/r".into(),
        ),
        ("assignment_double_quoted", "token = \"short\"".into()),
        (
            "assignment_single_quoted",
            format!("secret = '{}'", "a".repeat(20)),
        ),
        ("assignment_unquoted", "password=aaaaaaaaaaaa".into()),
        ("assignment_unquoted", "set KEY= in your environment".into()),
        ("assignment_unquoted", "fn f(token: string)".into()),
        (
            "assignment_unquoted",
            "use memory::tokens::memory_tokens_v1;".into(),
        ),
        (
            "assignment_unquoted",
            "if token == expected_value {}".into(),
        ),
        ("", "commit 3e0af9056b3c6d9f7a8986f2c59e9363184b03aa".into()),
        ("", "id 123e4567-e89b-42d3-a456-426614174000".into()),
        ("rubric_f2p", "fail to pass".into()),
        ("rubric_p2p", "pass to pass".into()),
        ("rubric_grader_field", "grader_uid".into()),
        (
            "rubric_hidden_test_path",
            "src/hidden_file.rs eval/pools/a.py".into(),
        ),
        ("rubric_gold_marker", "golden file; the answer is 4".into()),
    ];
    for (rule, text) in &near {
        assert_eq!(detect(text).unwrap(), [], "{rule}: {text}");
        assert_eq!(&redacted(text), text);
    }
    for rule in rules().unwrap() {
        let id = rule.rule_id.as_str();
        assert!(near.iter().any(|(r, _)| *r == id), "no near miss: {id}");
        let hit =
            secrets().iter().any(|(r, ..)| *r == id) || rubric().iter().any(|(r, _)| *r == id);
        assert!(hit, "no hit: {id}");
    }
}

#[test]
fn no_rule_matches_a_marker() {
    for rule in rules().unwrap() {
        let marker = format!("[REDACTED:{}]", rule.rule_id);
        for text in [
            marker.clone(),
            format!("TOKEN={marker}"),
            format!("password: \"{marker}\""),
            format!("secret = '{marker}'"),
            format!("Authorization: Bearer {marker}"),
            format!("https://u:{marker}@host"),
            format!("{marker}: {marker}"),
        ] {
            assert_clean(&text);
        }
    }
}

#[test]
fn overlapping_hits_become_one_range_named_by_the_first() {
    let token = format!("ghp_{}", random(36));
    // Both start at the value: the earlier rule names it.
    let text = format!("TOKEN={token}");
    let hits = detect(&text).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(
        (hits[0].rule_id, hits[0].range.clone()),
        ("github_token", 6..text.len())
    );
    // The assignment starts earlier.
    let hits = detect(&format!("TOKEN=x.{token}")).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "assignment_unquoted");
    // A hit inside a character widens to the whole of it.
    let text = format!("TOKEN={}é", random(10));
    assert_eq!(redacted(&text), "TOKEN=[REDACTED:assignment_unquoted]");
}

fn wrapper(body: &str) -> String {
    let digest = evo_core::hash(body.as_bytes());
    format!("<rsia_notice watermark=\"rsia-derived:{digest}\">{body}</rsia_notice>")
}

#[test]
fn detection_sees_the_original_bytes_and_output_holds_neither() {
    let token = format!("ghp_{}", random(36));
    let got = run(&format!("a{}b", wrapper(&token)));
    assert_eq!(got.tripwire_hits.get("github_token"), Some(&1));
    assert_eq!(got.echo_spans.len(), 1);
    assert_eq!(got.events[0].content.as_deref(), Some("ab"));
}

#[test]
fn the_surviving_part_of_a_hit_and_a_joined_secret_are_redacted() {
    // The hit begins outside the wrapper and ends inside it.
    let head = random(20);
    let text = format!("TOKEN={head}{}", wrapper("x"));
    assert_eq!(redacted(&text), "TOKEN=[REDACTED:assignment_unquoted]");
    let dashes = "-".repeat(5);
    let text = format!("{dashes}BEGIN PRIVATE KEY{dashes}{}\n{head}", wrapper("x"));
    assert_eq!(redacted(&text), "[REDACTED:private_key]");
    // Neither half matches until the wrapper between them is gone.
    let token = format!("ghp_{}", random(36));
    let (left, right) = token.split_at(10);
    let got = run(&format!("{left}{}{right}", wrapper("x")));
    assert!(got.tripwire_hits.is_empty());
    assert_eq!(
        got.events[0].content.as_deref(),
        Some("[REDACTED:github_token]")
    );
}

#[test]
fn a_diff_records_digests_only_when_bytes_changed() {
    let clean = "diff --git a/x b/x\n+let a = 1;\n";
    let got = |diff, exact_replayable| {
        let input = DiffInput {
            diff,
            exact_replayable,
        };
        prepare(&[], Some(input)).unwrap().diff.unwrap()
    };
    let kept = got(clean, true);
    assert_eq!(kept.text, clean);
    assert!(kept.exact_replayable);
    assert_eq!(kept.original_patch_sha256, evo_core::hash(clean.as_bytes()));
    assert_eq!(kept.redacted_patch_sha256, None);
    assert!(!got(clean, false).exact_replayable);

    let secret = format!("{clean}+TOKEN={}\n", random(30));
    let echoed = format!("{clean}+{}\n", wrapper("x"));
    for diff in [&secret, &echoed] {
        let out = got(diff, true);
        assert_ne!(&out.text, diff);
        assert!(!out.exact_replayable);
        assert_eq!(out.original_patch_sha256, evo_core::hash(diff.as_bytes()));
        assert_eq!(
            out.redacted_patch_sha256,
            Some(evo_core::hash(out.text.as_bytes()))
        );
    }
}

#[test]
fn a_hit_in_a_later_diff_section_keeps_its_place_after_a_dropped_one() {
    let token = random(30);
    let diff = format!(
        "diff --git a/x b/x\n+</rsia_notice>\ndiff --git a/y b/y\n+<rsia_notice x\ndiff --git a/z b/z\n+TOKEN={token} é\n"
    );
    let input = DiffInput {
        diff: &diff,
        exact_replayable: true,
    };
    let got = prepare(&[], Some(input)).unwrap().diff.unwrap();
    assert_eq!(
        got.text,
        "diff --git a/y b/y\n+\ndiff --git a/z b/z\n+TOKEN=[REDACTED:assignment_unquoted] é\n"
    );
}

#[test]
fn the_same_input_gives_the_same_bytes() {
    let text: String = secrets().iter().map(|(_, t, _)| format!("{t}\n")).collect();
    let first = format!("{:?}", run(&text));
    let first_text = redacted(&text);
    for _ in 0..100 {
        assert_eq!(format!("{:?}", run(&text)), first);
        assert_eq!(redacted(&text), first_text);
    }
    assert_clean(&first_text);
}

#[test]
fn a_rule_file_with_anything_unexpected_is_refused() {
    let rule = "[[rule]]\nrule_id = 'a_1'\nclass = 'secret'\npattern = 'x'\n";
    assert_eq!(parse_rules(rule).unwrap().len(), 1);
    assert_eq!(
        parse_rules(&format!("{rule}min_entropy = 2.5\n"))
            .unwrap()
            .len(),
        1
    );
    for bad in [
        format!("{rule}extra = 'y'\n"),
        format!("{rule}class = 'secret'\n"),
        format!("{rule}{rule}"),
        format!("{rule}min_entropy = 'a'\n"),
        rule.replace("a_1", "A-1"),
        rule.replace("secret", "other"),
        rule.replace("'x'", "'('"),
        rule.replace("pattern = 'x'\n", ""),
        "rule_id = 'a'\n".into(),
        String::new(),
    ] {
        assert!(parse_rules(&bad).is_err(), "{bad}");
    }
}

#[test]
fn hostile_input_is_handled_in_near_linear_time() {
    let dashes = "-".repeat(5);
    let units = [
        format!("{dashes}BEGIN PRIVATE KEY{dashes}\n"),
        "key".into(),
        "token=".into(),
        "password: \"".into(),
        "://a:".into(),
        format!("ey{}", "J"),
        "é\\'\"<[REDACTED:".into(),
    ];
    let start = Instant::now();
    for unit in units {
        let text = unit.repeat(200_000 / unit.len());
        assert_clean(&redacted(&text));
    }
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "{:?}",
        start.elapsed()
    );
}
