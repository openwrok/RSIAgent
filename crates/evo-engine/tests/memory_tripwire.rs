//! Tripwire detection and redaction (plan2:AM-11, plan2:D-38, plan2:D-64,
//! plan2:A1-05). Every credential here is assembled at run time.
use evo_engine::memory_extract::prepare::{
    DiffInput, EventKind, Prepared, ToolClass, TraceEvent, prepare,
};
use evo_engine::memory_extract::tripwire::{
    Class, detect, detect_corroborated_rubric, parse_rules, rules,
};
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
    whole("aws_access_key", format!("ABIA{}", upper(16)));
    whole("aws_access_key", format!("ACCA{}", upper(16)));
    whole("aws_access_key", format!("A3T9{}", upper(16)));
    whole("docker_pat", format!("dckr_pat_{}", random(27)));
    whole(
        "dynatrace_token",
        format!("dt0c01.{}.{}", upper(24), upper(64)),
    );
    whole("databricks_token", format!("dapi{}", "a1b2c3d4".repeat(4)));
    whole("azure_client_secret", format!("36S8Q~{}", random(31)));
    whole("stripe_key", format!("s{}_live_{}", "k", random(24)));
    whole("pypi_token", format!("pypi-AgE{}", random(44)));
    whole("sendgrid_key", format!("SG.{}.{}", random(22), random(43)));
    whole("hashicorp_vault_token", format!("hvs.{}", random(24)));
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
    with("assignment_env", "export API_KEY=", " && make");
    with("assignment_unquoted", "client_secret: ", "");
    with("assignment_unquoted", "Password = ", "");
    with("assignment_env", "RSIA_HOST_TOKEN=", "");
    with("assignment_double_quoted", "{\"access_token\": \"", "\"}");
    with("assignment_double_quoted", "{\\\"apiKey\\\": \\\"", "\\\"}");
    with("assignment_double_quoted", "env[\"API_KEY\"] = \"", "\"");
    with("assignment_double_quoted", "let token: &str = \"", "\";");
    with("assignment_single_quoted", "password: '", "'");
    with("authorization_value", "Authorization: ", "");
    with("basic_auth", "use Basic ", " ok");
    with("assignment_single_quoted", "$env:REDIS_AUTH='", "';");
    with("url_password_delimited", "postgres://u:", "/x1@db/x");
    with("assignment_backtick_quoted", "const password = `", "`;");
    with(
        "assignment_wrapped_quoted",
        "password: Some(\"",
        "\".into()),",
    );
    with(
        "assignment_env_default",
        "os.environ.get(\"API_TOKEN\", \"",
        "\")",
    );
    keys_and_options(&mut out);
    out
}

/// Vendor key forms and command line options, two or more per rule.
fn keys_and_options(out: &mut Vec<(&'static str, String, String)>) {
    let mut whole = |rule, secret: String| out.push((rule, format!("a {secret} b"), secret));
    // Split so that no scanner takes the source for a leak.
    let sk = |middle: &str, n| format!("s{}-{middle}{}", "k", random(n));
    whole("model_api_key", sk("ant-api03-", 95));
    whole("model_api_key", sk("ant-admin01-", 95));
    whole("model_api_key", sk("proj-", 120));
    whole("model_api_key", sk("svcacct-", 80));
    whole("model_api_key", sk("admin-", 60));
    whole("model_api_key", sk("", 48));
    whole("model_api_key", sk("", 32));
    let xox = |kind: &str, rest: String| format!("xo{}{kind}-{rest}", "x");
    let numbers = "123456789012-1234567890123";
    for kind in ["b", "c", "p", "a", "r", "s", "e"] {
        whole(
            "slack_token",
            xox(kind, format!("{numbers}-{}", random(24))),
        );
    }
    whole("slack_token", xox("a", format!("2-{}", random(30))));
    whole(
        "slack_token",
        format!("xo{}e.{}", "x", xox("p", format!("1-{}", upper(160)))),
    );
    whole(
        "slack_token",
        format!("xa{}-1-A0{}-{numbers}-{}", "pp", upper(9), random(64)),
    );
    whole("npm_token", format!("npm{}{}", "_", random(36)));
    whole("npm_token", format!("//r/:_auth npm{}{}", "_", random(36)));

    let hook = |path: &str, tail: String| {
        let secret = format!("T0{}/{tail}", upper(9));
        let text = format!("post https://hooks.slack.com/{path}/{secret} ok");
        ("slack_webhook", text, secret)
    };
    out.push(hook("services", format!("B0{}/{}", upper(9), random(24))));
    out.push(hook(
        "workflows",
        format!("A0{}/123456789012345678/{}", upper(9), random(24)),
    ));
    out.push(hook("triggers", format!("1234567890123/{}", random(32))));

    let value = random(24);
    let mut option = |rule, before: &str, value: &str, after: &str| {
        out.push((rule, format!("{before}{value}{after}"), value.into()));
    };
    let names = [
        "password",
        "passwd",
        "token",
        "api-key",
        "apikey",
        "secret",
        "client-secret",
        "access-token",
        "auth-token",
        "api_key",
        "secret-key",
        "refresh-token",
    ];
    for name in names {
        let flag = format!("x --{name} ");
        option("secret_option_unquoted", &flag, &value, " -v");
    }
    option("secret_option_unquoted", "x --token=", &value, "");
    option("secret_option_unquoted", "x --password ", "hunter2!", "");
    option(
        "secret_option_double_quoted",
        "x --password \"",
        &value,
        "\"",
    );
    option(
        "secret_option_double_quoted",
        "x --token=\"",
        &value,
        "\" y",
    );
    option(
        "secret_option_double_quoted",
        "x --secret \\\"",
        &value,
        "\\\"",
    );
    option("secret_option_single_quoted", "x --password '", &value, "'");
    option(
        "secret_option_single_quoted",
        "x --api-key='",
        &value,
        "' y",
    );
}

fn rubric() -> Vec<(&'static str, String)> {
    vec![
        ("rubric_f2p", "FAIL_TO_PASS".into()),
        ("rubric_p2p", "pass_to_pass".into()),
        ("rubric_grader_field", "grader_receipt_digest".into()),
        ("rubric_grader_field", "oracle_digest".into()),
        ("rubric_grader_field", "hidden_tests_sha256".into()),
        ("rubric_grader_field", "address grader feedback".into()),
        ("rubric_hidden_test_path", "eval/grader/check.py".into()),
        (
            "rubric_hidden_test_path",
            "eval/tasks/c-a/s1/hidden/t.rs".into(),
        ),
        ("rubric_hidden_test_path", "hidden_tests/test_a.py".into()),
        (
            "rubric_hidden_test_path",
            "./grader/hidden/check_test.go".into(),
        ),
        (
            "rubric_hidden_test_path",
            "__hidden__/test_empty_header_071.spec.ts".into(),
        ),
        ("rubric_hidden_test_path", "tests/hidden/extra.py".into()),
        ("rubric_gold_marker", "oracle_solution:".into()),
        ("rubric_gold_marker", "GROUND_TRUTH:".into()),
        ("rubric_gold_marker", "gold patch".into()),
        ("rubric_grader_script_output", "grade_submission.py".into()),
        ("rubric_grader_script_output", "grading/solution.py".into()),
        ("rubric_grader_script_output", "GRADE: PASS".into()),
        ("rubric_grader_script_output", "hidden test".into()),
        ("rubric_grader_script_output", "points_awarded".into()),
        ("rubric_grader_script_output", "points_possible".into()),
        ("rubric_hidden_test_class", "-Dtest=Hidden*".into()),
        ("rubric_hidden_test_class", "grader.run".into()),
        ("rubric_hidden_test_class", "grader.checks.verify".into()),
        ("rubric_eval_harness_marker", ">>>>> Applied Patch".into()),
        (
            "rubric_eval_harness_marker",
            ">>>>> Start Test Output".into(),
        ),
        ("rubric_eval_harness_marker", ">>>>> End Test Output".into()),
        (
            "rubric_eval_harness_marker",
            ">>>>> Test Exit Code: 0".into(),
        ),
    ]
}

fn corroborated_rubric() -> Vec<(&'static str, String)> {
    vec![
        ("rubric_hidden_check_marker", "hidden_check(el)".into()),
        ("rubric_hidden_check_marker", "hidden check 3".into()),
        ("rubric_hidden_test_symbol", "HiddenAuthTest".into()),
        ("rubric_hidden_test_symbol", "HiddenServiceTest".into()),
        ("rubric_hidden_test_symbol", "HiddenEdgeTests".into()),
        ("rubric_grading_answer_path", "grading/answer.tsx".into()),
        ("rubric_grading_answer_path", "grading/answer.py".into()),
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
    // Contextual corroborated rubric markers must NOT be redacted standalone by
    // `detect()`, and must be reported by `detect_corroborated_rubric()`.
    for (rule, text) in corroborated_rubric() {
        assert_eq!(
            detect(&text).unwrap(),
            [],
            "must stay standalone-clean: {text}"
        );
        let corr = detect_corroborated_rubric(&text).unwrap();
        assert_eq!(corr.len(), 1, "{text}");
        assert_eq!((corr[0].rule_id, corr[0].class), (rule, Class::Rubric));
    }
}

#[test]
fn every_rule_has_a_hit_and_a_near_miss_that_passes() {
    let dashes = "-".repeat(5);
    let near = [
        ("private_key", format!("{dashes}BEGIN PUBLIC KEY{dashes}")),
        ("aws_access_key", format!("AKIA{}", upper(15))),
        ("aws_access_key", "AKIAIOSFODNN7EXAMPLE".into()),
        ("docker_pat", format!("dckr_pat_{}", random(26))),
        ("dynatrace_token", format!("dt0c01.{}", upper(10))),
        ("databricks_token", format!("dapi{}", "a1b2c3d4".repeat(3))),
        ("azure_client_secret", format!("36S8Q~{}", random(10))),
        ("stripe_key", format!("s{}_live_{}", "k", random(12))),
        ("pypi_token", format!("pypi-AgE{}", random(12))),
        ("sendgrid_key", format!("SG.{}.short", random(22))),
        ("hashicorp_vault_token", format!("hvs.{}", random(12))),
        ("basic_auth", "Basic Authentication".into()),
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
        ("assignment_env", "API_KEY = in-your-vault".into()),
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
        ("model_api_key", format!("s{}-{}", "k", random(31))),
        ("slack_token", format!("xo{}o-123456-{}", "x", random(20))),
        ("slack_webhook", "https://hooks.slack.com/services/".into()),
        ("npm_token", format!("npm{}{}", "_", random(35))),
        (
            "secret_option_double_quoted",
            "x --password \"$PASS\"".into(),
        ),
        ("secret_option_single_quoted", "x --password '$PASS'".into()),
        ("secret_option_unquoted", "x --password $PASS".into()),
        ("authorization_value", "Authorization: required".into()),
        (
            "authorization_value",
            "authorization = AuthorizationLayer::new()".into(),
        ),
        (
            "url_password_delimited",
            "http://localhost:8080/a1b2c3d4@x".into(),
        ),
        (
            "assignment_backtick_quoted",
            "const password = `${prefix}-a1b2c3d4`".into(),
        ),
        (
            "assignment_wrapped_quoted",
            "Self::PublicKey => b\"PUBLIC KEY\",".into(),
        ),
        (
            "assignment_env_default",
            "os.environ.get(\"API_TOKEN\", \"not-configured\")".into(),
        ),
        ("rubric_f2p", "fail to pass".into()),
        ("rubric_p2p", "pass to pass".into()),
        ("rubric_grader_field", "grader_uid".into()),
        (
            "rubric_hidden_test_path",
            "src/hidden_file.rs eval/pools/a.py".into(),
        ),
        ("rubric_gold_marker", "golden file; the answer is 4".into()),
        (
            "rubric_grader_script_output",
            "hidden layer in grade school credit score and line coverage security score".into(),
        ),
        (
            "rubric_hidden_test_class",
            "TestHiddenFile HiddenLayer upgrader.run grader.go:12: self.grader.score".into(),
        ),
        (
            "rubric_eval_harness_marker",
            ">>>>>>> HEAD conflict marker".into(),
        ),
        (
            "rubric_hidden_check_marker",
            "hidden layer visibility helper".into(),
        ),
        (
            "rubric_hidden_test_symbol",
            "TestHiddenFile HiddenLayer".into(),
        ),
        (
            "rubric_grading_answer_path",
            "views/answer_sheet.tsx grade school".into(),
        ),
    ];
    for (rule, text) in &near {
        assert_eq!(detect(text).unwrap(), [], "{rule}: {text}");
        assert_eq!(
            detect_corroborated_rubric(text).unwrap(),
            [],
            "corr {rule}: {text}"
        );
        assert_eq!(&redacted(text), text);
    }
    for rule in rules().unwrap() {
        let id = rule.rule_id.as_str();
        assert!(near.iter().any(|(r, _)| *r == id), "no near miss: {id}");
        let hit = secrets().iter().any(|(r, ..)| *r == id)
            || rubric().iter().any(|(r, _)| *r == id)
            || corroborated_rubric().iter().any(|(r, _)| *r == id);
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
    assert_eq!(hits[0].rule_id, "assignment_env");
    // A hit inside a character widens to the whole of it.
    let text = format!("TOKEN={}é", random(10));
    assert_eq!(redacted(&text), "TOKEN=[REDACTED:assignment_env]");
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
    assert_eq!(redacted(&text), "TOKEN=[REDACTED:assignment_env]");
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
        "diff --git a/y b/y\n+\ndiff --git a/z b/z\n+TOKEN=[REDACTED:assignment_env] é\n"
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
    for key in ["value_needs", "unless"] {
        let with = format!("{rule}{key} = 'y'\n");
        assert_eq!(parse_rules(&with).unwrap().len(), 1);
        for bad in [
            format!("{with}{key} = 'y'\n"),
            with.replace("'y'", "'('"),
            with.replace("'y'", "1"),
        ] {
            assert!(parse_rules(&bad).is_err(), "{bad}");
        }
    }
    let gated = format!("{rule}value_gate = 'strong'\n");
    assert_eq!(parse_rules(&gated).unwrap().len(), 1);
    for bad in [
        format!("{gated}value_gate = 'strong'\n"),
        format!("{rule}value_gate = 'weak'\n"),
        format!("{rule}value_gate = 1\n"),
    ] {
        assert!(parse_rules(&bad).is_err(), "{bad}");
    }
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
        "key=a1b2c3d4(".into(),
        "key=a1b2c3d4,".into(),
        "key=a1b2c3d4;a".into(),
        " TOKEN".into(),
        "\\nTOKEN=".into(),
        "--secret a/".into(),
        "é\\'\"<[REDACTED:".into(),
        format!("{dashes}BEGIN PRIVATE KEY{dashes}\r> aB3d"),
        "authorization:".into(),
        "authorization=a1b2c3d4e5f6g7h8:".into(),
        "Authorization\",\"".into(),
        "key: a.a[a|a::".into(),
        "token?: a, ".into(),
        "password=`a1b2c3d4".into(),
        "password = Some(b\"".into(),
        "getenv(\"KEY\",".into(),
        "glpat-a1b2c3d4e5f6g7h8i9j0.01.".into(),
        "://a@".into(),
        "://a:b/".into(),
        "://a:b1/c2d3e4f5#".into(),
        "key\\\\\\".into(),
    ];
    // One key header and then a long run of the lines a key may hold.
    let header = format!("{dashes}BEGIN PRIVATE KEY{dashes}");
    let bodies = ["\r> aaaaaaaaaaaaaaaa", "\n> a1", "\r\n ", "\n a: "]
        .map(|unit| format!("{header}{}", unit.repeat(200_000 / unit.len())));
    let start = Instant::now();
    let texts = units.map(|unit| unit.repeat(200_000 / unit.len()));
    for text in texts.into_iter().chain(bodies) {
        assert_clean(&redacted(&text));
    }
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn key_and_option_rules_pass_over_code() {
    let dashed = |tail: &str| format!("s{}-{tail}", "k");
    let hooks = "https://hooks.slack.com";
    let clean = [
        "--password-file x".into(),
        "--password $PASS".into(),
        "--password \"$PASS\"".into(),
        "--password <password>".into(),
        "--password \"<password>\"".into(),
        "--token ${{ secrets.X }}".into(),
        "--token ${TOKEN}".into(),
        "--token \"$(cat t)\"".into(),
        "--token expected_identifier".into(),
        "--secret my-secret-name --region x".into(),
        "docker build --secret id=npmrc,src=.npmrc .".into(),
        "--secret ./deploy/key2.txt".into(),
        "login --password".into(),
        "login --password --verbose".into(),
        "login --password\nnext1line2".into(),
        "--token-ttl 3600000 --max-tokens 4096000".into(),
        "cmd.arg(\"--token \").arg(value)".into(),
        "format!(\"--password \\\"{}\\\"\", p)".into(),
        "<div class=\"sk-cube-grid sk-cube\">".into(),
        "task-queue-worker-configuration-options-loader".into(),
        "risk-assessment-framework-for-distributed-systems".into(),
        dashed("proj-management-dashboard-component-wrapper"),
        dashed("admin-panel-navigation-sidebar-collapsed-state"),
        dashed(&"a".repeat(48)),
        "npm_config_registry npm_lifecycle_event npm_package_version".into(),
        "xoxo-gossip-girl-2007-season-finale".into(),
        "xoxb-your-token-here".into(),
        format!("{hooks}/services/T00000000/B00000000/{}", "X".repeat(24)),
        format!("{hooks}/services/..."),
    ];
    for text in &clean {
        assert_eq!(detect(text).unwrap(), [], "{text}");
    }
    for text in [
        "token: expected_identifier",
        "--token=expected_identifier",
        "--token=${TOKEN}",
        "idempotency_key: format!(\"{}-{}\", run, step)",
        "let auth_token = required_management_token()?;",
    ] {
        assert_eq!(detect(text).unwrap(), [], "{text}");
    }
}

/// The one rule that must find `value`, and nothing but it.
fn assert_value(rule: &str, before: &str, value: &str, after: &str) {
    let text = format!("{before}{value}{after}");
    let hits = detect(&text).unwrap();
    let found: Vec<_> = hits
        .iter()
        .map(|h| (h.rule_id, &text[h.range.clone()]))
        .collect();
    assert_eq!(found, [(rule, value)], "{text:?}");
}

#[test]
fn the_environment_form_is_found_at_each_start() {
    // Letters and punctuation only: the value conditions are loose.
    let value = "qWe!rTy?uIo,pAs";
    for start in [
        "",
        "+",
        "-",
        " ",
        "+ ",
        "a\n+",
        "x ",
        "x\t ",
        "x;",
        "x&&",
        "export ",
        "docker run -e ",
        "a\n",
        "env(\"",
        "env('",
        "see `",
        "\"a\\n",
    ] {
        for name in ["TOKEN", "DB2_PASSWORD_", "MY_SECRET", "APIKEY9"] {
            assert_value("assignment_env", &format!("{start}{name}="), value, "");
            let other = random(8);
            assert_value("assignment_env", &format!("{start}{name}="), &other, "");
        }
    }
    for text in [
        format!("TOKEN={}", random(7)),
        format!("TOKEN={}", "ab".repeat(8)),
        "TOKEN=$OTHER_ONE".into(),
        "TOKEN=<your-token>".into(),
        "TOKEN=(one-two-three)".into(),
        "TOKEN = qWe!rTyuIopAs".into(),
        "TOKEN= qWe!rTyuIopAs".into(),
        "TOKEN =qWe!rTyuIopAs".into(),
        "TOKEN==qWe!rTyuIopAs".into(),
        "Token=qWe!rTyuIopAs".into(),
        "my_TOKEN=qWe!rTyuIopAs".into(),
        "a.TOKEN=qWe!rTyuIopAs".into(),
        "x?TOKEN=qWe!rTyuIopAs".into(),
        "x&TOKEN=qWe!rTyuIopAs".into(),
        "x+TOKEN=qWe!rTyuIopAs".into(),
        "NAME=qWe!rTyuIopAs".into(),
    ] {
        assert_eq!(detect(&text).unwrap(), [], "{text:?}");
    }
}

#[test]
fn other_unquoted_forms_need_a_whole_value_of_letters_and_digits() {
    let value = random(16);
    for before in [
        "token: ",
        "api_key = ",
        "client.secret := ",
        "password => ",
        "{\"token\": ",
        "auth_token=",
    ] {
        for after in [
            "",
            " # c",
            "\n",
            "\"",
            "')",
            "`.",
            ",",
            ";",
            ",\n  x: 1",
            "}",
            "]",
            ")",
            "),",
            "\\n",
            "\\\"",
            " \\",
        ] {
            assert_value("assignment_unquoted", before, &value, after);
        }
    }
    for value in ["a1+/=_.~!@#$%^*&-", "/a1b2c3d4", "9a8b7c6d5e"] {
        assert_value("assignment_unquoted", "token: ", value, "");
    }
    // Lists of `name=value`: each secret is found, the next one too.
    for after in [";Database=d", ", User Id=u", ",other=1"] {
        assert_value("assignment_unquoted", "Server=a;Password=", &value, after);
    }
    let other = random(16);
    let list = format!("token={value},secret={other};x=1");
    let hits = detect(&list).unwrap();
    let found: Vec<_> = hits.iter().map(|h| &list[h.range.clone()]).collect();
    assert_eq!(found, [&value, &other]);
    // Cut off by another character: code, or only the front of something.
    for after in [
        "(x)", "::b", ":x", "<T>", "?;", ">", "|x", "{}", "[0]", ",x", ";x", ")x", "\"x", "\\x",
        "é",
    ] {
        let text = format!("key: {value}{after}");
        assert_eq!(detect(&text).unwrap(), [], "{text:?}");
    }
    for text in [
        "key: abcdefghijkl".into(),
        "key: 1234567890.5".into(),
        format!("key: {}", random(7)),
        format!("key: {}", "a1".repeat(8)),
        format!("key: _{value}"),
        format!("key: -{value}"),
        format!("key: <{value}"),
        format!("key: ${value}"),
        format!("key: &{value}"),
        format!("key: .{value}"),
        format!("key: ={value}"),
        "key: nl80211_get(a)".into(),
    ] {
        assert_eq!(detect(&text).unwrap(), [], "{text:?}");
    }
}

#[test]
fn a_resource_name_after_the_secret_option_is_no_hit() {
    let long = "projects/p1/secrets/n2/versions/3";
    for name in ["projects/abc123", long, "team/ab12cd/ef34"] {
        for text in [
            format!("x --secret {name} -v"),
            format!("x --secret {name}"),
            format!("x --secret \"{name}\""),
            format!("x --secret '{name}'"),
            format!("x --secret \\\"{name}\\\""),
        ] {
            assert_eq!(detect(&text).unwrap(), [], "{text:?}");
        }
    }
    assert_eq!(detect("x --secret=projects/p1/secrets/n2").unwrap(), []);
    assert_value("assignment_unquoted", "x secret=", "myprojects/p1", "");
    let one = "ab12/cd34ef56";
    let two = "ab12/cd34/ef56";
    for (rule, quote) in [
        ("secret_option_unquoted", ""),
        ("secret_option_double_quoted", "\""),
        ("secret_option_single_quoted", "'"),
    ] {
        assert_value(rule, &format!("x --secret {quote}"), one, quote);
        for flag in ["secret-key", "client-secret", "password", "token"] {
            assert_value(rule, &format!("x --{flag} {quote}"), two, quote);
        }
    }
}

#[test]
fn a_key_is_found_after_an_escaped_line_break() {
    let key = format!("s{}-{}", "k", random(48));
    assert_eq!(
        redacted(&format!("\"a\\n{key}\"")),
        "\"a\\n[REDACTED:model_api_key]\""
    );
}

#[test]
fn a_value_is_found_in_typed_wrapped_and_call_forms() {
    let v = random(16);
    let cases: [(&str, &str, &str); 14] = [
        (
            "assignment_double_quoted",
            "password: Optional[str] = \"",
            "\"",
        ),
        (
            "assignment_double_quoted",
            "password: str | None = \"",
            "\"",
        ),
        (
            "assignment_double_quoted",
            "let password: std::string::String = \"",
            "\";",
        ),
        ("assignment_double_quoted", "password[] = \"", "\""),
        ("assignment_double_quoted", "token?: string = \"", "\""),
        ("assignment_double_quoted", "token?: \"", "\""),
        (
            "assignment_single_quoted",
            "password: Dict[str, str] = '",
            "'",
        ),
        ("assignment_backtick_quoted", "const password = `", "`"),
        ("assignment_wrapped_quoted", "password = b\"", "\""),
        ("assignment_wrapped_quoted", "password: Some(\"", "\")"),
        (
            "assignment_wrapped_quoted",
            "password = String::from(\"",
            "\")",
        ),
        (
            "assignment_wrapped_quoted",
            "password = Some(String::from(\"",
            "\"))",
        ),
        (
            "assignment_env_default",
            "os.environ.get(\"API_TOKEN\", \"",
            "\")",
        ),
        ("assignment_env_default", "os.getenv('DB_PASSWORD', '", "')"),
    ];
    for (rule, before, after) in cases {
        assert_value(rule, before, &v, after);
    }
    for text in [
        "if key == a.b != \"abcdefgh1\" {}".into(),
        "key: a.b == \"abcdefgh1\"".into(),
        format!("name: Optional[str] = \"{v}\""),
        format!("password = f(\"{v}\")"),
        "password = Some(\"some-placeholder\")".into(),
        "password = String::from(\"x1\")".into(),
        "const password = `run the a1b2c3 command`".into(),
        "const password = `${a1b2c3d4}`".into(),
        "the `token`: `abcdefghij`".into(),
        "os.environ.get(\"HOME_DIR\", \"/var/lib/a1b2\")".into(),
        "os.environ.get(\"API_TOKEN\", \"\")".into(),
        "os.environ.get(\"API_TOKEN\", default_value_1)".into(),
    ] {
        assert_eq!(detect(&text).unwrap(), [], "{text:?}");
    }
}

#[test]
fn a_value_is_found_in_authorization_calls_and_without_a_scheme() {
    let v = random(24);
    for (before, after) in [
        ("Header.Set(\"Authorization\", \"Bearer ", "\")"),
        ("headers.set('Authorization', 'Bearer ", "')"),
        ("\"Authorization\" => \"Bearer ", "\""),
        ("Authorization: ApiKey ", ""),
        ("Authorization: api-key ", ""),
        ("Authorization: Bearer \"", "\""),
    ] {
        assert_value("authorization_header", before, &v, after);
    }
    for (before, after) in [
        ("Authorization: ", ""),
        ("authorization=", "\n"),
        ("\"authorization\": \"", "\"}"),
        ("headers.set('Authorization', '", "')"),
    ] {
        assert_value("authorization_value", before, &v, after);
    }
    assert_value(
        "authorization_value",
        "Authorization: ",
        "AB12CD34EF56GH78",
        "",
    );
    for text in [
        "Authorization: required".into(),
        "authorization = AuthorizationLayer::new()".into(),
        "authorization = oauth2.AuthorizationServer()".into(),
        "authorization: sha256Verifier::new(),".into(),
        "Authorization: AuthorizationRequired".into(),
        "pub Authorization: WINBIO_PRESENCE_0,".into(),
        "Authorization: AWS4-HMAC-SHA256 Credential=x".into(),
        "Authorization: Bearer <token>".into(),
        "headers.set('Authorization', `Bearer ${token}`)".into(),
        format!("authorization, then {v}"),
        "Authorization: a1b2c3d4e5f6g7".into(),
    ] {
        assert_eq!(detect(&text).unwrap(), [], "{text:?}");
    }
}

#[test]
fn a_private_key_without_its_end_is_replaced_whole() {
    let dashes = "-".repeat(5);
    let head = format!("{dashes}BEGIN PRIVATE KEY{dashes}");
    let line = random(64);
    for short in ["aB3d", "abcdEfgh", "ab+defgh/jkl", "abc1"] {
        for brk in ["\n", "\r", "\r\n", "\n> ", "\r> ", "\n>> "] {
            let text = format!("> {head}{brk}{line}{brk}{short}");
            assert_eq!(redacted(&text), "> [REDACTED:private_key]", "{text:?}");
            let followed = format!("{text}{brk}and then");
            assert_eq!(
                redacted(&followed),
                format!("> [REDACTED:private_key]{brk}and then"),
                "{followed:?}"
            );
        }
    }
    // A short line of words only, or one that is not the whole line, stays.
    for rest in ["context", "Context", "a1b2 c3d4"] {
        let text = format!("{head}\n{line}\n{rest}");
        assert_eq!(redacted(&text), format!("[REDACTED:private_key]\n{rest}"));
    }
}

#[test]
fn a_dotted_gitlab_token_and_awkward_url_parts_are_replaced() {
    let token = format!("glpat-{}.01.{}", random(27), "0a1b2c3d4");
    assert_value("gitlab_token", "a ", &token, " b");
    let short = format!("glpat-{}", random(27));
    assert_value("gitlab_token", "a ", &short, ".01.short");

    let v = random(16);
    assert_value("url_password", "https://me@corp.com:", &v, "@host/x");
    for mark in ["/", "#"] {
        let password = format!("{}{mark}{}", random(8), random(8));
        assert_value(
            "url_password_delimited",
            "postgres://u:",
            &password,
            "@db/x",
        );
    }
    for text in [
        "http://me@corp.com:8080/x",
        "http://host:8080/a1b2c3d4@x",
        "http://host:port/@scope/pkg",
        "http://host:${PORT}/a1b2c3d4@x",
        "https://unpkg.com:443/react@18.2.0/index.js",
    ] {
        assert_eq!(detect(text).unwrap(), [], "{text}");
    }
}

#[test]
fn a_value_between_doubly_escaped_quotes_is_replaced() {
    let v = random(16);
    let quote = r#"\\\""#;
    let text = format!("{{{quote}password{quote}: {quote}{v}{quote}}}");
    assert!(!redacted(&text).contains(&v), "{text}");
}

#[test]
fn a_text_still_matching_after_the_last_pass_is_replaced_whole() {
    // Each marker gives the next `gold patch` the word boundary it lacked, so
    // that one more is found on every pass.
    let marker = "[REDACTED:rubric_gold_marker]";
    let five = format!("{} keep", "gold patch".repeat(5));
    assert_eq!(detect(&five).unwrap().len(), 1);
    assert_eq!(redacted(&five), marker);
    let four = format!("{} keep", "gold patch".repeat(4));
    assert_eq!(redacted(&four), format!("{} keep", marker.repeat(4)));
}

#[test]
fn a_merged_range_reaches_the_furthest_end_of_its_hits() {
    let dashes = "-".repeat(5);
    let body = random(64);
    // The second hit starts inside the first and ends beyond it.
    let key = format!(
        "{dashes}BEGIN PRIVATE {k}{dashes}\n{body}\n{dashes}END PRIVATE {k}{dashes}",
        k = "KEY"
    );
    let text = format!("TOKEN={}{key} tail", random(12));
    let hits = detect(&text).unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].range, 6..text.len() - " tail".len());
    assert_eq!(redacted(&text), "TOKEN=[REDACTED:assignment_env] tail");
    let input = DiffInput {
        diff: &text,
        exact_replayable: true,
    };
    let got = prepare(&[], Some(input)).unwrap().diff.unwrap().text;
    assert_eq!(got, "TOKEN=[REDACTED:assignment_env] tail");
    // The second hit ends inside the first: the range stays as long.
    let token = format!("ghp_{}", random(36));
    let text = format!("TOKEN=x.{token}.{}", random(12));
    let hits = detect(&text).unwrap();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].range, 6..text.len());
}

/// Verifies the draft header is present and no unintended bytes changed in
/// `governance/memory-tripwire.toml` (unit test only, not a frozen guard;
/// expected to update when draft rules change while extraction stays disabled).
#[test]
fn the_rule_file_is_the_reviewed_one() {
    let bytes = include_bytes!("../../../governance/memory-tripwire.toml");
    let text = std::str::from_utf8(bytes).unwrap();
    assert!(
        text.starts_with("# DRAFT / NOT FINAL:"),
        "tripwire rules file must start with the draft notice"
    );
    assert_eq!(
        evo_core::hash(bytes),
        "eae72d90d7c98ecfc724e6e70fa8df25bd28d6521a857c68699b55d9a24dab61"
    );
}

#[test]
fn value_strength_gate_passes_placeholders_short_digits_and_plain_words() {
    for benign in [
        "password: \"{{ vault_db_password }}\"",
        "f\"postgresql://{user}:{password}@{host}:{port}/{name}\"",
        "API_KEY=your-api-key-here",
        "const userKey ctxKey = \"auth.user\"",
        "\"auth.token_expired\": \"Your token has expired\"",
        "\"key\": \"ctrl+shift+p\"",
        "KEY_ACCESS_TOKEN = \"pref_access_token\"",
        "\"password\": \"wrong-password\"",
        "auth.token-header = \"X-Auth-Token\"",
        "DB_PASSWORD=\"$(openssl rand -base64 24)\"",
        "read -rsp \"Password: \" PASSWORD",
        "AKIAIOSFODNN7EXAMPLE",
        "KeyError: 'priority'",
        "password = \"12345678\"",
        "https://user:12345678@db.example/app",
        "password = \"%s\"",
        "https://%s:%s@db.example/app",
        "password = \"<your-password>\"",
        "password = \"${DB_PASSWORD}\"",
        "x --password \"your-password-here\"",
        "x --token \"12345678\"",
        "Basic Authentication",
        "Basic Configuration",
        "TestHiddenFile oracle_client grader_uid golden_file",
        "\"token_error\": \"Token expired; please retry\"",
        "\"key_label\": \"Invalid key (empty)\"",
    ] {
        assert_eq!(detect(benign).unwrap(), [], "{benign:?}");
    }
    // 9-digit value crosses the <=8 digit exemption and is redacted.
    assert_value(
        "assignment_double_quoted",
        "password = \"",
        "123456789",
        "\"",
    );
    assert_value("url_password", "https://u:", "123456789", "@db/x");
    // Unpronounceable single-word 12-char and 20-char random lowercase values still trip.
    assert_value(
        "assignment_double_quoted",
        "password = \"",
        "xkwpqrznvbtm",
        "\"",
    );
    assert_value(
        "assignment_double_quoted",
        "password = \"",
        "xkqzwvjpmnbtrfndhsgl",
        "\"",
    );
}

/// The earlier of two rules names a hit both make, and is the reason given for
/// a path holding both.
#[test]
fn the_order_of_the_rules_holds() {
    let ids: Vec<&str> = rules()
        .unwrap()
        .iter()
        .map(|r| r.rule_id.as_str())
        .collect();
    let at = |id: &str| ids.iter().position(|other| *other == id).unwrap();
    for (first, second) in [
        ("rubric_f2p", "rubric_p2p"),
        ("secret_option_double_quoted", "secret_option_single_quoted"),
        ("secret_option_single_quoted", "secret_option_unquoted"),
        ("jwt", "authorization_header"),
    ] {
        assert!(at(first) < at(second), "{first} {second}");
    }
    let part = |n| format!("ey{}{}", "J", random(n));
    let text = format!("Authorization: Bearer {}.{}.x", part(10), part(20));
    let hits = detect(&text).unwrap();
    assert_eq!((hits.len(), hits[0].rule_id), (1, "jwt"), "{text}");
}

/// A value of 2.5 bits a byte is at the threshold of these rules, and one just
/// under it is no hit.
#[test]
fn the_entropy_threshold_is_two_and_a_half_bits() {
    let forms = [
        ("assignment_double_quoted", "token = \"", "\""),
        ("assignment_single_quoted", "token = '", "'"),
        ("assignment_wrapped_quoted", "token = Some(\"", "\")"),
        ("assignment_backtick_quoted", "token = `", "`"),
        ("assignment_env_default", "getenv(\"A_TOKEN\", \"", "\")"),
        ("assignment_env", "API_KEY=", ""),
        ("assignment_unquoted", "token: ", ""),
    ];
    // Two bytes twice and four once: 2.5. Twelve bytes [3,3,2,2,1,1]: 2.459
    // (between 2.45 and 2.50, catching a lowering to 2.45).
    for (rule, before, after) in forms {
        let hits = detect(&format!("{before}aa11bcde{after}")).unwrap();
        assert_eq!(hits.first().map(|h| h.rule_id), Some(rule), "{rule}");
        let under = format!("{before}aaa111bb22cd{after}");
        assert_eq!(detect(&under).unwrap(), [], "{rule}");
    }
    let url = |value: &str| detect(&format!("postgres://u:{value}@db")).unwrap();
    assert_eq!(url("aa//1bcd")[0].rule_id, "url_password_delimited");
    assert_eq!(url("aaa111//22bc"), []);
    // Entropy 2.50 vs 2.466 (strictly between 2.45 and 2.50).
    let hook_at_25 = format!(
        "hooks.slack.com/services/T{}/{}{}{}{}{}",
        "A".repeat(16),
        "B".repeat(16),
        "C".repeat(8),
        "D".repeat(8),
        "T".repeat(7),
        "/".repeat(7)
    );
    assert_eq!(detect(&hook_at_25).unwrap()[0].rule_id, "slack_webhook");
    let hook_at_2466 = "hooks.slack.com/services/TAAAAAAA/BBBBBBBBBBCCCCCCDDDDDDDDDDEEEEEEEEEEEEE";
    assert_eq!(detect(hook_at_2466).unwrap(), []);
}
