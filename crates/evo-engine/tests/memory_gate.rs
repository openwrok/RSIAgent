//! The event gate of memory extraction (plan2:AM-11, plan2:D-64, plan2:A1-05).
use evo_engine::memory_extract::gate::{Gated, gate};
use evo_engine::memory_extract::prepare::{TraceEvent, prepare};
use serde_json::{Value, json};

const VECTORS: &str =
    include_str!("../../../docs/phase2/norms/n5-memory-manage-ops/vectors/extraction.json");
const RULES: &str =
    include_str!("../../../docs/phase2/norms/n5-memory-manage-ops/extraction-rules.json");

/// Vectors leave out the fields that do not matter to them.
fn event(mut value: Value) -> TraceEvent {
    let object = value.as_object_mut().unwrap();
    for key in [
        "role",
        "tool_class",
        "call_id",
        "command",
        "path",
        "outcome",
        "exit_code",
        "content",
    ] {
        object.entry(key).or_insert(Value::Null);
    }
    serde_json::from_value(value).unwrap()
}

fn exec(command: &str) -> Gated {
    gate(&[
        event(
            json!({"event_index": 0, "kind": "tool_call", "tool_class": "exec",
            "call_id": "a", "command": command}),
        ),
        event(
            json!({"event_index": 1, "kind": "tool_result", "tool_class": "exec",
            "call_id": "a", "outcome": "ok", "content": "done"}),
        ),
    ])
}

fn passes(command: &str) -> bool {
    let got = exec(command);
    assert!(got.gap_reasons.is_empty());
    got.passed_event_indexes == [1]
}

#[test]
fn the_vectors_hold() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let cases = vectors["gate"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let events: Vec<TraceEvent> = case["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| event(e.clone()))
            .collect();
        let got = gate(&events);
        let name = &case["name"];
        assert_eq!(
            json!(got.passed_event_indexes),
            case["passed_event_indexes"],
            "{name}"
        );
        assert_eq!(json!(got.gap_reasons), case["gap_reasons"], "{name}");
    }
}

#[test]
fn every_listed_read_only_program_is_refused() {
    let rules: Value = serde_json::from_str(RULES).unwrap();
    let programs = rules["gate"]["readonly_programs"].as_array().unwrap();
    assert_eq!(programs.len(), 13);
    for program in programs {
        let program = program.as_str().unwrap();
        assert!(!passes(program), "{program}");
        assert!(!passes(&format!("{program} x")), "{program}");
    }
}

#[test]
fn a_read_only_first_stage_is_refused_however_it_is_written() {
    for command in [
        "/bin/cat x",
        "\\cat x",
        "'cat' x",
        "cd a && cat x",
        "A=1 B='c d' cat x",
        "make; cat x",
        "make && tail -5 log",
        "false || head log",
        "make & rg x",
        "make\nls",
        "(cd a && cat x)",
        "echo $(cat x)",
        "for f in *; do cat $f; done",
        "if true; then cat x; fi",
        ">out cat x",
        "2>/dev/null cat x",
        "cat x | sort",
        "git -C x log",
        "git -c a=b --no-pager diff HEAD",
        "git --git-dir=.git show",
        "sudo -u root cat x",
        "env -i A=1 cat x",
        "time -p ls",
        "nohup curl example.com",
        "sh -c 'cat x'",
        "bash -lc \"cd a && git log\"",
        "sudo env bash -c 'time sh -c \"cat x\"'",
        "cat 'x",
        "make \"x",
        "make 'x",
        "",
        "   # only a comment",
    ] {
        assert!(!passes(command), "{command:?}");
    }
}

#[test]
fn other_commands_pass_including_a_later_read_only_stage() {
    for command in [
        "cargo test",
        "cargo test | tail -20",
        "cargo test |& grep error",
        "cargo test 2>&1 | tail",
        "cargo test &>log",
        "cd a && cargo test",
        "git commit -m 'cat; ls'",
        "git -C log status",
        "make # don't; cat x",
        "echo \"a && cat b\"",
        "bash build.sh",
        "sh -c 'make | head'",
        "sudo -u cat make",
        "./setup",
        "concatenate x",
    ] {
        assert!(passes(command), "{command:?}");
    }
}

#[test]
fn a_command_without_a_program_or_nested_too_deep_is_refused() {
    let mut command = String::from("make");
    for _ in 0..6 {
        command = format!(
            "sh -c {}",
            command.replace('\\', "\\\\").replace(' ', "\\ ")
        );
    }
    assert!(!passes(&command));
    let got = gate(&[
        event(
            json!({"event_index": 0, "kind": "tool_call", "tool_class": "exec",
            "call_id": "a"}),
        ),
        event(
            json!({"event_index": 1, "kind": "tool_result", "tool_class": "exec",
            "call_id": "a", "outcome": "ok", "content": "done"}),
        ),
    ]);
    assert!(got.passed_event_indexes.is_empty());
}

#[test]
fn a_message_alone_yields_nothing() {
    let got = gate(&[event(
        json!({"event_index": 0, "kind": "message", "content": "cargo test passed"}),
    )]);
    assert!(got.passed_event_indexes.is_empty() && got.gap_reasons.is_empty());
}

#[test]
fn empty_output_of_a_command_with_an_outcome_passes() {
    let got = gate(&[
        event(
            json!({"event_index": 0, "kind": "tool_call", "tool_class": "exec",
            "call_id": "a", "command": "make"}),
        ),
        event(
            json!({"event_index": 1, "kind": "tool_result", "tool_class": "exec",
            "call_id": "a", "outcome": "ok", "content": ""}),
        ),
    ]);
    assert_eq!(got.passed_event_indexes, [1]);
}

#[test]
fn the_gate_runs_on_prepared_events() {
    let events = [
        event(
            json!({"event_index": 0, "kind": "tool_call", "tool_class": "exec",
            "call_id": "a", "command": "make TOKEN=abc123def456ghi"}),
        ),
        event(
            json!({"event_index": 1, "kind": "tool_result", "tool_class": "exec",
            "call_id": "a", "outcome": "ok", "content": "done"}),
        ),
    ];
    let prepared = prepare(&events, None).unwrap();
    assert_eq!(gate(&prepared.events).passed_event_indexes, [1]);
}

/// Each form is refused when it reads a file and passes when it runs `make`.
fn refused_unless_make(forms: &[&str]) {
    for form in forms {
        let read = form.replace('@', "cat x");
        assert!(!passes(&read), "{read:?}");
        let run = form.replace('@', "make");
        assert!(passes(&run), "{run:?}");
    }
}

#[test]
fn an_input_redirection_or_backticks_do_not_hide_the_program() {
    for command in [
        "cat<x",
        "head<x",
        "cat x>&2",
        "make; echo `cat x`",
        "`cat x`",
        "make | wc `cat x`",
        "echo `#`; cat x",
        "echo $'\\''; cat x #'",
        "cat x '>' f",
        "cat x \\> f",
    ] {
        assert!(!passes(command), "{command:?}");
    }
    for command in [
        "make<x",
        "make; echo `make`",
        "make '<' x",
        "make `# cat x`",
    ] {
        assert!(passes(command), "{command:?}");
    }
}

#[test]
fn options_of_wrappers_that_take_a_value_are_stepped_over() {
    refused_unless_make(&[
        "sudo -Eu root @",
        "sudo -uroot @",
        "sudo -nu root @",
        "sudo --user root @",
        "sudo --user=root @",
        "sudo --us root @",
        "sudo --group g @",
        "sudo --group=g @",
        "sudo --host h @",
        "sudo --host=h @",
        "sudo --prompt p @",
        "sudo --prompt=p @",
        "sudo --chdir d @",
        "sudo --chdir=d @",
        "sudo --chroot d @",
        "sudo --chroot=d @",
        "sudo --close-from 3 @",
        "sudo --close-from=3 @",
        "sudo --role r @",
        "sudo --role=r @",
        "sudo --type t @",
        "sudo --type=t @",
        "sudo --other-user u @",
        "sudo --other-user=u @",
        "sudo --command-timeout 9 @",
        "sudo --command-timeout=9 @",
        "sudo --auth-type a @",
        "sudo --login-class=c @",
        "sudo -R d @",
        "sudo -T 9 @",
        "sudo --preserve-env @",
        "sudo --preserve-env=A @",
        "sudo -- @",
        "env --unset A @",
        "env --unset=A @",
        "env -iu A @",
        "env -uA @",
        "env --chdir d @",
        "env --chdir=d @",
        "env --argv0 n @",
        "env -a n @",
        "env --ignore-signal=INT @",
        "env - @",
        "time --output f @",
        "time --output=f @",
        "time --format %e @",
        "time --format=%e @",
        "time -po f @",
    ]);
}

#[test]
fn the_string_env_splits_is_judged_as_a_command_line() {
    refused_unless_make(&[
        "env -S '@'",
        "env -S'@'",
        "env -iS '@'",
        "env --split-string '@'",
        "env --split-string='@'",
        "env --split='@'",
        "env -S '-i @'",
        "env -S '-u A' @",
        "env -S -i @",
        "env -S 'sh -c' '@'",
        "env -S 'sudo -u' root @",
    ]);
    for command in [
        "env -S 'make; cat x'",
        "env -S 'cat\\_x'",
        "env -S '${A} x'",
        "env -S",
        "env -S ''",
        "env -S -i -S -i -S -i -S -i -S -i make",
    ] {
        assert!(!passes(command), "{command:?}");
    }
}

#[test]
fn the_options_of_a_shell_are_read_before_its_command_line() {
    refused_unless_make(&[
        "bash -c -- '@'",
        "bash -c - '@'",
        "bash -o pipefail -c '@'",
        "bash -co pipefail '@'",
        "bash -ec '@'",
        "bash -c -e '@'",
        "bash +e -c '@'",
        "bash --rcfile f -c '@'",
        "zsh -oerrexit -c '@'",
    ]);
    assert!(passes("bash build.sh -c 'cat x'"));
}

#[test]
fn the_command_of_a_result_is_judged_too() {
    let got = |call: Value, result: &str| {
        gate(&[
            event(
                json!({"event_index": 0, "kind": "tool_call", "tool_class": "exec",
                "call_id": "a", "command": call}),
            ),
            event(
                json!({"event_index": 1, "kind": "tool_result", "tool_class": "exec",
                "call_id": "a", "command": result, "outcome": "ok", "content": "done"}),
            ),
        ])
        .passed_event_indexes
    };
    for call in [Value::Null, json!("make")] {
        assert!(got(call.clone(), "cat x").is_empty(), "{call}");
        assert_eq!(got(call.clone(), "make"), [1], "{call}");
    }
}

#[test]
fn a_very_long_command_line_is_judged_in_near_linear_time() {
    let fill = |unit: &str| unit.repeat((2 << 20) / unit.len());
    let start = std::time::Instant::now();
    for command in [
        fill("cat>f<<A\n"),
        fill(";"),
        fill("`"),
        fill("sudo -"),
        format!("env -S {}", fill("-S ")),
        format!("{} make", fill("sh -c ")),
    ] {
        exec(&command);
    }
    assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
}
