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
    for _ in 0..10 {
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
        "env -S -i -S -i -S -i -S -i -S -i -S -i -S -i -S -i -S -i make",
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
fn output_that_all_goes_to_an_ordinary_file_is_not_read() {
    for command in [
        "cat a > b && make",
        "cat a>b && make",
        "cat a >> b; make",
        "cat a 1> b; make",
        "cat a 1>b; make",
        "cat a >b 2>&1",
        "cat a >b 2>| e; make",
        "git diff >> p; make",
        "git -C x log > p; make",
        "cat a > b",
        "cat > b",
        "cat a >/dev/null; make",
        "cat a > 'b c'; make",
        "cat a >b >c; make",
        "cat a > b 2>&1; make",
        "cat a 2>&1 >b; make",
        "cat a 2>e >b; make",
        "cat a > b 2>/dev/tty; make",
        "sudo cat a > b; make",
        "time cat a > b; make",
        "env A=1 cat a > b; make",
        "ls > list && make",
        "sh -c 'cat a > b'; make",
        "(cat a > b); make",
        "{ cat a > b; }; make",
        "`cat a > b`; make",
        "echo $(cat a > b)",
        "cat a >/dev/null -o/dev/null; make",
    ] {
        assert!(passes(command), "{command:?}");
    }
}

#[test]
fn output_that_can_reach_the_caller_is_still_read() {
    for command in [
        "cat x > f >&2",
        "cat x >&2 > f",
        "cat x >&2",
        "cat x 1>&2",
        "cat x >& f",
        "cat x &> f",
        "cat x > f &> g",
        "cat x &> f > g",
        "cat x &>> f",
        "cat a &> b; make",
        "cat a&>b; make",
        "cat a &>/dev/null; make",
        "cat a &> b 2>&1; make",
        "cat a 2>&1 &>b; make",
        "cat a &> b 2>e; make",
        "cat x >&f",
        "cat x 1>> f",
        "cat x >| f",
        "cat x 1>| f",
        "cat x 01> f",
        "cat x 01>> f",
        "cat x >>| f",
        "cat x > g 1>> f",
        "cat x >| g > f",
        "cat x &> f >&2",
        "cat x >&2 &> f",
        "cat x &> f > /dev/tty",
        "cat x > /dev/tty &> f",
        "cat x &> f | wc",
        "cat x | wc &> f",
        "cat x &>",
        "cat x &> $f",
        "cat x &> f*",
        "cat x &> /dev/tty",
        "cat x &> >(cat)",
        "&> f cat x",
        "cat x > /sys/f",
        "cat x >> a/sys/f",
        "cat x > /dev/shm/f",
        "cat x > /tmp/dev/null",
        "cat x > /tmp/proc/f",
        "cat x 2> f",
        "cat x 2>>f",
        "cat x {v}> f",
        "cat x > f 1<&2",
        "cat x > f 1<> g",
        "cat x > f >&-",
        "cat x '>' f",
        "cat x \\> f",
        "cat x \">\" f",
        "cat x '1'>&2",
        "cat x >",
        "cat x > ; make",
        "cat x > ''",
        "cat x > # f",
        "cat x > 2>f",
        "cat x > $f",
        "cat x > \"$f\"",
        "cat x > `f`",
        "cat x > f*",
        "cat x > f?",
        "cat x > f[1]",
        "cat x > {f,g}",
        "cat x > ~/f",
        "cat x > /dev/tty",
        "cat x > /dev/stdout",
        "cat x > /dev/stderr",
        "cat x > /proc/self/fd/2",
        "cat x > dev/f",
        "cat x > /tmp/../dev/tty",
        "cat x > /dev/tty > f",
        "cat x >(cat)",
        "cat x > >(cat)",
        "cat x > f > >(cat)",
        ">f cat x",
        "2>e >f cat x",
        "cat x > f | wc",
        "cat x > f |& wc",
        "cat x | tee f",
        "cat x | sort > f",
        "{ cat x; } > f",
        "(cat x) > f",
        "ls && make",
        "git status && git diff --stat",
        "cat x; make > log",
        "cat x $(true) > f",
        "cat x > f $(true) >&2",
        "cat x > f `true` >&2",
        "cat x > f <(true) >&2",
        "curl -o f url",
        "curl -o /dev/stderr url > f",
        "curl --output=/dev/stderr url > f",
        "wget -O/proc/self/fd/2 url > f",
        "sh -c 'cat x' > f",
        "sh -c 'cat x >&2' > f",
        "env -S 'cat x' > f",
        "cat a > b && cat x",
    ] {
        assert!(!passes(command), "{command:?}");
    }
}

#[test]
fn curl_and_wget_are_read_even_when_their_output_goes_to_a_file() {
    for command in [
        "curl u > f",
        "curl u >> f",
        "curl u 1> f",
        "curl u &> f",
        "curl example.com > page; make",
        "/usr/bin/curl u > f",
        "wget u > f",
        "wget -qO- u >> f",
        "sudo curl u > f",
        "sudo -u root wget u > f",
        "env A=1 curl u > f",
        "env -S 'curl u' > f",
        "time wget u &> f",
        "nohup curl u > f",
        "nohup wget u > f",
        "sh -c 'curl u > f'",
        "curl u <<EOF > f\ncat x\nEOF",
    ] {
        assert!(!passes(command), "{command:?}");
    }
}

#[test]
fn both_streams_into_a_file_are_read_as_either_shell_reads_them() {
    for command in [
        "sh -c 'cat x &> f'",
        "bash -c 'cat x &> f'",
        "zsh -ec 'cat x&>f; make'",
        "bash -c \"sh -c 'cat x &> f'\"",
        // One command to bash, two to a POSIX shell, and the other way round.
        "git &> f log",
        "make &> f cat x",
        "make &>f; sh -c 'make &> f cat x'",
    ] {
        assert!(!passes(command), "{command:?}");
    }
    for command in [
        "make &> f",
        "make &>> f",
        "make >& f",
        "sh -c 'make &> f'",
        "sh -c 'cat x > f 2>&1'",
        "echo '&>' && make",
    ] {
        assert!(passes(command), "{command:?}");
    }
}

#[test]
fn every_other_listed_program_passes_into_a_file() {
    let rules: Value = serde_json::from_str(RULES).unwrap();
    for program in rules["gate"]["readonly_programs"].as_array().unwrap() {
        let program = program.as_str().unwrap();
        let fetches = matches!(program, "curl" | "wget");
        for operator in [">", ">>", "1>"] {
            let command = format!("{program} x {operator} f");
            assert_eq!(passes(&command), !fetches, "{command:?}");
        }
        for operator in ["&>", "&>>", ">&"] {
            let command = format!("{program} x {operator} f");
            assert!(!passes(&command), "{command:?}");
        }
    }
}

#[test]
fn the_body_of_a_here_document_written_to_a_file_is_not_a_command() {
    for command in [
        "cat > f <<'EOF'\ndon't\nls foo\ncat x\nEOF\nmake",
        "cat <<'EOF' > f\ncat x\nEOF\n",
        "cat <<'EOF' > f\ncat x\nEOF",
        "cat > f <<'EOF' && make\nls foo\nEOF\n",
        "cat > f <<'EOF' &&\ndon't\nEOF\nmake",
        "cat > f <<-'EOF'\n\tls foo\n\t\tEOF\nmake",
        "cat > f << 'EOF'\nls foo\nEOF\nmake",
        "cat > f <<'EOF'\n$(cat x >&2)\n`ls`\na \\\nEOF\nmake",
        "cat > f <<\"EOF\"\nls foo\nEOF\nmake",
        "cat > f <<\\EOF\nls foo\nEOF\nmake",
        "cat > f <<E'O'F\nls foo\nEOF\nmake",
        "cat <<'A' <<'B' > f\nls a\nA\nls b\nB\nmake",
        "cat > f <<'A'; cat > g <<'B'\nls a\nA\nls b\nB\nmake",
        "cat > f <<'EOF'\n$(cat x)\nEOF\nmake",
        "cat > f <<'EOF'\nEOF \n EOF\n\tEOF\nls foo\nEOF\nmake",
        "cat > f <<'EOF' # don't\nls foo\nEOF\nmake",
        "cat > f <<'EOF' \"a\nb\"\nls foo\nEOF\nmake",
        "cat > f <<'EOF' \\\n&& make\nls foo\nEOF\n",
        "sh -c 'cat > f <<\"EOF\"\nls foo\nEOF\nmake'",
    ] {
        assert!(passes(command), "{command:?}");
    }
}

/// The body of an unquoted here-document is expanded, and a here-string is not
/// followed.
#[test]
fn an_unquoted_here_document_or_a_here_string_is_refused() {
    for command in [
        "cat > f <<EOF\ndon't\nls foo\ncat x\nEOF\nmake",
        "cat <<EOF > f\ncat x\nEOF\n",
        "cat <<EOF > f\ncat x\nEOF",
        "cat > f <<EOF && make\nls foo\nEOF\n",
        "cat > f <<EOF &&\ndon't\nEOF\nmake",
        "cat > f <<-EOF\n\tls foo\n\t\tEOF\nmake",
        "cat > f << EOF\nls foo\nEOF\nmake",
        "cat <<A <<B > f\nls a\nA\nls b\nB\nmake",
        "cat > f <<A; cat > g <<B\nls a\nA\nls b\nB\nmake",
        "cat > f <<EOF\n$(cat x)\nEOF\nmake",
        "cat > f <<EOF\nEOF \n EOF\n\tEOF\nls foo\nEOF\nmake",
        "cat > f <<EOF # don't\nls foo\nEOF\nmake",
        "cat > f <<EOF \"a\nb\"\nls foo\nEOF\nmake",
        "cat > f <<EOF \\\n&& make\nls foo\nEOF\n",
        "sh -c 'cat > f <<EOF\nls foo\nEOF\nmake'",
        "cat <<< 'a' > f\nmake",
        // What an expanded body runs goes back to the caller.
        "cat > f <<E\n$(curl -v u)\nE",
        "cat > f <<E\n`wget -S -O- u`\nE",
        "cat > f <<-E\n\t$(curl -v u)\n\tE\nmake",
        "cat > f <<EOF\n$(cat x >&2)\nEOF\nmake",
        "cat > f <<EOF\n`cat x >/dev/stderr`\nEOF\nmake",
        "cat > f <<EOF\nE\\\nOF\ncat x\nEOF",
        "cat > f <<EOF\na \\\nEOF\nmake\nEOF",
        "sh -c 'cat > f <<E\nx\nE'",
        "make <<E\nx\nE",
        "make <<-E\n\tall\n\tE",
        "python <<EOF\nprint(1)\nEOF",
        "make <<< x",
        "make <<<x && make",
    ] {
        assert!(!passes(command), "{command:?}");
    }
}

#[test]
fn a_here_document_does_not_hide_what_follows_it() {
    for command in [
        // The command after the body is read.
        "cat > f <<'EOF'\nhello\nEOF\ncat x",
        "cat > f <<-'EOF'\n\tEOF\ncat x",
        "cat <<'A' <<'B' > f\nA\nB\ncat x",
        "cat > f <<'EOF'\n$(\nEOF\ncat x",
        // No end line, or an end word that is not plain.
        "cat > f <<'EOF'",
        "cat > f <<'EOF'\nhello",
        "cat > f <<'EOF'\nhello\nEOF \nmake",
        "cat > f <<'EOF'\n EOF\nmake",
        "cat > f <<'EOF'\n\tEOF\nmake",
        "cat > f <<\nmake",
        "cat > f <<E-F\nE-F\nmake",
        "cat > f <<$E\n$E\nmake",
        "cat > f <<$'E'\nE\nmake",
        "cat > f <<'a b'\na b\nmake",
        // Carriage returns.
        "cat > f <<'EOF'\r\nhello\r\nEOF\r\nmake",
        "cat > f <<'EOF'\r\nEOF\ncat x\nEOF",
        // The body does not start where it seems to.
        "x=`cat > f <<'EOF'`\ncat x\nEOF",
        "x=$(cat > f <<'EOF')\ncat x\nEOF",
        "`cat > f <<'EOF'\n`; cat x\nEOF\n`",
        "(cat > f <<'EOF'\nhello\nEOF\n)",
        "cat > f <<'EOF' `\ncat x\nEOF\n`",
        "cat $[1<<'EOF'] > f\ncat x\nEOF",
        "cat ${v:-<<'EOF'} > f\ncat x\nEOF",
        "cat \"$(echo \"<<'EOF'\")\" > f\ncat x\nEOF",
        "cat \"`echo \"<<'EOF'\"`\" > f\ncat x\nEOF",
        "cat > f $'\\'' <<'EOF' '\ncat x\nEOF",
        // A carriage return is part of the end word.
        "cat > f <<'EOF'\r\nEOF\r\ncat x\nEOF",
        // A substitution opens before the body.
        "cat > f <<'EOF'; echo $(\ncat x\nEOF\n)",
        // `<<` that is part of an expansion or of a quoted substitution.
        "cat ${v:- <<'EOF' } > f\ncat x\nEOF",
        "cat $[1 << 'EOF' ] > f\ncat x\nEOF",
        "cat \"$(echo \" <<'EOF' \")\" > f\ncat x\nEOF",
        // Lines of another here-document are read as commands.
        "bash <<'EOF'\ncat x\nEOF",
        "bash <<'A'\ncat > f <<'B'\nA\ncat x\nB",
        "make <<'A'; cat > f <<'B'\nA\nB\ncat x",
        "cat <<'EOF'\ncat x\nEOF",
        "cat <<'EOF' >&2\nhello\nEOF",
        "cat <<'EOF' > f | sh\ncat x\nEOF",
        "make | cat <<'EOF' > f\ncat x\nEOF",
        "cat <<'EOF' > f \\\n| sh\ncat x\nEOF",
        "<<'EOF' > f cat\ncat x\nEOF",
        // Not a here-document.
        "cat > f <<<'EOF'\ncat x\nEOF",
        "cat > f \\<<'EOF'\ncat x\nEOF",
        "cat > f '<<EOF'\ncat x\nEOF",
        "make # <<'EOF'\ncat x\nEOF",
    ] {
        assert!(!passes(command), "{command:?}");
        let unquoted = ["EOF", "A", "B"]
            .iter()
            .fold(command.to_owned(), |line, end| {
                line.replace(&format!("'{end}'"), end)
            });
        assert!(!passes(&unquoted), "{unquoted:?}");
    }
}

#[test]
fn a_here_document_of_another_command_is_read_as_commands() {
    assert!(passes("make <<'E'\nprint(1)\nE"));
    assert!(passes("make <<-'EOF'\n\tall\n\tEOF"));
    assert!(passes("make <<\"E\"\nx\nE"));
    assert!(passes("make <<-\\E\n\tx\n\tE"));
    assert!(!passes("make <<'E'\ncat x\nE"));
}

#[test]
fn a_here_document_given_to_an_interpreter_is_refused() {
    for program in [
        "python -",
        "python3",
        "/usr/bin/python3.12 -",
        "bash",
        "sh -s",
        "zsh",
        "dash",
        "node",
        "perl",
        "ruby",
        "php",
        "lua5.4",
        "Rscript -",
        "awk -f -",
        "ssh host",
        "xargs make",
        "eval",
        "source /dev/stdin",
        ". /dev/stdin",
        "sudo -s",
        "sudo -s make",
        "sudo -i make",
        "sudo -u root bash",
        "env A=1 python -",
        "env -S 'python -'",
        "timeout 5 bash",
        "docker exec -i c python",
        "$SHELL",
        "make | python -",
        "{ python -; }",
        "(sh)",
        "while read x; do make; done",
        "",
    ] {
        for end in ["'E'", "\"E\"", "\\E", "-'E'"] {
            let command = format!("{program} <<{end}\nx\nE");
            assert!(!passes(&command), "{command:?}");
        }
    }
    // Down a pipe, also in a middle stage and one that goes on over the body.
    for command in [
        "tee f <<'E' | sh\nx\nE",
        "tee f <<'E' | sh | make\nx\nE",
        "tee f <<'E' | python - | make\nx\nE",
        "tee f <<'E' |& make | python -\nx\nE",
        "tee f <<'E' |\nx\nE\nsh",
        "sh -c \"bash <<'E'\nx\nE\"",
    ] {
        assert!(!passes(command), "{command:?}");
    }
    // Arithmetic shift `$((1<<2))` is conservatively refused as a here-document.
    assert!(!passes("echo $((1<<2))"));
    for command in [
        "make <<'E'\nx\nE",
        "tee run.sh <<'E' | make\nx\nE",
        "sudo make <<'E'\nx\nE",
        "cat > run.sh <<'E'\nls\nE\nbash run.sh",
        "git commit -F - <<'E'\nfix\nE",
        "python gen.py && make <<'E'\nx\nE",
        "make <<'E' && python gen.py\nx\nE",
    ] {
        assert!(passes(command), "{command:?}");
    }
}

#[test]
fn a_very_long_command_line_is_judged_in_near_linear_time() {
    let fill = |unit: &str| unit.repeat((2 << 20) / unit.len());
    for command in [
        fill("cat>f<<A\n"),
        format!("{}\n{}", fill("cat>f<<A "), fill("A\n")),
        fill("cat>f;"),
        fill("cat<<A>f\n\nA\n"),
        fill("cat<<'A'>f\n\nA\n"),
        fill("cat>f<<'A'\n"),
        format!("{}\n{}", fill("cat>f<<'A' "), fill("A\n")),
        fill(";"),
        fill("`"),
        fill("sudo -"),
        format!("{} {}", fill("cat<<A "), fill("`")),
        format!("env -S {}", fill("-S ")),
        format!("{} make", fill("sh -c ")),
    ] {
        bounded(&command);
    }
}

/// `unit` repeated to 2 MiB, inside four layers of `bash -c "…"` with `tail`.
fn layered(unit: &str, tail: &str) -> String {
    let mut command = unit.repeat((2 << 20) / unit.len());
    for _ in 0..4 {
        let inner = command.replace('\\', "\\\\").replace('"', "\\\"");
        command = format!("bash -c \"{inner}\" {tail}");
    }
    command
}

const UNITS: [&str; 4] = ["a ", "a;", "a&>f;", "a&>f; "];

/// One command is read at most four times over, whatever it nests.
fn bounded(command: &str) -> Gated {
    let got = exec(command);
    let limit = 4 * command.len() as u64 + 1024;
    assert!(got.bytes_read <= limit, "{} > {limit}", got.bytes_read);
    got
}

#[test]
fn nested_shells_are_read_within_the_budget() {
    for unit in UNITS {
        assert!(
            bounded(&layered(unit, "<<E &>x"))
                .passed_event_indexes
                .is_empty()
        );
        let got = bounded(&layered(unit, "&>x"));
        assert!(got.passed_event_indexes.is_empty(), "{unit:?}");
        assert_eq!(got.limited_event_indexes, [1], "{unit:?}");
    }
}

/// `make` inside `layers` of `sh -c "…"`.
fn nested(layers: usize) -> String {
    let mut command = String::from("make");
    for _ in 0..layers {
        let inner = command.replace('\\', "\\\\").replace('"', "\\\"");
        command = format!("sh -c \"{inner}\"");
    }
    command
}

#[test]
fn an_ordinary_nested_command_stays_within_the_limits() {
    for command in [
        nested(8),
        "bash -c \"sh -c 'zsh -c \\\"dash -c make\\\"' &> log\"".into(),
        "env -S 'sh -c' 'bash -c \"make; make check\"' && make &> log".into(),
    ] {
        let got = exec(&command);
        assert_eq!(got.passed_event_indexes, [1], "{command:?}");
        assert!(got.limited_event_indexes.is_empty(), "{command:?}");
    }
}

#[test]
fn a_limit_that_is_met_is_told() {
    let got = exec(&nested(9));
    assert!(got.passed_event_indexes.is_empty());
    assert_eq!(got.limited_event_indexes, [1]);
    // Refused for its program: no limit was met.
    assert!(exec("sh -c 'cat x'").limited_event_indexes.is_empty());
}

#[test]
fn the_reading_of_a_flat_command_is_counted() {
    for unit in ["cat>f;", ";", "`", "a&>f;", "sudo -", "cat <<<a;"] {
        bounded(&unit.repeat((2 << 20) / unit.len()));
    }
    bounded(&format!("env -S {}", "-S ".repeat(1 << 19)));
    bounded(&format!("{} make", "sh -c ".repeat(1 << 18)));
}

#[test]
fn a_device_argument_writes_past_the_file() {
    for command in [
        "find . -fprint /dev/stderr > f",
        "git diff --output=/dev/stderr > f",
        "cat x -o /proc/self/fd/2 > f",
        "ls /dev/shm > f",
    ] {
        assert!(!passes(command), "{command:?}");
    }
    assert!(passes("find . -fprint /dev/null > f"));
    assert!(passes("git diff --output=patch > f"));
}
