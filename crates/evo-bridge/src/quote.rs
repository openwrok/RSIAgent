//! The command line written into a host's hook settings, which the host hands
//! to `sh -c` (plan2:MT-18).
//!
//! An argument is quoted the way Python's `shlex.quote` does it. This is for the
//! hook `command` string only: an MCP server entry lists its arguments one per
//! element and takes them unchanged.

/// One argument as a single shell word.
pub fn quote(argument: &str) -> String {
    let safe = |byte: u8| byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&byte);
    if !argument.is_empty() && argument.bytes().all(safe) {
        argument.to_string()
    } else {
        format!("'{}'", argument.replace('\'', r#"'"'"'"#))
    }
}

/// The arguments as one command line, separated by single spaces.
pub fn command_line<S: AsRef<str>>(arguments: &[S]) -> String {
    let words: Vec<String> = arguments.iter().map(|a| quote(a.as_ref())).collect();
    words.join(" ")
}

/// `--bank-id`, then one `--scope` per scope in the order given, unquoted, to
/// be put at the end of a generated command (plan2:D-115).
pub fn bank_and_scope_arguments(bank_id: Option<&str>, scopes: &[&str]) -> Vec<String> {
    let bank = bank_id.map(|id| ["--bank-id", id]);
    let scopes = scopes.iter().map(|scope| ["--scope", *scope]);
    bank.into_iter()
        .chain(scopes)
        .flatten()
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_arguments_are_left_as_they_are() {
        for argument in [
            "rsia",
            "--state-dir",
            "claude-code",
            "http://127.0.0.1:7788",
            "AZaz09_@%+=:,./-",
        ] {
            assert_eq!(quote(argument), argument);
        }
    }

    #[test]
    fn anything_else_is_single_quoted() {
        let zeros = "0".repeat(32);
        for (argument, expected) in [
            ("/tmp/fake dir/state", "'/tmp/fake dir/state'"),
            ("it's", r#"'it'"'"'s'"#),
            ("'", r#"''"'"''"#),
            ("", "''"),
            ("http://[::1]:7788", "'http://[::1]:7788'"),
            ("/tmp/路径", "'/tmp/路径'"),
            ("é", "'é'"),
            ("$HOME", "'$HOME'"),
            ("a;b", "'a;b'"),
            ("a\nb", "'a\nb'"),
            ("~", "'~'"),
            ("*", "'*'"),
        ] {
            assert_eq!(quote(argument), expected, "{argument:?}");
        }
        assert_eq!(quote(&format!("proj:{zeros}")), format!("proj:{zeros}"));
    }

    #[test]
    fn bank_comes_before_the_scopes_and_both_keep_their_order() {
        let first = format!("proj:{}", "0".repeat(32));
        assert_eq!(
            bank_and_scope_arguments(Some("bank_vec"), &[&first, "sess:b"]),
            [
                "--bank-id",
                "bank_vec",
                "--scope",
                &first,
                "--scope",
                "sess:b"
            ]
        );
        assert_eq!(
            bank_and_scope_arguments(None, &[&first]),
            ["--scope", &first]
        );
        assert!(bank_and_scope_arguments(None, &[]).is_empty());
    }

    #[test]
    fn command_lines_equal_the_mcp_config_hook_vector() {
        let vector = include_str!("../../../conformance-vectors/mcp-config/claude-code.hooks.json");
        let recall = command_line(&[
            "rsia",
            "recall",
            "--tool",
            "claude-code",
            "--part",
            "all",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/fake dir/fake agent token.txt",
            "--state-dir",
            "/tmp/fake dir/state",
        ]);
        let mut lines = vec![recall];
        for phase in ["start", "event", "flush", "end"] {
            lines.push(command_line(&[
                "rsia",
                "capture",
                "--tool",
                "claude-code",
                "--phase",
                phase,
                "--endpoint",
                "http://127.0.0.1:7788",
                "--host-token-file",
                "/tmp/fake dir/fake host token.txt",
                "--state-dir",
                "/tmp/fake dir/state",
            ]));
        }
        // No line needs JSON escaping, so each appears as written.
        for line in lines {
            assert!(
                vector.contains(&format!("\"command\": \"{line}\"")),
                "{line}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn sh_splits_the_line_back_into_the_same_arguments() {
        let arguments = [
            "",
            "it's",
            "a b",
            "'; exit 3; '",
            "$(echo no)",
            "`echo no`",
            "\\",
            "\"",
            "*",
            "~",
            "a\nb",
            "http://[::1]:7788",
            "路径 é",
        ];
        let script = format!("printf '%s\\0' {}", command_line(&arguments));
        let output = std::process::Command::new("sh")
            .args(["-c", &script])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let expected: String = arguments.iter().map(|a| format!("{a}\0")).collect();
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
    }
}
