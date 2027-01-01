//! Stand-in subprocess tests for OS keychain helper isolation, Linux search
//! disambiguation, timeout enforcement, and failure classification
//! (plan2:D-49, plan2:H2-08, plan2:RV-116, plan2:RV-128).
//!
//! Kept in an integration test binary separate from `rsia --bin rsia` so
//! spawning stand-in child processes never races with `DataDirectoryLock`
//! unit tests in `apps/rsia/src/main.rs`.

#[allow(dead_code)]
#[path = "../src/manage_cli.rs"]
mod manage_cli;

#[cfg(unix)]
mod unix_standin_tests {
    use super::manage_cli::{
        EXIT_CREDENTIAL_ACCESS_DENIED, EXIT_OK, EnvTokenBackend, HttpRequest, HttpResponse,
        KeychainBackend, KeychainOutcome, KeychainWithEnvProvider, ManageArgs, ManageTransport,
        OsKeychainBackend, SecretToken, read_linux_keychain_entry, read_macos_keychain_entry,
        run_with_deps,
    };
    use std::{
        ffi::OsString,
        io::{self, Write as _},
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::{
            Mutex,
            atomic::{AtomicU64, Ordering},
        },
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    const ACK_BODY: &[u8] =
        br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
    const ACK_DIGEST: &str = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
    const KEYCHAIN_TOKEN: &str = "keychain-admin-secret-token-0123456789";
    const ENV_TOKEN: &str = "env-fallback-admin-secret-token-012345";

    struct StubEnv {
        reads: Mutex<usize>,
        value: Result<Option<String>, &'static str>,
    }

    impl StubEnv {
        fn some(token: &str) -> Self {
            Self {
                reads: Mutex::new(0),
                value: Ok(Some(token.to_owned())),
            }
        }

        fn reads(&self) -> usize {
            *self.reads.lock().unwrap()
        }
    }

    impl EnvTokenBackend for StubEnv {
        fn read_management_token(&self) -> Result<Option<String>, &'static str> {
            *self.reads.lock().unwrap() += 1;
            self.value.clone()
        }
    }

    struct CountingTransport {
        count: Mutex<usize>,
        tokens: Mutex<Vec<String>>,
    }

    impl CountingTransport {
        fn new() -> Self {
            Self {
                count: Mutex::new(0),
                tokens: Mutex::new(Vec::new()),
            }
        }

        fn count(&self) -> usize {
            *self.count.lock().unwrap()
        }

        fn tokens(&self) -> Vec<String> {
            self.tokens.lock().unwrap().clone()
        }
    }

    impl ManageTransport for CountingTransport {
        async fn send(
            &self,
            _request: HttpRequest,
            token: &SecretToken,
        ) -> Result<HttpResponse, String> {
            *self.count.lock().unwrap() += 1;
            self.tokens.lock().unwrap().push(token.as_str().to_owned());
            Ok(HttpResponse {
                status: 200,
                body: r#"{"acked":true}"#.to_owned(),
            })
        }
    }

    /// Write the stand-in through a helper process that has exited before this returns.
    ///
    /// This process must never hold the script open for writing: the tests run in
    /// parallel, and a child forked by another test inherits such a descriptor until its
    /// own `exec`, which makes starting the script fail with "text file busy".
    fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        let mut writer = Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 700 \"$1\"", "sh"])
            .arg(&path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        assert!(writer.wait().unwrap().success());
        path
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rsia-keychain-{label}-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn keychain_standin_clears_environment_and_never_passes_rsia_tokens() {
        let dir = unique_temp_dir("env-clean");
        let env_dump = dir.join("child.env");
        let script = write_executable_script(
            &dir,
            "dump-env.sh",
            &format!(
                "#!/bin/sh\nif [ -x /usr/bin/env ]; then /usr/bin/env > '{}'; else /bin/env > '{}'; fi\nprintf '%s\\n' '{KEYCHAIN_TOKEN}'\n",
                env_dump.display(),
                env_dump.display()
            ),
        );

        let dirty_parent: Vec<(OsString, OsString)> = vec![
            ("RSIA_MANAGEMENT_TOKEN".into(), ENV_TOKEN.into()),
            (
                "RSIA_HTTP_TOKEN".into(),
                "secret-http-token-0123456789".into(),
            ),
            (
                "RSIA_HOST_TOKEN".into(),
                "secret-host-token-0123456789".into(),
            ),
            (
                "RSIA_ADMIN_TOKEN".into(),
                "secret-admin-token-0123456789".into(),
            ),
            (
                "RSIA_EVALUATOR_TOKEN".into(),
                "secret-eval-token-0123456789".into(),
            ),
            ("PATH".into(), "/tmp/fake-path:/usr/bin:/bin".into()),
            ("HOME".into(), "/tmp/rsia-home".into()),
            ("USER".into(), "rsia-user".into()),
            (
                "DBUS_SESSION_BUS_ADDRESS".into(),
                "unix:path=/tmp/rsia-dbus".into(),
            ),
            ("XDG_RUNTIME_DIR".into(), "/tmp/rsia-xdg".into()),
            ("DISPLAY".into(), ":0".into()),
            ("WAYLAND_DISPLAY".into(), "wayland-0".into()),
            ("XAUTHORITY".into(), "/tmp/.Xauthority".into()),
            ("XDG_SESSION_TYPE".into(), "wayland".into()),
        ];

        // 1. macOS allowlist with explicit dirty parent env
        let mac_out = read_macos_keychain_entry(
            &script,
            "rsia-admin:ns_a",
            Duration::from_secs(5),
            Some(&dirty_parent),
        );
        assert_eq!(mac_out, KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned()));
        let mac_env = std::fs::read_to_string(&env_dump).unwrap();
        assert!(
            !mac_env.contains("RSIA_"),
            "macOS child leaked RSIA_*: {mac_env}"
        );
        assert!(!mac_env.contains(ENV_TOKEN), "macOS child leaked token");
        assert!(
            !mac_env.contains("PATH=/tmp/fake-path"),
            "macOS child leaked PATH: {mac_env}"
        );
        assert!(
            mac_env.contains("HOME=/tmp/rsia-home"),
            "macOS child missing HOME: {mac_env}"
        );
        assert!(!mac_env.contains("DBUS_SESSION_BUS_ADDRESS="));

        // 2. Linux allowlist with explicit dirty parent env
        let lin_out = read_linux_keychain_entry(
            &script,
            "rsia-admin:ns_a",
            true,
            Duration::from_secs(5),
            Some(&dirty_parent),
        );
        assert_eq!(lin_out, KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned()));
        let lin_env = std::fs::read_to_string(&env_dump).unwrap();
        assert!(
            !lin_env.contains("RSIA_"),
            "Linux child leaked RSIA_*: {lin_env}"
        );
        assert!(!lin_env.contains(ENV_TOKEN), "Linux child leaked token");
        assert!(
            !lin_env.contains("PATH=/tmp/fake-path"),
            "Linux child leaked PATH: {lin_env}"
        );
        for expected in [
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/rsia-dbus",
            "XDG_RUNTIME_DIR=/tmp/rsia-xdg",
            "HOME=/tmp/rsia-home",
            "DISPLAY=:0",
            "WAYLAND_DISPLAY=wayland-0",
            "XAUTHORITY=/tmp/.Xauthority",
            "XDG_SESSION_TYPE=wayland",
        ] {
            assert!(
                lin_env.contains(expected),
                "Linux child missing {expected}: {lin_env}"
            );
        }

        // 3. Real process env path (`parent_env: None`) must also strip PATH and CARGO_*
        let _ = std::fs::remove_file(&env_dump);
        let proc_out =
            read_macos_keychain_entry(&script, "rsia-admin:ns_a", Duration::from_secs(5), None);
        assert_eq!(proc_out, KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned()));
        let proc_env = std::fs::read_to_string(&env_dump).unwrap();
        for line in proc_env.lines() {
            if let Some((key, _)) = line.split_once('=') {
                assert!(!key.starts_with("RSIA_"), "leaked RSIA env var {key}");
                assert!(
                    !key.starts_with("CARGO_"),
                    "env_clear missing; leaked CARGO env var {key}"
                );
                assert_ne!(key, "PATH", "env_clear missing; leaked PATH");
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn linux_lookup_exit_1_empty_disambiguates_with_search_without_unlock() {
        struct LinuxStandinBackend {
            program: PathBuf,
            timeout: Duration,
        }
        impl KeychainBackend for LinuxStandinBackend {
            fn read_entry(&self, entry: &str) -> KeychainOutcome {
                read_linux_keychain_entry(&self.program, entry, true, self.timeout, None)
            }
        }

        let dir = unique_temp_dir("linux-search");
        let argv_log = dir.join("argv.log");
        let leaked_secret = "search-output-secret-material-0123456789";

        let args = ManageArgs {
            operation: "findings.ack".to_owned(),
            url: "http://127.0.0.1:7788".to_owned(),
            request_file: Some(PathBuf::from("-")),
            expect_digest: Some(ACK_DIGEST.to_owned()),
            namespace: "ns_a".to_owned(),
            job_id: None,
        };

        // Case A: lookup exits 1 silently, search finds item -> exit 6, no env fallback, no leak
        let hit_script = write_executable_script(
            &dir,
            "secret-tool-hit.sh",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = \"lookup\" ]; then exit 1; fi\nif [ \"$1\" = \"search\" ]; then printf '[/org/freedesktop/secrets/collection/login/1]\\nsecret = {leaked_secret}\\n'; exit 0; fi\nexit 9\n",
                argv_log.display()
            ),
        );
        let provider = KeychainWithEnvProvider::new(
            LinuxStandinBackend {
                program: hit_script,
                timeout: Duration::from_secs(5),
            },
            StubEnv::some(ENV_TOKEN),
        );
        let transport = CountingTransport::new();
        let mut stdin = io::Cursor::new(ACK_BODY);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            args.clone(),
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        let err_text = String::from_utf8_lossy(&stderr);
        let out_text = String::from_utf8_lossy(&stdout);
        assert_eq!(code, EXIT_CREDENTIAL_ACCESS_DENIED, "stderr={err_text}");
        assert!(err_text.contains("credential_access_denied"));
        assert!(!err_text.contains(leaked_secret));
        assert!(!out_text.contains(leaked_secret));
        assert!(!err_text.contains("credential_source=env"));
        assert_eq!(provider.env.reads(), 0);
        assert_eq!(transport.count(), 0);
        let recorded = std::fs::read_to_string(&argv_log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(
            lines,
            vec![
                "lookup service rsia-admin:ns_a",
                "search service rsia-admin:ns_a"
            ],
            "search must run without --unlock: {lines:?}"
        );

        // Case B: lookup exits 1 silently, search prints nothing (exit 0) -> NotFound -> env fallback
        let _ = std::fs::remove_file(&argv_log);
        let miss_script = write_executable_script(
            &dir,
            "secret-tool-miss.sh",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = \"lookup\" ]; then exit 1; fi\nif [ \"$1\" = \"search\" ]; then exit 0; fi\nexit 9\n",
                argv_log.display()
            ),
        );
        let provider_miss = KeychainWithEnvProvider::new(
            LinuxStandinBackend {
                program: miss_script,
                timeout: Duration::from_secs(5),
            },
            StubEnv::some(ENV_TOKEN),
        );
        let transport_miss = CountingTransport::new();
        let mut stdin2 = io::Cursor::new(ACK_BODY);
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let code2 = run_with_deps(
            args,
            &provider_miss,
            &transport_miss,
            &mut stdin2,
            &mut stdout2,
            &mut stderr2,
        )
        .await;
        assert_eq!(
            code2,
            EXIT_OK,
            "stderr={}",
            String::from_utf8_lossy(&stderr2)
        );
        assert_eq!(provider_miss.env.reads(), 1);
        assert!(String::from_utf8_lossy(&stderr2).contains("credential_source=env"));
        assert_eq!(transport_miss.count(), 1);
        let recorded2 = std::fs::read_to_string(&argv_log).unwrap();
        assert_eq!(
            recorded2.lines().collect::<Vec<_>>(),
            vec![
                "lookup service rsia-admin:ns_a",
                "search service rsia-admin:ns_a"
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keychain_standin_covers_unavailable_spawn_failure_unknown_error_and_timeout() {
        let dir = unique_temp_dir("outcomes");

        // 1. Missing binary -> BackendUnavailable (both platforms)
        let absent = dir.join("does-not-exist");
        assert_eq!(
            read_macos_keychain_entry(&absent, "rsia-admin:ns_a", Duration::from_secs(5), None),
            KeychainOutcome::BackendUnavailable
        );
        assert_eq!(
            read_linux_keychain_entry(
                &absent,
                "rsia-admin:ns_a",
                true,
                Duration::from_secs(5),
                None
            ),
            KeychainOutcome::BackendUnavailable
        );

        // 2. Linux missing DBUS_SESSION_BUS_ADDRESS -> BackendUnavailable without running binary
        let marker = dir.join("should-not-run");
        let touch_script = write_executable_script(
            &dir,
            "touch.sh",
            &format!("#!/bin/sh\nprintf x > '{}'\nexit 0\n", marker.display()),
        );
        assert_eq!(
            read_linux_keychain_entry(
                &touch_script,
                "rsia-admin:ns_a",
                false,
                Duration::from_secs(5),
                None
            ),
            KeychainOutcome::BackendUnavailable
        );
        assert!(!marker.exists(), "Linux helper must not run without D-Bus");

        // 3. Spawn failure (non-executable file / relative path) -> AccessDenied (both platforms)
        let non_exec = dir.join("non-executable");
        std::fs::write(&non_exec, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_macos_keychain_entry(&non_exec, "rsia-admin:ns_a", Duration::from_secs(5), None),
            KeychainOutcome::AccessDenied
        );
        assert_eq!(
            read_linux_keychain_entry(
                &non_exec,
                "rsia-admin:ns_a",
                true,
                Duration::from_secs(5),
                None
            ),
            KeychainOutcome::AccessDenied
        );
        assert_eq!(
            read_linux_keychain_entry(
                Path::new("secret-tool"),
                "rsia-admin:ns_a",
                true,
                Duration::from_secs(5),
                None
            ),
            KeychainOutcome::AccessDenied
        );

        // 4. Unknown non-zero exit / unrecognized error -> AccessDenied (both platforms)
        let unknown_script = write_executable_script(
            &dir,
            "unknown.sh",
            "#!/bin/sh\nprintf 'unexpected backend failure\\n' >&2\nexit 77\n",
        );
        assert_eq!(
            read_macos_keychain_entry(
                &unknown_script,
                "rsia-admin:ns_a",
                Duration::from_secs(5),
                None
            ),
            KeychainOutcome::AccessDenied
        );
        assert_eq!(
            read_linux_keychain_entry(
                &unknown_script,
                "rsia-admin:ns_a",
                true,
                Duration::from_secs(5),
                None
            ),
            KeychainOutcome::AccessDenied
        );

        // 5. Timeout -> child killed & AccessDenied promptly (both platforms)
        let slow_script = write_executable_script(
            &dir,
            "slow.sh",
            "#!/bin/sh\nif [ -x /bin/sleep ]; then exec /bin/sleep 30; else exec /usr/bin/sleep 30; fi\n",
        );
        for is_linux in [false, true] {
            let started = Instant::now();
            let outcome = if is_linux {
                read_linux_keychain_entry(
                    &slow_script,
                    "rsia-admin:ns_a",
                    true,
                    Duration::from_millis(150),
                    None,
                )
            } else {
                read_macos_keychain_entry(
                    &slow_script,
                    "rsia-admin:ns_a",
                    Duration::from_millis(150),
                    None,
                )
            };
            let elapsed = started.elapsed();
            assert_eq!(
                outcome,
                KeychainOutcome::AccessDenied,
                "is_linux={is_linux}"
            );
            assert!(
                elapsed < Duration::from_secs(3),
                "timeout took too long ({elapsed:?}) is_linux={is_linux}"
            );
        }

        // 6. Linux search-phase timeout also returns AccessDenied promptly
        let slow_search = write_executable_script(
            &dir,
            "slow-search.sh",
            "#!/bin/sh\nif [ \"$1\" = \"lookup\" ]; then exit 1; fi\nif [ -x /bin/sleep ]; then exec /bin/sleep 30; else exec /usr/bin/sleep 30; fi\n",
        );
        let started = Instant::now();
        let outcome = read_linux_keychain_entry(
            &slow_search,
            "rsia-admin:ns_a",
            true,
            Duration::from_millis(150),
            None,
        );
        assert_eq!(outcome, KeychainOutcome::AccessDenied);
        assert!(started.elapsed() < Duration::from_secs(3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_lookup_and_search_share_single_timeout_budget() {
        let dir = unique_temp_dir("shared-deadline");
        let trace_file = dir.join("calls.log");
        // `lookup` takes ~1000ms (< 2200ms budget, leaving >1s spawn headroom under load)
        // and exits 1 with empty output so `read_linux_keychain_entry` must invoke `search`.
        // `search` takes ~1600ms (< 2200ms individually, but 1000ms + 1600ms = 2600ms > 2200ms
        // shared budget). With a shared deadline across lookup and search, `search` MUST run
        // and time out (AccessDenied); if `search` got a fresh timeout budget, it would finish
        // with exit 0 and return NotFound.
        let shared_script = write_executable_script(
            &dir,
            "shared-budget.sh",
            &format!(
                "#!/bin/sh\necho \"$1\" >> '{}'\nif [ -x /bin/sleep ]; then SLEEP=/bin/sleep; else SLEEP=/usr/bin/sleep; fi\nif [ \"$1\" = \"lookup\" ]; then\n  \"$SLEEP\" 1.0\n  exit 1\nfi\nexec \"$SLEEP\" 1.6\n",
                trace_file.display()
            ),
        );
        let started = Instant::now();
        let outcome = read_linux_keychain_entry(
            &shared_script,
            "rsia-admin:ns_a",
            true,
            Duration::from_millis(2200),
            None,
        );
        let elapsed = started.elapsed();
        let trace = std::fs::read_to_string(&trace_file).expect("trace file must exist");
        let calls: Vec<&str> = trace.lines().collect();
        assert_eq!(
            calls,
            vec!["lookup", "search"],
            "both lookup and search must execute so timeout tests the shared deadline"
        );
        assert_eq!(
            outcome,
            KeychainOutcome::AccessDenied,
            "search must share the lookup deadline and time out instead of returning NotFound"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "shared-deadline timeout took too long: {elapsed:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn keychain_standin_caps_oversize_stdout_without_deadlock() {
        struct OversizeBackend {
            program: PathBuf,
        }
        impl KeychainBackend for OversizeBackend {
            fn read_entry(&self, entry: &str) -> KeychainOutcome {
                read_macos_keychain_entry(&self.program, entry, Duration::from_secs(5), None)
            }
        }

        let dir = unique_temp_dir("oversize-stdout");
        // Emit 1.5 MiB (> MAX_KEYCHAIN_OUTPUT_BYTES = 1 MiB) to stdout without hanging the pipe.
        let huge_script = write_executable_script(
            &dir,
            "huge-output.sh",
            "#!/bin/sh\n/usr/bin/head -c 1572864 /dev/zero | /usr/bin/tr '\\0' 'A' 2>/dev/null || /bin/dd if=/dev/zero bs=65536 count=24 2>/dev/null | /usr/bin/tr '\\0' 'A'\nexit 0\n",
        );

        let raw_outcome = read_macos_keychain_entry(
            &huge_script,
            "rsia-admin:ns_a",
            Duration::from_secs(5),
            None,
        );
        match &raw_outcome {
            KeychainOutcome::Found(text) => {
                assert_eq!(text.len(), 1024 * 1024, "stdout must be capped at 1 MiB");
            }
            other => panic!("expected capped Found output, got {other:?}"),
        }

        // End-to-end provider rejects the >4096-byte keychain output without env fallback or leak.
        let provider = KeychainWithEnvProvider::new(
            OversizeBackend {
                program: huge_script,
            },
            StubEnv::some(ENV_TOKEN),
        );
        let transport = CountingTransport::new();
        let args = ManageArgs {
            operation: "findings.ack".to_owned(),
            url: "http://127.0.0.1:7788".to_owned(),
            request_file: Some(PathBuf::from("-")),
            expect_digest: Some(ACK_DIGEST.to_owned()),
            namespace: "ns_a".to_owned(),
            job_id: None,
        };
        let mut stdin = io::Cursor::new(ACK_BODY);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_with_deps(
            args,
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, 1);
        assert_eq!(provider.env.reads(), 0);
        assert_eq!(transport.count(), 0);
        assert!(!String::from_utf8_lossy(&stderr).contains("AAAAAAAAAAAA"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn os_keychain_backend_production_impl_reads_token_via_standin_helper_without_real_keychain()
     {
        const CHILD: &str = "RSIA_STANDIN_OS_BACKEND_CHILD";
        const STANDIN_PATH_ENV: &str = "RSIA_STANDIN_OS_BACKEND_SCRIPT";
        const ARGV_LOG_ENV: &str = "RSIA_STANDIN_OS_BACKEND_ARGV";
        const DONE: &str = "OS-BACKEND-STANDIN-OK";

        if std::env::var(CHILD).as_deref() != Ok("1") {
            let dir = unique_temp_dir("os-backend-wiring");
            let argv_log = dir.join("argv.log");
            let script = write_executable_script(
                &dir,
                "os-keychain-standin.sh",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf '%s\\n' '{KEYCHAIN_TOKEN}'\n",
                    argv_log.display()
                ),
            );
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "unix_standin_tests::os_keychain_backend_production_impl_reads_token_via_standin_helper_without_real_keychain",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env(STANDIN_PATH_ENV, &script)
                .env(ARGV_LOG_ENV, &argv_log)
                .env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    "unix:path=/nonexistent-rsia-standin-bus",
                )
                .env_remove("XDG_RUNTIME_DIR")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let _ = std::fs::remove_dir_all(&dir);
            assert!(
                output.status.success() && stdout.contains(DONE),
                "child failed: status={:?} stdout={stdout} stderr={stderr}",
                output.status.code()
            );
            return;
        }

        let standin = PathBuf::from(std::env::var_os(STANDIN_PATH_ENV).unwrap());
        let argv_log = PathBuf::from(std::env::var_os(ARGV_LOG_ENV).unwrap());
        let backend =
            OsKeychainBackend::with_programs(standin.clone(), standin, Duration::from_secs(5));
        let provider = KeychainWithEnvProvider::new(backend, StubEnv::some(ENV_TOKEN));
        let transport = CountingTransport::new();
        let args = ManageArgs {
            operation: "findings.ack".to_owned(),
            url: "http://127.0.0.1:7788".to_owned(),
            request_file: Some(PathBuf::from("-")),
            expect_digest: Some(ACK_DIGEST.to_owned()),
            namespace: "ns_prod".to_owned(),
            job_id: None,
        };
        let mut stdin = io::Cursor::new(ACK_BODY);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let code = run_with_deps(
            args,
            &provider,
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        let err_text = String::from_utf8_lossy(&stderr);
        assert_eq!(code, EXIT_OK, "stderr={err_text}");
        assert_eq!(
            provider.env.reads(),
            0,
            "must use OsKeychainBackend, not env"
        );
        assert!(!err_text.contains("credential_source=env"));
        assert_eq!(transport.count(), 1);
        assert_eq!(transport.tokens(), vec![KEYCHAIN_TOKEN]);

        let logged = std::fs::read_to_string(&argv_log).unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(
            logged.trim(),
            "find-generic-password -s rsia-admin:ns_prod -w"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(logged.trim(), "lookup service rsia-admin:ns_prod");
        println!("{DONE}");
    }

    #[test]
    fn os_keychain_backend_linux_path_passes_xdg_runtime_dir_into_dbus_detection() {
        const CHILD: &str = "RSIA_STANDIN_LINUX_XDG_CHILD";
        const SCRIPT_ENV: &str = "RSIA_STANDIN_LINUX_XDG_SCRIPT";
        const MODE_ENV: &str = "RSIA_STANDIN_LINUX_XDG_MODE";
        const DONE: &str = "LINUX-XDG-WIRING-OK";

        if std::env::var(CHILD).as_deref() != Ok("1") {
            let dir = unique_temp_dir("linux-xdg-wiring");
            let xdg_with_bus = dir.join("xdg-with-bus");
            let xdg_no_bus = dir.join("xdg-no-bus");
            std::fs::create_dir(&xdg_with_bus).unwrap();
            std::fs::create_dir(&xdg_no_bus).unwrap();
            std::fs::write(xdg_with_bus.join("bus"), b"").unwrap();

            let marker = dir.join("invoked.log");
            let script = write_executable_script(
                &dir,
                "secret-tool-xdg.sh",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nprintf '%s\\n' '{KEYCHAIN_TOKEN}'\n",
                    marker.display()
                ),
            );

            // 1. DBUS_SESSION_BUS_ADDRESS unset, XDG_RUNTIME_DIR contains `bus` -> Found.
            let out_hit = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "unix_standin_tests::os_keychain_backend_linux_path_passes_xdg_runtime_dir_into_dbus_detection",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env(SCRIPT_ENV, &script)
                .env(MODE_ENV, "expect_found")
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .env("XDG_RUNTIME_DIR", &xdg_with_bus)
                .output()
                .unwrap();
            assert!(
                out_hit.status.success() && String::from_utf8_lossy(&out_hit.stdout).contains(DONE),
                "expect_found child failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out_hit.stdout),
                String::from_utf8_lossy(&out_hit.stderr)
            );
            assert_eq!(
                std::fs::read_to_string(&marker).unwrap().trim(),
                "lookup service rsia-admin:ns_xdg"
            );

            // 2. DBUS_SESSION_BUS_ADDRESS unset, XDG_RUNTIME_DIR lacks `bus` -> BackendUnavailable.
            let _ = std::fs::remove_file(&marker);
            let out_no_bus = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "unix_standin_tests::os_keychain_backend_linux_path_passes_xdg_runtime_dir_into_dbus_detection",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env(SCRIPT_ENV, &script)
                .env(MODE_ENV, "expect_unavailable")
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .env("XDG_RUNTIME_DIR", &xdg_no_bus)
                .output()
                .unwrap();
            assert!(
                out_no_bus.status.success()
                    && String::from_utf8_lossy(&out_no_bus.stdout).contains(DONE),
                "expect_unavailable (no bus) child failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out_no_bus.stdout),
                String::from_utf8_lossy(&out_no_bus.stderr)
            );
            assert!(
                !marker.exists(),
                "stand-in helper must not run when XDG_RUNTIME_DIR/bus is absent"
            );

            // 3. Both DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR unset -> BackendUnavailable.
            let out_unset = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "unix_standin_tests::os_keychain_backend_linux_path_passes_xdg_runtime_dir_into_dbus_detection",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env(SCRIPT_ENV, &script)
                .env(MODE_ENV, "expect_unavailable")
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .env_remove("XDG_RUNTIME_DIR")
                .output()
                .unwrap();
            assert!(
                out_unset.status.success()
                    && String::from_utf8_lossy(&out_unset.stdout).contains(DONE),
                "expect_unavailable (unset) child failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out_unset.stdout),
                String::from_utf8_lossy(&out_unset.stderr)
            );
            assert!(
                !marker.exists(),
                "stand-in helper must not run when both D-Bus and XDG_RUNTIME_DIR are unset"
            );

            let _ = std::fs::remove_dir_all(&dir);
            return;
        }

        let standin = PathBuf::from(std::env::var_os(SCRIPT_ENV).unwrap());
        let mode = std::env::var(MODE_ENV).unwrap();
        let backend = OsKeychainBackend::with_programs(
            PathBuf::from("/nonexistent-rsia-macos-helper"),
            standin,
            Duration::from_secs(5),
        );
        let outcome = backend.read_linux_with_process_env("rsia-admin:ns_xdg");
        match mode.as_str() {
            "expect_found" => {
                assert_eq!(outcome, KeychainOutcome::Found(KEYCHAIN_TOKEN.to_owned()))
            }
            "expect_unavailable" => assert_eq!(outcome, KeychainOutcome::BackendUnavailable),
            other => panic!("unexpected mode: {other}"),
        }
        println!("{DONE}");
    }
}
