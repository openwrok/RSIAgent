//! Tests for `rsia serve` startup OS keychain self-test and
//! `self_approval_prevented` posture wiring (plan2:D-49, plan2:MT-13,
//! plan2:UV-34).
//!
//! Stand-in tests use local fake shell scripts or in-memory probe stubs and
//! never touch the host machine's real OS keychain. On Linux, the real
//! `rsia serve` subprocess wiring test clears `DBUS_SESSION_BUS_ADDRESS` and
//! `XDG_RUNTIME_DIR` so no real Secret Service backend is contacted.

#[allow(dead_code)]
#[path = "../src/manage_cli.rs"]
mod manage_cli;

#[cfg(unix)]
mod unix_selfcheck_tests {
    use super::manage_cli::{
        NonInteractiveKeychainProbe, OsKeychainBackend, SelfcheckEntryOutcome,
        formal_keychain_entry_name, keychain_entry_name,
        load_serve_reachability_with_startup_selfcheck, probe_linux_keychain_entry_non_interactive,
        probe_macos_keychain_entry_non_interactive, run_startup_keychain_selfcheck,
    };
    use evo_core::{
        Context, Role,
        contract::{CapabilityLevel, HostCapabilities, SystemSnapshot},
        hash,
    };
    use evo_engine::{
        dispatch::ManagementDispatcher,
        service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService},
    };
    use evo_http::{
        CREDENTIAL_REACHABILITY_SCHEMA_V1, GATEWAY_HOST_ACTOR, HealthControl, HttpState,
        IDENTITIES_SCHEMA_V1, PRESENCE_VERIFIED_PLATFORMS, ReachabilityState, ServeAuthEnv,
        current_effective_uid, load_serve_auth_registry_with_euid, router_with_health,
        typed_route_tool_source,
    };
    use evo_storage::Store;
    use serde_json::{Value, json};
    use std::{
        collections::BTreeSet,
        ffi::OsString,
        fs::{self, Permissions},
        io::Write as _,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "rsia-selfcheck-{label}-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .expect("create private scratch dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_mode_file(path: &Path, bytes: &[u8], mode: u32) {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .expect("create mode fixture file");
        file.write_all(bytes).expect("write fixture file");
        fs::set_permissions(path, Permissions::from_mode(mode)).expect("set file mode");
    }

    /// Write an executable stand-in script via an exited helper process so
    /// concurrent child forks never inherit a writable descriptor (ETXTBSY).
    fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        let mut writer = Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 700 \"$1\"", "sh"])
            .arg(&path)
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn script writer");
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .expect("write script body");
        assert!(writer.wait().expect("wait script writer").success());
        path
    }

    struct MacosStandinProbe {
        program: PathBuf,
        timeout: Duration,
        parent_env: Option<Vec<(OsString, OsString)>>,
    }

    impl NonInteractiveKeychainProbe for MacosStandinProbe {
        fn probe_entry_non_interactive(&self, entry: &str) -> SelfcheckEntryOutcome {
            probe_macos_keychain_entry_non_interactive(
                &self.program,
                entry,
                self.timeout,
                self.parent_env.as_deref(),
            )
        }
    }

    struct LinuxStandinProbe {
        program: PathBuf,
        has_dbus_session: bool,
        timeout: Duration,
        parent_env: Option<Vec<(OsString, OsString)>>,
    }

    impl NonInteractiveKeychainProbe for LinuxStandinProbe {
        fn probe_entry_non_interactive(&self, entry: &str) -> SelfcheckEntryOutcome {
            probe_linux_keychain_entry_non_interactive(
                &self.program,
                entry,
                self.has_dbus_session,
                self.timeout,
                self.parent_env.as_deref(),
            )
        }
    }

    #[test]
    fn mt13b_3_both_entries_requiring_interaction_pass_on_macos_and_linux_standins() {
        let scratch = ScratchDir::new("mt13b-3");
        let ns = "ns_mt13_pass";
        assert_eq!(keychain_entry_name(ns), "rsia-admin:ns_mt13_pass");
        assert_eq!(formal_keychain_entry_name(ns), "rsia-formal:ns_mt13_pass");

        // 1. macOS stand-in: exit 36 for admin and exit 128 for formal.
        let mac_argv = scratch.path().join("mac.argv");
        let mac_script = write_executable_script(
            scratch.path(),
            "fake-security-pass.sh",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$3\" = \"rsia-admin:{ns}\" ]; then\n  printf 'security: SecKeychainSearchCopyNext: User interaction is not allowed.\\n' >&2\n  exit 36\nfi\nif [ \"$3\" = \"rsia-formal:{ns}\" ]; then\n  printf 'security: User canceled the operation.\\n' >&2\n  exit 128\nfi\nexit 44\n",
                mac_argv.display()
            ),
        );
        let mac_probe = MacosStandinProbe {
            program: mac_script,
            timeout: Duration::from_secs(5),
            parent_env: None,
        };
        let mac_report = run_startup_keychain_selfcheck(&mac_probe, ns);
        assert!(mac_report.passed, "report={mac_report:?}");
        assert_eq!(mac_report.namespace, ns);
        assert_eq!(mac_report.admin_entry, format!("rsia-admin:{ns}"));
        assert_eq!(mac_report.formal_entry, format!("rsia-formal:{ns}"));
        assert_eq!(
            mac_report.admin_outcome,
            SelfcheckEntryOutcome::InteractionRequired
        );
        assert_eq!(
            mac_report.formal_outcome,
            SelfcheckEntryOutcome::InteractionRequired
        );

        let recorded_mac = fs::read_to_string(&mac_argv).unwrap();
        assert_eq!(
            recorded_mac.lines().collect::<Vec<_>>(),
            vec![
                format!("find-generic-password -s rsia-admin:{ns} -w"),
                format!("find-generic-password -s rsia-formal:{ns} -w"),
            ]
        );

        let json_line = mac_report.to_stderr_json_line(true);
        let parsed: Value = serde_json::from_str(&json_line).expect("valid registration JSON");
        assert_eq!(parsed["event"], json!("startup_keychain_selfcheck"));
        assert_eq!(parsed["namespace"], json!(ns));
        assert_eq!(parsed["admin_entry"], json!(format!("rsia-admin:{ns}")));
        assert_eq!(parsed["admin_outcome"], json!("interaction_required"));
        assert_eq!(parsed["formal_entry"], json!(format!("rsia-formal:{ns}")));
        assert_eq!(parsed["formal_outcome"], json!("interaction_required"));
        assert_eq!(parsed["startup_selfcheck_passed"], json!(true));
        assert_eq!(parsed["admin_digest_only"], json!(true));
        assert_eq!(parsed["presence_verified_platforms"], json!([]));

        // 2. Linux stand-in:
        //    - admin returns explicit GDBus locked/access-denied stderr (must NOT be misclassified
        //      as BackendUnavailable even though "dbus" appears inside "GDBus.Error:...").
        //    - formal exits 1 silently on lookup and returns matched item attributes on `search`
        //      (without `--unlock`).
        //    - verify child env strips RSIA_*, PATH, DISPLAY, WAYLAND_DISPLAY, and XAUTHORITY.
        let lin_argv = scratch.path().join("lin.argv");
        let lin_env = scratch.path().join("lin.env");
        let leaked_env_secret = format!("mt13-env-secret-{}", "abcdef0123456789");
        let lin_script = write_executable_script(
            scratch.path(),
            "fake-secret-tool-pass.sh",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ -x /usr/bin/env ]; then /usr/bin/env > '{}'; else /bin/env > '{}'; fi\nif [ \"$1\" = \"lookup\" ] && [ \"$3\" = \"rsia-admin:{ns}\" ]; then\n  printf 'GDBus.Error:org.freedesktop.DBus.Error.AccessDenied: Cannot get secret of a locked object\\n' >&2\n  exit 1\nfi\nif [ \"$1\" = \"lookup\" ] && [ \"$3\" = \"rsia-formal:{ns}\" ]; then\n  exit 1\nfi\nif [ \"$1\" = \"search\" ] && [ \"$3\" = \"rsia-formal:{ns}\" ]; then\n  printf '[/org/freedesktop/secrets/collection/login/7]\\nlabel = rsia-formal\\n'\n  exit 0\nfi\nexit 9\n",
                lin_argv.display(),
                lin_env.display(),
                lin_env.display(),
            ),
        );
        let dirty_parent: Vec<(OsString, OsString)> = vec![
            ("RSIA_ADMIN_TOKEN".into(), leaked_env_secret.clone().into()),
            ("RSIA_MANAGEMENT_TOKEN".into(), leaked_env_secret.into()),
            ("PATH".into(), "/tmp/fake-bin:/usr/bin:/bin".into()),
            ("DISPLAY".into(), ":0".into()),
            ("WAYLAND_DISPLAY".into(), "wayland-0".into()),
            ("XAUTHORITY".into(), "/tmp/.Xauthority".into()),
            ("XDG_SESSION_TYPE".into(), "wayland".into()),
            (
                "DBUS_SESSION_BUS_ADDRESS".into(),
                "unix:path=/tmp/fake-dbus".into(),
            ),
            ("XDG_RUNTIME_DIR".into(), "/tmp/fake-xdg".into()),
            ("HOME".into(), "/tmp/fake-home".into()),
        ];
        let lin_probe = LinuxStandinProbe {
            program: lin_script,
            has_dbus_session: true,
            timeout: Duration::from_secs(5),
            parent_env: Some(dirty_parent),
        };
        let lin_report = run_startup_keychain_selfcheck(&lin_probe, ns);
        assert!(lin_report.passed, "report={lin_report:?}");
        assert_eq!(
            lin_report.admin_outcome,
            SelfcheckEntryOutcome::InteractionRequired
        );
        assert_eq!(
            lin_report.formal_outcome,
            SelfcheckEntryOutcome::InteractionRequired
        );

        let recorded_lin = fs::read_to_string(&lin_argv).unwrap();
        assert_eq!(
            recorded_lin.lines().collect::<Vec<_>>(),
            vec![
                format!("lookup service rsia-admin:{ns}"),
                format!("lookup service rsia-formal:{ns}"),
                format!("search service rsia-formal:{ns}"),
            ]
        );
        assert!(
            !recorded_lin.contains("--unlock"),
            "search must never pass --unlock: {recorded_lin}"
        );

        let dumped_env = fs::read_to_string(&lin_env).unwrap();
        for forbidden in [
            "RSIA_",
            "PATH=",
            "DISPLAY=",
            "WAYLAND_DISPLAY=",
            "XAUTHORITY=",
            "XDG_SESSION_TYPE=",
        ] {
            assert!(
                !dumped_env.contains(forbidden),
                "non-interactive Linux probe must strip {forbidden}: {dumped_env}"
            );
        }
        for required in [
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/fake-dbus",
            "XDG_RUNTIME_DIR=/tmp/fake-xdg",
            "HOME=/tmp/fake-home",
        ] {
            assert!(
                dumped_env.contains(required),
                "non-interactive Linux probe missing {required}: {dumped_env}"
            );
        }

        // Also exercise OsKeychainBackend::with_programs via NonInteractiveKeychainProbe.
        let both_pass_script = write_executable_script(
            scratch.path(),
            "fake-both-pass.sh",
            "#!/bin/sh\nif [ \"$1\" = \"find-generic-password\" ]; then exit 36; fi\nprintf 'locked object\\n' >&2\nexit 1\n",
        );
        let backend = OsKeychainBackend::with_programs(
            both_pass_script.clone(),
            both_pass_script,
            Duration::from_secs(5),
        );
        let via_backend = run_startup_keychain_selfcheck(&backend, ns);
        if cfg!(target_os = "macos") {
            assert!(via_backend.passed, "via_backend={via_backend:?}");
        }
    }

    #[test]
    fn mt13b_4_missing_admin_or_formal_entry_fails_selfcheck() {
        let scratch = ScratchDir::new("mt13b-4");
        let ns = "ns_mt13_missing";

        // macOS: (admin=InteractionRequired, formal=NotFound exit 44) -> fail
        let mac_missing_formal = write_executable_script(
            scratch.path(),
            "mac-missing-formal.sh",
            &format!(
                "#!/bin/sh\nif [ \"$3\" = \"rsia-admin:{ns}\" ]; then exit 36; fi\nprintf 'The specified item could not be found in the keychain.\\n' >&2\nexit 44\n"
            ),
        );
        let report_mf = run_startup_keychain_selfcheck(
            &MacosStandinProbe {
                program: mac_missing_formal,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!report_mf.passed);
        assert_eq!(
            report_mf.admin_outcome,
            SelfcheckEntryOutcome::InteractionRequired
        );
        assert_eq!(report_mf.formal_outcome, SelfcheckEntryOutcome::NotFound);

        // macOS: (admin=NotFound via stderr text, formal=InteractionRequired) -> fail
        let mac_missing_admin = write_executable_script(
            scratch.path(),
            "mac-missing-admin.sh",
            &format!(
                "#!/bin/sh\nif [ \"$3\" = \"rsia-formal:{ns}\" ]; then exit 36; fi\nprintf 'item could not be found\\n' >&2\nexit 1\n"
            ),
        );
        let report_ma = run_startup_keychain_selfcheck(
            &MacosStandinProbe {
                program: mac_missing_admin,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!report_ma.passed);
        assert_eq!(report_ma.admin_outcome, SelfcheckEntryOutcome::NotFound);
        assert_eq!(
            report_ma.formal_outcome,
            SelfcheckEntryOutcome::InteractionRequired
        );

        // macOS: both missing -> fail
        let mac_missing_both = write_executable_script(
            scratch.path(),
            "mac-missing-both.sh",
            "#!/bin/sh\nexit 44\n",
        );
        let report_mb = run_startup_keychain_selfcheck(
            &MacosStandinProbe {
                program: mac_missing_both,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!report_mb.passed);
        assert_eq!(report_mb.admin_outcome, SelfcheckEntryOutcome::NotFound);
        assert_eq!(report_mb.formal_outcome, SelfcheckEntryOutcome::NotFound);

        // Linux: lookup exit 0 empty (admin) + lookup exit 1 empty & search exit 0 empty (formal) -> both NotFound
        let lin_missing_both = write_executable_script(
            scratch.path(),
            "lin-missing-both.sh",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"lookup\" ] && [ \"$3\" = \"rsia-admin:{ns}\" ]; then exit 0; fi\nif [ \"$1\" = \"lookup\" ] && [ \"$3\" = \"rsia-formal:{ns}\" ]; then exit 1; fi\nif [ \"$1\" = \"search\" ]; then exit 0; fi\nexit 9\n"
            ),
        );
        let report_lb = run_startup_keychain_selfcheck(
            &LinuxStandinProbe {
                program: lin_missing_both,
                has_dbus_session: true,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!report_lb.passed);
        assert_eq!(report_lb.admin_outcome, SelfcheckEntryOutcome::NotFound);
        assert_eq!(report_lb.formal_outcome, SelfcheckEntryOutcome::NotFound);

        // Linux: (admin=InteractionRequired, formal=NotFound via search empty) -> fail
        let lin_missing_formal = write_executable_script(
            scratch.path(),
            "lin-missing-formal.sh",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"lookup\" ] && [ \"$3\" = \"rsia-admin:{ns}\" ]; then\n  printf 'prompt dismissed\\n' >&2\n  exit 1\nfi\nif [ \"$1\" = \"lookup\" ]; then exit 1; fi\nif [ \"$1\" = \"search\" ]; then exit 0; fi\nexit 9\n"
            ),
        );
        let report_lf = run_startup_keychain_selfcheck(
            &LinuxStandinProbe {
                program: lin_missing_formal,
                has_dbus_session: true,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!report_lf.passed);
        assert_eq!(
            report_lf.admin_outcome,
            SelfcheckEntryOutcome::InteractionRequired
        );
        assert_eq!(report_lf.formal_outcome, SelfcheckEntryOutcome::NotFound);
    }

    #[test]
    fn silently_readable_entry_fails_selfcheck_immediately_scrubs_bytes_and_leaks_nothing() {
        let scratch = ScratchDir::new("silent-read");
        let ns = "ns_mt13_silent";
        let admin_secret = format!("sentinel-admin-{}", "9876543210fedcba");
        let formal_secret = format!("sentinel-formal-{}", "0123456789abcdef");
        let search_secret = format!("sentinel-search-{}", "aabbccddeeff0011");

        // 1. macOS: admin silently readable (exit 0 + secret), formal requires interaction -> fail, zero leak.
        let mac_admin_silent = write_executable_script(
            scratch.path(),
            "mac-admin-silent.sh",
            &format!(
                "#!/bin/sh\nif [ \"$3\" = \"rsia-admin:{ns}\" ]; then\n  printf '%s\\n' '{admin_secret}'\n  exit 0\nfi\nexit 36\n"
            ),
        );
        let r1 = run_startup_keychain_selfcheck(
            &MacosStandinProbe {
                program: mac_admin_silent,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!r1.passed);
        assert_eq!(r1.admin_outcome, SelfcheckEntryOutcome::SilentlyReadable);
        assert_eq!(
            r1.formal_outcome,
            SelfcheckEntryOutcome::InteractionRequired
        );
        let log1 = r1.to_stderr_json_line(true);
        let dbg1 = format!("{r1:?}");
        for text in [&log1, &dbg1] {
            assert!(!text.contains(&admin_secret), "admin secret leaked: {text}");
        }

        // 2. macOS: admin requires interaction, formal silently readable (non-UTF-8 bytes) -> fail, zero leak.
        let mac_formal_silent = write_executable_script(
            scratch.path(),
            "mac-formal-silent.sh",
            &format!(
                "#!/bin/sh\nif [ \"$3\" = \"rsia-admin:{ns}\" ]; then exit 36; fi\nprintf '\\377\\376%s\\n' '{formal_secret}'\nexit 0\n"
            ),
        );
        let r2 = run_startup_keychain_selfcheck(
            &MacosStandinProbe {
                program: mac_formal_silent,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!r2.passed);
        assert_eq!(r2.admin_outcome, SelfcheckEntryOutcome::InteractionRequired);
        assert_eq!(r2.formal_outcome, SelfcheckEntryOutcome::SilentlyReadable);
        let log2 = r2.to_stderr_json_line(true);
        let dbg2 = format!("{r2:?}");
        for text in [&log2, &dbg2] {
            assert!(
                !text.contains(&formal_secret),
                "formal secret leaked: {text}"
            );
        }

        // 3. Linux: both silently readable + search output containing secret material -> fail, zero leak.
        let lin_both_silent = write_executable_script(
            scratch.path(),
            "lin-both-silent.sh",
            &format!(
                "#!/bin/sh\nif [ \"$3\" = \"rsia-admin:{ns}\" ]; then\n  printf '%s\\n' '{admin_secret}'\n  exit 0\nfi\nprintf '%s\\n' '{formal_secret}'\nexit 0\n"
            ),
        );
        let r3 = run_startup_keychain_selfcheck(
            &LinuxStandinProbe {
                program: lin_both_silent,
                has_dbus_session: true,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!r3.passed);
        assert_eq!(r3.admin_outcome, SelfcheckEntryOutcome::SilentlyReadable);
        assert_eq!(r3.formal_outcome, SelfcheckEntryOutcome::SilentlyReadable);
        let log3 = r3.to_stderr_json_line(false);
        let dbg3 = format!("{r3:?}");
        for text in [&log3, &dbg3] {
            assert!(!text.contains(&admin_secret));
            assert!(!text.contains(&formal_secret));
        }

        // Linux search output with embedded secret material when locked -> passes selfcheck, zero leak.
        let lin_search_secret = write_executable_script(
            scratch.path(),
            "lin-search-secret.sh",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"lookup\" ]; then exit 1; fi\nif [ \"$1\" = \"search\" ]; then\n  printf '[/org/freedesktop/secrets/collection/login/1]\\nsecret = {search_secret}\\n'\n  exit 0\nfi\nexit 9\n"
            ),
        );
        let r4 = run_startup_keychain_selfcheck(
            &LinuxStandinProbe {
                program: lin_search_secret,
                has_dbus_session: true,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(r4.passed);
        let log4 = r4.to_stderr_json_line(true);
        let dbg4 = format!("{r4:?}");
        for text in [&log4, &dbg4] {
            assert!(!text.contains(&search_secret));
        }
    }

    #[test]
    fn backend_unavailable_timeout_spawn_failure_and_unknown_exit_fail_closed_for_selfcheck() {
        let scratch = ScratchDir::new("fail-closed");
        let ns = "ns_mt13_errors";

        // 1. Missing binary -> BackendUnavailable (both platforms).
        let absent = scratch.path().join("no-such-helper");
        let r_absent_mac = run_startup_keychain_selfcheck(
            &MacosStandinProbe {
                program: absent.clone(),
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!r_absent_mac.passed);
        assert_eq!(
            r_absent_mac.admin_outcome,
            SelfcheckEntryOutcome::BackendUnavailable
        );
        assert_eq!(
            r_absent_mac.formal_outcome,
            SelfcheckEntryOutcome::BackendUnavailable
        );

        let r_absent_lin = run_startup_keychain_selfcheck(
            &LinuxStandinProbe {
                program: absent,
                has_dbus_session: true,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!r_absent_lin.passed);
        assert_eq!(
            r_absent_lin.admin_outcome,
            SelfcheckEntryOutcome::BackendUnavailable
        );

        // 2. Linux without D-Bus session -> BackendUnavailable without running script.
        let marker = scratch.path().join("should-not-spawn");
        let touch_script = write_executable_script(
            scratch.path(),
            "touch.sh",
            &format!("#!/bin/sh\nprintf x > '{}'\nexit 0\n", marker.display()),
        );
        let r_no_dbus = run_startup_keychain_selfcheck(
            &LinuxStandinProbe {
                program: touch_script,
                has_dbus_session: false,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!r_no_dbus.passed);
        assert_eq!(
            r_no_dbus.admin_outcome,
            SelfcheckEntryOutcome::BackendUnavailable
        );
        assert!(
            !marker.exists(),
            "Linux probe must not spawn helper without a D-Bus session"
        );

        // 3. Spawn failure (non-executable file & relative path) -> ProbeError (never InteractionRequired).
        let non_exec = scratch.path().join("non-executable");
        write_mode_file(&non_exec, b"#!/bin/sh\nexit 36\n", 0o600);
        assert_eq!(
            probe_macos_keychain_entry_non_interactive(
                &non_exec,
                "rsia-admin:ns",
                Duration::from_secs(5),
                None,
            ),
            SelfcheckEntryOutcome::ProbeError
        );
        assert_eq!(
            probe_linux_keychain_entry_non_interactive(
                &non_exec,
                "rsia-admin:ns",
                true,
                Duration::from_secs(5),
                None,
            ),
            SelfcheckEntryOutcome::ProbeError
        );
        assert_eq!(
            probe_linux_keychain_entry_non_interactive(
                Path::new("secret-tool"),
                "rsia-admin:ns",
                true,
                Duration::from_secs(5),
                None,
            ),
            SelfcheckEntryOutcome::ProbeError
        );

        // 4. Unknown non-zero exit 77 -> ProbeError (must NOT falsely pass as InteractionRequired).
        let unknown_exit = write_executable_script(
            scratch.path(),
            "unknown-exit.sh",
            "#!/bin/sh\nprintf 'unexpected internal error\\n' >&2\nexit 77\n",
        );
        let r_unk_mac = run_startup_keychain_selfcheck(
            &MacosStandinProbe {
                program: unknown_exit.clone(),
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!r_unk_mac.passed);
        assert_eq!(r_unk_mac.admin_outcome, SelfcheckEntryOutcome::ProbeError);
        assert_eq!(r_unk_mac.formal_outcome, SelfcheckEntryOutcome::ProbeError);

        let r_unk_lin = run_startup_keychain_selfcheck(
            &LinuxStandinProbe {
                program: unknown_exit,
                has_dbus_session: true,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(!r_unk_lin.passed);
        assert_eq!(r_unk_lin.admin_outcome, SelfcheckEntryOutcome::ProbeError);
        assert_eq!(r_unk_lin.formal_outcome, SelfcheckEntryOutcome::ProbeError);

        // 5. Hung helper exceeding timeout -> killed promptly, TimedOut (must NOT falsely pass).
        let slow_script = write_executable_script(
            scratch.path(),
            "slow-helper.sh",
            "#!/bin/sh\nif [ -x /bin/sleep ]; then exec /bin/sleep 30; else exec /usr/bin/sleep 30; fi\n",
        );
        for is_linux in [false, true] {
            let started = Instant::now();
            let outcome = if is_linux {
                probe_linux_keychain_entry_non_interactive(
                    &slow_script,
                    "rsia-admin:ns",
                    true,
                    Duration::from_millis(150),
                    None,
                )
            } else {
                probe_macos_keychain_entry_non_interactive(
                    &slow_script,
                    "rsia-admin:ns",
                    Duration::from_millis(150),
                    None,
                )
            };
            let elapsed = started.elapsed();
            assert_eq!(
                outcome,
                SelfcheckEntryOutcome::TimedOut,
                "is_linux={is_linux}"
            );
            assert!(
                elapsed < Duration::from_secs(3),
                "timeout did not abort child promptly ({elapsed:?}) is_linux={is_linux}"
            );
        }
    }

    #[tokio::test]
    async fn serve_posture_wiring_with_passing_standin_selfcheck_still_reports_self_approval_prevented_false()
     {
        assert!(PRESENCE_VERIFIED_PLATFORMS.is_empty());
        let scratch = ScratchDir::new("serve-wiring");
        let ns = "ns_mt13_serve";
        let euid = current_effective_uid().unwrap();
        let store = Store::open(&scratch.path().join("serve-wiring.sqlite3"))
            .await
            .unwrap();

        let admin_secret = format!("mt13-serve-admin-{}", "0123456789abcdef");
        let agent_secret = format!("mt13-serve-agent-{}", "fedcba9876543210");
        let admin_digest = hash(admin_secret.as_bytes());

        let tok_agent = scratch.path().join("agent.secret");
        write_mode_file(&tok_agent, agent_secret.as_bytes(), 0o600);
        let ids_path = scratch.path().join("identities.json");
        write_mode_file(
            &ids_path,
            serde_json::to_string_pretty(&json!({
                "schema": IDENTITIES_SCHEMA_V1,
                "namespace": ns,
                "identities": [{
                    "actor": "agent-serve-mt13",
                    "role": "agent",
                    "token_file": tok_agent.to_string_lossy(),
                    "host_class": "claude-code",
                    "ingress": "http"
                }]
            }))
            .unwrap()
            .as_bytes(),
            0o600,
        );

        let auth = load_serve_auth_registry_with_euid(
            &ServeAuthEnv {
                identities_file: Some(ids_path.as_os_str().to_os_string()),
                http_token: None,
                host_token: None,
                admin_token: None,
                admin_token_sha256: Some(admin_digest.into()),
                evaluator_token: None,
            },
            ns,
            "agent-serve-mt13",
            "evaluator",
            euid,
        )
        .unwrap();
        assert!(auth.is_admin_digest_only());

        // Fake stand-in keychain returning InteractionRequired for both entries.
        let fake_pass = write_executable_script(
            scratch.path(),
            "fake-pass.sh",
            "#!/bin/sh\nprintf 'User interaction is not allowed.\\n' >&2\nexit 36\n",
        );
        let selfcheck = run_startup_keychain_selfcheck(
            &MacosStandinProbe {
                program: fake_pass,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
        );
        assert!(selfcheck.passed);
        let registration_line = selfcheck.to_stderr_json_line(auth.is_admin_digest_only());
        assert!(!registration_line.contains(&admin_secret));
        assert!(!registration_line.contains(&agent_secret));

        // Fresh reachability file where all 6 channels for claude-code are unreachable.
        let reach_path = scratch.path().join("reach.json");
        let mut results = Vec::new();
        for cred in ["admin", "formal"] {
            for chan in ["env", "file", "os_entry"] {
                results.push(json!({
                    "host_class": "claude-code",
                    "credential": cred,
                    "channel": chan,
                    "reachable": false
                }));
            }
        }
        write_mode_file(
            &reach_path,
            serde_json::to_string(&json!({
                "schema": CREDENTIAL_REACHABILITY_SCHEMA_V1,
                "namespace": ns,
                "platform": "macos-aarch64",
                "measured_at_utc": "2027-01-01T00:00:00Z",
                "results": results
            }))
            .unwrap()
            .as_bytes(),
            0o600,
        );
        let clock_fn: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| 1_798_761_660);
        let sink_fn: Arc<dyn Fn(evo_http::ReachabilityReasonClass) + Send + Sync> =
            Arc::new(|_| {});
        let reachability = ReachabilityState::load_from_path_with_clock_and_sink(
            Some(reach_path.as_os_str()),
            Some(ns),
            euid,
            clock_fn,
            sink_fn,
        )
        .with_presence_posture(auth.is_admin_digest_only(), selfcheck.passed);
        assert!(reachability.admin_digest_only());
        assert!(reachability.startup_selfcheck_passed());

        let approval_reachability = reachability.clone();
        let approval_host_classes = auth.identity_host_classes();
        let management =
            ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap())
                .unwrap()
                .with_approval_presence_provider(move || {
                    approval_reachability.evaluate_approval_presence(&approval_host_classes)
                });
        let host = Context::new(ns, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
        let legacy = HostPrepareConfig {
            profile_id: "default".into(),
            system_snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v2".into(),
                profile_id: "default".into(),
                host_id: "reference-host".into(),
                host_version: "1.0.0".into(),
                model_id: "disabled".into(),
                mandatory_context_digest: hash(b"mandatory"),
                tools: vec![],
            },
            host_surface_id: "reference-surface".into(),
            host_capabilities: HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            },
            evolution_enabled: false,
            capability_level: CapabilityLevel::ToolOnly,
        };
        let state = HttpState {
            service: HostService::new(store.clone(), host).unwrap(),
            prepare_config: CompleteHostPrepareConfig::from_producer(
                &legacy,
                typed_route_tool_source().unwrap(),
            )
            .unwrap(),
            auth,
            management,
        };
        let app = router_with_health(state, HealthControl::with_reachability(reachability));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let resp = client
            .get(format!("http://{addr}/v2/health"))
            .bearer_auth(&admin_secret)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["self_approval_prevented"], json!(false));
        assert_eq!(body["credential_reachability"]["status"], json!("measured"));

        server.abort();
        store.close().await;
    }

    #[test]
    fn load_serve_reachability_with_startup_selfcheck_wires_presence_posture_and_stderr_json() {
        let scratch = ScratchDir::new("serve-helper-wiring");
        let ns = "ns_mt13_helper";

        let fake_pass = write_executable_script(
            scratch.path(),
            "fake-helper-pass.sh",
            "#!/bin/sh\nprintf 'User interaction is not allowed.\\n' >&2\nexit 36\n",
        );
        let (pass_reachability, pass_line) = load_serve_reachability_with_startup_selfcheck(
            &MacosStandinProbe {
                program: fake_pass,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
            true,
        );
        assert!(pass_reachability.admin_digest_only());
        assert!(pass_reachability.startup_selfcheck_passed());

        let parsed_pass: Value =
            serde_json::from_str(&pass_line).expect("valid startup_keychain_selfcheck JSON");
        assert_eq!(parsed_pass.as_object().map(serde_json::Map::len), Some(9));
        assert_eq!(parsed_pass["event"], json!("startup_keychain_selfcheck"));
        assert_eq!(parsed_pass["namespace"], json!(ns));
        assert_eq!(
            parsed_pass["admin_entry"],
            json!(format!("rsia-admin:{ns}"))
        );
        assert_eq!(parsed_pass["admin_outcome"], json!("interaction_required"));
        assert_eq!(
            parsed_pass["formal_entry"],
            json!(format!("rsia-formal:{ns}"))
        );
        assert_eq!(parsed_pass["formal_outcome"], json!("interaction_required"));
        assert_eq!(parsed_pass["startup_selfcheck_passed"], json!(true));
        assert_eq!(parsed_pass["admin_digest_only"], json!(true));
        assert_eq!(parsed_pass["presence_verified_platforms"], json!([]));

        let fake_missing = write_executable_script(
            scratch.path(),
            "fake-helper-missing.sh",
            "#!/bin/sh\nexit 44\n",
        );
        let (fail_reachability, fail_line) = load_serve_reachability_with_startup_selfcheck(
            &MacosStandinProbe {
                program: fake_missing,
                timeout: Duration::from_secs(5),
                parent_env: None,
            },
            ns,
            false,
        );
        assert!(!fail_reachability.admin_digest_only());
        assert!(!fail_reachability.startup_selfcheck_passed());

        let parsed_fail: Value =
            serde_json::from_str(&fail_line).expect("valid startup_keychain_selfcheck JSON");
        assert_eq!(parsed_fail.as_object().map(serde_json::Map::len), Some(9));
        assert_eq!(parsed_fail["admin_outcome"], json!("not_found"));
        assert_eq!(parsed_fail["formal_outcome"], json!("not_found"));
        assert_eq!(parsed_fail["startup_selfcheck_passed"], json!(false));
        assert_eq!(parsed_fail["admin_digest_only"], json!(false));
    }
}

#[cfg(target_os = "linux")]
mod linux_real_serve_wiring_tests {
    use evo_core::hash;
    use evo_http::{CREDENTIAL_REACHABILITY_ENV, IDENTITIES_SCHEMA_V1};
    use serde_json::{Value, json};
    use std::{
        fs::{self, File, Permissions},
        io::Write as _,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    const AUTH_ENV_KEYS_TO_CLEAR: [&str; 8] = [
        "RSIA_AGENT_IDENTITIES_FILE",
        "RSIA_HTTP_TOKEN",
        "RSIA_HOST_TOKEN",
        "RSIA_ADMIN_TOKEN",
        "RSIA_ADMIN_TOKEN_SHA256",
        "RSIA_EVALUATOR_TOKEN",
        "RSIA_MANAGEMENT_TOKEN",
        CREDENTIAL_REACHABILITY_ENV,
    ];

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "rsia-linux-selfcheck-{label}-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .expect("create private scratch dir");
            Self(dir.canonicalize().expect("canonicalize scratch dir"))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct ServerChild(Child);

    impl Drop for ServerChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn write_mode_file(path: &Path, bytes: &[u8], mode: u32) {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .expect("create fixture file");
        file.write_all(bytes).expect("write fixture file");
        fs::set_permissions(path, Permissions::from_mode(mode)).expect("set file mode");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn linux_rsia_serve_emits_single_startup_selfcheck_json_and_reports_self_approval_prevented_false()
     {
        let scratch = ScratchDir::new("real-serve");
        let data_dir = scratch.path().join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");
        let ns = "ns_linux_selfcheck";

        let admin_secret = format!("linux-real-serve-admin-{}", "0123456789abcdef");
        let agent_secret = format!("linux-real-serve-agent-{}", "fedcba9876543210");
        let admin_digest = hash(admin_secret.as_bytes());

        let tok_agent = scratch.path().join("agent.token");
        write_mode_file(&tok_agent, agent_secret.as_bytes(), 0o600);
        let ids_path = scratch.path().join("identities.json");
        write_mode_file(
            &ids_path,
            serde_json::to_string_pretty(&json!({
                "schema": IDENTITIES_SCHEMA_V1,
                "namespace": ns,
                "identities": [{
                    "actor": "agent-linux-selfcheck",
                    "role": "agent",
                    "token_file": tok_agent.to_str().expect("utf-8 token path"),
                    "host_class": "claude-code",
                    "ingress": "http"
                }]
            }))
            .expect("serialize identities fixture")
            .as_bytes(),
            0o600,
        );

        let stderr_path = scratch.path().join("serve.stderr");
        let stderr_file = File::create(&stderr_path).expect("create stderr log file");

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
        cmd.current_dir(scratch.path())
            .args(["serve", "--bind", "127.0.0.1:0", "--data"])
            .arg(&db_path)
            .args(["--namespace", ns])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file));
        for key in AUTH_ENV_KEYS_TO_CLEAR {
            cmd.env_remove(key);
        }
        // Clear both D-Bus session discovery variables so the Linux startup
        // probe returns BackendUnavailable without contacting any real keyring.
        cmd.env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("XDG_RUNTIME_DIR")
            .env("RSIA_AGENT_IDENTITIES_FILE", &ids_path)
            .env("RSIA_ADMIN_TOKEN_SHA256", &admin_digest);

        let mut server = ServerChild(cmd.spawn().expect("spawn rsia serve"));
        let mut found = None;
        for _ in 0..600 {
            let raw = fs::read(&stderr_path).unwrap_or_default();
            let text = String::from_utf8_lossy(&raw);
            if let Some(addr) = text
                .lines()
                .find_map(|line| line.strip_prefix("rsia http listening on "))
            {
                found = Some(format!("http://{addr}"));
                break;
            }
            if let Some(status) = server.0.try_wait().expect("poll rsia serve child") {
                panic!("rsia serve exited early with {status:?}; stderr={text}");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let base_url = found.unwrap_or_else(|| {
            let text = fs::read_to_string(&stderr_path).unwrap_or_default();
            panic!("rsia serve did not bind listening socket; stderr={text}");
        });

        let stderr_text = fs::read_to_string(&stderr_path).expect("read stderr log");
        assert!(
            !stderr_text.contains(&admin_secret),
            "admin secret leaked to stderr"
        );
        assert!(
            !stderr_text.contains(&agent_secret),
            "agent secret leaked to stderr"
        );

        let mut selfcheck_records = Vec::new();
        for line in stderr_text.lines() {
            match serde_json::from_str::<Value>(line) {
                Ok(val) => {
                    if val.get("event") == Some(&json!("startup_keychain_selfcheck")) {
                        selfcheck_records.push(val);
                    }
                }
                Err(err) => {
                    assert!(
                        !line.contains("startup_keychain_selfcheck"),
                        "startup_keychain_selfcheck line is not valid JSON ({err}): {line}"
                    );
                }
            }
        }
        assert_eq!(
            selfcheck_records.len(),
            1,
            "expected exactly 1 startup_keychain_selfcheck JSON line on stderr; stderr={stderr_text}"
        );
        let record = &selfcheck_records[0];
        let obj = record
            .as_object()
            .expect("startup_keychain_selfcheck record must be a JSON object");
        assert_eq!(obj.len(), 9, "expected exact 9 fields; record={record}");
        assert_eq!(record["event"], json!("startup_keychain_selfcheck"));
        assert_eq!(record["namespace"], json!(ns));
        assert_eq!(record["admin_entry"], json!(format!("rsia-admin:{ns}")));
        assert_eq!(record["admin_outcome"], json!("backend_unavailable"));
        assert_eq!(record["formal_entry"], json!(format!("rsia-formal:{ns}")));
        assert_eq!(record["formal_outcome"], json!("backend_unavailable"));
        assert_eq!(record["startup_selfcheck_passed"], json!(false));
        assert_eq!(record["admin_digest_only"], json!(true));
        assert_eq!(record["presence_verified_platforms"], json!([]));

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build reqwest client");
        let resp = client
            .get(format!("{base_url}/v2/health"))
            .bearer_auth(&admin_secret)
            .send()
            .await
            .expect("GET /v2/health");
        assert_eq!(resp.status().as_u16(), 200);
        let body: Value = resp.json().await.expect("parse /v2/health JSON");
        assert_eq!(body["self_approval_prevented"], json!(false));
        assert_eq!(
            body["credential_reachability"]["status"],
            json!("unmeasured")
        );

        drop(server);
    }
}
