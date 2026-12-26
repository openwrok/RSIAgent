# Evidence for the kernel fixes plan2:A0A-16, plan2:A0A-18, plan2:A0A-19, plan2:A0A-20 and plan2:A0A-21

Real-chain runs that need root and two operating-system accounts, so they are not part of the test suite. This branch holds evidence only; no product code.

## How each step was produced

| Kind | Steps |
|---|---|
| Real operator socket, real uid checks | stage, approve, canary, activate, repeated commands. In the v3 chain also bootstrap, provider, meter, freeze_profile, empty_root and register_control |
| Real `formal_local_host` child process, grader account | grade, finalize |
| Public library functions called inside the test process | compile, holdout, ticket, budget, prepare, reading frozen runs, applied-request records |
| Written straight into the store by the test (v1 chain only) | the first registration of host, principal set, provider, meter, profile and empty root, with their principal actions |
| Imitated | provider executions and captures, resource-meter records, episode cost |

The shipped programs cannot run this chain end to end: `formal_local_host execute` must run as the host account and cannot open the database, which is private to the grader account (`data_directory_insecure`). With a copy owned by the host account it is refused too. See `a0a-16/v2-legacy-provider.txt` and `a0a-16/v2-source-provider.txt`.

## a0a-16: prepare after activation

Base `54d4d1e`. "Change" is the single call in `validate_versioned_release_snapshot_source`.

| File | Content |
|---|---|
| `repro.patch` | the v1 chain as a test |
| `before.txt`, `after.txt` | v1 chain without and with the change (record `rsia.authenticated_bundle.v2`) |
| `v3-full-test.diff` | complete host and profile, applied on top of the test in `repro.patch` |
| `v3-full-with-change.txt` | complete chain to prepare with the change (record `rsia.authenticated_bundle.v3`) |
| `v3-full-without-change.txt`, `v3-snapshot-with-change.txt` | the same saved database read without and with the change |
| `v3-second-test.diff` | second release, rollback, build comparison and resealed bindings, applied on top of `v3-full-test.diff` |
| `v3-second-with-change.txt` | v3 chain: second release activated, rollback to the first; prepare and frozen runs after each step |
| `v3-second-without-change.txt`, `v3-second-control-with-change.txt` | the databases saved after each of these steps, read without and with the change |
| `v3-c-reseal.txt` | nine edited and resealed bindings, each refused, with the unedited control delivered |
| `v3-b-mutant-*.txt` | three mutants: revalidation removed from the frozen-run read (caught), ticket-binding comparison removed (caught), issued-closure check removed (**not caught** by the two suites run) |
| `v2-legacy-provider.txt`, `v2-source-provider.txt` | how far the shipped `execute` command gets |
| `k-real.txt` | closure coverage and tampering checks on the v1 chain. **Not the product code of the fix:** this build also had an extra check in `activate`, since dropped. Its test source is not kept here |

## provider-source: the same database read by another build

A provider registered as `rsia.registered_external_provider.v3` stores the SHA-256 of `formal_authority.rs`. Reading a release recomputes it with the running build.

| File | Content |
|---|---|
| `v3-a-source-chain.txt` | v3 chain evaluated with such a provider, up to activation |
| `v3-a-same.txt` | read by the same build: delivered |
| `v3-a-formal-authority-comment.txt` | read by a build with one comment line added to `formal_authority.rs`: refused with `provider source material does not recompute`; a release evaluated with a v1 provider is still delivered |
| `v3-a-hosts-storage-comment.txt` | read by a build with one comment line added to `hosts.rs` and `evo-storage/src/lib.rs`: delivered |
| `v3-a-v1-freeze.txt` | the run frozen on the v1-provider database before the comparison |

## a0a-18: repeated registration commands

| File | Content |
|---|---|
| `c-fix.diff` | the trial change |
| `ruling_c_formal.rs` | the test, on the v1 chain |
| `c-unfixed.txt`, `c-fixed.txt` | the same commands repeated without and with the trial change |
| `ruling-unfixed.txt`, `ruling-fixed.txt` | the same test with the final change of plan2:A0A-18 |
| `chain_repeat_formal.rs` | the chain with every registration and operator command through the real socket, and each command repeated on a fresh copy |
| `chain-unfixed-v1.txt`, `chain-fixed-v1.txt` | that chain with a v1 provider, up to the active release, without and with the change; both builds contain plan2:A0A-16 |
| `chain-unfixed-source.txt`, `chain-fixed-source.txt` | the same with a v3 provider, up to the ticket |
| `mutants.txt` | six mutants and the tests that catch them |
| `chain-final-v1.txt`, `chain-final-source.txt`, `ruling-final.txt`, `mutants-final.txt`, `nonroot-lib-final.txt`, `nonroot-recovery-final.txt` | the same on commit `08d8c80`, where a kept action also leaves one audit row; twelve mutants. In `chain-*` the audit counts are higher than in `chain-fixed-*` for that reason |
| `nonroot-*.txt`, `clean-recovery-*-1835008.txt` | library tests as an ordinary user; the stack-sensitive suite at the default stack (passes) and at 1.75 MiB (overflows with and without the change) |
| `targets/full-*`, `targets/verdicts-*` | the library and all 132 integration targets of `evo-engine` on `08d8c80` as root: 47 cases fail. The first file ends early, because `streaming_verdicts_v42` was moved to its own run |
| `targets/base-fail-5c24eb8.txt` | the same 47 cases fail on the parent commit |
| `targets/nobody-*.txt` | the twelve integration targets among them as an ordinary user on `08d8c80`: all pass. For the library see `nonroot-lib-final.txt` |
| `targets/stack-1835008-*.txt` | the recovery target with a 1.75 MiB stack overflows on both commits |

## a0a-19: cleanup of the compiled bundle record

Commit `9dd14f0`, base `8b65e08`. These are test-suite runs, not a real chain.

| File | Content |
|---|---|
| `new-storage.txt` | the new storage tests |
| `run-mutants.txt`, `run-mutant-ns.txt`, `mutants/` | twelve mutants and the tests that catch them; `control` is the base code with the new tests; `mutants.py` and `run-mutants.sh` made them |
| `workspace-changed.txt` | whole workspace as root; stopped at a two-hour limit |
| `nonroot-changed.txt`, `nonroot-changed-rest.txt` | the rest as an ordinary user, in private mount namespaces; the first was stopped once |
| `changed-trace-export.txt` | the trace export tests in a throwaway clone that hid the local changes from git, so the build named a clean commit it did not have |
| `pristine-*.txt` | the unchanged code: all of `evo-storage` and ten `evo-engine` targets |
| `storage-lib-*.txt`, `clippy.txt`, `doctests.txt`, `gates.txt` | library tests as root and as an ordinary user, and the static checks |
| `follow-up/` | the review follow-up (an unreadable bundle record, a stricter counter-example) with five more mutants |
| `with-a0a-16/` | together with plan2:A0A-16, on a local merge of `2ccf317` with plan2:A0A-18, plan2:A0A-20 and this fix: an unrelated source is revoked and cleaned while a release is active. `inlib-*` is a test in `release_store::tests` (`active-release-inlib.patch`); `chain.txt` and `chain-probe*` are the real chain as root (`active-release-real-chain.patch`, provider runs, captures, meter records and costs imitated) |

In `with-a0a-16/` the bundle record of the active release stays the same, also when the unrelated candidate shares it, and `prepare` answers `source revoke watermark changed`. The `*-mutant.txt` runs leave out the check for shared bundles (`mutant-no-sharing-check.diff.txt`): the shared bundle is then cleared and the comparison fails, while `prepare` answers the same. Not run there: older bundle and candidate formats, a rollback, a second namespace.

Not finished: `streaming_verdicts_v42::batch_and_read_recompute_use_same_threshold` (over an hour here). The failed job of an older build is simulated by writing the plain bundle back.

## a0a-20: providers registered by another build

Commit `4cdaa4b`, base `dbcad43`. The runs used the source before a last `cargo fmt` (layout only). In the logs, `v10` is the build of `rsia-v1.0-kernel`, `a20` the fixed build, and `patched-fa` the fixed build with one comment line added to `formal_authority.rs`. Databases: `kv` written by `v10`, `nb` by `a20`, `pb` by `patched-fa`; the suffix `v1` means a v1 provider.

| File | Content |
|---|---|
| `run-kv.txt`, `run-kv.sh` | the chains, and every database read, ticketed and prepared by the other builds |
| `run-last.txt`, `run-last.sh` | the nine resealed bindings, all refused, and the mutant that registers for another build |
| `reregister.txt` | the registration of another build sent through the real operator socket: refused, no writes |
| `run-mutants.txt`, `mutants.py`, `run-mutants.sh` | the mutants against the tests in the repository; five single ones and the three registration ones together survive there |
| `new-tests.txt`, `streaming-verdicts.txt` | the new tests, and the slow suite at opt-level 2 |
| `run-final.txt`, `run-final.sh` | static checks, and the targets that fail as root compared with the base commit |
| `chain_harness.rs` | the test that generated the databases; it needs root |
| `follow-up/main.txt`, `follow-up/mut.txt`, `follow-up/user.txt` and the three test logs | commit `688fde4`: the review follow-up on top of plan2:A0A-18, as root and as an ordinary user, with five more mutants |
| `follow-up/review-*`, `follow-up/review_refreeze_and_repeat.rs` | the reviewer's runs on `4cdaa4b` merged with plan2:A0A-18, plus probes: the whole chain, nine resealed bindings, repeated registrations, a newer version of the same profile (`review-refreeze-*`, on `8b65e08` and on `688fde4`), and the saved databases read again |
| `new-registration/newreg-nb.txt`, `new-registration/newreg-kv.txt` | the steps after a build change, one by one, on databases with an active release of another build: new host, provider, meter, `profile_id` and `EmptyRoot`, then a new release. The old release and its frozen run are read after every step. Run on a local merge of all fixes, as root; model executions are imitated |
| `new-registration/variants-nb.txt`, `new-registration/extra-nb.txt`, `new-registration/new_registration.rs` | wrong orders, the old host record, a new host record that still names the old `profile_id`, a held data directory lock, and the test source, which is appended to `chain_harness.rs` |

More runs, including recovery attempts on a damaged database, are on `main` under `spikes/p0-8/cleanup-gaps/evidence/`.

## a0a-21: a status read of a job that moves

A status read of a `replay.run` or `optimization.step` job no longer answers `conflict` when the job moved while it was read. `a0a-21/README.txt` lists the files: the whole suite as an ordinary user, the repeated CLI smoke, the polling measurement with and without the change, the new tests on the unchanged code and the single edits.

## combined

The whole suite on one local merge of `w7/a0a-tag-corrections`, `w7/a0a-15-trusted-anchor` (`c7ec75e`), `w7/kernel-active-release-prepare` (`dbcad43`), `w7/kernel-repeat-registration` (`08d8c80`), `w7/kernel-provider-source-history` (`b200ab2`), `w7/kernel-cleanup-bundle` (`94a3b84`) and `w7/readme-limits` (`08d2d2a`) on main `ba29e98`; tree `c00b8b6bd882d55b73f192faedc1b958e465e8e5`. Ordinary user, default stack, no debug info.

| File | Content |
|---|---|
| `combined/tests-all.txt` | `cargo test --workspace --locked --no-fail-fast` in four groups: 240 test binaries, 3054 tests passed, one failed. A few tests start their own test process, so the file holds more result lines than binaries |
| `combined/storage-lib-rerun.txt` | the failed test again, passed: `symlink_hardlink_special_objects_are_refused` needs the temporary directory on the same mount as its target |
| `combined/streaming-verdicts.txt` | `streaming_verdicts_v42`, 20 passed at opt-level 0 |
| `combined/clippy.txt`, `combined/python.txt` | clippy as in CI; 580 Python tests, 50 skipped because they need a binary. They passed separately with one |

## shipped-delivery

What the shipped `rsia serve` and `rsia mcp` answer when a formally approved release is active under the `profile_id` `default`. Run with the real binary on a local merge of all fixes (commit `910beba`, not pushed), as root, with imitated model executions. The tokens in the clients are made up for the test.

| File | Content |
|---|---|
| `shipped-delivery/rsia-empty.txt`, `shipped-delivery/rsia-nodefault.txt` | no release under `default`: an empty skill list |
| `shipped-delivery/default-current.txt`, `shipped-delivery/rsia-current.txt` | a release registered in the current formats: both programs answer `conflict`, a custom host delivers it |
| `shipped-delivery/default-legacy-*.txt`, `shipped-delivery/rsia-legacy-*.txt` | releases registered in the older `v1` formats |
| `shipped-delivery/match.txt`, `shipped-delivery/text.txt`, `shipped-delivery/rsia-sends.json` | which checks rule out a matching registration in the current formats, and what `rsia` sends |
| `shipped-delivery/namespace-exit.txt` | another `--namespace` on the same data directory works; the old one keeps answering `conflict`; refused calls store no run |
| `shipped-delivery/rsia-snapshot.txt` | reading an existing frozen run over HTTP |
| `shipped-delivery/shipped_rsia.rs`, `gen2.py`, `ask_rsia.py`, `ask_snapshot.py`, `run_default.sh` | test source and clients |
