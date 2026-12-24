# Evidence for the kernel fixes plan2:A0A-16 and plan2:A0A-18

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
| `v2-legacy-provider.txt`, `v2-source-provider.txt` | how far the shipped `execute` command gets |
| `k-real.txt` | closure coverage and tampering checks on the v1 chain. **Not the product code of the fix:** this build also had an extra check in `activate`, since dropped. Its test source is not kept here |

## a0a-18: repeated registration commands

| File | Content |
|---|---|
| `c-fix.diff` | the trial change |
| `ruling_c_formal.rs` | the test, on the v1 chain |
| `c-unfixed.txt`, `c-fixed.txt` | the same commands repeated without and with the trial change |

More runs, including recovery attempts on a damaged database, are on the branch `spike/p0-8-cleanup-gaps` under `spikes/p0-8/cleanup-gaps/evidence/`.
