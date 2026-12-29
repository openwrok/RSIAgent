# Phase-one release fixture (plan2:A1-16, plan2:MT-22, plan2:D-124)

`generate.py` builds the tag `rsia-v1.0.1-kernel` and runs `release_fixture_gen.rs` against it.
It makes one data directory with 20 candidates that each have an issued report, three releases,
one revocation, one rollback and one budget call left unreconciled. Nothing it makes is committed.

**Execution and metering are simulated; this does not show that phase one works end to end.**

## What the data holds

The revocation comes before the first activation. Before it, staging is refused and writes nothing.
Every release takes the empty root as parent. On the one profile pointer, through the real socket:
activate release 1, activate release 2, roll back to release 1, activate release 3. At the end
release 1 is `superseded`, release 2 `rolled_back` and release 3 `active`.

One call, in a budget of its own, is dispatched, marked `uncertain` and has its execution closed, all
with the tag's public budget functions. Every other call is finalized and closed, and every
management job is in a terminal state.

Some times are artificial. A test that compares the time of a record with the time of an upgrade
meets them:

| records | field and value |
|---|---|
| root budgets and their `root_authorized` ledger events | `created_at`, `event_at` = 1 |
| registered evaluation controls | `created_at_unix_seconds` = 2, `v1_plan_snapshot.frozen_at` = 1 |
| protected holdouts | `pair.frozen_at_unix_ms` = 3, `manifest.issued_at_unix_ms` = 4 |
| evaluation tickets and their issue receipts | `issued_at_unix_seconds` = 5 |

Controls and holdouts are also held in the private inputs of the management jobs that registered them.

## What is simulated

The generator writes three record types itself, each with the host's content witness, through one
function that refuses any other type: provider execution capture, resource meter record and
single-episode cost. The budget calls, execution receipts and outputs of those executions are made by
kernel functions from simulated input. No provider or meter is contacted. Registration, control,
staging, approval, canary, activation and rollback go through the real operator socket; grading and
finalize run in `formal_local_host` children as the grader uid. The in-process calls are counted in
the manifest.

## How to run

As root, with `git`, `gh` (signed in), `cargo` (the toolchain the tag names) and Python 3, from a
checkout that has the tag:

    python3 fixtures/kernel-v1.0.1/generate.py --out /tmp/rsia-fixture

`--candidates 3` is the quick check, and the minimum. `CARGO_TARGET_DIR` is used when set, and
refused if another user can write to it or above it, since what it holds is run as root; otherwise
the build goes into the build directory and is thrown away. The run uses uids 61001 to 61004, which need no account.

**Approval.** Before anything is built, the script asks `scripts/owner_approval.py` whether the
repository owner's approval of the tag stands now. It reads the pull request comments from GitHub.
A revoked approval, no answer (network, rate limit, `gh` missing) or an approved object or commit
other than the script's pins refuses the run. Nothing later in the run depends on GitHub.

**Output.** `--out` must be a new directory with an existing parent, at most 80 characters, without
`#`, `?` or `%`, under parents that other users can traverse, and outside this checkout and every
other worktree of the repository.

**Build directory.** Cargo reads `.cargo/config.toml` in every directory above the one it builds in,
and it runs as root. The script therefore builds in a new directory of mode 0700 under `/var/lib`,
not next to `--out`, and removes it at the end. `--build-dir NEW_DIR` puts it elsewhere. The run is
refused if a directory above it can be written by another user (`/tmp` is one, sticky or not) or
holds a cargo configuration other than that of `CARGO_HOME`.

The script builds the pinned commit in a temporary git worktree that it removes afterwards, ignores
`git replace` refs, and leaves the caller's checkout as it was. SIGINT, SIGTERM and SIGHUP end the
children and clean up; a signal that is already ignored (as under `nohup`) stays ignored.

Offline tests of the script (no root, no build): `python3 scripts/test_kernel_fixture.py`.

## Time and disk

One full run on 4 cores took 38 minutes: about 9 of building (dependencies already built) and 29 of
generating. The time per candidate grows from about 45 s to 130 s as the data grows. The data
directory was 30 MB and the run directories peaked at 200 MB, not counting the release build
directory of 1.7 GB. A build from nothing was not timed; allow extra time for it. A run with
`--candidates 3` took 14 minutes, about 3 of them generating.

The tagged `rsia serve` has once been seen not to exit after being asked to; the generator kills it
after 30 seconds.

Each other child of the generator, the server's start and each HTTP request are limited to 10
minutes; past that the run fails, and a child over the limit is killed and named. These limits hold
for the generator's own children and requests only, not for the `cargo` and `git` commands of the
script.

## Output

`<out>/data/` is the data directory. `<out>/manifest.json` has:

| field | content |
|---|---|
| `tag`, `tag_object`, `commit` | the pinned kernel tag |
| `approval` | `comment_url`, `comment_id`, `object_id`, `commit`, `approved_at` of the owner's approval, and `checked_at` |
| `generator_sha256` | SHA-256 of `release_fixture_gen.rs` as built |
| `data_directory_digest` | `sha256` and the `method` that computes it |
| `generated_at`, `duration_seconds` | UTC end time and wall time, build included |
| `candidates`, `reports`, `releases` | counted in the stored data |
| `release_states` | `release` number, `id` and `state` of each, read from the stored data |
| `budget_calls` | stored calls by state: `finalized` and `uncertain` |
| `unreconciled_reservation` | `billing_scope`, `call_id`, `state`, `execution_closed` of the call left |
| `simulated_records` | `kind`, `schema` and `count` of each type the generator wrote |
| `host_content_witnesses` | number of those records, each witnessed |
| `simulated_through_product_functions` | records kernel functions made from simulated input |
| `in_process_public_functions` | kernel functions called in process, with call counts |
| `notes` | measured limits of the tagged kernel, and the host surface used |

The host surface is the one `rsia serve` registers at start, so the generator registers none.

Times, random identities and clock readings differ between two runs, so the data digest does; compare
the other fields. An earlier version, with two releases, gave equal values for the other fields in two
runs; this was not repeated with the current fields.
