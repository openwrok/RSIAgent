# Phase-one release fixture (plan2:A1-16, plan2:MT-22, plan2:D-124)

`generate.py` builds the tag `rsia-v1.0.1-kernel` and runs `release_fixture_gen.rs` against it.
It makes one data directory with 20 candidates that each have an issued report, two releases
(approve, canary, activate), one revocation and one rollback to the first release. Before the
revocation it checks that staging is refused and writes nothing. Nothing it makes is committed.

**Execution and metering are simulated; this does not show that phase one works end to end.**

## What is simulated

The generator writes three record types itself, each with the host's content witness, through one
function that refuses any other type: provider execution capture, resource meter record and
single-episode cost. The budget calls, execution receipts and outputs of those executions are made by
kernel functions from simulated input. No provider or meter is contacted. Registration, control,
staging, approval, canary, activation and rollback go through the real operator socket; grading and
finalize run in `formal_local_host` children as the grader uid. The in-process calls are counted in
the manifest.

## How to run

As root, with `git`, `cargo` (the toolchain the tag names) and Python 3, from a checkout that has
the tag:

    python3 fixtures/kernel-v1.0.1/generate.py --out /tmp/rsia-fixture

`--out` must be a new directory, outside the checkout, under parents that other users can traverse.
`--candidates 2` is the quick check. `CARGO_TARGET_DIR` is used when set; otherwise the build goes to
a temporary directory and is thrown away. The run uses uids 61001 to 61004, which need no account.
The script checks the tag object and commit against its pins, builds in a temporary git worktree that
it removes afterwards, and leaves the caller's checkout as it was.

Offline tests of the script (no root, no build): `python3 scripts/test_kernel_fixture.py`.

## Time and disk

One full run on 4 cores took 37 minutes: about 9 of building (dependencies already built) and 28 of
generating. The time per candidate grows from about 45 s to 130 s as the data grows. The data
directory was 31 MB and the run directories peaked at 200 MB, not counting the release build
directory of 1.7 GB. A build from nothing was not timed; allow extra time for it.

The tagged `rsia serve` has once been seen not to exit after being asked to; the generator kills it
after 30 seconds.

Each other child of the generator, the server's start and each HTTP request are limited to 10
minutes; past that the run fails, and a child over the limit is killed and named.

## Output

`<out>/data/` is the data directory. `<out>/manifest.json` has:

| field | content |
|---|---|
| `tag`, `tag_object`, `commit` | the pinned kernel tag |
| `approval_reference` | the repository owner's approval of the tag |
| `generator_sha256` | SHA-256 of `release_fixture_gen.rs` as built |
| `data_directory_digest` | `sha256` and the `method` that computes it |
| `generated_at`, `duration_seconds` | UTC end time and wall time, build included |
| `candidates`, `reports`, `releases` | counted in the stored data |
| `simulated_records` | `kind`, `schema` and `count` of each type the generator wrote |
| `host_content_witnesses` | number of those records, each witnessed |
| `simulated_through_product_functions` | records kernel functions made from simulated input |
| `in_process_public_functions` | kernel functions called in process, with call counts |
| `notes` | measured limits of the tagged kernel, and the host surface used |

The host surface is the one `rsia serve` registers at start, so the generator registers none.

Two runs with the same `--candidates` differ only in `generated_at`,
`duration_seconds` and `data_directory_digest.sha256`. The data directory holds random
identities and clock readings, so its digest differs; compare the other fields. This was checked with
two runs of 2 candidates each.
