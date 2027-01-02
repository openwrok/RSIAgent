# Operations

## Toolchain

CI and every working environment use the same versions.

| Tool | Version | Check |
|---|---|---|
| Python | 3.12 | `python3 --version` |
| Node | 26.10.0 | `node --version` |
| Rust | 1.98.1 (pinned in `rust-toolchain.toml`) | `rustc --version` |
| `gh` | GitHub CLI | `gh --version` |

Tests run with the profile in the root `Cargo.toml` and nothing else: this workspace's own
crates without optimization, third-party crates with `opt-level = 2`, line tables as the only
debug information of Rust code. Do not set `CARGO_PROFILE_*` or `RUST_MIN_STACK`: smaller stack
frames or a larger stack would hide an overflow.

## Clones carry full history and tags

Every clone used for implementation or verification holds the full history and all tags. Shallow clones are not allowed: ancestry checks do not hold on them.

Check:

```sh
git rev-parse --is-shallow-repository   # must print: false
git ls-remote --tags origin             # tags on the remote
git tag --list                          # must include all of them
```

Fix:

```sh
git fetch --unshallow --tags origin     # only when the check above printed: true
git fetch --tags origin                 # otherwise
```

Do not clone with `--depth`, `--shallow-since`, `--shallow-exclude` or `--no-tags`.

## Git ancestry of recorded merges

```sh
python3 scripts/check_support_scope.py --repo-root . --verify-git-ancestry HEAD
```

It checks every record's `merged_sha` against git (A0A-03a) and refuses a shallow clone with `shallow_clone_not_supported`. A record that fails needs a matching entry in `reports/support-scope-ancestry-exceptions.json`; an entry for a record that passes is refused too (A0A-04). Both `scripts/check_support_scope.py` and `crates/evo-core/tests/support_scope.rs` pin the SHA-256 of that file. A clone that holds extra objects fetched from another repository can fail the check (a source commit recorded as missing is then present); this is expected.

To move `checked_at_sha`, set `P` to the `main` commit the pull request is based on (its parent), then:

```sh
F=reports/support-scope-ancestry-exceptions.json
OLD=$(sha256sum $F | cut -d' ' -f1)
sed -i "s/\"checked_at_sha\": \"[0-9a-f]*\"/\"checked_at_sha\": \"$P\"/" $F
NEW=$(sha256sum $F | cut -d' ' -f1)
sed -i "s/$OLD/$NEW/" scripts/check_support_scope.py crates/evo-core/tests/support_scope.rs
python3 scripts/check_support_scope.py --repo-root . --verify-git-ancestry $P
python3 scripts/check_support_scope.py --repo-root . --verify-git-ancestry HEAD
cargo test -p evo-core --locked --test support_scope
```

## Draft migrations

While `PLAN2_MIGRATIONS_FROZEN` is `false`, do not use a build of this tree on real data.
Every entry point that opens the database moves a phase-1 database to the draft migrations
`0009` and `0010`, one way: the phase-1 kernel no longer opens it, and a later build
whose draft has changed refuses it too. Only `rsia serve` warns about this, on stderr.

## Instance kind

`rsia serve --instance-kind persistent_dev|ephemeral_eval` (default `persistent_dev`) is fixed by
the first start of a data directory (`plan2:D-36`). Every start compares it with the stored record
and with the `data_use` of every memory bank in the database. On a difference the service exits
with code **`2`** before it writes or listens, and the last line on stderr is
`instance_kind_mismatch` or `data_use_instance_mismatch`.

There is no command that changes or repairs the kind. An evaluation directory whose first start
was interrupted before the record was written is refused too: delete that directory and start again
with an empty one. An `ephemeral_eval` instance answers every formal socket command with
`eval_arm_mode_forbids_formal`; `rsia mcp` opens `persistent_dev` directories only.

## Stopping the service

Stop `rsia serve` with `SIGTERM` or `Ctrl-C` (`SIGINT`) (`plan2:RV-39`, `plan2:A0A-08`).
On the first signal:

- The listener stops accepting new connections immediately and idle keep-alive connections are closed.
- Any in-flight `GET /healthz` request processed during drain answers `503` with `{"error":{"code":"shutting_down"}}`.
- Requests already in flight are allowed to finish for up to **30 seconds** by default (`RSIA_SHUTDOWN_TIMEOUT_MS` overrides the drain limit within `100..=300000` milliseconds; invalid values refuse startup before opening the database).
- When all in-flight requests complete within the drain limit, the server runs a bounded SQLite store close (up to **5 seconds**, checkpointing the WAL) and exits with code **`0`**. Code `0` says that HTTP requests have finished, not that every background management job has; the next start takes up what is left. If store close exceeds the 5-second bound, `rsia serve` exits with code `124`; a second `SIGTERM` or `SIGINT` arriving during store close still forces immediate exit (`143` or `130`).

Forced-stop exit codes:

- **`124` (drain or store-close timeout):** if an in-flight or stalled client request (for example a client that sent partial headers or body and stayed silent) has not finished within the 30-second drain limit, or if the post-drain SQLite store close exceeds its 5-second bound, `rsia serve` cancels remaining connections, runs a bounded SQLite close where applicable, and exits with code `124`.
- **`143` (second `SIGTERM`) / `130` (second `SIGINT`):** sending a second stop signal while draining or closing the store immediately cancels the wait, runs a bounded SQLite close when interrupting HTTP drain, and exits with code `143` or `130`.
- **Forced-exit store-close bound (2 seconds):** when HTTP drain is cut short by a drain timeout (`124`) or a second stop signal (`143` or `130`), `rsia serve` waits at most **2 seconds** to close the SQLite store; if that close times out (or a second stop signal arrives during store close), it exits immediately and any remaining `rsia.sqlite3-wal` frames are recovered on the next startup.

Maintenance-window procedure:

1. Configure your service manager's force-kill wait timeout (for example `TimeoutStopSec=` in `systemd`) to **at least 40 seconds** (30 seconds for HTTP request drain plus the bounded SQLite store close) when using the default 30-second drain limit, or at least `RSIA_SHUTDOWN_TIMEOUT_MS` plus 10 seconds when overridden.
2. Send `SIGTERM` and wait for `rsia serve` to exit (`0` on clean drain and close, or `124` on timeout).
3. If the process is still present after the grace window (at least 40 seconds), send `SIGKILL`.
4. After a `SIGKILL` (or any forced stop that leaves a non-empty `rsia.sqlite3-wal`), do not delete the WAL file. Start the service once on the same data directory with the same version of the program, wait until `GET /v1/health` (or loopback `GET /healthz`) answers `200`, and stop it normally so the WAL checkpoints cleanly. A signal sent before the service answers can end it at once and leave the file there.

Before copying the data directory, starting a maintenance-window `serve_owned` session, or upgrading, the last stop must have been a normal one: exit code `0`, and no `rsia.sqlite3-wal` or an empty one.

Measured on a development build of this tree, three times: 27 answered writes, a request body
sent halfway, SIGTERM, 30 seconds, SIGKILL. After a restart all 27 results were there and
the integrity check passed. Not measured: a kill in the middle of a write, and a power loss.

## Provider registrations after an upgrade

A provider registration now records the SHA-256 of
`crates/evo-engine/src/bounded_chat.rs`, the file that holds the shared send code.
A provider registered by an earlier build has to be registered again. Releases
already evaluated with it can still be read and delivered.

This adds no extra round of registration. A host registration is bound to one build of
the authority program, so every change of build already needs the host, the provider and
the resource meter to be registered again. A host registration is still bound that way.
After a change of build, follow the [seven steps](known-limits.md#registrations-and-builds),
including the warning not to freeze the old `profile_id`.

To check a provider record, compare its `transport_code_digest` with the SHA-256 of
`crates/evo-engine/src/bounded_chat.rs` in the source your programs were built from.

Model services registered through `service.register` also record the SHA-256 of
`crates/evo-engine/src/bounded_chat.rs` as their `transport_code_digest`
(`plan2:RV-134`, `plan2:H2-09`). After upgrading to a build that changes
`bounded_chat.rs`, dispatching through or binding a service registered by an
earlier build fails with `routing_service_code_changed`. Existing `service_id`
values cannot be reused, even after retiring the old record (`service.register`
with `retire: true`): register each affected service again under a new
`service_id` (non-loopback services run one paid registration smoke call
again), then bind the updated routing policy with `service.routing.bind`.

## What a revocation leaves behind

This is about memory (plan2:D-77, plan2:K-19). For candidates, packages and evaluations see
[Revocation cleanup](known-limits.md#revocation-cleanup).

A revoked source is refused for use at once. Its stored text is cleared by the cleanup job.
`cleanup_state: complete` means that no row that can still be queried holds text derived only from
that source. **It does not mean that the text is gone from the disk.**

- **Cleared:** the three text columns of each reached row of `memory_records`
  (`narrative_summary`, `own_details`, `inherited_details_block`), the patches in
  `code_rounds.patch_blob`, and the rows of `memory_token_postings` for those records. If the
  source is a service run, also its `goal`, the stored response in `idempotency`, and the patches
  of all its code rounds. Patches cannot be recovered. Revoking a single memory record directly
  does not guarantee clearing code-round patches written in the same ingest; to clear every patch
  of that run, revoke the service run itself.
- **Kept, without text:** the digest columns (`content_sha256`, `signal_sha256`,
  `payload_sha256`, `original_patch_sha256`, `redacted_patch_sha256`, `worktree_state_sha256`,
  `request_payload_sha256`, `memory_context_sha256`, `request_digest`, `first_response_digest`,
  `acceptance_attestation_digest`, `ns_revoke_digest`, `policy_digest`); the first response of an
  ingest in `memory_ingests.first_response_json`, which holds ids and counts — replaying
  `ingest_trace` with the same idempotency key returns that stored first response and does not
  reflect subsequent revocations; the ids, times and
  owners in `memory_recall_receipts`, `memory_recall_receipt_items`, `memory_diff_events`,
  `memory_ingests`, `memory_promotions` and `memory_snapshots`; and `rsia.memory_acceptance.v1`
  records. Someone who can guess a short text can check the guess against its digest.
- **May remain on the medium:** old content in free pages of the SQLite file, in the write-ahead
  log and on the storage device. Backups made before the revocation and exported files are not
  changed either.
- **Copies outside the engine:** memory text that a host has already put into a session stays in
  the host's own session record; for Claude Code that is the file `transcript_path` names. Delete
  that session with the host's own means. A session started after the revocation does not get the
  record.

## Physical erasure boundary of `rsia restore-scrub`

When an operator restores a backup and runs offline `rsia restore-scrub`, the scrub enables
`PRAGMA secure_delete = ON`, compacts the database with `VACUUM`, and runs
`PRAGMA wal_checkpoint(TRUNCATE)` before verifying the result. After `rsia restore-scrub` succeeds,
revoked text is absent from the raw bytes of the three SQLite files inside the restored data
directory (the main database file, `-wal`, and `-shm`).

That physical erasure guarantee applies **only** to those three files inside the restored data
directory. It does **not** cover older backup files, physical storage-device or filesystem layers
(such as SSD wear-leveling blocks or copy-on-write snapshots), or free pages left behind by routine
online revocation cleanup before an offline restore scrub.

Every restore produced by `scripts/restore_backup.py` — **including restores with zero new
revocations** — requires `rsia restore-scrub` before the service can start (`plan2:AM-47`,
`plan2:A1-03`). Before publishing, `scripts/restore_backup.py` sets the SQLite database header
field `PRAGMA user_version = 1` inside staging so the pending-scrub marker travels with the
database file itself; `rsia restore-scrub` clears `PRAGMA user_version = 0` atomically inside its
final post-verification transaction and also writes `restore.scrub.json` as a local receipt. While
`PRAGMA user_version` is non-zero, every production opener (`rsia serve`, `rsia mcp`,
`formal_local_host`, `rsia upgrade-snapshot`, `Store::open`) and `backup.create` refuse with a
non-zero exit code and zero writes. Do not open a restored data directory with an older
intermediate build that includes migration `0010` without this in-database pending-scrub check:
such builds do not recognize `PRAGMA user_version = 1` and would bypass the pending-scrub refusal
(`plan2:AM-47`).

`rsia restore-scrub` also rotates `bank_epoch_id` for every memory bank; clients holding cached
epochs must re-fetch the current bank epoch after a restore.

Running `scripts/restore_backup.py`:

- **Default (one-step restore + scrub):** pass `--rsia-bin /path/to/rsia` or export
  `RSIA_BIN=/path/to/rsia`. Without `--rsia-bin` / `RSIA_BIN` (and without `--defer-scrub`), the
  script refuses upfront with zero writes. For large databases, increase the scrub timeout with
  `--scrub-timeout <seconds>` (default `1800`).
- **Two-step restore or manual recovery:** pass `--defer-scrub` to publish the restored directory
  with `PRAGMA user_version = 1` still set (the service cannot start yet). Whenever `--defer-scrub`
  was used, or if `rsia restore-scrub` was interrupted or timed out, run the scrub manually (it is
  safe to re-run until it succeeds):

  ```sh
  rsia restore-scrub --data-dir <restored-dir> --trusted-revocations-db <trusted-anchor-db>
  ```

- **Interrupted staging directories:** if `scripts/restore_backup.py` is terminated abruptly (for
  example by `SIGKILL` or power loss) before publishing, a leftover `.dest.restore-*` staging
  directory next to `--dest` may still contain unscrubbed revoked text. Subsequent runs of
  `scripts/restore_backup.py` warn on `stderr` when `.dest.restore-*` directories exist next to
  `--dest`; remove them once you confirm no restore is active.

## Fresh backup after service-run archiving

Only archiving old service runs writes `rsia.service_run_archive.v1` records, which are protected
control-plane facts checked during restore and startup recovery (`plan2:A1-17`, `plan2:AM-50`).
Service-run archiving has no command entry point yet: passing `run_archive_after_days` to
`memory.cleanup.run` still returns HTTP 400 `management_operation_not_wired`, so no command
currently produces `rsia.service_run_archive.v1` records. Once wired, in any namespace that has a
revocation watermark in the backup, if any service run was archived after the backup,
`scripts/restore_backup.py` and the startup recovery gate reject that backup against the newer
trusted database (namespaces without a watermark in the backup are outside this check). Take a
fresh backup after service-run archiving runs in a watermarked namespace.

## Cross-version upgrade and restore verification from `rsia-v1.0.1-kernel`

Cross-version upgrade compatibility against the pinned phase-one kernel tag `rsia-v1.0.1-kernel`
(tag object `f6f46229e2067334383351199476c664627c2589`, commit
`e96a11bf66333f7a8c9c839571ef38033e375813`) is verified in two layers (`plan2:A1-21`,
`plan2:MT-22`, `plan2:AM-59`, `plan2:D-119`, `plan2:D-124`).

### 1. Default `cargo test` coverage (runs automatically)

- `cargo test --locked -p rsia --test kernel_v101_upgrade_compat` extracts the verbatim tagged
  `scripts/restore_backup.py` and phase-one SQL migration set directly from `rsia-v1.0.1-kernel`,
  creates a two-namespace phase-one database (one namespace without a revocation watermark row and
  one namespace with an existing watermark row, both holding multiple legacy role authorization and
  content audit witnesses), runs the current `rsia upgrade-snapshot` (`--check` and live snapshot),
  executes the tagged `scripts/restore_backup.py` twice consecutively verifying zero added files in
  the snapshot directory, runs the current `scripts/restore_backup.py` plus `rsia restore-scrub`,
  starts the current `rsia serve` on both the upgraded live database and the restored directory,
  and verifies legacy role audit witnesses (`has_role_audit_witness` and `resolve_compiler_inputs`)
  with a tamper counterexample.
- `cargo test --locked -p evo-engine --lib v1_legacy_referenced_profile_refuses_in_place_append_zero_writes`
  verifies that a referenced unversioned phase-one `rsia.frozen_compiler_profile.v1` profile
  refuses in-place version-2 append over the formal operator socket with `formal_state_conflict` /
  `profile_append_unsupported` and zero writes across all SQLite tables while preserving legacy
  compiler inputs and release content witnesses.

### 2. Real `rsia-v1.0.1-kernel` binary bidirectional verification (not run in default `cargo test` or CI)

Compiling the tagged `rsia-v1.0.1-kernel` workspace is marked `#[ignore]` in default
`cargo test --workspace --locked` because the tagged `Cargo.lock` pins historical dependency
versions outside the current workspace lockfile and requires building a second workspace checkout.
Verifying that the real `rsia-v1.0.1-kernel` binary starts cleanly and reads legacy audit witnesses
without error lives exclusively in this `#[ignore]` layer: CI does not run it, so operators must
execute it manually once and retain the console output before cutting a release.

Prerequisites:

1. Full git clone with the pinned tag present:

   ```sh
   git rev-parse refs/tags/rsia-v1.0.1-kernel
   # Expected: f6f46229e2067334383351199476c664627c2589
   git rev-parse 'refs/tags/rsia-v1.0.1-kernel^{commit}'
   # Expected: e96a11bf66333f7a8c9c839571ef38033e375813
   ```

2. Rust toolchain `1.98.1` and Python 3. If running in an offline environment, prefetch the tagged
   lockfile's crates once into `CARGO_HOME` from a temporary detached worktree at
   `e96a11bf66333f7a8c9c839571ef38033e375813` (`cargo fetch --locked`), then export
   `RSIA_V101_REQUIRE_OFFLINE=1` to forbid network fallback.

Trigger command (non-root, cleans up its temporary worktree and build target directory on exit):

```sh
CARGO_INCREMENTAL=0 cargo test --locked -p rsia --test kernel_v101_upgrade_compat -- --ignored --nocapture --test-threads=1
```

Expected output:

- The test compiles the tagged `rsia-v1.0.1-kernel` `rsia` binary and tagged engine driver in an
  isolated temporary worktree, seeds a live phase-one database exclusively through tagged kernel
  APIs and tagged `rsia serve`, runs current `rsia upgrade-snapshot` (`status == "ok"`), restores
  the snapshot twice with the tagged `scripts/restore_backup.py` (zero added snapshot files),
  starts tagged `rsia serve` on both the backfilled live database and the kernel-restored directory
  (`/v1/health` HTTP `200` with `git_sha == "e96a11bf66333f7a8c9c839571ef38033e375813"`), verifies
  legacy role audit witnesses in both locations using tagged `has_role_audit_witness` and
  `resolve_compiler_inputs` with zero `audit chain or payload mismatch` errors, then runs the
  current `scripts/restore_backup.py` + `rsia restore-scrub`, starts the current `rsia serve` on
  both the upgraded live database and the restored directory (`/healthz`, `/v1/health`,
  `/v2/health`, and `/v1/tools/prepare` HTTP `200`), and verifies all legacy witnesses under the
  current build (plus a 1-byte tamper negative check).
- Console completion lines:

  ```text
  A1_21_1B_REAL_KERNEL_V101_OK
  test real_v101_kernel_binary_builds_db_and_passes_bidirectional_upgrade_restore_startup_and_witnesses ... ok
  ```

### 3. Root multi-UID phase-one release fixture and `plan2:MT-22` real-fixture check (local `root` only; not run in CI)

Generating a multi-principal `formal_local_host` release fixture requires `root` (distinct OS UIDs
`61001` through `61004`), `gh` authentication, and live verification of the repository owner's
approval comment on `rsia-v1.0.1-kernel`, so neither the generator nor the two `#[ignore]`
fixture tests below run in default `cargo test` or CI.

Note on `.github/workflows/phase1-fixture-manual.yml`: that manual workflow only runs
`fixtures/kernel-v1.0.1/generate.py`, uploads `fixture-evidence/` (`manifest.json`, `digests.json`,
and `SHA256SUMS`), and deletes the temporary fixture directory on exit. It does **not** run
`v101_real_fixture_reserialization_and_witness_check` or `mt22_real_fixture`. To execute those two
`#[ignore]` checks before cutting a release (and retain the console output), use the local `root`
procedure below:

```sh
python3 fixtures/kernel-v1.0.1/generate.py --out /var/tmp/rsia-v101-fixture --candidates 3
RSIA_KERNEL_V101_FIXTURE_DIR=/var/tmp/rsia-v101-fixture \
  CARGO_INCREMENTAL=0 cargo test --locked -p evo-engine --test v1_forward_compat \
  v101_real_fixture_reserialization_and_witness_check -- --ignored --nocapture
RSIA_KERNEL_V101_FIXTURE_DIR=/var/tmp/rsia-v101-fixture \
  CARGO_INCREMENTAL=0 cargo test --locked -p evo-engine --test mt22_real_fixture \
  -- --ignored --nocapture --test-threads=1
```

Expected output:

- `manifest.json` pins `tag == "rsia-v1.0.1-kernel"`,
  `tag_object == "f6f46229e2067334383351199476c664627c2589"`,
  `commit == "e96a11bf66333f7a8c9c839571ef38033e375813"`, `releases == 3` (`superseded`,
  `rolled_back`, `active`), and one `uncertain` closed budget call.
- Both ignored tests exit `0` with `test result: ok.` confirming byte-exact re-serialization,
  Admin content witness verification without `rsia.environment_signature.v1`, exit-2 zero-write
  refusal of the old-build authority window, `profile_append_unsupported` zero-write refusal on
  the referenced phase-one profile, and versioned `v1` -> `v2` rollback/stale-activate checks.

## Memory cleanup (`memory.cleanup.run`)

- **Idle archiving and prior receipt cleanup (`plan2:AM-16`, `plan2:D-84`):** Within a single `memory.cleanup.run`, `idle_archive_after_days` may not exceed `receipt_retention_days` and idle archiving runs before old recall receipts are deleted. However, if an earlier cleanup ran with a shorter `receipt_retention_days`, idle archiving only sees the recall receipts that still remain.
- **Exported receipts and backups (`exports/cleanup-<job_id>.jsonl`):** Before deleting old recall receipts from SQLite, `memory.cleanup.run` appends them as JSONL to `<data_dir>/exports/cleanup-<job_id>.jsonl` (regular file, mode `0600`, single hard link, owned by the service user) and fsyncs the file, `exports/`, and the data root directory. `backup.create` (`Store::backup`) backs up only `rsia.sqlite3` and `blobs/` and excludes `exports/` (including `exports/cleanup-<job_id>.jsonl`); `scripts/restore_backup.py` refuses backup directories containing `exports/` as unlisted files or directories. Copy `exports/cleanup-*.jsonl` out of the data directory separately if you need deleted recall receipts preserved alongside backups.
- **Export completeness and database authority:** Export files contain at least every deleted recall receipt and may also contain receipts that remain in the database if the process exited before commit; whether a receipt is still in the database is authoritative.
- **Cross-job duplicate receipts:** The same recall receipt may appear across export files from different jobs; deduplicate exported records by `receipt_id`.
- **Incomplete trailing line:** The last line of an export file may be incomplete; discard a trailing line that fails to parse.
- **Leftover export file on failed job:** When a cleanup job fails and its result omits `export_file`, a file for that job id (`cleanup-<job_id>.jsonl`) may still remain under `exports/`.
- **Unwired service-run archiving parameter:** Supplying `run_archive_after_days` currently returns HTTP 400 `management_operation_not_wired`; do not pass `run_archive_after_days` until service-run archiving is wired.
- **Concurrent writer wait during one receipt-export page:** Each receipt-cleanup page (up to 500 deleted rows) holds the single SQLite write transaction open across deleting the page from `memory_recall_receipts`, appending and `fsync`-ing `exports/cleanup-<job_id>.jsonl` and `exports/`, and committing SQLite, releasing the write lock between pages. Measured locally on macOS APFS NVMe SSD (bundled SQLite WAL `synchronous=FULL`, 10 full 500-receipt pages = 5,000 receipts without receipt items, with 90 concurrent writes), total cleanup took ~369 ms (~37 ms per full page) and concurrent writer waits were 0.12 ms median, 34.3 ms P95, and 51.4 ms max; slower rotational or network-backed storage increases per-page writer wait proportionally to `fsync` latency.

## Continuing reopened cleanup jobs

When a newer build expands revocation cleanup rules (`CLEANUP_RULES_VERSION` increases), `rsia serve` and `rsia mcp` scan `revoke_cleanup_jobs` on startup after startup-gate admission and before binding the serving port or starting stdio serving (`plan2:D-124`, `plan2:AM-58`, `plan2:LC-07`). Every job across all states (`pending`, `running`, `failed`, `complete`) whose latest `cleanup_rules_applied` event version is older than the current build (including earlier-build jobs with no such event) is reset to `pending` (`processed_nodes = 0`, `last_error = NULL`, frontier rows unexpanded) with `cleanup_resweep_reopened` and `cleanup_rules_applied` events appended. When at least one job is reopened, startup prints one JSON line on `stderr` with `"event":"cleanup_rules_reopen"`, `reopened_count`, up to 20 `reopened_job_ids`, and `reopened_job_ids_truncated`; when zero jobs are reopened, startup writes nothing for this step. Reopening never runs cleanup automatically, writes no audit rows, and leaves tombstones, watermarks, objects, and protected control-plane facts unchanged so the rollback window remains open until an administrator acts.

Because first-startup `stderr` may be truncated at 20 job IDs or lost, query SQLite directly for **all cleanup jobs whose `state` is not `complete`**:

```sh
sqlite3 -readonly <data_dir>/rsia.sqlite3 \
  "SELECT namespace, job_id, source_kind, source_id, state, last_error FROM revoke_cleanup_jobs WHERE state <> 'complete' ORDER BY namespace, created_at, job_id;"
```

Operational posture and constraints for reopened cleanup jobs on this build:

- **Reopen only; staying `pending` is expected:** this build only reopens outdated cleanup jobs and does not advance them automatically. Reopened jobs remaining in `pending` and continuing to appear in watchdog / unfinished-cleanup listings is the expected state.
- **Wait for batch-continuation fixes; do not write loop scripts:** draining reopened jobs in bulk requires a build with both fixes — continuing from remaining work after failure without restarting from scratch, and advancing cleanup without consuming a management-job capacity slot. **Do not** write wrapper scripts that invoke `cleanup.continue` in a loop.
- **When immediate cleanup cannot wait:**
  1. Confirm first that you will not roll back to the earlier build.
  2. Check remaining management-job capacity headroom before calling `cleanup.continue`. Each `rsia manage cleanup.continue` call permanently consumes one management-job capacity slot.
  3. Use a fresh `request_key` on every `cleanup.continue` call. Pass `edge_page_limit` = `1000` (`MAX_CLEANUP_EDGE_PAGE`).
  4. If a job ends `cleanup_state: failed`, **stop immediately** and record its `job_id`, `namespace`, `source_kind`, `source_id`, `last_error`, and latest `revoke_cleanup_events` entry — do not retry it repeatedly.
- **Capacity pressure while reopened:** between reopening and reaching `cleanup_state: complete` again, previously cleared rows count toward `Run`, `Event`, and `Skill` capacity bounds again, so new writes may return HTTP `409` capacity errors during that window.
- **Backups and offline `restore-scrub` during this window:** restoring a backup taken while reopened or unfinished cleanup jobs exist runs all non-`complete` cleanup jobs during offline `rsia restore-scrub` (first resetting and stamping the current `CLEANUP_RULES_VERSION` on outdated non-`complete` jobs). If any cleanup job ends `failed` during `restore-scrub`, restore is rejected; use `scripts/restore_backup.py --defer-scrub` to preserve the restored directory quarantined until a fixed build is installed. Offline `restore-scrub` does **not** reopen jobs that were already `complete` under an older `CLEANUP_RULES_VERSION` in the backup (those remain for first `rsia serve` / `rsia mcp` startup), so a completed `restore-scrub` does not mean older-version `complete` jobs have already been re-swept.

## Phase-2 plan pin

`governance/plan2-manifest.json` pins the two private phase-2 plan documents by digest (plan2:D-91, plan2:A0A-14). It holds ids, digests, sizes, dates and a numeric account id, never text.

- CI runs `scripts/check_plan2_manifest.py`: the manifest's format, and that each `plan2:` clause id written in a tracked file is in its `clauses`. It cannot see the documents.
- Someone who holds the documents runs `scripts/check_plan2_manifest.py --first <path> --second <path>`; exit status 0 means every digest agrees.
- `scripts/gen_plan2_manifest.py --first <path> --second <path> --review <file>` writes the manifest. The review file stays outside the repository; its keys are listed at the top of the script.
- One key is optional: `budget_flagship_lines`, a list of distinct budget lines among B-01, B-07, B-09, B-12 and B-14. Absent means empty; the generator does not write it. Any other extra key is refused.
- With an independent review level, `--commit <commit>` also checks the approvals of the manifest at that commit: the owner's, then the reviewer's comment, both read from GitHub. Without `--commit`, as in CI, they are not checked and the output says so.
- A changed manifest needs a new approval, see below. After writing it, run `scripts/gen_ledger.py` again.

## Owner approval

**Status: confirmed.** On 2026-12-26 the owner's sample comment was checked: <https://github.com/openwrok/RSIAgent/pull/27#issuecomment-8096416533>, posted 2026-12-26T15:20:31Z, for `docs/operations.md` at commit `d6a45ba02752621824a84faef99053ece8ac05b1`. It has the owner's author id 367355690, `performed_via_github_app` is present and null, the created and updated times are equal, and `scripts/owner_approval.py check-file` from `main` accepted it. The sample only tests the method: it approves no release, tag, budget, authorization or manifest, and each of these needs its own comment.

No private keys and no signatures are used. The owner approves something by writing one comment on GitHub in a web browser. The rule is that a comment sent through a GitHub App, as the AI windows send theirs, does not count.

These need it:

- a release tag;
- an `eval-config-*` tag;
- a budget authorization file, and an authorization record for Gate 0, L1 or L2;
- `governance/plan2-manifest.json`.

To approve:

1. Ask a window for the line. It runs `scripts/owner_approval.py` (`line-file` or `line-tag`) and gives you the line in a code block, together with a sentence, and a link. A window never posts a comment that is only the line. For a tag it also shows you the tag's text.
2. Open the link and read the file. Check that the address starts with `https://github.com/openwrok/RSIAgent/`, and that both the commit and the file path in it are the ones in the line. For a tag, read the commit and the tag's text: if the tag object is already on GitHub, the second address shows that text; otherwise you see it only as the window shows it.
3. In a web browser, signed in as `openwrok`, open any pull request of `openwrok/RSIAgent`. Do not use the phone app (not checked).
4. Paste the line into the comment box at the bottom of the **Conversation** tab, with nothing else.
5. Press **Comment**, not **Close with comment**. Never approve by replying to a notification e-mail.
6. Reload the page. The comment must still be exactly that line and carry no "edited" mark. If not, delete it and write a new one.
7. Ask a window to run the check (`check-file` or `check-tag`). It answers with the address of your comment, or says why it refuses. If comments are being written at that moment it refuses; run it again. Later, open the address it prints yourself and look at the comment.

A line looks like one of these:

```
RSIA approve file <path> commit <40 characters> sha256 <64 characters>
RSIA approve tag <name> commit <40 characters> object <40 characters>
```

Do not edit the comment: an edited comment is refused. If you made a mistake, delete the comment and write a new one. For each file or tag only your newest statement counts. A statement is one of the lines, or any comment of yours that names the file or tag and has one of these words: `RSIA`, `approve`, `revoke`, `withdraw`, `cancel`, `reject`, `批准`, `撤销`, `撤銷`, `撤回`, `作废`, `取消`, `收回` (they also count inside longer words and names, except `RSIAgent`); a statement that is not exactly a line is refused. So an unrelated comment of yours can block an approval. Delete that comment. Do not approve again instead: that moves the time.

The approval counts from your first comment of an unbroken series of identical approvals. Writing the same approval again does not move that time. A revocation, a different approval or a refused comment in between starts a new series.

To revoke:

1. First delete all your approval comments for that file or tag. Before that, if anything already relies on one of them, have its address, time and text noted in the pull request or release notes that rely on it: the address stops working once the comment is deleted.
2. Then write one of these as a new comment on a pull request:

   ```
   RSIA revoke file <path>
   RSIA revoke tag <name>
   ```

3. Ask a window to run the check. It must refuse with `approval_revoked` and name your new comment. Another refusal is not enough: a misspelled path or name revokes nothing.

To replace an approval with one for a new version, use the same order as in steps 1 and 2: note what is already relied on, delete the old approval, then post the new line. This way, someone who deletes your revocation or new approval afterwards has no earlier approval to bring back.

What an approval does not prove:

- The check only recognises GitHub Apps. A comment sent with your personal access token, with an OAuth app token or by a `gh` command logged in as you looks the same as one typed in the browser, and so does one written by a tool driving your signed-in browser. Never give any of these to an automated window, and never store a personal token as a repository secret. Never let a window connect to your computer or your browser before or while approvals are open: it could then post as you.
- Whoever can read your mailbox can post as you by replying to a notification. Never give a window access to your mailbox.
- An edit made within the same second as the comment cannot be seen.
- A window can delete or edit comments. Deleting or editing away an approval makes the check fail or moves its time later. Deleting a revocation, or editing it so that it no longer names the file or tag, brings back an earlier approval that you did not delete, and can move its time back. Note the address of every approval and revocation you rely on in the pull request or release notes.
- The check itself lives in the repository, so a window could change it. A change to `scripts/owner_approval.py`, or to the parts of `scripts/verify_v101_release.py` and `scripts/validate_budget_authorization.py` that call it, goes into its own pull request, is reviewed by someone who did not write it, and you are told before it is merged. Whoever wants to be sure opens the comment on GitHub and compares.
- It depends on the security of GitHub and of your account.
- It is not a signature. Do not call a release "signed". Release notes say `owner_approval: github_comment <address>` and `tag_signature: none`.

## Polling findings outside a session (`rsia findings`)

`rsia findings` queries `view.findings.list` over the loopback management endpoint using an Observer token file, writes `items` as JSON to stdout, and returns one of four exit codes (plan2:H3-05, plan2:AM-56):

- `0`: query succeeded and no matching unacknowledged `warn`/`critical` findings exist.
- `1`: query succeeded and one or more matching unacknowledged `warn`/`critical` findings exist.
- `2`: invalid arguments, token/state-file/handler configuration or I/O error (including `state_lock_failed` or `state_lock_timeout`), or non-200 / malformed server response (for example `401`/`403` authentication failures).
- `3`: server endpoint is unreachable or timed out.

File and concurrency requirements:

- **Observer token file (`--observer-token-file`):** must be a regular file (non-symlink), mode `0600`, and owned by the exact OS user running `rsia findings`.
- **State file directory (`--state-file`):** the parent directory (for example `/var/lib/rsia`) must already exist and be writable by the polling OS user; if the parent directory is missing or unwritable, `rsia findings` fails with `state_lock_failed` and exits `2`.
- **Overlapping runs:** schedulers such as `cron` can start a new poll before an earlier invocation finishes (for example while `--on-new` is still running). When `--state-file` is set, the later invocation waits up to 60 seconds for the state lock before failing with `state_lock_timeout` and exiting `2`.

RSIA does not install scheduled tasks and does not send any network traffic outside the local machine. If you want periodic polling or notifications, configure your host scheduler yourself and supply your own `--on-new` handler command.

### cron (Linux / macOS)

Poll every 15 minutes under the user that owns `/etc/rsia/observer.token` and `/var/lib/rsia`, invoking a user-supplied notification script only when new findings appear:

```cron
*/15 * * * * /usr/local/bin/rsia findings --endpoint http://127.0.0.1:7788 --observer-token-file /etc/rsia/observer.token --state-file /var/lib/rsia/findings-state.json --on-new /usr/local/bin/notify-findings >/dev/null
```

### launchd (macOS)

Save a user LaunchAgent plist (replace the placeholder paths with locations owned by the polling user, with an existing writable parent directory for `--state-file`) and load it with `launchctl`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>local.rsia.findings-poll</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/rsia</string>
    <string>findings</string>
    <string>--endpoint</string>
    <string>http://127.0.0.1:7788</string>
    <string>--observer-token-file</string>
    <string>/path/to/observer.token</string>
    <string>--state-file</string>
    <string>/path/to/findings-state.json</string>
    <string>--on-new</string>
    <string>/path/to/notify-findings.sh</string>
  </array>
  <key>StartInterval</key>
  <integer>900</integer>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
```

### systemd (Linux)

Pair a oneshot service unit with a timer unit. Always set `User=` to the dedicated non-root user that owns `/etc/rsia/observer.token` and `/var/lib/rsia`; omitting `User=` runs the service as `root`, which mismatches non-root token ownership:

`rsia-findings.service`:

```ini
[Unit]
Description=Poll RSIA out-of-session findings
After=network.target

[Service]
Type=oneshot
User=rsia-observer
ExecStart=/usr/local/bin/rsia findings --endpoint http://127.0.0.1:7788 --observer-token-file /etc/rsia/observer.token --state-file /var/lib/rsia/findings-state.json --on-new /usr/local/bin/notify-findings
SuccessExitStatus=0 1
```

`rsia-findings.timer`:

```ini
[Unit]
Description=Run RSIA findings poll every 15 minutes

[Timer]
OnBootSec=2m
OnUnitActiveSec=15m

[Install]
WantedBy=timers.target
```

## Management CLI credentials and request digest (`rsia manage`)

`rsia manage` loads the admin bearer token from the OS keychain under entry `rsia-admin:<namespace>` first (macOS `/usr/bin/security`, Linux `/usr/bin/secret-tool`), falling back to `RSIA_MANAGEMENT_TOKEN` (logging `credential_source=env` on stderr) only when the entry or backend is unavailable, and exiting with code `6` (`credential_access_denied`) when keychain access is denied (plan2:D-49, plan2:H2-08, plan2:RV-116, plan2:RV-128).

- **Transport safety for OS keychain credentials:** for non-loopback `http://` URLs, `rsia manage` does not read the OS keychain and only uses the token from `RSIA_MANAGEMENT_TOKEN` (exiting `2` with `use https:// or a loopback address` before invoking any keychain helper when `RSIA_MANAGEMENT_TOKEN` is unset).
- **Request digest canonicalization:** `--expect-digest` verifies `SHA-256(JCS(body))` per RFC 8785 before reading credentials or opening network connections (exiting `5` on mismatch); integer literals outside the RFC 8785 safe integer range (`-(2^53 - 1)` to `2^53 - 1`) are rejected.

## Startup OS keychain self-test (`rsia serve`)

Every `rsia serve` startup performs a read-only check of both OS keychain entries `rsia-admin:<namespace>` and `rsia-formal:<namespace>` (macOS `/usr/bin/security find-generic-password -s <entry> -w`, Linux `/usr/bin/secret-tool lookup service <entry>`) and emits one `startup_keychain_selfcheck` JSON line on `stderr` with fixed classification strings and zero secret bytes (plan2:D-49, plan2:MT-13, plan2:UV-34).

- **System prompts and timeouts:** `rsia serve` does not actively drive user interaction (it passes no stdin and omits `DISPLAY`, `WAYLAND_DISPLAY`, and `XAUTHORITY` on Linux), but neither `/usr/bin/security ... -w` nor `/usr/bin/secret-tool lookup` has a dialog-suppression flag, and clearing `DISPLAY` / `WAYLAND_DISPLAY` / `XAUTHORITY` cannot prevent an OS keychain or Secret Service prompt agent from opening a system dialog. On an interactive desktop session, entries configured to require user presence may open a system prompt on every `rsia serve` startup; if unanswered, each entry times out after 5 seconds and records `timed_out` (failing the self-test).
- **Startup latency:** because both entries are checked sequentially before the HTTP listener starts serving, startup can wait up to approximately 10 seconds (5 seconds per entry) before serving requests.
- **Unverified on physical machines:** physical-machine behavior across macOS Keychain and Linux Secret Service has not been verified (`plan2:UV-34`), and `PRESENCE_VERIFIED_PLATFORMS` remains empty, so `GET /v2/health` reports `self_approval_prevented: false` until physical verification closes.

## Optimization step terminal staging failures, retries, and upgrades

- An `optimization.step` job that fails while staging its terminal candidate finishes `blocked` with `error_code` `"blocked_partial_commit"`: its reflection, ranking, and development evaluation calls have already been dispatched and charged to the root budget without producing a staged candidate (`fee_knowledge` reports `"state": "trusted_calls"` with non-empty `"calls"` and recorded root budget calls). Because `"step_error_conflict"` can occur either after paid calls in-step or before any reservation, determine whether spend occurred from the job's `fee_knowledge` field and root budget call count rather than from `error_code` alone: pre-reservation skill capacity exhaustion reports `fee_knowledge` `{"state": "known_none"}` and zero budget calls (plan2:D-122, plan2:H2-11).
- Re-submitting `optimization.step` with the same `request_key` is idempotent and returns that recorded terminal job record without re-running the step, staging a candidate, or incurring additional charges.
- Retrying with a new `request_key` starts a fresh `optimization.step` job that executes and pays for the entire step again.
- Drain all queued and in-flight management jobs to terminal states before stopping and upgrading `rsia`: legacy `v1` `optimization.step` jobs left queued across an upgrade are blocked without running (`"optimization_backend_unconfigured"`), and jobs bound to development controls or provider registrations from an earlier build are refused by build-digest checks (plan2:D-123, plan2:D-124).

## Pre-release benchmark verification commands

Run the 1,000-skill uncapped tokenization and scoring microbenchmark in release mode before cutting a release to verify `p99 <= 200 ms` across 100 samples of 1,000 distinct worst-case 3-byte CJK skills (1,365 CJK characters / 4,095 bytes each, 85-character / 255-byte query; plan2:D-45, plan2:D-60, plan2:H1-10):

```bash
cargo run --release --locked -p rsia-bench -- skills-search
cargo test --release --locked -p evo-core --lib search_tokens::tests::bench_1000_skills_p99_under_200ms -- --ignored --exact --nocapture
```

CI only runs debug-profile functional smoke checks under a relaxed `10,000 ms` ceiling (`apps/rsia-bench/tests/skills_search_bench.rs`) and does **not** enforce the `p99 <= 200 ms` performance gate. The `200 ms` gate is enforced by manual pre-release execution of the `--release` commands above.

Reference pre-release measurement (recorded on base commit `a898266cfbb66e5f6d956eb4cf04c67d41f93dad` with runtime corpus validation enabled):

- Hardware and toolchain: `Apple M6` (`aarch64`, 12 logical cores), `16 GiB` RAM (`17,179,869,184` bytes), `macOS 27.0.1`, `rustc 1.98.1`.
- Command: `cargo run --release --locked -p rsia-bench -- skills-search`
- Measured corpus: `1,000` distinct skills (`distinct_contents=1000`), `1,365` CJK characters (`4,095` bytes) per skill, `85`-character (`255`-byte) query, `100` samples, `hits=1000`.
- Latency result: `p50_ms=35.445`, `p95_ms=38.172`, `p99_ms=39.07`, `max_ms=39.234`, `thresholds_met=true`.

## Pre-release target-decoupling cross-build check

Regular `cargo test` verifies the source-file pins (`target`, `generator`, `oracle`) and altered-snapshot refusal within one build, while cross-build report re-verification across unrelated source and workspace changes runs via `.github/workflows/target-decoupling-manual.yml` and `scripts/check_target_decoupling.py` (plan2:D-97, plan2:H2-14). Those cross-build steps do not run in CI; operators execute them manually during real-machine release acceptance and retain the verification output.

### When required

Run this check before cutting a release and whenever a change touches any path listed by `python3 scripts/check_target_decoupling.py --help` (`TRIGGER_PATHS`).

### GitHub Actions manual workflow procedure

1. Trigger `.github/workflows/target-decoupling-manual.yml` against the exact 40-character commit SHA (leave `only_case` blank for a full pre-release run; use `-f only_case=<case>` only when diagnosing a single case):

   ```bash
   gh workflow run target-decoupling-manual.yml -f rev=<40-char-commit-sha>
   ```

2. Wait for the run to finish and download its uploaded evidence artifact (`target-decoupling-manifest-<run-id>-<attempt>`):

   ```bash
   gh run list --workflow target-decoupling-manual.yml --limit 5
   gh run view <run-id> --exit-status
   gh run download <run-id> -n target-decoupling-manifest-<run-id>-1 -D ./decoupling-evidence
   ```

3. Verify the downloaded evidence directory `./decoupling-evidence` from the parent directory where `gh run download` was run (the manifest entries carry the `decoupling-evidence/` path prefix):
   - `sha256sum -c decoupling-evidence/SHA256SUMS` exits `0` for both `decoupling-evidence/manifest.json` and `decoupling-evidence/results.txt`.
   - `manifest.json` records `"source_commit": "<40-char-commit-sha>"`, `"only_case": null`, `"exit_code": 0`, and `"case_results"` equal to the nine lines in `results.txt`:
     - `ok: build`
     - `ok: hosts`
     - `ok: storage`
     - `ok: member`
     - `ok: snapshot-extra`
     - `ok: snapshot-reorder`
     - `ok: pin-target`
     - `ok: pin-generator`
     - `ok: pin-oracle`

### Local offline verification

On a non-root machine with the pinned Rust toolchain (`1.98.1`), Python `3.12`, and pre-fetched locked dependencies:

```bash
cargo fetch --locked
python3 scripts/check_target_decoupling.py . --rev <40-char-commit-sha>
```

Pass `--target-dir <path>` to place temporary Cargo build artifacts on a separate volume when local disk space is tight. A passing run exits `0` and prints the same nine `ok: <case>` lines to stdout.

## Formal evaluation finalization failure recovery

`Finalize` fails closed with zero writes when a `CompleteBatch` report's environment signature cannot be collected or recorded (`plan2:AM-52`, `plan2:D-87`, `plan2:D-113`), leaving the ticket in `ready_for_final`. `CompleteBatch` finalization also refuses tickets on legacy hosts when the candidate's unique pinned compiler profile registration cannot be resolved without falling back to mutable `formal-profile-*` selection. If the underlying cause cannot be repaired, invalidate the ticket: invalidation settles and refunds any open budget reservations, records the `Invalid` report without requiring an environment signature, and always closes the ticket cleanly.

## Formal local host pure-socket client (`formal_local_host`)

`formal_local_host` never opens SQLite or mounts a data directory directly outside `authority` (`PrincipalAuthorityService::serve_owned`, `plan2:AM-43`, `plan2:LC-05`). The legacy direct-database operations (`execute`, `grade`, `cost`, `capture_cost`, `finalize`) have been removed and are refused with exit code `2` before touching the filesystem.

Supported operations on stdin JSON:

- **`authority`**: runs as the registered serving OS user (`serving_principal.uid`), validates the serving socket directory and its ancestor chain before acquiring `.rsia.lock` and again around `bind`, serves a finite count (`1..=64`) of Unix-socket connections, unlinks the socket, closes the store, and releases `.rsia.lock`.
- **`operator`**: submits a single `FormalOperatorCommand` (including `bootstrap`, registrations, `stage`, `seal_budget`, `finalize`, `approve`, `canary`, `activate`, `rollback`, `status`) over the Unix socket after verifying the authority's kernel peer UID (`SO_PEERCRED`). Pass `credential_environment_key`; `credential_keychain_entry` currently fails closed with `forbidden` until OS keychain integration (`plan2:D-49`) is wired.
- **`execute_task`**: runs `prepare_execution`, sends the bounded external model request locally from the `Host` process (up to 5 pre-write reconnects, zero post-write retries, no redirects, 2 MiB streaming cap, raw and escaped secret leak guard), and submits `commit_execution` with lease-bounded cross-window retry (`plan2:D-113`). Once a paid model response is held in memory, transport failures, bare `{"status":"refused"}` responses, and unreadable/malformed response frames are retried with the exact same body until the lease deadline expires without re-calling the model; coded operator refusals stop immediately without retry. Every post-spend abort emits a sanitized reconciliation line on `stderr` (ticket, call identifier, response SHA-256, byte count, refusal code; never response body, credentials, or source content) and exits non-zero. **Never run two `execute_task` processes concurrently for the same `(ticket_id, target_id, side)` target**: the second invocation receives `new_dispatch = false` and submits `failed`, which marks the call `uncertain` and invalidates the entire ticket.
- **`grade_target`**: runs score-free `prepare_grade` and `commit_grade` over the Unix socket using live self-observed process identity; scores are computed inside the authority data directory (`plan2:D-113`).
- **`capture_and_record_cost`**: runs `capture_cost`, fetches the registered HTTPS resource meter locally from the `Host` process (120 s timeout, 512 KiB streaming cap, no redirects, unconditional secret scanning of the socket credential, meter credential, and mandatory `provider_credential_environment_key`, plus any `forbidden_secret_environment_keys` which fail closed if unset or empty), and submits `record_cost` with bounded cross-window retry using the exact captured response without re-querying the meter (`plan2:D-121`). **`record_cost` retries for at most 300 seconds** across transport failures, bare `{"status":"refused"}` responses, and unreadable/malformed response frames (coded refusals abort immediately without retry). On any meter or `record_cost` abort, `formal_local_host` writes exactly one sanitized `formal_meter_failure` line to `stderr` (including `ticket_id`, `request_digest`, `response_sha256`, `response_bytes`, and `refusal_code` whenever a meter response was captured) and exits `2`; if the authority recovers only after the 300-second `record_cost` retry window expires, operators must reconcile manually from that `stderr` reconciliation line.
- **`fixture`**: deterministic local program fixture (`evidence_scope: "program_fixture"`).

Operational and security boundaries:

- **Resource-meter HTTPS proxy visibility (`plan2:D-121`)**: meter HTTPS requests use the HTTP client's default system proxy resolution and do not bypass environment proxy configuration. If an HTTPS proxy terminates or intercepts TLS on the host, the meter bearer credential is visible to that proxy.
- **Rejected V3 serving-socket directory layouts (`plan2:LC-05`, `plan2:D-113`)**: for V3 serving hosts, the socket's immediate parent directory must be a non-symlink directory owned by `serving_principal.uid` with exact mode `0750`, and every ancestor up to `/` must be owned by `root` (`0`) or `serving_principal.uid` without group/other write access (except `root`-owned directories with the sticky bit `01000`). Startup refuses and prints a `formal_socket_directory_refused` diagnostic line on stderr for:
  1. Any `root`-owned ancestor directory that is group-writable or world-writable without the sticky bit (`01000`), such as Debian `/usr/local` (`02775`) or default Kubernetes `emptyDir` mounts.
  2. Any ancestor directory owned by a third OS account other than `root` (`0`) or `serving_principal.uid`.
  3. Any directory mapped to unmapped/overflow UID `65534` (`nobody`) inside a Linux user namespace.

