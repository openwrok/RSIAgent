# Known limits of the v1.0.1 kernel

This page is for operators. Each item says what happens and what you can do. It describes v1.0.1; v1.0 (`rsia-v1.0-kernel`) has more defects, which are not all listed here.

**Do not go back to v1.0 for releases.** It cannot run `prepare` once a release has been activated, and it refuses to read a release whose provider was registered by a build with a different `formal_authority.rs`.

## Read this first

These can lose data, or block an instance, a namespace or a rollback for good.

- **Each `prepare` call uses one of 10,000 run places for good.** When they are gone, the instance takes no new runs. See [Capacity and skills](#capacity-and-skills).
- **Each management job uses one of 10,000 job places for good.** When they are gone, the instance accepts no new management job. That includes `source.revoke`, `cleanup.continue` and `backup.create`. See [Capacity and skills](#capacity-and-skills).
- **Putting back a copy of the data directory undoes later revocations without any warning.** See [Restoring](#restoring).
- **Stop the service cleanly before you copy its data.** A copy made after a crash can miss the newest revocations. See [Making a backup](#making-a-backup).
- **Record one throwaway revocation in each namespace before real use.** Until a namespace has its watermark (a counter that the first revocation in a namespace creates), backup, restore and evaluation steps are refused. Do it first, because a later revocation makes staged candidates and releases unusable. See [the steps](#start-each-namespace-with-one-throwaway-revocation).
- **Do not issue evaluation tickets you cannot run.** A ticket is the permission to run one evaluation on protected test tasks, and issuing it uses them up. See [What can be evaluated](#what-can-be-evaluated).
- **Keep the old authority program while you may need to roll back.** A new build cannot roll back releases approved under the old one. See [Registrations and builds](#registrations-and-builds).
- **Do not activate a release under the `profile_id` `default` in a namespace that `rsia serve` or `rsia mcp` uses.** If the release was registered in the current formats, these programs then refuse every new `evo_prepare` call in that namespace, and no command takes the activation back. See [Delivering a release](#delivering-a-release).
- **In multi-identity mode, a `host` identity can still read native traces, `feedback`, `candidate`, `job`, `release`, and `improvement` records belonging to other `host_class` values through `/v1/tools/inspect`.** Host `host_class` scoping on `/v1/tools/inspect` applies to service `run` records and application `receipt` records only.
- **In multi-identity mode, a `host` identity can detect that a record id is already taken by another `host_class` by submitting a native `/v1/host/trace` under that id.** Because revocation tombstones share one id namespace across service runs and traces, colliding with an existing service run id returns `409 Conflict` instead of storing the trace.
- **Once a `host` identity writes in multi-identity mode, a v1.0.1 binary opening that data directory reports a broken audit chain.** Multi-identity host writes append `actor_host`, `actor_host_class`, and `source_ingress` to audit rows; rolling back to v1.0.1 requires restoring a snapshot taken before upgrading.

## Who is affected

The **shipped programs** are the `rsia` command (`serve`, `mcp`, `manage`, `review`), `formal_local_host` and `scripts/restore_backup.py`. A **custom host** is a program you build on the library.

The shipped programs cannot complete a formal evaluation from start to finish. They can register, stage an already compiled package, and issue a ticket. They stop at `formal_local_host execute`, which is refused with `data_directory_insecure`. The later commands (`grade`, `finalize`, `approve`, `canary`, `activate`) exist but have nothing to work on without an execution. Compiling a package and running the evaluation need a custom host. So does delivering a release that was registered in the current record formats: see [Delivering a release](#delivering-a-release). Changing file ownership by hand is not tested.

| Section | Affects |
|---|---|
| Start each namespace with one throwaway revocation | Shipped programs and custom hosts |
| Capacity and skills | Shipped programs and custom hosts |
| Revocation cleanup | Mostly custom hosts. Items that also affect the shipped programs say so |
| Backup, restore and going back a version | Shipped programs and custom hosts |
| Evaluation and releases | Mostly custom hosts. Items that also affect the shipped programs say so |

## Start each namespace with one throwaway revocation

`backup.create`, restore, staging, ticket issuance and imports refuse to work in a namespace that has never had a revocation. Before real use:

1. Record one throwaway run through `/v1/host/trace`, with a unique id.
2. Revoke it with `rsia manage source.revoke`.
3. Run `cleanup.continue` until its `cleanup_state` is `complete`.

This has been tested for `backup.create` and restore only; that it also unblocks staging, ticket issuance and imports follows from the code and is not tested. Do it first, because it has a cost later: any revocation makes the staged candidates and releases of that namespace unusable.

## Capacity and skills

- **Fixed ceilings.** One instance holds at most 10,000 runs, 10,000 events, 1,000 skills and 10,000 management job records, counted across all namespaces. At most five `prepare` calls can be in flight. Work over a limit is refused with `conflict`, and the details name the `item`, `used` and `limit`. The limits cannot be configured. Other record types have their own limits, listed in [capacity.rs](../crates/evo-core/src/capacity.rs).
- **Startup latency near the run ceiling.** Restarting an instance slows down as stored runs approach the 10,000 ceiling (measured in debug builds: ~0.28 s near empty to ~3.6 s near the limit); release-build measurements will be added from benchmark runs.
- **Nothing expires.** Each `evo_prepare` stores one run and each skill proposal one skill. A skill cannot be revoked or deleted by itself. Runs stored by `evo_prepare`, runs recorded by the host (`/v1/host/trace`) and imported sources can be revoked; they, and records derived from them, give up their places once cleanup is `complete`. A skill proposal is the exception: cleanup clears its text, but it keeps its skill place. Only a skill proposal does: a proposal of another kind takes no skill place, neither before cleanup nor once it is `complete`. An instance that holds 10,000 runs refuses new ones until a cleanup frees a place; otherwise the only way on is a new instance with a new data directory. Plan for this.
- **Management jobs run out too.** Every management operation accepted with a new `request_key` stores one job record, including each `cleanup.continue` call, and the record is never released. After 10,000 of them the instance refuses every new management job (`item`: `management_job_records`). Sending an earlier `request_key` again, reading a job and cancelling a job still work. The shipped programs can then no longer revoke a source on this instance: stop the service if the source must not be used, and continue on a new instance. A custom host can still revoke through the library function `LifecycleStore::begin_revoke` and clear the text with `LifecycleStore::cleanup_step`, which store no job record. Do not call `cleanup.continue` or `backup.create` in an unbounded loop.
- **No automatic retirement of skills.** The runtime computes no usefulness score and does not retire or prune skills.
- **Admission write-lock latency when cleared rows accumulate.** Cleanup replaces revoked rows in place with `rsia.redacted.v1` markers; those marked rows remain in the capacity partial indexes. As long as occupied rows plus marked rows stay below an item's limit, admission is answered by an index bound in under 1 ms. Once occupied plus marked rows reach the limit **and** marked cleared rows exceed the per-item threshold `K`, every subsequent admission must verify cleanup proofs inside the write lock, which increases write-lock hold time and reduces write throughput. Capacity counts remain exact, and exceeding `K` emits a health warning only (it never refuses admission). **There is no in-place command or cleanup path to remove or shrink marked cleared rows**; starting with zero cleared rows requires a new instance with a new data directory.
  - **Authoritative threshold `K`:** **TBD** (must be measured on the authoritative reference environment with `rsia-bench capacity` before a threshold value is pinned; do not treat the development-machine measurements below as the authoritative `K`).
  - **Measured admission latency inside the write lock** (`rsia-bench capacity`, release build, 500 admissions per row, two runs on a shared non-reference machine):

  | Item | Occupied | Cleared | P50 (ms) | P99 (ms) |
  |---|---:|---:|---:|---:|
  | runs | 10,000 | 0 | 4.0 / 4.6 | 5.7 / 7.5 |
  | runs | 10,000 | 1 | 4.2 / 4.7 | 8.1 / 7.2 |
  | runs | 10,000 | 100 | 6.3 / 7.4 | 10.0 / 11.0 |
  | runs | 10,000 | 200 | 7.4 / 8.5 | 14.2 / 11.7 |
  | runs | 10,000 | 500 | 10.6 / 12.0 | 13.9 / 16.2 |
  | runs | 10,000 | 1,000 | 15.8 / 17.7 | 20.6 / 22.3 |
  | runs | 10,000 | 2,000 | 27.1 / 28.2 | 35.4 / 36.0 |
  | runs (bound fits) | 500 | 499 | 0.1 / 0.1 | 0.3 / 0.2 |
  | skills (bound fits) | 900 | 0 | 0.0 / 0.0 | 0.1 / 0.1 |
  | skills | 900 | 101 | 2.5 / 2.7 | 3.2 / 3.3 |
  | skills | 900 | 400 | 6.4 / 6.5 | 7.9 / 8.5 |
  | skills | 900 | 1,000 | 14.9 / 13.5 | 18.6 / 22.2 |
  | skills (bound fits) | 500 | 499 | 0.1 / 0.0 | 0.1 / 0.1 |

- **No verified benefit from application records.** The runtime stores which skills the host reports as offered, attached and used. It does not record a verified benefit for them.

## Revocation cleanup

Revoking a source takes effect at once: everything recorded as derived from it is refused for use, whether or not cleanup has run. Clearing the stored text is a separate job that an administrator runs with `cleanup.continue`. It does not run by itself. Each call handles one page. Repeat it with a new `request_key` each time (the same key only returns the earlier job) until the result's `cleanup_state` is `complete`; job state `succeeded` alone is not enough.

The request file must set the page size, `edge_page_limit`, from 1 to 1000; there is no default. Start with 128. One call takes at most 128 queued records, so higher values change little. While a call runs, other requests to the service wait; on a large database this can take more than ten seconds. A smaller page shortens each call, and you then need more calls. If a call ends `blocked`, the next one starts again from the beginning, so with a page of 128 or more, stop there. With a smaller page the job never gets past the record that failed: calls show `succeeded` and `running` again and again, and more text stays. Go back to 128, repeat until a call ends `blocked` again, and stop there. See [The job stops](#the-job-stops-blocked-with-cleanup_state-failed).

`complete` refers to rows that can be queried. It does not cover free pages or the write-ahead log of the SQLite file, existing backups, or copies that were already exported. If the text must be gone, deal with those yourself.

### The job stops: `blocked`, with `cleanup_state: failed`

- **After formal evaluations (custom hosts).** The job error is `blocked_unknown_scope`, because this version does not classify four of the records that an evaluation and its approval produce. Text derived from the source stays in the database, and later steps of the job may never be reached. Retrying does not help on this version. Treat the database and its backups as still holding the text.
- **A compiled bundle record that cannot be used (shipped programs too).** A record that cannot be read or has an unknown schema also makes the job fail, and its text stays in the database. `rsia manage` shows `blocked_unknown_scope`; the `last_error` column of `revoke_cleanup_jobs` in the database holds `blocked_unknown_scope:candidate_bundle_schema`. Retrying does not help. Treat the database and its backups as still holding the text.

- **Feedback or a skill proposal on a run, stopped by an earlier version (custom hosts).** Earlier versions stopped such a job with `blocked_unknown_scope:feedback::` or `blocked_unknown_scope:candidate::` in `last_error`. This version clears both records: continue the job with `cleanup.continue`. Until it is `complete`, treat the database and its backups as still holding the text. For startup reopening and continuation constraints, see [Continuing reopened cleanup jobs](operations.md#continuing-reopened-cleanup-jobs).

### The job reports `complete`, but derived text remains

The broker is the library component that sends model calls and records them against the budget.

- **Execution outputs (custom hosts).** Outputs that are recorded by calling the library directly instead of using the broker, and outputs recorded for a ticket that has already stopped, including after cleanup has completed. On v1.0.1 a run through the broker leaves a record that makes the job fail instead (see above), so this concerns hosts that bypass the broker.
- **Model calls (custom hosts).** Model requests and responses, if the host reserves the budget call itself and leaves out some of the candidate's sources, or if the revoked source reached the call only through another derived record.
- **Optimization (custom hosts).** Optimization requests, their responses and compiler-input records, if the host enables the optimization runtime and the registered control does not list every source the step used.
- **Bundles never staged (custom hosts).** Bundles that were compiled but never staged.
- **Jobs completed by an earlier build (shipped programs too).** On startup (after the startup gate admits the directory and before the serving port binds or MCP stdio starts), jobs across all states whose recorded `CLEANUP_RULES_VERSION` is older than the current build are reopened to `pending` without running automatically, emitting `"event":"cleanup_rules_reopen"` on `stderr` only when at least one job is reopened (capped to 20 job IDs plus `reopened_count`). Reopened jobs remaining `pending` and appearing in watchdog listings is expected on this build; do not loop `cleanup.continue` in a script, because bulk continuation awaits fixes for resuming after failure without restarting and avoiding permanent management-job slot consumption. While reopened and not yet `complete`, previously cleared rows count toward `Run`, `Event`, and `Skill` capacity bounds again (writes may return HTTP `409`), and offline `restore-scrub` runs only non-`complete` jobs (leaving older-version `complete` jobs in a backup for first startup, and rejecting restore on any `failed` job unless `--defer-scrub` is used). Text missed by an earlier build stays in the database until the reopened job reaches `complete`; see [Continuing reopened cleanup jobs](operations.md#continuing-reopened-cleanup-jobs).
- **Shared bundles (shipped programs too).** A bundle still used by another candidate whose sources are not revoked is kept. This is intended, and the job records it.

### After cleanup

- **Error code.** Reading a release or ticket whose candidate was cleared returns an internal error instead of the revocation error. Access is still refused. Check the revocation before you treat this as database damage.
- **Same content (shipped programs too).** Staging the same content again is refused, even from a different source. Use different content.

### Other revocation limits

- **Service facts (custom hosts).** After a host calls `record_service_facts`, no ticket can be issued for a candidate built from the source that this call creates.
- **Shared id (shipped programs too).** A run and an artifact with the same id share one revocation marker. After one of them is revoked, revoking the other is refused with a conflict. Use ids that are unique across runs and artifacts.

## Backup, restore and going back a version

Read this section before you rely on any backup. `restore_backup.py` accepts a backup only when you also give it a trusted database, meaning your current database, and a revoke delta file (a file listing the revocations made since the backup). It runs from a source checkout on Linux or macOS.

### Making a backup

- **`backup.create` can fail on a normal service.** It fails with a conflict if any namespace that holds data has never had a revocation. A new service is in that state. See [the throwaway revocation](#start-each-namespace-with-one-throwaway-revocation).
- **A `backup.create` backup cannot be restored against its own source.** With the source's live database as the trusted database, the restore is refused, because the record of the backup job itself differs. Do not count on such a backup. Stop the service and copy the whole data directory instead.
- **How to stop.** Stop the service with SIGTERM or Ctrl-C and check that no `rsia.sqlite3-wal` is left. If one is left (after a crash), start and stop the service once, then copy. Without that file a copy of the database misses the latest data, including revocations.
- **Stopping can wait without end.** A client that has sent only part of a request (its headers or its body) and then stays silent keeps the service from exiting until that client disconnects. If the service is still there 30 seconds after SIGTERM, end it with SIGKILL, start the same version again on the same data directory, wait until it answers, and stop it normally before you copy anything. A SIGKILL after 30 seconds of waiting was tried on a later development build, where no answered write was lost; it was not tried on v1.0.1.
- **No tool turns a stopped copy into a restorable backup.** You have to write the backup manifest and the revoke delta file yourself. The formats are defined by [restore_backup.py](../scripts/restore_backup.py). List every file under `blobs/` with its size and SHA-256; the script does not notice a blob you leave out. Take the watermarks from the copied database. Leave `.rsia.lock`, `backups/`, `rsia.sqlite3-wal` and `rsia.sqlite3-shm` out. Do not copy the example in `smoke_cli.py`: it is a test that writes to its source database and lists no blobs.

### Restoring

- **Copying a stopped data directory back is not checked.** The service starts normally, and everything recorded after the copy is silently undone: revocations, payments, use counts, runs. Revoked data becomes usable again. The same happens if you start the service directly on a backup directory. Copy into a new, empty directory (mode 0700), never over the old one, and keep the old one. Keep your own list of revocations outside the data directory. If the current database is lost, this is the only way back: revoke everything on that list again before you let anyone use the service.
- **A database with no revocation at all cannot be restored with the script.** It needs at least one namespace with a revocation watermark.
- **Later activity blocks a restore, or is lost.** The script refuses if one of these was recorded after the backup in a namespace that has a watermark in the backup: a management job (including a revocation or another backup), an evaluation, a host application report, or a stage fact, export, consolidation, practice or curriculum record, or a service-run archive (`rsia.service_run_archive.v1`). A paid call or budget change in any namespace also blocks it. So revocations made through the product after a backup cannot be replayed onto it. Ordinary runs, feedback and proposals made after the backup are **not** reported: the script prints `RESTORE_OK` and they are gone. Make a new stopped copy after activity you want to keep.
- **Service-run archiving and backups (`rsia.service_run_archive.v1`).** Passing `run_archive_after_days` (`>= 30`) to `memory.cleanup.run` is irreversible and writes `rsia.service_run_archive.v1` protected control-plane facts (`plan2:A1-17`, `plan2:AM-50`); no command restores an archived run to an active run. In any namespace that has a revocation watermark in the backup, if any service run was archived after the backup, `scripts/restore_backup.py` and the startup recovery gate reject that pre-archive backup against the newer trusted database (namespaces without a watermark in the backup are outside this check). Take a fresh backup after service-run archiving runs in a watermarked namespace.
- **A namespace the backup does not know.** If a namespace got its first revocation after the backup, the script prints `RESTORE_OK`, but the first start refuses with `trusted anchor advanced since restore (new namespace(s): …)`. If a namespace was created after the backup and has no revocation, nothing is reported and its data is missing after the restore. `RESTORE_OK` alone does not mean that the service will start.
- **Restoring twice.** Work on a second copy of the backup. If a repeated restore says `unlisted backup file`, delete `rsia.sqlite3-wal` and `rsia.sqlite3-shm` from the **backup** directory (never from a data directory).
- **The trusted database is taken on your word.** The script cannot detect an old copy that you name as current.
- **Namespaces without a watermark are mostly not compared.** Their management jobs, evaluations and other records are checked neither at restore nor at the first start. Budget tables are compared for all namespaces.
- **Every restore must complete offline `rsia restore-scrub` before any production entry point will open it (`plan2:AM-47`, `plan2:A1-03`).** This applies to **every** restore produced by `scripts/restore_backup.py`, including restores with zero new revocations. Before publishing, `scripts/restore_backup.py` writes an in-database pending-scrub marker (`PRAGMA user_version = 1`) into the restored SQLite file so the requirement travels with the file even if `restore.json` or `restore.scrub.json` is deleted or the SQLite files are copied or renamed. While the marker is set, `rsia serve`, `rsia mcp`, `formal_local_host`, `rsia upgrade-snapshot`, `Store::open`, and `backup.create` all refuse with a non-zero exit code and zero writes; only `rsia restore-scrub` is permitted to open it and clears `PRAGMA user_version = 0` atomically inside its final post-verification transaction.
- **Pass `--rsia-bin` or `RSIA_BIN` to `scripts/restore_backup.py`, or opt into two-step restore with `--defer-scrub`.** By default, `scripts/restore_backup.py` refuses upfront (with zero writes) unless you pass `--rsia-bin <path/to/rsia>` or set `RSIA_BIN=<path/to/rsia>` so it can run `rsia restore-scrub` inside staging before publishing (use `--scrub-timeout <seconds>`, default `1800`, for large databases). If you must split restore and scrub into two steps, pass `--defer-scrub` explicitly: the script publishes the restored directory with the in-database marker still set and prints the exact manual scrub command. If the script's scrub step fails or times out, or after `--defer-scrub`, run manually:

  ```sh
  rsia restore-scrub --data-dir <restored-dir> --trusted-revocations-db <trusted-anchor-db>
  ```

- **Memory bank epochs rotate on every restore.** `rsia restore-scrub` assigns a new `bank_epoch_id` to every memory bank. Clients caching an earlier bank epoch must re-fetch the current bank epoch after a restore.
- **First start.** Only after `rsia restore-scrub` succeeds (either inside `scripts/restore_backup.py --rsia-bin` or manually after `--defer-scrub`), start the restored directory once with `--trusted-revocations-db` on `rsia serve` or `rsia mcp` so it verifies and writes `restore.admission.json`. After it has been admitted, later starts must omit `--trusted-revocations-db`.

### Going back from a later version

- **An upgraded directory does not open on this version.** v1.0.1 refuses to start on a data directory that a later version has migrated. The message is only `internal storage or transport failure`.
- **Going back works only early.** Prepare before you upgrade: you need a stopped copy with a manifest and at least one revocation watermark (see [Making a backup](#making-a-backup)). To go back, run `restore_backup.py` **from a v1.0.1 source checkout**, with the upgraded database as the trusted database, into a new directory. The later version's script would upgrade the backup, and v1.0.1 would refuse to start on it. This works only if the later version has recorded nothing that blocks a restore (see "Later activity blocks a restore, or is lost" above): in particular no paid call, no budget change, no management job, and no namespace with a watermark that the backup does not have. In that last case the script prints `RESTORE_OK` and the first start is refused. Everything the later version recorded is lost.
- **The check is incomplete.** The trusted database may carry later migrations, and what they added or changed is not compared. Budget tables are compared by their values in column order, not by column name. Follow the rollback notes of the later version.

## Evaluation and releases

### What can be evaluated

- **Do not issue tickets you cannot run (shipped programs too).** Issuing an evaluation ticket uses up protected test tasks and one of the limited evaluation attempts, and nothing gives them back. Start an evaluation only when you have a custom host that can run it.
- **Only `EmptyRoot` parents (shipped programs too).** An `EmptyRoot` candidate is one that starts from no earlier release. A candidate compiled from an approved release can be staged, but no evaluation ticket is issued for it. A custom host gets `unsupported formal dependency record kind`; `rsia manage` shows only `invalid_input`. Nothing is written and the active release is unaffected. The same applies when a dependency reaches a release through a run snapshot (custom hosts). Compile later candidates from `EmptyRoot`.
- **Monitoring diagnoses (custom hosts).** A candidate that depends on a tool-only monitoring diagnosis cannot be staged for evaluation.
- **Memory records and service runs with release snapshots (custom hosts).** Candidates depending on `memory_record` rows or service runs (present or archived `rsia.service_run_archive.v1`) are accepted when the service run points to a verified, `Role::Host`-attested zero-skill baseline `rsia.run_application.v1/v2/v3` snapshot (this is an authorized witness relaxation for those two node kinds; for archived runs `original_sha256` is trusted only via equality against the already-pinned digest). A service run whose application snapshot references an approved `release` remains refused with `service_run_release_snapshot_unsupported` and zero writes until release-as-closure-boundary lands.
- **Old provider registrations.** Provider registrations of the old `v1` or `v2` schema cannot run evaluations on any host; register a `v3` provider.
- **Linux `bwrap` sandbox `/proc/self/mountinfo` exposes bind-mount source path segments (`plan2:P0-5`, `plan2:D-85`).** Inside the unprivileged Linux bubblewrap evaluation sandbox, column 4 of `/proc/self/mountinfo` reflects the host filesystem mount-root path for `/workspace`, `/home/sandbox`, and `/run/rsia-sock`. Under `<eval_root>/<registration_id>/runs/<arm_run_id>/`, a sandboxed process can therefore read the registration identifier, arm-run identifier, and any candidate identifier present in the staging path (while forbidden directories such as `moved-out/`, grader directories, credentials, ledger directories, and arm data directories are never mounted). Stage `eval_root` under a neutral dedicated directory whose path segments contain no tokens, credentials, host usernames, or host home directory paths; `validate_mount_sources` refuses mount paths that overlap `$HOME`, contain the host username, or contain token material.

### Delivering a release

These items concern the shipped programs too.

- **`rsia serve` and `rsia mcp` do not deliver releases registered in the current formats.** These are a host in the format `rsia.registered_formal_host.v2` and a profile in the format `rsia.frozen_compiler_profile.v2`. A release is delivered only in the environment written in its profile, and that environment includes the tool definitions. A formal host is registered without tools, while the shipped programs always present their four tools, so the two never match. As long as no release is active under `default`, `evo_prepare` returns an empty `skills` list and `no_active_release_zero_skill_baseline` in `limitations`. To deliver a release, a custom host calls the library function `HostService::prepare_complete` with the registered environment. The library's HTTP and MCP adapters cannot be used for this, for the same reason.
- **An activation under `default` cannot be taken back.** `rsia serve` and `rsia mcp` always use the `profile_id` `default`. If the release active there does not match their environment, every `evo_prepare` with a new `request_key` is answered with `conflict`, without `details`. Nothing is logged, and `/v1/health` still answers 200. The refused calls do not use up run places. No command clears the active release; a rollback only switches to an earlier release. Give the profile of a custom host another `profile_id`: a release that is active under another `profile_id` does not affect the shipped programs. If it has already happened, start `rsia` with another `--namespace` or with a new data directory, and record a throwaway revocation there first (see [the steps](#start-each-namespace-with-one-throwaway-revocation)); until then `backup.create` fails for the whole data directory. `rsia` starts empty there and does not see the runs and skills of the old namespace. These stay in the database, and a custom host can still deliver the release from the old namespace.

  No shipped command shows the active release. To look it up, run this in the data directory:

  ```sh
  sqlite3 -readonly rsia.sqlite3 "SELECT namespace, json_extract(body,'$.active_release_id') FROM objects WHERE id='profile-pointer-default'"
  ```

  If the service is stopped, this query leaves an empty `rsia.sqlite3-wal` and a `rsia.sqlite3-shm` behind. Start and stop the service once before you copy the directory. Do not run it in a backup directory.

- **A profile in the older `v1` format does not show where its release was evaluated.** The operator commands still accept `rsia.frozen_compiler_profile.v1`. Its `environment_digest` is not compared with the registered host; it is taken on the administrator's word. Such a release can be delivered in an environment in which it was never evaluated, and its evaluation report says nothing about that environment. Register new hosts and profiles in the `v2` formats only.
- **Upgrading to an identities file changes the active `profile_id` pointer without error.** When `rsia serve` runs with an identities file, callers resolve `<base>:<host_class>:<ingress>` (for example, `default:<host_class>:<ingress>`) rather than `default`. Releases activated earlier under `default` are no longer served and no error is returned; after upgrading, re-activate the release under each new `<base>:<host_class>:<ingress>` pointer.

### After revocation, activation or rollback

- **Every release must be replaced after a revocation.** Any revocation stops the existing releases of the whole namespace, also those unrelated to the revoked source. They do not become usable again: evaluate and promote a changed package.
- **The same package cannot be reused.** After a revocation, or after any activation or rollback on the same profile, the same package cannot be compiled or staged again. Change at least one of the skill text, strategy, parent, baseline or profile. Staged candidates become unusable too.
- **Approvals go stale.** Any activation or rollback on a profile makes every other release approved earlier for it unusable: activating it fails with `cas_lost` (`rsia manage` and `formal_local_host` show a more general error), and approving it again does not help. Approve one candidate, activate it, and only then approve the next.

### Registrations and builds

These items concern the shipped programs too.

- **A `profile_id` is tied to one registration.** Freezing a `profile_id` to a different registration permanently stops delivery of every release issued under the previous one. Freezing the earlier registration again does not restore it. Use a new `profile_id`.
- **A host registration is bound to one build of the authority program.** The new build does not start with the old host record. After you change the build:
  1. Finish open evaluations with the old program. The new build cannot finish them, and it cannot approve, activate or roll back releases of the old registration. Keep the old program as long as you may need to roll back.
  2. Choose a new `profile_id`. Whenever the authority program runs, stop every other program that uses the data directory: only one can hold it, and the second one does not start (`conflict`).
  3. Register the host with the new code digests **and the new `profile_id` in its system snapshot**. Its id is computed from the record; the principal set must name it. The old host record stays.
  4. Register the provider and the resource meter again, under new ids and for the new host.
  5. Freeze the new `profile_id`, then authorize a new `EmptyRoot` for it.
  6. Compile, stage, evaluate, approve, `canary` and activate again. The first package starts from the empty root; an old release cannot be its parent.
  7. Only then let your host ask for the new `profile_id`. Before that it gets no skills; the answer only lists `no_active_release_zero_skill_baseline` under `limitations`.

  If freezing the new `profile_id` is refused as `forbidden`, check the `profile_id` in the host record, and that the new provider and the new meter are registered and named in the profile. **Do not freeze the old `profile_id` instead:** that succeeds and permanently stops its releases.

  Your host can still deliver releases under the old `profile_id`, as long as it sends the same system snapshot (host version, model, tools, mandatory context) and the same host capabilities as before.
- **A provider registration is bound to one version of the engine's authority source.** Only a build with an identical `formal_authority.rs` can register that record, freeze a profile with it, connect to the provider, issue a ticket or start an execution. For another build, `rsia manage evaluation.start` reports `conflict`, and a `formal_local_host` `operator` command reports `forbidden`. Both codes have other causes too. To check for this one, compare the record's `transport_code_digest` with the SHA-256 of `crates/evo-engine/src/formal_authority.rs` in the source your programs were built from. If they differ, follow the steps in the previous item, or keep using programs built from the old source. The new provider record needs new values for `transport_code_digest` (also inside `model_identity_material`) and `model_digest`. No shipped program computes them; the library function `RegisteredExternalProviderV3::from_configuration` does. Later builds of `main` record another file; see [Operations](operations.md#provider-registrations-after-an-upgrade).

  No shipped command shows the stored record. Read its digest from the database in the data directory. This query leaves the same two files behind as the one under [Delivering a release](#delivering-a-release):

  ```sh
  sqlite3 -readonly rsia.sqlite3 "SELECT id, json_extract(body,'$.transport_code_digest') FROM objects WHERE json_extract(body,'$.schema_version')='rsia.registered_external_provider.v3'"
  ```

- **Releases evaluated with an older provider registration** can still be read, and delivered by a custom host. Registering the provider again does not touch them. Freezing a new version of the same `profile_id` with the new provider stops them (see the first item of this section).
- **Optimization calls outside formal evaluation** can still be compiled by another build on an old profile, and a custom host can run them through its own model transport. Their results cannot get a ticket, so check the build before you spend money.
- **A repeated command is refused as `forbidden` although the credential is right.** Often nothing is damaged: the answer is the same when an id is sent again with different content, and when `bootstrap` is repeated after the authority program was restarted. If the first command succeeded, do not repeat it. Otherwise the record that the first command stored may be damaged; it is not replaced. Send the command again with a new id. The id of a host or profile in the `v2` format is computed from the record, so it changes only when the record changes. For `freeze_profile` use a new `profile_id` as well, or the existing releases stop; a new `profile_id` also needs a new host registration (see the host item above). Whatever names the old id must also be made again with the new one: a profile names its host and provider, an evaluation names its candidate.
- **Damage from repeated commands in earlier builds is not repaired.** If an earlier build ran the same registration command twice, what depended on the first run stays unusable. Restore a backup taken before the repeat, if the restore accepts it (this path has not been tested), or promote a new, different candidate. After such a promotion the earlier releases stay unreadable and cannot be rollback targets.

## Phase 2 additions

- **Replay economic experiments still require a non-zero revocation watermark (custom hosts; plan2:D-119).** Even though newly written namespaces now initialize a level-0 revocation watermark row (`seq = 0`), `crates/evo-core/src/replay_economics.rs` continues to reject `source_watermark == 0` until the replay economic experiment contract is updated in a later release.
- **Backups taken prior to migration `0005` cannot be restored by the Phase-2 restore script (`plan2:A1-03`).** `scripts/restore_backup.py` and `Store` backup verification accept `rsia.backup.v2` only on contiguous migration prefixes `0001..N` with `5 <= N <= 8` (where the root budget ledger exists) and `rsia.backup.v3` only on contiguous prefixes of the current migration set containing `0009`. Backups predating migration `0005` (`0001..0004`) continue to be refused; restore them using the `scripts/restore_backup.py` script and binary from their original release tag.
- **Backups whose namespaces hold state without a revocation watermark are refused before restore writes anything (`plan2:D-119`, `plan2:A1-21`).** If a backup contains any namespace with persisted state (`objects`, `audit`, or `root_budget_namespaces`) and no `revoke_watermark` row, `scripts/restore_backup.py` refuses before creating the target directory (even if the trusted database already has a level-0 watermark row for that namespace) and lists the affected namespaces, because Phase-2 `Store::open` refuses to start on such a database. Recovery depends on whether the trusted database has already been upgraded:
  - **Un-backfilled pre-upgrade trusted database** (no extra watermark rows in the trusted database beyond the backup): restore the backup with the older script and older program that produced it, start and stop that older service cleanly once, upgrade with `rsia upgrade-snapshot`, and then make a fresh backup.
  - **Already-upgraded instance** (the trusted database already holds backfilled or newly created level-0 watermark rows absent from the backup): this older unwatermarked backup cannot be restored, because the older program's startup gate also refuses extra watermark rows in the trusted anchor. Restore from the snapshot produced by `rsia upgrade-snapshot` or from a fresh post-upgrade backup instead.
- **Unversioned referenced `profile_id` registrations cannot append newer versions in place (`plan2:D-124`, `plan2:UV-38`, `plan2:UV-39`).** A `profile_id` that has no `rsia.formal_registration_version.v1` record and already has a staged candidate, evaluation ticket, evaluation report, release, or profile pointer cannot have a newer profile version appended: `freeze_profile` returns `formal_state_conflict` with `details.state = "profile_append_unsupported"`, writes nothing, and leaves existing releases unaffected and deliverable. To upgrade, register a new `profile_id` using the seven steps in [Registrations and builds](#registrations-and-builds). To return to the old release, switch the host back to requesting the old `profile_id`. Because `rsia serve` defaults to the fixed `profile_id` `default`, a namespace whose `default` already holds a referenced unversioned registration must switch to a new namespace to adopt a versioned registration chain.
- **Active profile pointers whose formal registration version chain fails startup verification stay blocked in process memory until repaired and restarted (`plan2:RV-180`, `plan2:UV-38`, `plan2:UV-39`).** On startup, both `rsia serve` (before binding or serving HTTP routes) and `rsia mcp` walk every active profile pointer's formal registration version chain without writing to storage. A failing pointer does not prevent startup; instead, the process writes one diagnostic line to `stderr` naming the pointer, failing version, and failure kind (`rsia startup registration chain validation failed: pointer=profile-pointer-<profile_id> failed_version=<n|unknown> failure_kind=<kind>` where `<kind>` is `record_unreadable`, `inconsistent_record`, or `chain_broken`) and blocks `(namespace, profile_id)` in process memory on `Store`. While blocked, every `evo_prepare` on that `profile_id` with `evolution_enabled = true` (both new keys and same-key replays of runs bound to a release) and every release-backed run operation (`/v1/host/snapshot`, `record_application`, `record_service_facts`, `feedback`, `propose`, and `ReleaseStore::prepare_complete_run`) returns `conflict` with zero writes; runs on other `profile_id`s and release-less runs on the same `profile_id` are unaffected. Because shipped `rsia serve` and `rsia mcp` use the fixed `profile_id` `default` in single-identity mode, blocking `default` causes every new `evo_prepare` in that namespace to be refused with `conflict`. There is no command to clear an active profile pointer. Recovery paths:
  1. Restore the missing or damaged registration or version record and restart the process;
  2. Switch to a new `profile_id` or a new namespace and re-register from an authorized `EmptyRoot`;
  3. On a custom host, set `evolution_enabled = false` to continue preparing release-less baseline runs on that `profile_id`.
- **Configuring `extraction_enabled = true` on a memory bank does not start memory extraction (`plan2:AM-11`, `plan2:D-64`, `plan2:A1-07`, `plan2:A1-14`).** Administrators can now set `extraction_enabled` to `true` via `memory.bank.configure`, but memory extraction remains turned off globally by `EXTRACTION_RULES_FINAL = false` until the extraction rules pass `plan2:A1-07` and are enabled in a later release.
- **`view.reports.list` returns `409` for any page reaching a row with malformed `applicable_config_json` (`plan2:H1-03`, `plan2:D-75`).** Because the view fails closed on unreadable applicable-configuration payloads rather than substituting a placeholder, a single corrupt projected row causes the page containing it to return `409 conflict` and prevents keyset pagination from advancing past that row.
- **`view.findings.list` loads at most the earliest 64 candidates per kind before checking acknowledgements (`plan2:H3-03`, `plan2:D-95`, `plan2:D-111`).** Each finding kind reads up to 64 candidates in index order before consulting `rsia.finding_ack.v1` records; if all 64 earliest candidates are acknowledged without resolving their underlying conditions, newer findings of the same kind are not listed and the gap is reported only by naming that kind in `truncated_kinds`.
- **`budget_low` findings are keyed once per budget authorization (`plan2:H3-02`, `plan2:H3-04`, `plan2:D-95`).** Once a `budget_low` finding for a billing scope and budget authorization ID is acknowledged via `findings.ack`, subsequent threshold crossings under that same budget authorization do not raise a new unacknowledged reminder.
- **Candidates previously staged with content-bearing `stage` commands on a V3 formal host cannot be approved (`plan2:D-107`).** On a `rsia.registered_formal_host.v3` host, full-content candidate staging is refused (`stage_content_not_accepted`) and candidate approval requires a worker `PrincipalAction` bound to the canonical `rsia.stage_by_reference.v1` request digest. Any candidate previously staged through a content-bearing staging command must be produced again and staged by reference before evaluation and approval.
- **V3 formal hosts cannot produce stageable candidates on the production optimization path until terminal-transaction candidate staging is wired (`plan2:RV-32`, `plan2:D-107`).** By-reference staging requires a candidate persisted with a `job -> artifact` dependency edge and a `pending` row in `view_candidate_index`. While the internal terminal-transaction helper exists in the engine library, the production optimization step path does not yet invoke it, so a V3 host cannot produce new stageable candidates end to end until that wiring lands in a later change.
- **V3 `FreezeProfile` delivery-surface dependency validation is not yet wired (`plan2:UV-42`).** Until the ordered delivery-surface check is wired into `FreezeProfile` (planned before the first V3 formal evaluation ticket), freezing a V3 compiler profile does not emit coded `delivery_surface_missing`, `delivery_surface_not_current`, or `delivery_surface_incompatible` refusals for missing, stale, or mismatched delivery-surface references.
- **At the 10,000-record `rsia.delivery_surface.v1` ceiling, live `rsia serve` `prepare` and formal window commands can disagree (`plan2:MT-10`, `plan2:AM-07`).** When `rsia.delivery_surface.v1` reaches its instance limit (10,000), `rsia serve` continues running with the newly computed in-memory delivery digest for live `prepare` and `/v2/health`, while persisted `delivery-current-<profile_id>` stays on the previous record; formal window commands (`Canary`, `Activate`, `Rollback`) validate against persisted `delivery-current-<profile_id>` until a future specification revision defines reconciliation at the cap or a new instance is started.

## Memory extraction

Memory extraction is disabled in this release and has no callers (`EXTRACTION_RULES_FINAL = false`; `extract_if_enabled` always returns `extraction_disabled` with zero work, `plan2:AM-11`, `plan2:D-64`, `plan2:D-39`).

The draft deterministic rules did not pass the sealed `plan2:A1-07` check on 2026-12-30, with four failing totals: raw secrets leaked 3/300, rubric or grader text leaked 6/150, hard-negative false rejections 20/400, and substantive content lost 81/200. The current rules only recognize phrasings seen in the practice corpus and stay disabled until redesigned and verified against a new sealed check.

Known limitations of the current draft rules:

- **Instruction text without a locator.** Plain-English imperative sentences that contain no URL, hostname, email, or IP address are only matched on a best-effort basis by signal phrases.
- **Multi-line payloads.** Admission inspects one line at a time; an instruction or credential split across multiple lines may not be caught.
- **Two-label domains ending in a code extension.** Two-label names whose suffix matches a common source or configuration file extension (such as `.rs`, `.py`, `.sh`, `.go`, `.md`) are treated as file names rather than bare hostnames.
- **Non-ASCII diagnostic lines.** Free-text diagnostic lines containing non-ASCII letters are dropped.
- **Short bare passwords in prose.** Short passwords written inline without an assignment, flag, secret keyword, or URL structure are not caught.
- **Short passwords separated from a secret keyword by a non-ordinary word.** Secret-word masking skips up to four ordinary words or pure punctuation tokens in the same clause; when a non-ordinary word (or more than four ordinary words) sits between the secret keyword and the password (for example `password for root is hunter2` or `credentials bob hunter2`), the following short password is not caught.
- **Short passwords embedded inside filter expressions or call arguments.** Short passwords written inside a non-secret flag's quoted expression or single function-call argument (for example `-k "login('hunter2')"`) are not recognized as credentials unless they match an opaque, hex, or vendor-token rule.
- **Command gate budget and nesting limits.** Commands that exceed the gate's byte-reading budget or nesting limit (8) are treated as read-only without emitting a gap reason. Arithmetic shifts such as `$((1<<2))` are conservatively treated as here-documents and refused by the gate.
- **Bounded off-lock extraction concurrency (`plan2:D-38`).** `POST /v1/host/memory/ingest_trace` bounds concurrent off-lock extraction tasks to 8 (`MAX_CONCURRENT_EXTRACTIONS`) across the process. Because a timed-out blocking extraction thread cannot be forcefully killed, it continues to hold its concurrency slot until it finishes; requests arriving while all 8 slots are occupied fail closed immediately with `503 extraction_budget_exceeded` and zero writes.
- **Request-body read timeout and early `> 2 MiB` rejection resets on `POST /v1/host/memory/ingest_trace` (`plan2:D-38`, `plan2:A1-15`).** Because the `plan2:D-38` processing deadline starts once the full request body has been received, reading the request body currently has no server-side read timeout, so an authenticated Host client can hold a connection open while streaming slowly. In addition, when the server rejects a request exceeding `2 MiB` early without reading its body, HTTP/1.1 clients that are still writing body bytes may observe a TCP connection reset instead of reading the `413` JSON response.
