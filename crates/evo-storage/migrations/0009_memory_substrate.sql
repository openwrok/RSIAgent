-- Draft, not frozen: may still change until the first Phase-2 exit.
CREATE TABLE memory_banks (
 bank_id TEXT PRIMARY KEY CHECK(length(bank_id) BETWEEN 1 AND 128),
 namespace TEXT NOT NULL,
 repo_id TEXT NOT NULL CHECK(length(repo_id) BETWEEN 1 AND 128),
 bank_label TEXT NOT NULL CHECK(length(bank_label) BETWEEN 1 AND 128),
 data_use TEXT NOT NULL CHECK(data_use IN ('development','replay','ephemeral_eval')),
 bank_epoch_id TEXT NOT NULL CHECK(length(bank_epoch_id) BETWEEN 1 AND 128),
 current_seq INTEGER NOT NULL DEFAULT 0 CHECK(current_seq >= 0),
 record_count INTEGER NOT NULL DEFAULT 0 CHECK(record_count >= 0),
 active_count INTEGER NOT NULL DEFAULT 0 CHECK(active_count BETWEEN 0 AND record_count),
 session_active_count INTEGER NOT NULL DEFAULT 0 CHECK(session_active_count BETWEEN 0 AND active_count),
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','archived')),
 allow_host_scope_promotion INTEGER NOT NULL DEFAULT 0 CHECK(allow_host_scope_promotion IN (0,1)),
 extraction_enabled INTEGER NOT NULL DEFAULT 0 CHECK(extraction_enabled IN (0,1)),
 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
 updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms >= created_at_ms),
 UNIQUE(namespace, repo_id, bank_label)
);
CREATE INDEX memory_banks_namespace ON memory_banks(namespace, bank_id);

CREATE TABLE memory_records (
 record_id TEXT PRIMARY KEY CHECK(length(record_id) BETWEEN 1 AND 128),
 bank_id TEXT NOT NULL REFERENCES memory_banks(bank_id) ON DELETE RESTRICT,
 lineage_id TEXT NOT NULL CHECK(length(lineage_id) BETWEEN 1 AND 128),
 signal_sha256 TEXT NOT NULL CHECK(length(signal_sha256) = 64),
 parent_record_id TEXT,
 scope_id TEXT NOT NULL CHECK(length(scope_id) BETWEEN 1 AND 128),
 kind TEXT NOT NULL CHECK(kind = 'working_fact'),
 origin TEXT NOT NULL DEFAULT 'extracted' CHECK(origin IN ('extracted','human')),
 state TEXT NOT NULL CHECK(state IN ('active','superseded','archived','revoked')),
 narrative_summary TEXT CHECK(narrative_summary IS NULL OR length(CAST(narrative_summary AS BLOB)) <= 512),
 own_details TEXT CHECK(own_details IS NULL OR length(CAST(own_details AS BLOB)) <= 4000),
 inherited_details_block TEXT CHECK(inherited_details_block IS NULL OR length(CAST(inherited_details_block AS BLOB)) <= 1200),
 content_sha256 TEXT NOT NULL CHECK(length(content_sha256) = 64),
 run_id TEXT,
 ingest_id TEXT,
 promoted_from TEXT,
 promotion_intent_id TEXT,
 commit_seq INTEGER NOT NULL CHECK(commit_seq > 0),
 ended_seq INTEGER CHECK(ended_seq IS NULL OR ended_seq > commit_seq),
 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
 UNIQUE(bank_id, record_id),
 FOREIGN KEY(bank_id, parent_record_id) REFERENCES memory_records(bank_id, record_id),
 FOREIGN KEY(bank_id, promoted_from) REFERENCES memory_records(bank_id, record_id),
 CHECK(state = 'revoked' OR narrative_summary IS NOT NULL),
 CHECK(origin = 'human' OR run_id IS NOT NULL OR promoted_from IS NOT NULL),
 CHECK((state = 'active') = (ended_seq IS NULL))
);
CREATE UNIQUE INDEX memory_records_one_active
 ON memory_records(bank_id, lineage_id) WHERE state = 'active';
CREATE INDEX memory_records_scope ON memory_records(bank_id, scope_id, state, commit_seq);
CREATE UNIQUE INDEX memory_records_seq ON memory_records(bank_id, commit_seq);
CREATE INDEX memory_records_state_seq ON memory_records(bank_id, state, commit_seq);
CREATE INDEX memory_records_scope_seq ON memory_records(bank_id, scope_id, commit_seq);

CREATE TABLE memory_diff_events (
 bank_id TEXT NOT NULL REFERENCES memory_banks(bank_id) ON DELETE RESTRICT,
 commit_seq INTEGER NOT NULL CHECK(commit_seq > 0),
 op TEXT NOT NULL CHECK(op IN ('add','update','promote','archive','revoke','cleanup','correct')),
 record_id TEXT,
 actor TEXT NOT NULL,
 payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256) = 64),
 occurred_at_ms INTEGER NOT NULL CHECK(occurred_at_ms >= 0),
 PRIMARY KEY(bank_id, commit_seq),
 FOREIGN KEY(bank_id, record_id) REFERENCES memory_records(bank_id, record_id),
 CHECK(op = 'cleanup' OR record_id IS NOT NULL)
);

CREATE TABLE memory_token_postings (
 bank_id TEXT NOT NULL,
 token TEXT NOT NULL,
 record_id TEXT NOT NULL,
 term_freq INTEGER NOT NULL CHECK(term_freq > 0),
 doc_len INTEGER NOT NULL CHECK(doc_len > 0),
 tokenizer_version TEXT NOT NULL,
 PRIMARY KEY(bank_id, token, record_id),
 FOREIGN KEY(bank_id, record_id) REFERENCES memory_records(bank_id, record_id)
);
CREATE INDEX memory_token_postings_record ON memory_token_postings(bank_id, record_id);

CREATE TABLE memory_snapshots (
 snapshot_id TEXT PRIMARY KEY CHECK(length(snapshot_id) BETWEEN 1 AND 128),
 bank_id TEXT NOT NULL REFERENCES memory_banks(bank_id) ON DELETE RESTRICT,
 bank_epoch_id TEXT NOT NULL CHECK(length(bank_epoch_id) BETWEEN 1 AND 128),
 freeze_request_id TEXT NOT NULL CHECK(length(freeze_request_id) BETWEEN 1 AND 128),
 anchor_run_id TEXT,
 allowed_scopes_json TEXT NOT NULL CHECK(json_valid(allowed_scopes_json) AND json_array_length(allowed_scopes_json) BETWEEN 1 AND 9),
 read_watermark_seq INTEGER NOT NULL CHECK(read_watermark_seq >= 0),
 ns_revoke_seq INTEGER NOT NULL CHECK(ns_revoke_seq >= 0),
 ns_revoke_digest TEXT NOT NULL,
 index_version TEXT NOT NULL,
 initial_lease_secs INTEGER NOT NULL CHECK(initial_lease_secs BETWEEN 1 AND 86400),
 request_digest TEXT NOT NULL CHECK(length(request_digest) = 64),
 first_response_digest TEXT NOT NULL CHECK(length(first_response_digest) = 64),
 renew_count INTEGER NOT NULL DEFAULT 0 CHECK(renew_count >= 0),
 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
 expires_at_ms INTEGER NOT NULL,
 CHECK(expires_at_ms > created_at_ms),
 CHECK(expires_at_ms - created_at_ms <= 259200000),
 UNIQUE(bank_id, snapshot_id),
 UNIQUE(bank_id, bank_epoch_id, freeze_request_id)
);
CREATE INDEX memory_snapshots_expires ON memory_snapshots(bank_id, expires_at_ms);

CREATE TABLE memory_promotions (
 bank_id TEXT NOT NULL REFERENCES memory_banks(bank_id) ON DELETE RESTRICT,
 bank_epoch_id TEXT NOT NULL CHECK(length(bank_epoch_id) BETWEEN 1 AND 128),
 intent_id TEXT NOT NULL CHECK(length(intent_id) BETWEEN 1 AND 128),
 actor_host TEXT NOT NULL CHECK(length(actor_host) BETWEEN 1 AND 128),
 actor_host_class TEXT NOT NULL CHECK(length(actor_host_class) BETWEEN 1 AND 32),
 source_ingress TEXT CHECK(source_ingress IS NULL OR source_ingress IN ('http','mcp_bridge')),
 source_run_id TEXT NOT NULL,
 source_scope TEXT NOT NULL,
 target_scope TEXT NOT NULL,
 payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256) = 64),
 acceptance_attestation_digest TEXT NOT NULL CHECK(length(acceptance_attestation_digest) = 64),
 selected_records_json TEXT NOT NULL CHECK(json_valid(selected_records_json) AND json_array_length(selected_records_json) BETWEEN 1 AND 50),
 promoted_version_ids_json TEXT NOT NULL CHECK(json_valid(promoted_version_ids_json) AND json_array_length(promoted_version_ids_json) BETWEEN 0 AND 50),
 skipped_records_json TEXT NOT NULL CHECK(json_valid(skipped_records_json) AND json_array_length(skipped_records_json) BETWEEN 0 AND 50),
 ns_revoke_seq INTEGER NOT NULL CHECK(ns_revoke_seq >= 0),
 ns_revoke_digest TEXT NOT NULL,
 commit_seq INTEGER NOT NULL CHECK(commit_seq > 0),
 first_response_json TEXT NOT NULL CHECK(json_valid(first_response_json) AND length(CAST(first_response_json AS BLOB)) <= 65536),
 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
 PRIMARY KEY(bank_id, bank_epoch_id, intent_id),
 CHECK(source_scope <> target_scope)
);

CREATE TABLE memory_ingests (
 bank_id TEXT NOT NULL REFERENCES memory_banks(bank_id) ON DELETE RESTRICT,
 bank_epoch_id TEXT NOT NULL CHECK(length(bank_epoch_id) BETWEEN 1 AND 128),
 ingest_id TEXT NOT NULL CHECK(length(ingest_id) BETWEEN 1 AND 128),
 actor_host TEXT NOT NULL CHECK(length(actor_host) BETWEEN 1 AND 128),
 actor_host_class TEXT NOT NULL CHECK(length(actor_host_class) BETWEEN 1 AND 32),
 source_ingress TEXT CHECK(source_ingress IS NULL OR source_ingress IN ('http','mcp_bridge')),
 run_id TEXT NOT NULL,
 scope_id TEXT NOT NULL,
 role_tag TEXT NOT NULL CHECK(length(role_tag) BETWEEN 1 AND 64),
 payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256) = 64),
 candidate_ids_json TEXT NOT NULL CHECK(json_valid(candidate_ids_json) AND json_array_length(candidate_ids_json) <= 16),
 echo_spans_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(echo_spans_json) AND length(CAST(echo_spans_json AS BLOB)) <= 16384),
 echo_spans_truncated INTEGER NOT NULL DEFAULT 0 CHECK(echo_spans_truncated IN (0,1)),
 status TEXT NOT NULL CHECK(status IN ('committed','no_candidates')),
 first_response_json TEXT NOT NULL CHECK(json_valid(first_response_json) AND length(CAST(first_response_json AS BLOB)) <= 65536),
 recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms >= 0),
 PRIMARY KEY(bank_id, bank_epoch_id, ingest_id)
);
CREATE INDEX memory_ingests_host_recent ON memory_ingests(bank_id, actor_host_class, recorded_at_ms);

CREATE TABLE code_threads (
 thread_id TEXT PRIMARY KEY CHECK(length(thread_id) = 36 AND substr(thread_id, 1, 4) = 'thr_'),
 bank_id TEXT NOT NULL REFERENCES memory_banks(bank_id) ON DELETE RESTRICT,
 run_id TEXT NOT NULL,
 step_key TEXT NOT NULL CHECK(length(step_key) BETWEEN 1 AND 128),
 scope_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('open','closed')),
 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
 UNIQUE(thread_id, bank_id),
 UNIQUE(bank_id, run_id, step_key)
);

CREATE TABLE code_rounds (
 thread_id TEXT NOT NULL,
 bank_id TEXT NOT NULL,
 round_seq INTEGER NOT NULL CHECK(round_seq > 0),
 record_id TEXT,
 pre_tree_sha TEXT NOT NULL,
 post_tree_sha TEXT NOT NULL,
 worktree_side TEXT NOT NULL DEFAULT 'none' CHECK(worktree_side IN ('pre','post','none')),
 worktree_state_sha256 TEXT CHECK(worktree_state_sha256 IS NULL OR length(worktree_state_sha256) = 64),
 original_patch_sha256 TEXT NOT NULL CHECK(length(original_patch_sha256) = 64),
 redacted_patch_sha256 TEXT CHECK(redacted_patch_sha256 IS NULL OR length(redacted_patch_sha256) = 64),
 patch_blob BLOB CHECK(patch_blob IS NULL OR length(patch_blob) <= 1048576),
 exact_replayable INTEGER NOT NULL CHECK(exact_replayable IN (0,1)),
 gap_reasons_json TEXT NOT NULL CHECK(json_valid(gap_reasons_json)),
 recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms >= 0),
 PRIMARY KEY(thread_id, round_seq),
 FOREIGN KEY(thread_id, bank_id) REFERENCES code_threads(thread_id, bank_id),
 FOREIGN KEY(bank_id, record_id) REFERENCES memory_records(bank_id, record_id),
 CHECK((worktree_side = 'none') = (worktree_state_sha256 IS NULL)),
 CHECK(redacted_patch_sha256 IS NULL OR exact_replayable = 0)
);

CREATE TABLE memory_recall_receipts (
 receipt_id TEXT PRIMARY KEY CHECK(length(receipt_id) BETWEEN 1 AND 128),
 bank_id TEXT NOT NULL REFERENCES memory_banks(bank_id) ON DELETE RESTRICT,
 bank_epoch_id TEXT NOT NULL CHECK(length(bank_epoch_id) BETWEEN 1 AND 128),
 snapshot_id TEXT,
 actor TEXT NOT NULL,
 actor_host_class TEXT NOT NULL CHECK(length(actor_host_class) BETWEEN 1 AND 32),
 source_ingress TEXT CHECK(source_ingress IS NULL OR source_ingress IN ('http','mcp_bridge')),
 request_key TEXT NOT NULL,
 request_payload_sha256 TEXT NOT NULL CHECK(length(request_payload_sha256) = 64),
 run_id TEXT NOT NULL,
 read_watermark_seq INTEGER NOT NULL CHECK(read_watermark_seq >= 0),
 ns_revoke_seq INTEGER NOT NULL CHECK(ns_revoke_seq >= 0),
 ns_revoke_digest TEXT NOT NULL,
 memory_context_sha256 TEXT,
 policy_digest TEXT NOT NULL,
 offered_count INTEGER NOT NULL CHECK(offered_count BETWEEN 0 AND 50),
 delivered_count INTEGER NOT NULL CHECK(delivered_count BETWEEN 0 AND 5),
 attached_status TEXT NOT NULL DEFAULT 'not_claimed' CHECK(attached_status = 'not_claimed'),
 recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms >= 0),
 UNIQUE(bank_id, actor, request_key),
 UNIQUE(receipt_id, bank_id),
 CHECK(delivered_count <= offered_count),
 CHECK((memory_context_sha256 IS NULL) = (delivered_count = 0))
);
CREATE INDEX memory_recall_receipts_recent ON memory_recall_receipts(bank_id, recorded_at_ms, receipt_id);
CREATE INDEX memory_recall_receipts_run ON memory_recall_receipts(bank_id, run_id, recorded_at_ms, receipt_id);
CREATE INDEX memory_recall_receipts_host_recent ON memory_recall_receipts(bank_id, actor_host_class, source_ingress, recorded_at_ms);

CREATE TABLE memory_recall_receipt_items (
 receipt_id TEXT NOT NULL,
 bank_id TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('offered','delivered')),
 rank INTEGER NOT NULL CHECK(rank BETWEEN 1 AND 50),
 record_id TEXT NOT NULL,
 PRIMARY KEY(receipt_id, bank_id, role, rank),
 UNIQUE(receipt_id, role, record_id),
 FOREIGN KEY(receipt_id, bank_id) REFERENCES memory_recall_receipts(receipt_id, bank_id),
 FOREIGN KEY(bank_id, record_id) REFERENCES memory_records(bank_id, record_id),
 CHECK(role = 'offered' OR rank <= 5)
);
CREATE INDEX memory_recall_receipt_items_record ON memory_recall_receipt_items(bank_id, record_id);

CREATE TABLE view_candidate_index (
 namespace TEXT NOT NULL CHECK(length(namespace) BETWEEN 1 AND 128),
 seq INTEGER NOT NULL CHECK(seq > 0),
 candidate_id TEXT NOT NULL CHECK(length(candidate_id) BETWEEN 1 AND 128),
 parent_digest TEXT NOT NULL CHECK(length(parent_digest) = 64),
 bundle_digest TEXT NOT NULL CHECK(length(bundle_digest) = 64),
 edit_manifest_digest TEXT NOT NULL CHECK(length(edit_manifest_digest) = 64),
 report_id TEXT,
 report_digest TEXT CHECK(report_digest IS NULL OR length(report_digest) = 64),
 profile_id TEXT NOT NULL CHECK(length(profile_id) BETWEEN 1 AND 128),
 proposer_actor TEXT NOT NULL CHECK(length(proposer_actor) BETWEEN 1 AND 128),
 state TEXT NOT NULL CHECK(state IN ('pending','approved','rejected','superseded','revoked')),
 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
 PRIMARY KEY(namespace, candidate_id),
 UNIQUE(namespace, seq)
);
CREATE INDEX view_candidate_index_keyset ON view_candidate_index(namespace, created_at_ms, seq);
CREATE INDEX view_candidate_index_state ON view_candidate_index(namespace, state, created_at_ms, seq);

CREATE TABLE view_report_index (
 namespace TEXT NOT NULL CHECK(length(namespace) BETWEEN 1 AND 128),
 seq INTEGER NOT NULL CHECK(seq > 0),
 report_id TEXT NOT NULL CHECK(length(report_id) BETWEEN 1 AND 128),
 report_digest TEXT NOT NULL CHECK(length(report_digest) = 64),
 record_kind TEXT NOT NULL CHECK(length(record_kind) BETWEEN 1 AND 64),
 report_kind TEXT NOT NULL CHECK(report_kind IN ('formal','descriptive')),
 verdict TEXT NOT NULL CHECK(length(verdict) BETWEEN 1 AND 64),
 grader_isolation TEXT CHECK(grader_isolation IS NULL OR grader_isolation = 'distinct_uid'),
 applicable_config_json TEXT NOT NULL CHECK(json_valid(applicable_config_json) AND length(CAST(applicable_config_json AS BLOB)) <= 8192),
 model_unverified INTEGER NOT NULL DEFAULT 0 CHECK(model_unverified IN (0,1)),
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','revoked')),
 created_at_ms INTEGER NOT NULL CHECK(created_at_ms >= 0),
 PRIMARY KEY(namespace, report_id),
 UNIQUE(namespace, seq)
);
CREATE INDEX view_report_index_keyset ON view_report_index(namespace, created_at_ms, seq);
CREATE INDEX view_report_index_kind ON view_report_index(namespace, report_kind, created_at_ms, seq);

CREATE INDEX objects_view_job ON objects(namespace, json_extract(body,'$.created_at'), id) WHERE kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2');
CREATE INDEX objects_view_job_state ON objects(namespace, json_extract(body,'$.state'), json_extract(body,'$.created_at'), id) WHERE kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2');
CREATE INDEX objects_view_job_operation ON objects(namespace, json_extract(body,'$.operation'), json_extract(body,'$.created_at'), id) WHERE kind = 'job' AND json_extract(body,'$.schema_version') IN ('rsia.management_job.v1','rsia.management_job.v2');
CREATE INDEX root_budget_namespaces_ns ON root_budget_namespaces(namespace, billing_scope);
CREATE INDEX revoke_cleanup_jobs_open ON revoke_cleanup_jobs(namespace, created_at) WHERE state <> 'complete';
CREATE INDEX revoke_cleanup_events_proof ON revoke_cleanup_events(namespace, node_kind, node_id) WHERE event_kind IN ('content_redacted','e16_content_redacted','world_content_redacted');

-- Capacity counting indexes, one per occupancy condition in capacity.rs. The
-- expression columns, the predicate among them, keep unmarked rows countable
-- without loading their bodies.
-- objects_capacity_archive serves the count of archived service runs in the same way.
CREATE INDEX objects_capacity_run ON objects(namespace, id, kind, json_extract(body,'$.schema_version') IS 'rsia.redacted.v1', (kind='run' OR (kind='artifact' AND ((json_extract(body,'$.schema_version') IS NULL AND json_extract(body,'$.source')='trusted_host_snapshot') OR (json_extract(body,'$.schema_version') IS 'rsia.redacted.v1' AND (json_extract(body,'$.source')='trusted_host_snapshot' OR json_type(body,'$.original_schema') IS NOT 'text' OR substr(json_extract(body,'$.original_schema'),1,5) IS NOT 'rsia.' OR json_extract(body,'$.state') IS NULL OR json_extract(body,'$.original_kind') IS NULL OR json_extract(body,'$.original_digest') IS NULL OR json_extract(body,'$.metadata') IS NULL))))))
 WHERE kind='run' OR (kind='artifact' AND ((json_extract(body,'$.schema_version') IS NULL AND json_extract(body,'$.source')='trusted_host_snapshot') OR (json_extract(body,'$.schema_version') IS 'rsia.redacted.v1' AND (json_extract(body,'$.source')='trusted_host_snapshot' OR json_type(body,'$.original_schema') IS NOT 'text' OR substr(json_extract(body,'$.original_schema'),1,5) IS NOT 'rsia.' OR json_extract(body,'$.state') IS NULL OR json_extract(body,'$.original_kind') IS NULL OR json_extract(body,'$.original_digest') IS NULL OR json_extract(body,'$.metadata') IS NULL))));
CREATE INDEX objects_capacity_event ON objects(namespace, id, kind, json_extract(body,'$.schema_version') IS 'rsia.redacted.v1', (kind='event' OR (kind='artifact' AND (CASE WHEN json_extract(body,'$.schema_version')='rsia.redacted.v1' THEN json_extract(body,'$.original_schema') ELSE json_extract(body,'$.schema_version') END) IN ('rsia.e16.import_result.v1','rsia.e16.import_result.v2','rsia.e16.import_result.v3'))))
 WHERE kind='event' OR (kind='artifact' AND (CASE WHEN json_extract(body,'$.schema_version')='rsia.redacted.v1' THEN json_extract(body,'$.original_schema') ELSE json_extract(body,'$.schema_version') END) IN ('rsia.e16.import_result.v1','rsia.e16.import_result.v2','rsia.e16.import_result.v3'));
-- rsia.release_candidate.v3 must be added to this predicate before the migration is frozen.
CREATE INDEX objects_capacity_skill ON objects(namespace, id, kind, json_extract(body,'$.schema_version') IS 'rsia.redacted.v1', (CASE WHEN json_extract(body,'$.schema_version')='rsia.redacted.v1' THEN json_extract(body,'$.original_schema') ELSE json_extract(body,'$.schema_version') END) IS 'rsia.e16.staged_asset.v1', ((kind='candidate' AND (json_extract(body,'$.proposal.kind')='skill' OR json_extract(body,'$.schema_version')='rsia.redacted.v1')) OR (kind='artifact' AND (CASE WHEN json_extract(body,'$.schema_version')='rsia.redacted.v1' THEN json_extract(body,'$.original_schema') ELSE json_extract(body,'$.schema_version') END) IN ('rsia.release_candidate.v1','rsia.release_candidate.v2')) OR (kind='artifact' AND (CASE WHEN json_extract(body,'$.schema_version')='rsia.redacted.v1' THEN json_extract(body,'$.original_schema') ELSE json_extract(body,'$.schema_version') END)='rsia.e16.staged_asset.v1' AND COALESCE(json_extract(body,'$.metadata.payload.package_kind'),json_extract(body,'$.payload.package_kind'))='skill')))
 WHERE (kind='candidate' AND (json_extract(body,'$.proposal.kind')='skill' OR json_extract(body,'$.schema_version')='rsia.redacted.v1')) OR (kind='artifact' AND (CASE WHEN json_extract(body,'$.schema_version')='rsia.redacted.v1' THEN json_extract(body,'$.original_schema') ELSE json_extract(body,'$.schema_version') END) IN ('rsia.release_candidate.v1','rsia.release_candidate.v2')) OR (kind='artifact' AND (CASE WHEN json_extract(body,'$.schema_version')='rsia.redacted.v1' THEN json_extract(body,'$.original_schema') ELSE json_extract(body,'$.schema_version') END)='rsia.e16.staged_asset.v1' AND COALESCE(json_extract(body,'$.metadata.payload.package_kind'),json_extract(body,'$.payload.package_kind'))='skill');
CREATE INDEX objects_capacity_archive ON objects(namespace, id, kind, (kind='artifact' AND json_extract(body,'$.schema_version') IS 'rsia.service_run_archive.v1'))
 WHERE kind='artifact' AND json_extract(body,'$.schema_version') IS 'rsia.service_run_archive.v1';
