//! Backfills one database and compares every report row with the digest the
//! engine's own view of that report gives (plan2:A1-16, plan2:D-104).
use evo_core::Context;
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, IndependentEvaluationControl, VerifiedReportVariant,
};
use evo_storage::Store;
use evo_storage::projection::backfill_projections;
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::collections::BTreeSet;
use std::path::Path;

/// The report id, kind and scope of every row, after all of them agreed.
pub async fn rows_match_views(
    store: &Store,
    path: &Path,
    reader: &Context,
) -> Vec<(String, VerifiedReportVariant, EvaluationEvidenceScope)> {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    let live_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT report_id,report_digest FROM view_report_index WHERE namespace=? ORDER BY report_id",
    )
    .bind(reader.namespace().to_owned())
    .fetch_all(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    let live_ids: BTreeSet<String> = live_rows.iter().map(|(id, _)| id.clone()).collect();
    for (report_id, digest) in &live_rows {
        let view = IndependentEvaluationControl::verified_report_view(reader, store, report_id)
            .await
            .unwrap();
        assert_eq!(digest, &view.report_digest, "live row {report_id}");
    }

    let done = backfill_projections(store).await.unwrap();
    assert!(done.report_only_digests.is_empty(), "{done:?}");
    assert_eq!(done.reports.skipped_unparseable, 0, "{done:?}");
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT report_id,report_digest FROM view_report_index WHERE namespace=? ORDER BY report_id",
    )
    .bind(reader.namespace().to_owned())
    .fetch_all(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    assert_eq!(rows.len() as u64, done.reports.source);
    let mut seen = Vec::new();
    for (report_id, digest) in rows {
        let view = IndependentEvaluationControl::verified_report_view(reader, store, &report_id)
            .await
            .unwrap();
        assert_eq!(digest, view.report_digest, "{report_id}");
        // Backfilled non-complete reports lack an audit row naming them;
        // live-projected rows already carry their write-time timestamp.
        if view.variant != VerifiedReportVariant::CompleteBatch && !live_ids.contains(&report_id) {
            assert!(
                done.untimed
                    .iter()
                    .any(|row| (row.class, row.id.as_str()) == ("report", report_id.as_str())),
                "{done:?}"
            );
        }
        seen.push((report_id, view.variant, view.evidence_scope));
    }
    seen
}
