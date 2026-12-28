//! The released kernel compares the `root_budget%` tables. Later migrations
//! must leave that set of tables and every column of them unchanged.
use sqlx::{Connection, Row, SqliteConnection};
use std::collections::BTreeMap;

/// The newest migration the released kernel was built with.
const KERNEL_NEWEST: i64 = 8;

type Column = (String, String, i64, Option<String>, i64);

async fn root_budget_schema(newest: i64) -> BTreeMap<String, Vec<Column>> {
    let mut migrator = sqlx::migrate!("./migrations");
    migrator
        .migrations
        .to_mut()
        .retain(|migration| migration.version <= newest);
    let mut connection = SqliteConnection::connect("sqlite::memory:").await.unwrap();
    migrator.run(&mut connection).await.unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema
         WHERE type='table' AND substr(name,1,11)='root_budget' ORDER BY name",
    )
    .fetch_all(&mut connection)
    .await
    .unwrap();
    let mut schema = BTreeMap::new();
    for table in tables {
        let columns = sqlx::query(
            "SELECT name,type,\"notnull\",dflt_value,pk FROM pragma_table_info(?) ORDER BY cid",
        )
        .bind(&table)
        .fetch_all(&mut connection)
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)))
        .collect();
        schema.insert(table, columns);
    }
    schema
}

#[tokio::test]
async fn later_migrations_leave_the_root_budget_tables_as_the_kernel_has_them() {
    let kernel = root_budget_schema(KERNEL_NEWEST).await;
    assert!(!kernel.is_empty());
    assert_eq!(root_budget_schema(i64::MAX).await, kernel);
}
