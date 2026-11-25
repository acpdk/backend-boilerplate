#![allow(clippy::unwrap_used)]

use kernel::{JobSpec, Jobs, Kernel, Module, StartupError, Trigger, db};
use sqlx::{PgPool, migrate::Migrator};
use uuid::Uuid;

#[sqlx::test(migrations = "./migrations")]
async fn tenant_transactions_are_isolated_by_rls(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    db::user_tx(&pool, Uuid::now_v7()).await.unwrap().commit().await.unwrap();
    sqlx::query("SELECT kernel.current_org()").execute(&mut *conn).await.unwrap();
    drop(conn);
    sqlx::raw_sql(
        "CREATE TABLE notes (org_id uuid NOT NULL, body text NOT NULL);
         ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
         ALTER TABLE notes FORCE ROW LEVEL SECURITY;
         CREATE POLICY tenant ON notes USING (org_id = kernel.current_org());
         GRANT SELECT ON notes TO app;",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (first, second) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO notes VALUES ($1, 'a'), ($1, 'b'), ($2, 'c')")
        .bind(first)
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();

    let mut tx = db::tenant_tx(&pool, first).await.unwrap();
    sqlx::query("SET LOCAL ROLE app").execute(&mut *tx).await.unwrap();
    let visible: Vec<String> =
        sqlx::query_scalar("SELECT body FROM notes ORDER BY body").fetch_all(&mut *tx).await.unwrap();
    assert_eq!(visible, ["a", "b"]);
}

struct Clash;

impl Module for Clash {
    fn name(&self) -> &'static str {
        "clash"
    }

    fn migrations(&self) -> &'static Migrator {
        Kernel.migrations()
    }
}

#[test]
fn rejects_duplicate_migration_versions() {
    let modules: Vec<Box<dyn Module>> = vec![Box::new(Kernel), Box::new(Clash)];
    assert!(matches!(db::migrator(&modules), Err(StartupError::DuplicateMigration(_))));
}

#[test]
fn rejects_duplicate_job_names() {
    let job = || JobSpec::new("dup", Trigger::Manual, |_: kernel::AppState, (): ()| async { Ok(()) });
    assert!(matches!(Jobs::new([job(), job()]), Err(StartupError::DuplicateJob("dup"))));
}
