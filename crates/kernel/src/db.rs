use std::{borrow::Cow, collections::HashSet, time::Duration};

use sqlx::{
    PgPool, Postgres, Transaction,
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use uuid::Uuid;

use crate::{Config, Module, StartupError};

pub async fn connect(config: &Config) -> Result<PgPool, sqlx::Error> {
    let mut options: PgConnectOptions = config.database_url.parse()?;
    if let Some(password) = &config.database_password {
        options = options.password(password.expose());
    }
    PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(options)
        .await
}

pub async fn connect_vault(config: &Config, main: &PgPool) -> Result<PgPool, sqlx::Error> {
    let Some(url) = &config.vault_database_url else {
        return Ok(main.clone());
    };
    let mut options: PgConnectOptions = url.parse()?;
    if let Some(password) = &config.vault_database_password {
        options = options.password(password.expose());
    }
    PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(options)
        .await
}

#[must_use]
pub fn vault_migrator() -> Migrator {
    Migrator {
        migrations: VAULT_MIGRATIONS.migrations.clone(),
        table_name: Cow::Borrowed("_vault_migrations"),
        ignore_missing: true,
        ..Migrator::DEFAULT
    }
}

static VAULT_MIGRATIONS: Migrator = sqlx::migrate!("./vault_migrations");

pub async fn tenant_tx(db: &PgPool, org_id: Uuid) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    scoped_tx(db, "app.org_id", org_id).await
}

pub async fn user_tx(db: &PgPool, user_id: Uuid) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    scoped_tx(db, "app.user_id", user_id).await
}

pub async fn scope_user(conn: &mut sqlx::PgConnection, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query!("SELECT set_config('app.user_id', $1, true)", user_id.to_string()).fetch_one(conn).await?;
    Ok(())
}

async fn scoped_tx(
    db: &PgPool,
    setting: &str,
    id: Uuid,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query!("SELECT set_config($1, $2, true)", setting, id.to_string()).fetch_one(&mut *tx).await?;
    Ok(tx)
}

pub fn migrator(modules: &[Box<dyn Module>]) -> Result<Migrator, StartupError> {
    let mut migrations: Vec<_> =
        modules.iter().flat_map(|module| module.migrations().iter().cloned()).collect();
    migrations.sort_by_key(|migration| migration.version);
    let mut seen = HashSet::new();
    if let Some(duplicate) = migrations.iter().find(|migration| !seen.insert(migration.version)) {
        return Err(StartupError::DuplicateMigration(duplicate.version));
    }
    Ok(Migrator { migrations: Cow::Owned(migrations), ignore_missing: true, ..Migrator::DEFAULT })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrations = false)]
    async fn older_releases_still_migrate_after_a_newer_one(db: PgPool) {
        let modules: Vec<Box<dyn Module>> = vec![Box::new(crate::Kernel)];
        let current = migrator(&modules).unwrap();
        current.run(&db).await.unwrap();
        let older = Migrator {
            migrations: Cow::Owned(current.migrations[..current.migrations.len() - 1].to_vec()),
            ..migrator(&modules).unwrap()
        };
        older.run(&db).await.unwrap();
        assert!(vault_migrator().ignore_missing);
    }
}
