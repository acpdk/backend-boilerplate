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

pub async fn tenant_tx(db: &PgPool, org_id: Uuid) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    scoped_tx(db, "app.org_id", org_id).await
}

pub async fn user_tx(db: &PgPool, user_id: Uuid) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    scoped_tx(db, "app.user_id", user_id).await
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
    Ok(Migrator { migrations: Cow::Owned(migrations), ..Migrator::DEFAULT })
}
