use std::sync::Arc;

use sqlx::PgPool;

use crate::{Config, Jobs};

#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub jobs: Jobs,
}
