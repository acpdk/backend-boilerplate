use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use moka::sync::Cache;

use crate::{AppError, AppState};

#[derive(Debug, Clone)]
pub struct RateLimiter {
    counters: Cache<String, Arc<AtomicU32>>,
    limit: u32,
    window: Duration,
}

impl RateLimiter {
    #[must_use]
    pub fn new(limit: u32, window: Duration) -> Self {
        let counters = Cache::builder().time_to_live(window).max_capacity(100_000).build();
        Self { counters, limit, window }
    }

    #[must_use]
    pub fn record(&self, key: &str) -> u32 {
        let counter = self.counters.get_with_by_ref(key, || Arc::new(AtomicU32::new(0)));
        counter.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    #[must_use]
    pub fn limit(&self) -> u32 {
        self.limit
    }

    pub fn hit(&self, key: &str) -> Result<(), AppError> {
        if self.record(key) > self.limit {
            return Err(AppError::RateLimited { retry_after_secs: self.window.as_secs().max(1) });
        }
        Ok(())
    }

    #[must_use]
    pub fn exceeded(&self, key: &str) -> bool {
        self.counters.get(key).is_some_and(|counter| counter.load(Ordering::Relaxed) >= self.limit)
    }

    pub fn reset(&self, key: &str) {
        self.counters.invalidate(key);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SharedLimiter {
    name: &'static str,
    limit: u32,
    window: Duration,
}

impl SharedLimiter {
    #[must_use]
    pub const fn new(name: &'static str, limit: u32, window: Duration) -> Self {
        Self { name, limit, window }
    }

    #[must_use]
    pub fn limit(&self) -> u32 {
        self.limit
    }

    fn key(&self, state: &AppState, key: &str) -> Result<Vec<u8>, AppError> {
        Ok(state.vault()?.blind_index(&format!("limit:{}:{key}", self.name)))
    }

    pub async fn record(&self, state: &AppState, key: &str) -> Result<u32, AppError> {
        let hits = sqlx::query_scalar!(
            "INSERT INTO kernel.rate_limits AS r (key, window_start, hits) VALUES ($1, now(), 1)
             ON CONFLICT (key) DO UPDATE SET
               hits = CASE WHEN r.window_start <= now() - make_interval(secs => $2) THEN 1 ELSE r.hits + 1 END,
               window_start = CASE WHEN r.window_start <= now() - make_interval(secs => $2) THEN now() ELSE r.window_start END
             RETURNING hits",
            self.key(state, key)?,
            self.window.as_secs_f64()
        )
        .fetch_one(&state.db)
        .await?;
        Ok(u32::try_from(hits).unwrap_or(u32::MAX))
    }

    pub async fn hit(&self, state: &AppState, key: &str) -> Result<u32, AppError> {
        let hits = self.record(state, key).await?;
        if hits > self.limit {
            return Err(AppError::RateLimited { retry_after_secs: self.window.as_secs().max(1) });
        }
        Ok(hits)
    }

    pub async fn reset(&self, state: &AppState, key: &str) -> Result<(), AppError> {
        sqlx::query!("DELETE FROM kernel.rate_limits WHERE key = $1", self.key(state, key)?)
            .execute(&state.db)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_per_key() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.hit("a").is_ok());
        assert!(limiter.hit("a").is_ok());
        assert!(matches!(limiter.hit("a"), Err(AppError::RateLimited { retry_after_secs: 60 })));
        assert!(limiter.exceeded("a"));
        assert!(limiter.hit("b").is_ok());
        limiter.reset("a");
        assert!(limiter.hit("a").is_ok());
    }
}
