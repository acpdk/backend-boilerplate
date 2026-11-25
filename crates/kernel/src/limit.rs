use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use moka::sync::Cache;

use crate::AppError;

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
