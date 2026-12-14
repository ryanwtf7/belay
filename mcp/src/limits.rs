//! Per-tool token bucket rate limiting.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Limits calls per tool.
pub struct RateLimiter {
    per_minute: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    /// Create a limiter with `per_minute` refill and `burst` capacity.
    pub fn new(per_minute: u32, burst: u32) -> Self {
        Self {
            per_minute: per_minute.max(1) as f64,
            burst: burst.max(1) as f64,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take one token for `tool`, if available.
    pub fn allow(&self, tool: &str) -> bool {
        self.allow_at(tool, Instant::now())
    }

    /// Deterministic variant for tests.
    pub fn allow_at(&self, tool: &str, now: Instant) -> bool {
        let Ok(mut buckets) = self.buckets.lock() else {
            return false;
        };
        let bucket = buckets.entry(tool.to_owned()).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.per_minute / 60.0).min(self.burst);
        bucket.last = now;
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn burst_then_refill() {
        let limiter = RateLimiter::new(60, 2);
        let start = Instant::now();
        assert!(limiter.allow_at("session_read", start));
        assert!(limiter.allow_at("session_read", start));
        assert!(!limiter.allow_at("session_read", start));
        assert!(limiter.allow_at("session_read", start + Duration::from_secs(1)));
    }

    #[test]
    fn tools_have_separate_buckets() {
        let limiter = RateLimiter::new(60, 1);
        let start = Instant::now();
        assert!(limiter.allow_at("a", start));
        assert!(limiter.allow_at("b", start));
        assert!(!limiter.allow_at("a", start));
    }
}
