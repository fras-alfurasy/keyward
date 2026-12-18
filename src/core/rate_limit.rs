use crate::config::RateLimitConfig;
use crate::core::telemetry::KeywardMetrics;
use crate::domain::error::DomainError;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_KEYS: usize = 10_000;

struct Bucket {
    count: u32,
    window_start: Instant,
}

/// In-memory per-IP and per-account fixed-window rate limiter with bounded memory.
#[derive(Clone)]
pub struct RateLimiter {
    config: RateLimitConfig,
    ip_buckets: Arc<Mutex<HashMap<String, Bucket>>>,
    account_buckets: Arc<Mutex<HashMap<String, Bucket>>>,
    metrics: KeywardMetrics,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig, metrics: KeywardMetrics) -> Self {
        Self {
            config,
            ip_buckets: Arc::new(Mutex::new(HashMap::new())),
            account_buckets: Arc::new(Mutex::new(HashMap::new())),
            metrics,
        }
    }

    pub fn check_ip(&self, ip: Option<&str>, path: &'static str) -> Result<(), DomainError> {
        let limit = self.config.ip_per_minute;
        if limit == 0 {
            return Ok(());
        }
        let key = format!("ip:{}:{}", path, ip.unwrap_or("direct"));
        if let Err(retry_after) = check_bucket(&self.ip_buckets, key, limit) {
            self.metrics.record_rate_limit_rejected("ip", path);
            return Err(DomainError::RateLimited {
                retry_after_secs: retry_after,
                message: "too many requests from this IP address".to_string(),
            });
        }
        Ok(())
    }

    pub fn check_account(&self, account_key: &str, path: &'static str) -> Result<(), DomainError> {
        let limit = self.config.account_per_minute;
        if limit == 0 || account_key.trim().is_empty() {
            return Ok(());
        }
        let key = format!("acct:{}:{}", path, account_key.trim().to_ascii_lowercase());
        if let Err(retry_after) = check_bucket(&self.account_buckets, key, limit) {
            self.metrics.record_rate_limit_rejected("account", path);
            return Err(DomainError::RateLimited {
                retry_after_secs: retry_after,
                message: "too many attempts for this account".to_string(),
            });
        }
        Ok(())
    }
}

fn check_bucket(
    map: &Mutex<HashMap<String, Bucket>>,
    key: String,
    limit: u32,
) -> Result<(), u64> {
    let now = Instant::now();
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());

    if guard.len() >= MAX_TRACKED_KEYS {
        guard.retain(|_, b| now.duration_since(b.window_start) < WINDOW);
    }

    let entry = guard.entry(key).or_insert(Bucket {
        count: 0,
        window_start: now,
    });

    if now.duration_since(entry.window_start) >= WINDOW {
        entry.count = 0;
        entry.window_start = now;
    }

    if entry.count >= limit {
        let elapsed = now.duration_since(entry.window_start);
        let remaining = WINDOW.saturating_sub(elapsed).as_secs().max(1);
        return Err(remaining);
    }

    entry.count += 1;
    Ok(())
}
