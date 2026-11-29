// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::HashMap;

const WINDOW_MS: u64 = 60_000;

#[derive(Default)]
pub struct RateLimiter {
    windows: HashMap<String, Vec<u64>>,
}

impl RateLimiter {
    pub fn check(&mut self, key: &str, limit_per_min: u32, now_ms: u64) -> Result<(), u64> {
        let recent = self.windows.entry(key.to_string()).or_default();
        recent.retain(|stamp| now_ms.saturating_sub(*stamp) < WINDOW_MS);
        if recent.len() >= limit_per_min as usize {
            let oldest = recent.first().copied().unwrap_or(now_ms);
            let retry_after = ((WINDOW_MS - (now_ms - oldest)).div_ceil(1000)).max(1);
            return Err(retry_after);
        }
        recent.push(now_ms);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 超过限制后拒绝() {
        let mut limiter = RateLimiter::default();
        assert!(limiter.check("k", 2, 1_000).is_ok());
        assert!(limiter.check("k", 2, 2_000).is_ok());
        assert!(limiter.check("k", 2, 3_000).is_err());
    }

    #[test]
    fn 窗口滑过后恢复() {
        let mut limiter = RateLimiter::default();
        assert!(limiter.check("k", 1, 1_000).is_ok());
        assert!(limiter.check("k", 1, 70_000).is_ok());
    }
}
