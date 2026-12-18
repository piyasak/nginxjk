//! Token bucket used for per-client rate and burst limits (PX-04).

/// A token bucket with an explicit clock so it can be tested deterministically.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_per_sec: f64,
    burst: f64,
    tokens: f64,
    last_ms: u64,
}

impl TokenBucket {
    pub fn new(rate_per_sec: u32, burst: u32, now_ms: u64) -> Self {
        let burst = burst.max(1) as f64;
        Self {
            rate_per_sec: rate_per_sec as f64,
            burst,
            tokens: burst,
            last_ms: now_ms,
        }
    }

    /// Try to take one token. Returns false when the request must be rejected with 429.
    pub fn try_acquire(&mut self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_ms) as f64 / 1000.0;
        self.last_ms = now_ms.max(self.last_ms);
        self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn is_full(&self, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.last_ms) as f64 / 1000.0;
        self.tokens + elapsed * self.rate_per_sec >= self.burst
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn px04_burst_then_overflow_then_refill() {
        let mut b = TokenBucket::new(2, 3, 0);
        assert!(b.try_acquire(0));
        assert!(b.try_acquire(0));
        assert!(b.try_acquire(0));
        assert!(!b.try_acquire(0), "fourth request in burst overflows");
        assert!(b.try_acquire(500), "one token refilled after 500ms at 2/s");
        assert!(!b.try_acquire(500));
    }
}
