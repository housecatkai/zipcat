//! Lock-light hierarchical token-bucket speed throttling (Global + Per-Task Download & Upload)
//! and 60-second rolling throughput meters for real-time UI sparklines.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Async token-bucket rate limiter (`0` = unlimited, `> 0` = bytes per second).
#[derive(Debug)]
pub struct SpeedLimiter {
    limit_bps: AtomicU64,
    bucket: Mutex<BucketState>,
}

#[derive(Debug)]
struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

impl Default for SpeedLimiter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl SpeedLimiter {
    pub fn new(limit_bps: u64) -> Self {
        Self {
            limit_bps: AtomicU64::new(limit_bps),
            bucket: Mutex::new(BucketState {
                tokens: 0.0,
                last_refill: Instant::now(),
            }),
        }
    }

    pub fn from_kib_per_sec(kib_per_sec: u64) -> Self {
        Self::new(kib_per_sec.saturating_mul(1024))
    }

    /// Update rate limit dynamically at runtime (`0` = unlimited).
    pub fn set_limit_kib(&self, kib_per_sec: u64) {
        self.set_limit_bps(kib_per_sec.saturating_mul(1024));
    }

    pub fn set_limit_bps(&self, limit_bps: u64) {
        self.limit_bps.store(limit_bps, Ordering::Relaxed);
        if let Ok(mut b) = self.bucket.lock() {
            let max_burst = (limit_bps as f64 * 0.25).max(32_768.0);
            b.tokens = b.tokens.min(max_burst);
            b.last_refill = Instant::now();
        }
    }

    pub fn limit_bps(&self) -> u64 {
        self.limit_bps.load(Ordering::Relaxed)
    }

    pub fn limit_kib(&self) -> u64 {
        self.limit_bps() / 1024
    }

    /// Consume `bytes` from the bucket, sleeping asynchronously if rate-limited.
    /// Fast-paths immediately without locking when `limit == 0` (unlimited).
    pub async fn consume(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut remaining = bytes;
        while remaining > 0 {
            let limit = self.limit_bps.load(Ordering::Relaxed);
            if limit == 0 {
                return;
            }
            // Subdivide large chunks so low rate limits (e.g. 64 KiB/s) stay smooth
            let step = remaining.min((limit as usize / 4).clamp(1024, 65_536));
            let wait_dur = {
                let mut guard = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let elapsed = now.saturating_duration_since(guard.last_refill).as_secs_f64();
                guard.last_refill = now;

                let rate = limit as f64;
                let max_burst = (rate * 0.25).max(16_384.0);
                guard.tokens = (guard.tokens + elapsed * rate).min(max_burst);
                guard.tokens -= step as f64;

                if guard.tokens < 0.0 {
                    let deficit = -guard.tokens;
                    Some(Duration::from_secs_f64((deficit / rate).min(0.5)))
                } else {
                    None
                }
            };
            if let Some(d) = wait_dur
                && !d.is_zero()
            {
                tokio::time::sleep(d).await;
            }
            remaining -= step;
        }
    }
}

/// Pair of Global + Per-Task limiters for both Download and Upload directions.
#[derive(Debug, Clone)]
pub struct HierarchicalThrottle {
    pub global_down: Arc<SpeedLimiter>,
    pub global_up: Arc<SpeedLimiter>,
    pub task_down: Arc<SpeedLimiter>,
    pub task_up: Arc<SpeedLimiter>,
}

impl HierarchicalThrottle {
    pub fn new(
        global_down: Arc<SpeedLimiter>,
        global_up: Arc<SpeedLimiter>,
        task_down_kib: u64,
        task_up_kib: u64,
    ) -> Self {
        Self {
            global_down,
            global_up,
            task_down: Arc::new(SpeedLimiter::from_kib_per_sec(task_down_kib)),
            task_up: Arc::new(SpeedLimiter::from_kib_per_sec(task_up_kib)),
        }
    }

    pub fn unlimited() -> Self {
        Self::new(
            Arc::new(SpeedLimiter::new(0)),
            Arc::new(SpeedLimiter::new(0)),
            0,
            0,
        )
    }

    pub async fn consume_download(&self, bytes: usize) {
        self.task_down.consume(bytes).await;
        self.global_down.consume(bytes).await;
    }

    pub async fn consume_upload(&self, bytes: usize) {
        self.task_up.consume(bytes).await;
        self.global_up.consume(bytes).await;
    }
}

/// Thread-safe 60-second rolling throughput meter providing smoothed instantaneous `bytes/sec`
/// and a 60-sample history array for GUI speed graphs.
#[derive(Debug)]
pub struct SpeedMeter {
    inner: Mutex<MeterInner>,
}

#[derive(Debug)]
struct MeterInner {
    epoch: Instant,
    current_sec: u64,
    current_bytes: u64,
    samples: VecDeque<(u64, u64)>, // (sec_index, bytes_in_that_sec)
}

impl Default for SpeedMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeedMeter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MeterInner {
                epoch: Instant::now(),
                current_sec: 0,
                current_bytes: 0,
                samples: VecDeque::with_capacity(64),
            }),
        }
    }

    pub fn record(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let sec = g.epoch.elapsed().as_secs();
        Self::advance_locked(&mut g, sec);
        g.current_bytes = g.current_bytes.saturating_add(bytes);
    }

    /// Returns `(smoothed_bytes_per_sec, 60_sec_history_oldest_to_newest)`.
    pub fn snapshot(&self) -> (u64, Vec<u64>) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_elapsed = g.epoch.elapsed();
        let sec = now_elapsed.as_secs();
        Self::advance_locked(&mut g, sec);

        // Average over the previous 2 completed seconds + fractional current second for smooth readout
        let mut recent_sum = g.current_bytes as f64;
        let frac = (now_elapsed.subsec_millis() as f64 / 1000.0).max(0.15);
        let mut span = frac;
        for delta in 1..=2u64 {
            if sec >= delta {
                let target = sec - delta;
                let b = g
                    .samples
                    .iter()
                    .rev()
                    .find(|(s, _)| *s == target)
                    .map_or(0, |(_, v)| *v);
                recent_sum += b as f64;
                span += 1.0;
            }
        }
        let rate = if recent_sum == 0.0 {
            0
        } else {
            (recent_sum / span) as u64
        };

        let mut hist = vec![0u64; 60];
        for (i, slot) in hist.iter_mut().enumerate() {
            let offset_from_end = 59 - i as u64;
            if sec >= offset_from_end {
                let target_sec = sec - offset_from_end;
                if target_sec == sec {
                    *slot = (g.current_bytes as f64 / frac.max(0.35)) as u64;
                } else if let Some((_, b)) = g.samples.iter().find(|(s, _)| *s == target_sec) {
                    *slot = *b;
                }
            }
        }

        (rate, hist)
    }

    pub fn current_bps(&self) -> u64 {
        self.snapshot().0
    }

    fn advance_locked(g: &mut MeterInner, now_sec: u64) {
        if now_sec > g.current_sec {
            g.samples.push_back((g.current_sec, g.current_bytes));
            g.current_sec = now_sec;
            g.current_bytes = 0;
            while g.samples.len() > 64 {
                g.samples.pop_front();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn token_bucket_throttles_to_configured_rate() {
        // 64 KiB/s limit; consuming 48 KiB after initial burst should take >= ~350 ms
        let limiter = SpeedLimiter::from_kib_per_sec(64);
        let t0 = Instant::now();
        limiter.consume(64 * 1024).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(500),
            "expected >= 500ms for 64 KiB at 64 KiB/s (with 25% max burst), got {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn unlimited_limiter_returns_instantly() {
        let limiter = SpeedLimiter::new(0);
        let t0 = Instant::now();
        limiter.consume(100 * 1024 * 1024).await;
        assert!(t0.elapsed() < Duration::from_millis(15));
    }
}
