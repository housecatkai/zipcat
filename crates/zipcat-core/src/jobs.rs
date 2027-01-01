//! Lock-free atomic progress tracking and cancellation for multi-threaded jobs.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

/// Shared atomic tracker passed into background compress/extract/test/encrypt workers.
#[derive(Debug)]
pub struct ProgressTracker {
    bytes_done: AtomicU64,
    bytes_total: AtomicU64,
    items_done: AtomicU64,
    items_total: AtomicU64,
    cancelled: AtomicBool,
    started_at: Instant,
}

/// Immutable point-in-time snapshot polled by the GUI at frame rate.
#[derive(Debug, Clone, Copy)]
pub struct ProgressSnapshot {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub items_done: u64,
    pub items_total: u64,
    pub fraction: f32,
    pub mib_per_sec: f64,
}

impl Default for ProgressTracker {
    fn default() -> Self {
        Self {
            bytes_done: AtomicU64::new(0),
            bytes_total: AtomicU64::new(0),
            items_done: AtomicU64::new(0),
            items_total: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            started_at: Instant::now(),
        }
    }
}

impl ProgressTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_totals(&self, items_total: u64, bytes_total: u64) {
        self.items_total.store(items_total, Ordering::Relaxed);
        self.bytes_total.store(bytes_total, Ordering::Relaxed);
    }

    pub fn add_bytes(&self, delta: u64) {
        self.bytes_done.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn inc_items(&self) {
        self.items_done.fetch_add(1, Ordering::Relaxed);
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> ProgressSnapshot {
        let bytes_done = self.bytes_done.load(Ordering::Relaxed);
        let bytes_total = self.bytes_total.load(Ordering::Relaxed);
        let items_done = self.items_done.load(Ordering::Relaxed);
        let items_total = self.items_total.load(Ordering::Relaxed);

        let fraction = if bytes_total > 0 {
            (bytes_done as f64 / bytes_total as f64).clamp(0.0, 1.0) as f32
        } else if items_total > 0 {
            (items_done as f64 / items_total as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };

        let elapsed = self.started_at.elapsed().as_secs_f64();
        let mib_per_sec = if elapsed > 0.02 {
            (bytes_done as f64 / (1024.0 * 1024.0)) / elapsed
        } else {
            0.0
        };

        ProgressSnapshot {
            bytes_done,
            bytes_total,
            items_done,
            items_total,
            fraction,
            mib_per_sec,
        }
    }
}
