//! Lock-free atomic progress tracking and cancellation for multi-threaded jobs.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
    current_item: Mutex<String>,
    phase: Mutex<String>,
}

/// Immutable point-in-time snapshot polled by the GUI at frame rate.
#[derive(Debug, Clone)]
pub struct ProgressSnapshot {
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub items_done: u64,
    pub items_total: u64,
    pub fraction: f32,
    pub mib_per_sec: f64,
    pub eta_seconds: Option<u64>,
    pub current_item: String,
    pub phase: String,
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
            current_item: Mutex::new(String::new()),
            phase: Mutex::new("Preparing…".to_owned()),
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

    pub fn set_phase(&self, phase: impl Into<String>) {
        if let Ok(mut guard) = self.phase.lock() {
            *guard = phase.into();
        }
    }

    pub fn set_current_item(&self, item: impl Into<String>) {
        if let Ok(mut guard) = self.current_item.lock() {
            *guard = item.into();
        }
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
        let bytes_per_sec = if elapsed > 0.05 && bytes_done > 0 {
            bytes_done as f64 / elapsed
        } else {
            0.0
        };
        let mib_per_sec = bytes_per_sec / (1024.0 * 1024.0);
        let eta_seconds = if bytes_total > bytes_done && bytes_per_sec > 1024.0 {
            Some(((bytes_total - bytes_done) as f64 / bytes_per_sec).ceil() as u64)
        } else {
            None
        };

        let current_item = self
            .current_item
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let phase = self.phase.lock().map(|g| g.clone()).unwrap_or_default();

        ProgressSnapshot {
            bytes_done,
            bytes_total,
            items_done,
            items_total,
            fraction,
            mib_per_sec,
            eta_seconds,
            current_item,
            phase,
        }
    }
}
