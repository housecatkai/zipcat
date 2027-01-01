//! Real-time multi-threaded Download / Upload / Server-Side / Relay / Archive-Stream
//! Transfer Manager (`1..=8` concurrent workers, default `4`).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use russh_sftp::protocol::OpenFlags;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use zipcat_core::ArchiveFormat;
use zipcat_core::archive::{CreateOptions, create_archive_with_progress, stream_archive_entries};
use zipcat_core::crypto::Passphrase;

use crate::ftp_driver::FtpClientStream;
use crate::manager::RemoteConnection;
use crate::sftp_driver::mkdir_all_sftp;
use crate::types::{
    NetError, NetResult, RemoteEntry, TransferConflictPolicy, TransferDirection,
    TransferItemSnapshot, TransferItemStatus, TransferQueueSnapshot, WorkerLaneSnapshot,
    join_remote_path, normalize_remote_path,
};

pub const DEFAULT_CONCURRENT_TRANSFERS: usize = 4;
pub const MAX_CONCURRENT_TRANSFERS: usize = 8;
const CHUNK_SIZE: usize = 64 * 1024;
/// SFTP single-file downloads >= 32 MiB split across idle worker lanes concurrently.
const SEGMENTED_DOWNLOAD_THRESHOLD: u64 = 32 * 1024 * 1024;

/// High-level transfer batch submitted from Dual-Pane Explorer or CLI.
#[derive(Clone)]
pub enum TransferRequest {
    Download {
        conn: Arc<RemoteConnection>,
        entries: Vec<RemoteEntry>,
        local_dest_dir: PathBuf,
        conflict: TransferConflictPolicy,
        preserve_motw: bool,
    },
    Upload {
        conn: Arc<RemoteConnection>,
        local_paths: Vec<PathBuf>,
        remote_dest_dir: String,
        conflict: TransferConflictPolicy,
    },
    ServerSide {
        conn: Arc<RemoteConnection>,
        sources: Vec<RemoteEntry>,
        remote_dest_dir: String,
        is_move: bool,
    },
    RemoteRelay {
        src_conn: Arc<RemoteConnection>,
        dst_conn: Arc<RemoteConnection>,
        entries: Vec<RemoteEntry>,
        remote_dest_dir: String,
    },
    ArchiveToRemote {
        archive_path: PathBuf,
        passphrase: Option<Passphrase>,
        selected_entries: Option<Vec<String>>,
        dst_conn: Arc<RemoteConnection>,
        remote_dest_dir: String,
    },
    RemoteToArchive {
        src_conn: Arc<RemoteConnection>,
        entries: Vec<RemoteEntry>,
        dest_archive_path: PathBuf,
        create_opts: CreateOptions,
    },
}

#[derive(Clone)]
enum TaskPayload {
    DownloadFile {
        conn: Arc<RemoteConnection>,
        remote_path: String,
        remote_mtime: Option<i64>,
        local_target: PathBuf,
        size: u64,
        conflict: TransferConflictPolicy,
        preserve_motw: bool,
    },
    UploadFile {
        conn: Arc<RemoteConnection>,
        local_source: PathBuf,
        remote_target: String,
        size: u64,
        conflict: TransferConflictPolicy,
    },
    ServerSideBatch {
        conn: Arc<RemoteConnection>,
        sources: Vec<RemoteEntry>,
        remote_dest_dir: String,
        is_move: bool,
    },
    RelayFile {
        src_conn: Arc<RemoteConnection>,
        dst_conn: Arc<RemoteConnection>,
        remote_src: String,
        remote_dst: String,
        size: u64,
    },
    StreamUploadedBytes {
        dst_conn: Arc<RemoteConnection>,
        remote_dst: String,
        data: Arc<Vec<u8>>,
    },
    BuildArchiveFromRemote {
        src_conn: Arc<RemoteConnection>,
        entries: Vec<RemoteEntry>,
        dest_archive_path: PathBuf,
        create_opts: CreateOptions,
    },
}

struct TransferTaskRecord {
    id: u64,
    direction: TransferDirection,
    name: String,
    source_display: String,
    dest_display: String,
    payload: TaskPayload,
    bytes_done: Arc<AtomicU64>,
    bytes_total: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
    started_at: Option<Instant>,
    status: TransferItemStatus,
}

struct WorkerSlot {
    busy: AtomicBool,
    bytes_done: AtomicU64,
    bytes_total: AtomicU64,
    window_bytes: AtomicU64,
    mib_per_sec_bits: AtomicU64,
    label: Mutex<String>,
}

impl WorkerSlot {
    fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            bytes_done: AtomicU64::new(0),
            bytes_total: AtomicU64::new(0),
            window_bytes: AtomicU64::new(0),
            mib_per_sec_bits: AtomicU64::new(0),
            label: Mutex::new(String::from("Idle")),
        }
    }

    fn set_active(&self, label: String, total: u64, initial_done: u64) {
        *self.label.lock().unwrap_or_else(|e| e.into_inner()) = label;
        self.bytes_total.store(total, Ordering::Relaxed);
        self.bytes_done.store(initial_done, Ordering::Relaxed);
        self.busy.store(true, Ordering::Relaxed);
    }

    fn add_bytes(&self, delta: u64) {
        self.bytes_done.fetch_add(delta, Ordering::Relaxed);
        self.window_bytes.fetch_add(delta, Ordering::Relaxed);
    }

    fn set_idle(&self) {
        self.busy.store(false, Ordering::Relaxed);
        self.bytes_done.store(0, Ordering::Relaxed);
        self.bytes_total.store(0, Ordering::Relaxed);
        self.mib_per_sec_bits.store(0, Ordering::Relaxed);
        *self.label.lock().unwrap_or_else(|e| e.into_inner()) = String::from("Idle");
    }
}

struct TokenBucketLimiter {
    limit_kib: AtomicU64,
    state: tokio::sync::Mutex<(Instant, f64)>,
}

impl TokenBucketLimiter {
    fn new() -> Self {
        Self {
            limit_kib: AtomicU64::new(0),
            state: tokio::sync::Mutex::new((Instant::now(), 0.0)),
        }
    }

    async fn acquire(&self, bytes: usize) {
        let kib = self.limit_kib.load(Ordering::Relaxed);
        if kib == 0 {
            return;
        }
        let rate_bps = (kib as f64) * 1024.0;
        let needed = bytes as f64;
        let sleep_dur = {
            let mut guard = self.state.lock().await;
            let now = Instant::now();
            let elapsed = now.duration_since(guard.0).as_secs_f64();
            guard.0 = now;
            guard.1 = (guard.1 + elapsed * rate_bps).min(rate_bps);
            if guard.1 >= needed {
                guard.1 -= needed;
                None
            } else {
                let deficit = needed - guard.1;
                guard.1 = 0.0;
                Some(Duration::from_secs_f64(deficit / rate_bps))
            }
        };
        if let Some(d) = sleep_dur {
            tokio::time::sleep(d).await;
        }
    }
}

pub struct TransferManager {
    rt_handle: tokio::runtime::Handle,
    next_id: AtomicU64,
    max_workers: AtomicUsize,
    paused: AtomicBool,
    active_workers: AtomicUsize,
    window_bytes_total: AtomicU64,
    limiter: Arc<TokenBucketLimiter>,
    workers: Vec<Arc<WorkerSlot>>,
    queue: Mutex<VecDeque<TransferTaskRecord>>,
    speed_state: Mutex<SpeedHistoryState>,
    notify: Arc<tokio::sync::Notify>,
    completion_counter: AtomicU64,
}

struct SpeedHistoryState {
    last_tick: Instant,
    current_mib_s: f64,
    history: VecDeque<f32>,
}

impl TransferManager {
    pub fn new(rt_handle: tokio::runtime::Handle) -> Arc<Self> {
        let mut workers = Vec::with_capacity(MAX_CONCURRENT_TRANSFERS);
        for _ in 0..MAX_CONCURRENT_TRANSFERS {
            workers.push(Arc::new(WorkerSlot::new()));
        }
        let mgr = Arc::new(Self {
            rt_handle: rt_handle.clone(),
            next_id: AtomicU64::new(1),
            max_workers: AtomicUsize::new(DEFAULT_CONCURRENT_TRANSFERS),
            paused: AtomicBool::new(false),
            active_workers: AtomicUsize::new(0),
            window_bytes_total: AtomicU64::new(0),
            limiter: Arc::new(TokenBucketLimiter::new()),
            workers,
            queue: Mutex::new(VecDeque::new()),
            speed_state: Mutex::new(SpeedHistoryState {
                last_tick: Instant::now(),
                current_mib_s: 0.0,
                history: VecDeque::from(vec![0.0; 60]),
            }),
            notify: Arc::new(tokio::sync::Notify::new()),
            completion_counter: AtomicU64::new(0),
        });

        // Spawn 8 persistent worker tasks (dynamically gated by `max_workers` 1..=8)
        for worker_id in 0..MAX_CONCURRENT_TRANSFERS {
            let m = Arc::clone(&mgr);
            rt_handle.spawn(async move {
                m.worker_loop(worker_id).await;
            });
        }

        // Spawn 250ms sliding-window speed & sparkline sampler
        let m_tick = Arc::clone(&mgr);
        rt_handle.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            loop {
                interval.tick().await;
                m_tick.sample_throughput();
            }
        });

        mgr
    }

    pub fn max_workers(&self) -> usize {
        self.max_workers.load(Ordering::Relaxed)
    }

    pub fn set_max_workers(&self, count: usize) {
        let clamped = count.clamp(1, MAX_CONCURRENT_TRANSFERS);
        self.max_workers.store(clamped, Ordering::Relaxed);
        self.notify.notify_waiters();
    }

    pub fn speed_limit_kib(&self) -> u64 {
        self.limiter.limit_kib.load(Ordering::Relaxed)
    }

    pub fn set_speed_limit_kib(&self, kib_per_sec: u64) {
        self.limiter.limit_kib.store(kib_per_sec, Ordering::Relaxed);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn set_paused(&self, pause: bool) {
        self.paused.store(pause, Ordering::Relaxed);
        if !pause {
            self.notify.notify_waiters();
        }
    }

    /// Monotonically increments whenever a transfer batch/item finishes so Dual-Pane
    /// views can auto-refresh destination directory listings cleanly.
    pub fn completion_generation(&self) -> u64 {
        self.completion_counter.load(Ordering::Relaxed)
    }

    pub fn clear_completed(&self) {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        q.retain(|item| !item.status.is_terminal());
    }

    pub fn cancel_item(&self, id: u64) {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(item) = q.iter_mut().find(|i| i.id == id) {
            item.cancelled.store(true, Ordering::Relaxed);
            if matches!(
                item.status,
                TransferItemStatus::Queued | TransferItemStatus::Paused
            ) {
                item.status = TransferItemStatus::Cancelled;
            }
        }
    }

    pub fn cancel_all(&self) {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        for item in q.iter_mut() {
            item.cancelled.store(true, Ordering::Relaxed);
            if matches!(
                item.status,
                TransferItemStatus::Queued | TransferItemStatus::Paused
            ) {
                item.status = TransferItemStatus::Cancelled;
            }
        }
    }

    pub fn retry_failed(&self) {
        {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            for item in q.iter_mut() {
                if matches!(
                    item.status,
                    TransferItemStatus::Failed(_) | TransferItemStatus::Cancelled
                ) {
                    item.cancelled.store(false, Ordering::Relaxed);
                    item.status = TransferItemStatus::Queued;
                }
            }
        }
        self.notify.notify_waiters();
    }

    /// Enqueue a high-level transfer request asynchronously (expanding folders without blocking UI).
    pub fn enqueue(self: &Arc<Self>, req: TransferRequest) {
        let mgr = Arc::clone(self);
        self.rt_handle.spawn(async move {
            mgr.expand_and_enqueue(req).await;
        });
    }

    async fn expand_and_enqueue(self: &Arc<Self>, req: TransferRequest) {
        match req {
            TransferRequest::Download {
                conn,
                entries,
                local_dest_dir,
                conflict,
                preserve_motw,
            } => {
                let mut flat = Vec::new();
                for entry in entries {
                    collect_remote_files(&conn, &entry, &local_dest_dir, &mut flat).await;
                }
                for (r_entry, l_path) in flat {
                    self.push_record(
                        TransferDirection::Download,
                        r_entry.name.clone(),
                        conn.site().format_uri(&r_entry.full_path),
                        l_path.display().to_string(),
                        r_entry.size,
                        TaskPayload::DownloadFile {
                            conn: Arc::clone(&conn),
                            remote_path: r_entry.full_path,
                            remote_mtime: r_entry.modified_unix,
                            local_target: l_path,
                            size: r_entry.size,
                            conflict,
                            preserve_motw,
                        },
                    );
                }
            }
            TransferRequest::Upload {
                conn,
                local_paths,
                remote_dest_dir,
                conflict,
            } => {
                let mut flat = Vec::new();
                for lp in local_paths {
                    collect_local_files(&lp, &remote_dest_dir, &mut flat);
                }
                for (l_path, r_path, size) in flat {
                    let name = l_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".into());
                    self.push_record(
                        TransferDirection::Upload,
                        name,
                        l_path.display().to_string(),
                        conn.site().format_uri(&r_path),
                        size,
                        TaskPayload::UploadFile {
                            conn: Arc::clone(&conn),
                            local_source: l_path,
                            remote_target: r_path,
                            size,
                            conflict,
                        },
                    );
                }
            }
            TransferRequest::ServerSide {
                conn,
                sources,
                remote_dest_dir,
                is_move,
            } => {
                if sources.is_empty() {
                    return;
                }
                let dir_kind = if is_move {
                    TransferDirection::ServerSideMove
                } else {
                    TransferDirection::ServerSideCopy
                };
                let label = if sources.len() == 1 {
                    sources[0].name.clone()
                } else {
                    format!("{} items (server-side)", sources.len())
                };
                let src_disp = if sources.len() == 1 {
                    sources[0].full_path.clone()
                } else {
                    format!("{} selected paths", sources.len())
                };
                let total_sz: u64 = sources.iter().map(|s| s.size).sum();
                self.push_record(
                    dir_kind,
                    label,
                    src_disp,
                    normalize_remote_path(&remote_dest_dir),
                    total_sz,
                    TaskPayload::ServerSideBatch {
                        conn,
                        sources,
                        remote_dest_dir,
                        is_move,
                    },
                );
            }
            TransferRequest::RemoteRelay {
                src_conn,
                dst_conn,
                entries,
                remote_dest_dir,
            } => {
                let mut flat = Vec::new();
                for entry in entries {
                    collect_remote_relay_files(&src_conn, &entry, &remote_dest_dir, &mut flat)
                        .await;
                }
                for (r_entry, dst_path) in flat {
                    self.push_record(
                        TransferDirection::RemoteRelay,
                        r_entry.name.clone(),
                        src_conn.site().format_uri(&r_entry.full_path),
                        dst_conn.site().format_uri(&dst_path),
                        r_entry.size,
                        TaskPayload::RelayFile {
                            src_conn: Arc::clone(&src_conn),
                            dst_conn: Arc::clone(&dst_conn),
                            remote_src: r_entry.full_path,
                            remote_dst: dst_path,
                            size: r_entry.size,
                        },
                    );
                }
            }
            TransferRequest::ArchiveToRemote {
                archive_path,
                passphrase,
                selected_entries,
                dst_conn,
                remote_dest_dir,
            } => {
                // Zero-temp-disk extraction: decode entries in RAM and enqueue directly to upload workers
                let mgr = Arc::clone(self);
                let _ = tokio::task::spawn_blocking(move || {
                    let sel_ref = selected_entries.as_deref();
                    let _ = stream_archive_entries(
                        &archive_path,
                        passphrase.as_ref(),
                        sel_ref,
                        |rel_path, is_dir, size, reader| {
                            if is_dir {
                                return Ok(());
                            }
                            let mut buf = Vec::with_capacity(size as usize);
                            reader.read_to_end(&mut buf)?;
                            let r_target = join_remote_path(&remote_dest_dir, rel_path);
                            let name = rel_path
                                .rsplit('/')
                                .next()
                                .unwrap_or(rel_path)
                                .to_owned();
                            mgr.push_record(
                                TransferDirection::ArchiveToRemote,
                                name,
                                format!("{}::{}", archive_path.display(), rel_path),
                                dst_conn.site().format_uri(&r_target),
                                buf.len() as u64,
                                TaskPayload::StreamUploadedBytes {
                                    dst_conn: Arc::clone(&dst_conn),
                                    remote_dst: r_target,
                                    data: Arc::new(buf),
                                },
                            );
                            Ok(())
                        },
                    );
                })
                .await;
            }
            TransferRequest::RemoteToArchive {
                src_conn,
                entries,
                dest_archive_path,
                create_opts,
            } => {
                let total_sz: u64 = entries.iter().map(|e| e.size).sum();
                let name = dest_archive_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "archive".into());
                self.push_record(
                    TransferDirection::RemoteToArchive,
                    name,
                    src_conn.site().display_title(),
                    dest_archive_path.display().to_string(),
                    total_sz,
                    TaskPayload::BuildArchiveFromRemote {
                        src_conn,
                        entries,
                        dest_archive_path,
                        create_opts,
                    },
                );
            }
        }
    }

    fn push_record(
        &self,
        direction: TransferDirection,
        name: String,
        source_display: String,
        dest_display: String,
        size: u64,
        payload: TaskPayload,
    ) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let rec = TransferTaskRecord {
            id,
            direction,
            name,
            source_display,
            dest_display,
            payload,
            bytes_done: Arc::new(AtomicU64::new(0)),
            bytes_total: Arc::new(AtomicU64::new(size)),
            cancelled: Arc::new(AtomicBool::new(false)),
            started_at: None,
            status: TransferItemStatus::Queued,
        };
        self.queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(rec);
        self.notify.notify_waiters();
    }

    fn sample_throughput(&self) {
        let mut st = self.speed_state.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = st.last_tick.elapsed().as_secs_f64();
        if elapsed < 0.05 {
            return;
        }
        st.last_tick = Instant::now();

        let total_delta = self.window_bytes_total.swap(0, Ordering::Relaxed);
        let inst_mib = (total_delta as f64 / (1024.0 * 1024.0)) / elapsed;
        // Smooth EWMA when active, snap cleanly to 0 when idle
        if self.active_workers.load(Ordering::Relaxed) == 0 && total_delta == 0 {
            st.current_mib_s = 0.0;
        } else if st.current_mib_s < 0.01 {
            st.current_mib_s = inst_mib;
        } else {
            st.current_mib_s = st.current_mib_s * 0.55 + inst_mib * 0.45;
        }

        if st.history.len() >= 60 {
            st.history.pop_front();
        }
        let sample_val = st.current_mib_s as f32;
        st.history.push_back(sample_val);

        for slot in &self.workers {
            let w_delta = slot.window_bytes.swap(0, Ordering::Relaxed);
            let w_mib = if slot.busy.load(Ordering::Relaxed) {
                (w_delta as f64 / (1024.0 * 1024.0)) / elapsed
            } else {
                0.0
            };
            slot.mib_per_sec_bits
                .store(w_mib.to_bits(), Ordering::Relaxed);
        }
    }

    /// Take an immutable 60 FPS snapshot for `zipcat-gui`'s Transfer Drawer & Status Strip.
    pub fn snapshot(&self) -> TransferQueueSnapshot {
        let max_w = self.max_workers();
        let paused = self.is_paused();
        let limit_kib = self.speed_limit_kib();

        let (agg_mib, history) = {
            let st = self.speed_state.lock().unwrap_or_else(|e| e.into_inner());
            (st.current_mib_s, st.history.iter().copied().collect())
        };

        let mut workers_out = Vec::with_capacity(max_w);
        for (idx, slot) in self.workers.iter().enumerate().take(max_w) {
            let busy = slot.busy.load(Ordering::Relaxed);
            let label = slot
                .label
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            workers_out.push(WorkerLaneSnapshot {
                worker_id: idx + 1,
                busy,
                label,
                bytes_done: slot.bytes_done.load(Ordering::Relaxed),
                bytes_total: slot.bytes_total.load(Ordering::Relaxed),
                mib_per_sec: f64::from_bits(slot.mib_per_sec_bits.load(Ordering::Relaxed)),
            });
        }

        let q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let mut active_count = 0usize;
        let mut queued_count = 0usize;
        let mut completed_count = 0usize;
        let mut failed_count = 0usize;
        let mut total_done = 0u64;
        let mut total_queued = 0u64;
        let mut items = Vec::with_capacity(q.len());

        for rec in q.iter() {
            let done = rec.bytes_done.load(Ordering::Relaxed);
            let tot = rec.bytes_total.load(Ordering::Relaxed);
            match &rec.status {
                TransferItemStatus::Active { .. } => {
                    active_count += 1;
                    total_done += done;
                    total_queued += tot;
                }
                TransferItemStatus::Queued | TransferItemStatus::Paused => {
                    queued_count += 1;
                    total_done += done;
                    total_queued += tot;
                }
                TransferItemStatus::Completed | TransferItemStatus::Skipped => {
                    completed_count += 1;
                    total_done += tot;
                    total_queued += tot;
                }
                TransferItemStatus::Failed(_) | TransferItemStatus::Cancelled => {
                    failed_count += 1;
                }
            }

            let item_mib = if let Some(started) = rec.started_at
                && matches!(rec.status, TransferItemStatus::Active { .. })
            {
                let el = started.elapsed().as_secs_f64();
                if el > 0.05 {
                    (done as f64 / (1024.0 * 1024.0)) / el
                } else {
                    0.0
                }
            } else {
                0.0
            };

            items.push(TransferItemSnapshot {
                id: rec.id,
                direction: rec.direction,
                name: rec.name.clone(),
                source_display: rec.source_display.clone(),
                dest_display: rec.dest_display.clone(),
                bytes_done: done,
                bytes_total: tot,
                mib_per_sec: item_mib,
                status: rec.status.clone(),
            });
        }

        let remaining_bytes = total_queued.saturating_sub(total_done);
        let eta_seconds = if agg_mib > 0.05 && remaining_bytes > 0 {
            Some(((remaining_bytes as f64) / (agg_mib * 1024.0 * 1024.0)).ceil() as u64)
        } else {
            None
        };

        TransferQueueSnapshot {
            active_count,
            queued_count,
            completed_count,
            failed_count,
            paused,
            max_workers: max_w,
            speed_limit_kib: limit_kib,
            total_bytes_done: total_done,
            total_bytes_queued: total_queued,
            aggregate_mib_per_sec: agg_mib,
            eta_seconds,
            throughput_history: history,
            workers: workers_out,
            items,
        }
    }

    async fn worker_loop(self: &Arc<Self>, worker_id: usize) {
        loop {
            if worker_id >= self.max_workers() || self.is_paused() {
                self.notify.notified().await;
                continue;
            }

            let next_job = {
                let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                q.iter_mut()
                    .find(|item| matches!(item.status, TransferItemStatus::Queued))
                    .map(|item| {
                        item.status = TransferItemStatus::Active {
                            worker_id: worker_id + 1,
                        };
                        item.started_at = Some(Instant::now());
                        (
                            item.id,
                            item.name.clone(),
                            item.payload.clone(),
                            Arc::clone(&item.bytes_done),
                            Arc::clone(&item.bytes_total),
                            Arc::clone(&item.cancelled),
                        )
                    })
            };

            let Some((task_id, name, payload, bytes_done, bytes_total, cancelled)) = next_job
            else {
                self.notify.notified().await;
                continue;
            };

            self.active_workers.fetch_add(1, Ordering::Relaxed);
            let slot = Arc::clone(&self.workers[worker_id]);
            slot.set_active(
                name.clone(),
                bytes_total.load(Ordering::Relaxed),
                bytes_done.load(Ordering::Relaxed),
            );

            let outcome = self
                .execute_task(
                    worker_id,
                    &name,
                    payload,
                    &bytes_done,
                    &bytes_total,
                    &cancelled,
                    &slot,
                )
                .await;

            slot.set_idle();
            self.active_workers.fetch_sub(1, Ordering::Relaxed);

            {
                let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rec) = q.iter_mut().find(|i| i.id == task_id) {
                    rec.status = match outcome {
                        Ok(TaskOutcome::Completed) => {
                            let tot = rec.bytes_total.load(Ordering::Relaxed);
                            rec.bytes_done.store(tot, Ordering::Relaxed);
                            TransferItemStatus::Completed
                        }
                        Ok(TaskOutcome::Skipped) => TransferItemStatus::Skipped,
                        Ok(TaskOutcome::Paused) => TransferItemStatus::Queued,
                        Err(NetError::Cancelled) => TransferItemStatus::Cancelled,
                        Err(err) => TransferItemStatus::Failed(err.to_string()),
                    };
                }
            }
            self.completion_counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_task(
        self: &Arc<Self>,
        worker_id: usize,
        name: &str,
        payload: TaskPayload,
        bytes_done: &Arc<AtomicU64>,
        bytes_total: &Arc<AtomicU64>,
        cancelled: &Arc<AtomicBool>,
        slot: &Arc<WorkerSlot>,
    ) -> NetResult<TaskOutcome> {
        // Retry transient network errors up to 2 times with exponential backoff
        let mut attempt = 0u32;
        loop {
            if cancelled.load(Ordering::Relaxed) {
                return Err(NetError::Cancelled);
            }
            let res = self
                .execute_task_once(
                    worker_id,
                    name,
                    &payload,
                    bytes_done,
                    bytes_total,
                    cancelled,
                    slot,
                )
                .await;
            match res {
                Ok(out) => return Ok(out),
                Err(NetError::Cancelled) | Err(NetError::AuthFailed(_)) => return res,
                Err(err) => {
                    attempt += 1;
                    if attempt >= 3 {
                        return Err(err);
                    }
                    tokio::time::sleep(Duration::from_millis(450 * u64::from(attempt))).await;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_task_once(
        self: &Arc<Self>,
        worker_id: usize,
        name: &str,
        payload: &TaskPayload,
        bytes_done: &Arc<AtomicU64>,
        bytes_total: &Arc<AtomicU64>,
        cancelled: &Arc<AtomicBool>,
        slot: &Arc<WorkerSlot>,
    ) -> NetResult<TaskOutcome> {
        match payload {
            TaskPayload::DownloadFile {
                conn,
                remote_path,
                remote_mtime,
                local_target,
                size,
                conflict,
                preserve_motw,
            } => {
                self.run_download(
                    worker_id,
                    name,
                    conn,
                    remote_path,
                    *remote_mtime,
                    local_target,
                    *size,
                    *conflict,
                    *preserve_motw,
                    bytes_done,
                    cancelled,
                    slot,
                )
                .await
            }
            TaskPayload::UploadFile {
                conn,
                local_source,
                remote_target,
                size,
                conflict,
            } => {
                self.run_upload(
                    conn,
                    local_source,
                    remote_target,
                    *size,
                    *conflict,
                    bytes_done,
                    cancelled,
                    slot,
                )
                .await
            }
            TaskPayload::ServerSideBatch {
                conn,
                sources,
                remote_dest_dir,
                is_move,
            } => {
                let paths: Vec<String> = sources.iter().map(|s| s.full_path.clone()).collect();
                if *is_move {
                    conn.server_side_move(&paths, remote_dest_dir).await?;
                    Ok(TaskOutcome::Completed)
                } else {
                    match conn.server_side_copy(&paths, remote_dest_dir).await {
                        Ok(_) => Ok(TaskOutcome::Completed),
                        Err(NetError::ServerSideUnsupported(_)) => {
                            // Automatic zero-local-disk fallback: relay Server -> Same Server in RAM
                            self.enqueue(TransferRequest::RemoteRelay {
                                src_conn: Arc::clone(conn),
                                dst_conn: Arc::clone(conn),
                                entries: sources.clone(),
                                remote_dest_dir: remote_dest_dir.clone(),
                            });
                            Ok(TaskOutcome::Completed)
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            TaskPayload::RelayFile {
                src_conn,
                dst_conn,
                remote_src,
                remote_dst,
                size,
            } => {
                bytes_total.store(*size, Ordering::Relaxed);
                self.run_relay(
                    src_conn,
                    dst_conn,
                    remote_src,
                    remote_dst,
                    bytes_done,
                    cancelled,
                    slot,
                )
                .await
            }
            TaskPayload::StreamUploadedBytes {
                dst_conn,
                remote_dst,
                data,
            } => {
                self.run_upload_bytes(dst_conn, remote_dst, data, bytes_done, cancelled, slot)
                    .await
            }
            TaskPayload::BuildArchiveFromRemote {
                src_conn,
                entries,
                dest_archive_path,
                create_opts,
            } => {
                self.run_remote_to_archive(
                    src_conn,
                    entries,
                    dest_archive_path,
                    create_opts,
                    bytes_done,
                    bytes_total,
                    cancelled,
                    slot,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_download(
        self: &Arc<Self>,
        worker_id: usize,
        name: &str,
        conn: &Arc<RemoteConnection>,
        remote_path: &str,
        remote_mtime: Option<i64>,
        local_target: &Path,
        size: u64,
        conflict: TransferConflictPolicy,
        preserve_motw: bool,
        bytes_done: &Arc<AtomicU64>,
        cancelled: &Arc<AtomicBool>,
        slot: &Arc<WorkerSlot>,
    ) -> NetResult<TaskOutcome> {
        let final_target = match resolve_local_conflict(local_target, remote_mtime, conflict) {
            ConflictDecision::Proceed(p) => p,
            ConflictDecision::Skip => return Ok(TaskOutcome::Skipped),
        };
        if let Some(parent) = final_target.parent() {
            fs::create_dir_all(parent)?;
        }

        let part_path = part_file_for(&final_target);
        let resume_offset = if part_path.is_file() {
            let existing = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
            if existing < size { existing } else { 0 }
        } else {
            0
        };

        // Multi-connection segmented acceleration for large SFTP downloads (>= 32 MiB)
        if let RemoteConnection::Ssh(ssh) = conn.as_ref()
            && size >= SEGMENTED_DOWNLOAD_THRESHOLD
            && resume_offset == 0
            && self.max_workers() >= 2
        {
            let free_extra = self
                .max_workers()
                .saturating_sub(self.active_workers.load(Ordering::Relaxed));
            let seg_count = (1 + free_extra).clamp(2, 4);
            let outcome = self
                .run_segmented_sftp_download(
                    worker_id,
                    name,
                    ssh,
                    remote_path,
                    &part_path,
                    size,
                    seg_count,
                    bytes_done,
                    cancelled,
                    slot,
                )
                .await?;
            if matches!(outcome, TaskOutcome::Paused) {
                return Ok(TaskOutcome::Paused);
            }
            finalize_part_file(&part_path, &final_target, preserve_motw)?;
            return Ok(TaskOutcome::Completed);
        }

        bytes_done.store(resume_offset, Ordering::Relaxed);
        slot.bytes_done.store(resume_offset, Ordering::Relaxed);

        let mut local_file = if resume_offset > 0 {
            let mut f = tokio::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(&part_path)
                .await?;
            f.seek(SeekFrom::Start(resume_offset)).await?;
            f
        } else {
            tokio::fs::File::create(&part_path).await?
        };

        match conn.as_ref() {
            RemoteConnection::Ssh(ssh) => {
                let sftp = ssh.open_sftp_channel().await?;
                let mut rfile = sftp
                    .open(remote_path)
                    .await
                    .map_err(|e| NetError::Sftp(e.to_string()))?;
                if resume_offset > 0 {
                    rfile.seek(SeekFrom::Start(resume_offset)).await?;
                }
                let mut buf = vec![0u8; CHUNK_SIZE];
                loop {
                    if cancelled.load(Ordering::Relaxed) {
                        let _ = tokio::fs::remove_file(&part_path).await;
                        return Err(NetError::Cancelled);
                    }
                    if self.is_paused() {
                        local_file.flush().await?;
                        return Ok(TaskOutcome::Paused);
                    }
                    let n = rfile.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    self.limiter.acquire(n).await;
                    local_file.write_all(&buf[..n]).await?;
                    self.record_bytes(n as u64, bytes_done, slot);
                }
            }
            RemoteConnection::Ftp(ftp_conn) => {
                let mut client = ftp_conn.open_worker_stream().await?;
                if resume_offset > 0 {
                    let _ = client.resume_transfer(resume_offset).await;
                }
                let mut buf = vec![0u8; CHUNK_SIZE];
                match &mut client {
                    FtpClientStream::Plain(s) => {
                        let mut stream = s
                            .retr_as_stream(remote_path)
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                        loop {
                            if cancelled.load(Ordering::Relaxed) {
                                let _ = s.abort(stream).await;
                                let _ = tokio::fs::remove_file(&part_path).await;
                                return Err(NetError::Cancelled);
                            }
                            if self.is_paused() {
                                local_file.flush().await?;
                                let _ = s.abort(stream).await;
                                return Ok(TaskOutcome::Paused);
                            }
                            let n = stream.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            self.limiter.acquire(n).await;
                            local_file.write_all(&buf[..n]).await?;
                            self.record_bytes(n as u64, bytes_done, slot);
                        }
                        let _ = stream.finish().await;
                    }
                    FtpClientStream::Tls(s) => {
                        let mut stream = s
                            .retr_as_stream(remote_path)
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                        loop {
                            if cancelled.load(Ordering::Relaxed) {
                                let _ = s.abort(stream).await;
                                let _ = tokio::fs::remove_file(&part_path).await;
                                return Err(NetError::Cancelled);
                            }
                            if self.is_paused() {
                                local_file.flush().await?;
                                let _ = s.abort(stream).await;
                                return Ok(TaskOutcome::Paused);
                            }
                            let n = stream.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            self.limiter.acquire(n).await;
                            local_file.write_all(&buf[..n]).await?;
                            self.record_bytes(n as u64, bytes_done, slot);
                        }
                        let _ = stream.finish().await;
                    }
                }
                client.quit().await;
            }
        }

        local_file.flush().await?;
        drop(local_file);
        finalize_part_file(&part_path, &final_target, preserve_motw)?;
        Ok(TaskOutcome::Completed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_segmented_sftp_download(
        self: &Arc<Self>,
        primary_worker_id: usize,
        name: &str,
        ssh: &Arc<crate::sftp_driver::SshConnection>,
        remote_path: &str,
        part_path: &Path,
        total_size: u64,
        segments: usize,
        bytes_done: &Arc<AtomicU64>,
        cancelled: &Arc<AtomicBool>,
        primary_slot: &Arc<WorkerSlot>,
    ) -> NetResult<TaskOutcome> {
        let std_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .read(true)
            .open(part_path)?;
        std_file.set_len(total_size)?;
        let shared_file = Arc::new(std_file);

        bytes_done.store(0, Ordering::Relaxed);
        let seg_len = total_size / (segments as u64);
        let mut handles = Vec::with_capacity(segments);

        for seg_idx in 0..segments {
            let start = (seg_idx as u64) * seg_len;
            let end = if seg_idx + 1 == segments {
                total_size
            } else {
                start + seg_len
            };
            let range_len = end - start;

            // Borrow idle visual worker slots for secondary segments so the UI shows every active lane!
            let seg_slot = if seg_idx == 0 {
                primary_slot.set_active(format!("{name} [seg 1/{segments}]"), range_len, 0);
                (Arc::clone(primary_slot), false)
            } else if let Some(idle_slot) = self
                .workers
                .iter()
                .take(self.max_workers())
                .enumerate()
                .find(|(idx, s)| {
                    *idx != primary_worker_id
                        && s.busy
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                            .is_ok()
                })
                .map(|(_, s)| Arc::clone(s))
            {
                idle_slot.set_active(
                    format!("{name} [seg {}/{segments}]", seg_idx + 1),
                    range_len,
                    0,
                );
                (idle_slot, true)
            } else {
                (Arc::clone(primary_slot), false)
            };

            let mgr = Arc::clone(self);
            let ssh_c = Arc::clone(ssh);
            let r_path = remote_path.to_owned();
            let file_c = Arc::clone(&shared_file);
            let done_c = Arc::clone(bytes_done);
            let cancel_c = Arc::clone(cancelled);

            handles.push(tokio::spawn(async move {
                let (slot_ref, release_on_drop) = seg_slot;
                let res = async {
                    let sftp = ssh_c.open_sftp_channel().await?;
                    let mut rfile = sftp
                        .open(&r_path)
                        .await
                        .map_err(|e| NetError::Sftp(e.to_string()))?;
                    rfile.seek(SeekFrom::Start(start)).await?;

                    let mut cur_offset = start;
                    let mut buf = vec![0u8; CHUNK_SIZE];
                    while cur_offset < end {
                        if cancel_c.load(Ordering::Relaxed) {
                            return Err(NetError::Cancelled);
                        }
                        if mgr.is_paused() {
                            return Ok(TaskOutcome::Paused);
                        }
                        let want = ((end - cur_offset) as usize).min(buf.len());
                        let n = rfile.read(&mut buf[..want]).await?;
                        if n == 0 {
                            break;
                        }
                        mgr.limiter.acquire(n).await;
                        write_positional(&file_c, &buf[..n], cur_offset)?;
                        cur_offset += n as u64;
                        mgr.record_bytes(n as u64, &done_c, &slot_ref);
                    }
                    Ok::<TaskOutcome, NetError>(TaskOutcome::Completed)
                }
                .await;
                if release_on_drop {
                    slot_ref.set_idle();
                }
                res
            }));
        }

        let mut any_paused = false;
        for h in handles {
            match h
                .await
                .map_err(|e| NetError::Sftp(format!("Segment worker panic: {e}")))??
            {
                TaskOutcome::Paused => any_paused = true,
                TaskOutcome::Completed | TaskOutcome::Skipped => {}
            }
        }
        shared_file.sync_data()?;

        if any_paused {
            let _ = fs::remove_file(part_path);
            bytes_done.store(0, Ordering::Relaxed);
            return Ok(TaskOutcome::Paused);
        }
        Ok(TaskOutcome::Completed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_upload(
        self: &Arc<Self>,
        conn: &Arc<RemoteConnection>,
        local_source: &Path,
        remote_target: &str,
        size: u64,
        conflict: TransferConflictPolicy,
        bytes_done: &Arc<AtomicU64>,
        cancelled: &Arc<AtomicBool>,
        slot: &Arc<WorkerSlot>,
    ) -> NetResult<TaskOutcome> {
        let parent_dir = crate::types::parent_remote_path(remote_target)
            .unwrap_or_else(|| "/".to_owned());

        let mut lfile = tokio::fs::File::open(local_source).await?;
        let mut buf = vec![0u8; CHUNK_SIZE];

        match conn.as_ref() {
            RemoteConnection::Ssh(ssh) => {
                let sftp = ssh.open_sftp_channel().await?;
                mkdir_all_sftp(&sftp, &parent_dir).await?;

                let mut target_path = remote_target.to_owned();
                let mut resume_offset = 0u64;
                if let Ok(meta) = sftp.metadata(&target_path).await {
                    match conflict {
                        TransferConflictPolicy::Skip => return Ok(TaskOutcome::Skipped),
                        TransferConflictPolicy::Resume => {
                            let existing = meta.size.unwrap_or(0);
                            if existing < size {
                                resume_offset = existing;
                            } else {
                                return Ok(TaskOutcome::Skipped);
                            }
                        }
                        TransferConflictPolicy::AutoRename => {
                            target_path = format!("{target_path}.copy");
                        }
                        TransferConflictPolicy::Overwrite
                        | TransferConflictPolicy::OverwriteIfNewer => {}
                    }
                }

                let mut rfile = if resume_offset > 0 {
                    lfile.seek(SeekFrom::Start(resume_offset)).await?;
                    bytes_done.store(resume_offset, Ordering::Relaxed);
                    slot.bytes_done.store(resume_offset, Ordering::Relaxed);
                    let mut f = sftp
                        .open_with_flags(&target_path, OpenFlags::WRITE | OpenFlags::CREATE)
                        .await
                        .map_err(|e| NetError::Sftp(e.to_string()))?;
                    f.seek(SeekFrom::Start(resume_offset)).await?;
                    f
                } else {
                    bytes_done.store(0, Ordering::Relaxed);
                    sftp.create(&target_path)
                        .await
                        .map_err(|e| NetError::Sftp(e.to_string()))?
                };

                loop {
                    if cancelled.load(Ordering::Relaxed) {
                        return Err(NetError::Cancelled);
                    }
                    if self.is_paused() {
                        rfile.flush().await?;
                        return Ok(TaskOutcome::Paused);
                    }
                    let n = lfile.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    self.limiter.acquire(n).await;
                    rfile.write_all(&buf[..n]).await?;
                    self.record_bytes(n as u64, bytes_done, slot);
                }
                rfile.flush().await?;
                rfile.shutdown().await?;
            }
            RemoteConnection::Ftp(ftp_conn) => {
                let mut client = ftp_conn.open_worker_stream().await?;
                client.mkdir_all(&parent_dir).await?;
                bytes_done.store(0, Ordering::Relaxed);

                match &mut client {
                    FtpClientStream::Plain(s) => {
                        let mut stream = s
                            .put_with_stream(remote_target)
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                        loop {
                            if cancelled.load(Ordering::Relaxed) {
                                let _ = s.abort(stream).await;
                                return Err(NetError::Cancelled);
                            }
                            if self.is_paused() {
                                let _ = s.abort(stream).await;
                                return Ok(TaskOutcome::Paused);
                            }
                            let n = lfile.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            self.limiter.acquire(n).await;
                            stream.write_all(&buf[..n]).await?;
                            self.record_bytes(n as u64, bytes_done, slot);
                        }
                        stream
                            .finish()
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                    }
                    FtpClientStream::Tls(s) => {
                        let mut stream = s
                            .put_with_stream(remote_target)
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                        loop {
                            if cancelled.load(Ordering::Relaxed) {
                                let _ = s.abort(stream).await;
                                return Err(NetError::Cancelled);
                            }
                            if self.is_paused() {
                                let _ = s.abort(stream).await;
                                return Ok(TaskOutcome::Paused);
                            }
                            let n = lfile.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            self.limiter.acquire(n).await;
                            stream.write_all(&buf[..n]).await?;
                            self.record_bytes(n as u64, bytes_done, slot);
                        }
                        stream
                            .finish()
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                    }
                }
                client.quit().await;
            }
        }

        Ok(TaskOutcome::Completed)
    }

    async fn run_upload_bytes(
        self: &Arc<Self>,
        dst_conn: &Arc<RemoteConnection>,
        remote_dst: &str,
        data: &[u8],
        bytes_done: &Arc<AtomicU64>,
        cancelled: &Arc<AtomicBool>,
        slot: &Arc<WorkerSlot>,
    ) -> NetResult<TaskOutcome> {
        let parent_dir =
            crate::types::parent_remote_path(remote_dst).unwrap_or_else(|| "/".to_owned());
        bytes_done.store(0, Ordering::Relaxed);

        match dst_conn.as_ref() {
            RemoteConnection::Ssh(ssh) => {
                let sftp = ssh.open_sftp_channel().await?;
                mkdir_all_sftp(&sftp, &parent_dir).await?;
                let mut rfile = sftp
                    .create(remote_dst)
                    .await
                    .map_err(|e| NetError::Sftp(e.to_string()))?;
                for chunk in data.chunks(CHUNK_SIZE) {
                    if cancelled.load(Ordering::Relaxed) {
                        return Err(NetError::Cancelled);
                    }
                    self.limiter.acquire(chunk.len()).await;
                    rfile.write_all(chunk).await?;
                    self.record_bytes(chunk.len() as u64, bytes_done, slot);
                }
                rfile.flush().await?;
                rfile.shutdown().await?;
            }
            RemoteConnection::Ftp(ftp_conn) => {
                let mut client = ftp_conn.open_worker_stream().await?;
                client.mkdir_all(&parent_dir).await?;
                match &mut client {
                    FtpClientStream::Plain(s) => {
                        let mut stream = s
                            .put_with_stream(remote_dst)
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                        for chunk in data.chunks(CHUNK_SIZE) {
                            if cancelled.load(Ordering::Relaxed) {
                                let _ = s.abort(stream).await;
                                return Err(NetError::Cancelled);
                            }
                            self.limiter.acquire(chunk.len()).await;
                            stream.write_all(chunk).await?;
                            self.record_bytes(chunk.len() as u64, bytes_done, slot);
                        }
                        stream
                            .finish()
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                    }
                    FtpClientStream::Tls(s) => {
                        let mut stream = s
                            .put_with_stream(remote_dst)
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                        for chunk in data.chunks(CHUNK_SIZE) {
                            if cancelled.load(Ordering::Relaxed) {
                                let _ = s.abort(stream).await;
                                return Err(NetError::Cancelled);
                            }
                            self.limiter.acquire(chunk.len()).await;
                            stream.write_all(chunk).await?;
                            self.record_bytes(chunk.len() as u64, bytes_done, slot);
                        }
                        stream
                            .finish()
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                    }
                }
                client.quit().await;
            }
        }
        Ok(TaskOutcome::Completed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_relay(
        self: &Arc<Self>,
        src_conn: &Arc<RemoteConnection>,
        dst_conn: &Arc<RemoteConnection>,
        remote_src: &str,
        remote_dst: &str,
        bytes_done: &Arc<AtomicU64>,
        cancelled: &Arc<AtomicBool>,
        slot: &Arc<WorkerSlot>,
    ) -> NetResult<TaskOutcome> {
        // Bounded 256 KiB in-memory duplex pipe: zero local temporary disk files!
        let (mut pipe_reader, mut pipe_writer) = tokio::io::duplex(256 * 1024);
        let src_c = Arc::clone(src_conn);
        let r_src = remote_src.to_owned();
        let cancel_r = Arc::clone(cancelled);

        let reader_fut = tokio::spawn(async move {
            let mut buf = vec![0u8; CHUNK_SIZE];
            match src_c.as_ref() {
                RemoteConnection::Ssh(ssh) => {
                    let sftp = ssh.open_sftp_channel().await?;
                    let mut rf = sftp
                        .open(&r_src)
                        .await
                        .map_err(|e| NetError::Sftp(e.to_string()))?;
                    loop {
                        if cancel_r.load(Ordering::Relaxed) {
                            return Err(NetError::Cancelled);
                        }
                        let n = rf.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        pipe_writer.write_all(&buf[..n]).await?;
                    }
                }
                RemoteConnection::Ftp(ftp_conn) => {
                    let mut client = ftp_conn.open_worker_stream().await?;
                    match &mut client {
                        FtpClientStream::Plain(s) => {
                            let mut st = s
                                .retr_as_stream(&r_src)
                                .await
                                .map_err(|e| NetError::Ftp(e.to_string()))?;
                            loop {
                                if cancel_r.load(Ordering::Relaxed) {
                                    let _ = s.abort(st).await;
                                    return Err(NetError::Cancelled);
                                }
                                let n = st.read(&mut buf).await?;
                                if n == 0 {
                                    break;
                                }
                                pipe_writer.write_all(&buf[..n]).await?;
                            }
                            let _ = st.finish().await;
                        }
                        FtpClientStream::Tls(s) => {
                            let mut st = s
                                .retr_as_stream(&r_src)
                                .await
                                .map_err(|e| NetError::Ftp(e.to_string()))?;
                            loop {
                                if cancel_r.load(Ordering::Relaxed) {
                                    let _ = s.abort(st).await;
                                    return Err(NetError::Cancelled);
                                }
                                let n = st.read(&mut buf).await?;
                                if n == 0 {
                                    break;
                                }
                                pipe_writer.write_all(&buf[..n]).await?;
                            }
                            let _ = st.finish().await;
                        }
                    }
                    client.quit().await;
                }
            }
            pipe_writer.shutdown().await?;
            Ok::<(), NetError>(())
        });

        let parent_dir =
            crate::types::parent_remote_path(remote_dst).unwrap_or_else(|| "/".to_owned());
        bytes_done.store(0, Ordering::Relaxed);
        let mut buf = vec![0u8; CHUNK_SIZE];

        match dst_conn.as_ref() {
            RemoteConnection::Ssh(ssh) => {
                let sftp = ssh.open_sftp_channel().await?;
                mkdir_all_sftp(&sftp, &parent_dir).await?;
                let mut wf = sftp
                    .create(remote_dst)
                    .await
                    .map_err(|e| NetError::Sftp(e.to_string()))?;
                loop {
                    let n = pipe_reader.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    self.limiter.acquire(n).await;
                    wf.write_all(&buf[..n]).await?;
                    self.record_bytes(n as u64, bytes_done, slot);
                }
                wf.flush().await?;
                wf.shutdown().await?;
            }
            RemoteConnection::Ftp(ftp_conn) => {
                let mut client = ftp_conn.open_worker_stream().await?;
                client.mkdir_all(&parent_dir).await?;
                match &mut client {
                    FtpClientStream::Plain(s) => {
                        let mut st = s
                            .put_with_stream(remote_dst)
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                        loop {
                            let n = pipe_reader.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            self.limiter.acquire(n).await;
                            st.write_all(&buf[..n]).await?;
                            self.record_bytes(n as u64, bytes_done, slot);
                        }
                        st.finish()
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                    }
                    FtpClientStream::Tls(s) => {
                        let mut st = s
                            .put_with_stream(remote_dst)
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                        loop {
                            let n = pipe_reader.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            self.limiter.acquire(n).await;
                            st.write_all(&buf[..n]).await?;
                            self.record_bytes(n as u64, bytes_done, slot);
                        }
                        st.finish()
                            .await
                            .map_err(|e| NetError::Ftp(e.to_string()))?;
                    }
                }
                client.quit().await;
            }
        }

        reader_fut
            .await
            .map_err(|e| NetError::Io(std::io::Error::other(e.to_string())))??;
        Ok(TaskOutcome::Completed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_remote_to_archive(
        self: &Arc<Self>,
        src_conn: &Arc<RemoteConnection>,
        entries: &[RemoteEntry],
        dest_archive_path: &Path,
        create_opts: &CreateOptions,
        bytes_done: &Arc<AtomicU64>,
        bytes_total: &Arc<AtomicU64>,
        cancelled: &Arc<AtomicBool>,
        slot: &Arc<WorkerSlot>,
    ) -> NetResult<TaskOutcome> {
        let stage_dir = std::env::temp_dir().join(format!(
            "zipcat-net-pack-{}",
            crate::types::new_random_id()
        ));
        fs::create_dir_all(&stage_dir)?;
        let mut flat = Vec::new();
        for entry in entries {
            collect_remote_files(src_conn, entry, &stage_dir, &mut flat).await;
        }
        let sum: u64 = flat.iter().map(|(e, _)| e.size).sum();
        bytes_total.store(sum, Ordering::Relaxed);

        for (idx, (r_entry, l_path)) in flat.iter().enumerate() {
            let res = self
                .run_download(
                    idx % self.max_workers(),
                    &r_entry.name,
                    src_conn,
                    &r_entry.full_path,
                    r_entry.modified_unix,
                    l_path,
                    r_entry.size,
                    TransferConflictPolicy::Overwrite,
                    false,
                    bytes_done,
                    cancelled,
                    slot,
                )
                .await;
            if let Err(e) = res {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(e);
            }
        }

        let top_inputs: Vec<PathBuf> = fs::read_dir(&stage_dir)?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .collect();
        let dest = dest_archive_path.to_path_buf();
        let mut opts = create_opts.clone();
        if let Some(fmt) = ArchiveFormat::from_path(&dest) {
            opts.format = fmt;
        }

        let pack_res = tokio::task::spawn_blocking(move || {
            create_archive_with_progress(&dest, &top_inputs, &opts, None)
        })
        .await
        .map_err(|e| NetError::Io(std::io::Error::other(e.to_string())))?;

        let _ = fs::remove_dir_all(&stage_dir);
        pack_res.map_err(|e| NetError::Io(std::io::Error::other(e.to_string())))?;
        Ok(TaskOutcome::Completed)
    }

    fn record_bytes(&self, delta: u64, item_done: &AtomicU64, slot: &WorkerSlot) {
        item_done.fetch_add(delta, Ordering::Relaxed);
        slot.add_bytes(delta);
        self.window_bytes_total.fetch_add(delta, Ordering::Relaxed);
    }
}

enum TaskOutcome {
    Completed,
    Skipped,
    Paused,
}

enum ConflictDecision {
    Proceed(PathBuf),
    Skip,
}

fn resolve_local_conflict(
    target: &Path,
    remote_mtime: Option<i64>,
    policy: TransferConflictPolicy,
) -> ConflictDecision {
    if !target.exists() {
        return ConflictDecision::Proceed(target.to_path_buf());
    }
    match policy {
        TransferConflictPolicy::Overwrite | TransferConflictPolicy::Resume => {
            ConflictDecision::Proceed(target.to_path_buf())
        }
        TransferConflictPolicy::Skip => ConflictDecision::Skip,
        TransferConflictPolicy::OverwriteIfNewer => {
            if let Some(r_ts) = remote_mtime
                && let Ok(meta) = fs::metadata(target)
                && let Ok(l_mod) = meta.modified()
                && let Ok(dur) = l_mod.duration_since(UNIX_EPOCH)
                && (dur.as_secs() as i64) >= r_ts
            {
                return ConflictDecision::Skip;
            }
            ConflictDecision::Proceed(target.to_path_buf())
        }
        TransferConflictPolicy::AutoRename => {
            let stem = target
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".into());
            let ext = target
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            let parent = target.parent().unwrap_or_else(|| Path::new("."));
            for i in 1..10_000 {
                let candidate = parent.join(format!("{stem} ({i}){ext}"));
                if !candidate.exists() {
                    return ConflictDecision::Proceed(candidate);
                }
            }
            ConflictDecision::Proceed(target.to_path_buf())
        }
    }
}

fn part_file_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".zcpart");
    PathBuf::from(os)
}

fn finalize_part_file(part: &Path, target: &Path, preserve_motw: bool) -> std::io::Result<()> {
    if target.exists() {
        let _ = fs::remove_file(target);
    }
    fs::rename(part, target)?;
    if preserve_motw {
        let _ = zipcat_sys::write_internet_zone_identifier(target);
    }
    Ok(())
}

#[cfg(windows)]
fn write_positional(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "positional write returned 0",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(not(windows))]
fn write_positional(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "positional write returned 0",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

fn collect_remote_files<'a>(
    conn: &'a Arc<RemoteConnection>,
    entry: &'a RemoteEntry,
    local_parent: &'a Path,
    out: &'a mut Vec<(RemoteEntry, PathBuf)>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let target = local_parent.join(&entry.name);
        if entry.is_dir {
            let _ = fs::create_dir_all(&target);
            if let Ok(children) = conn.list_dir(&entry.full_path).await {
                for child in children {
                    collect_remote_files(conn, &child, &target, out).await;
                }
            }
        } else {
            out.push((entry.clone(), target));
        }
    })
}

fn collect_remote_relay_files<'a>(
    conn: &'a Arc<RemoteConnection>,
    entry: &'a RemoteEntry,
    remote_dest_parent: &'a str,
    out: &'a mut Vec<(RemoteEntry, String)>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        let target = join_remote_path(remote_dest_parent, &entry.name);
        if entry.is_dir {
            if let Ok(children) = conn.list_dir(&entry.full_path).await {
                for child in children {
                    collect_remote_relay_files(conn, &child, &target, out).await;
                }
            }
        } else {
            out.push((entry.clone(), target));
        }
    })
}

fn collect_local_files(local_path: &Path, remote_parent: &str, out: &mut Vec<(PathBuf, String, u64)>) {
    let Some(name) = local_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
    else {
        return;
    };
    let remote_target = join_remote_path(remote_parent, &name);
    if local_path.is_dir() {
        if let Ok(rd) = fs::read_dir(local_path) {
            for entry in rd.flatten() {
                collect_local_files(&entry.path(), &remote_target, out);
            }
        }
    } else if local_path.is_file() {
        let sz = fs::metadata(local_path).map(|m| m.len()).unwrap_or(0);
        out.push((local_path.to_path_buf(), remote_target, sz));
    }
}
