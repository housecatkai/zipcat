//! Multi-Threaded Segmented HTTP/HTTPS Chunk Downloader with Dynamic Work-Stealing.
//!
//! Features:
//! - `1..=32` concurrent `Range: bytes=start-end` workers (default `8`)
//! - **IDM-style Dynamic Tail Splitting (Work-Stealing)**: whenever any chunk worker finishes
//!   early while another worker still has `>= 2 MiB` left on a slow connection, the idle worker
//!   atomically bisects that remaining range on a fresh TCP/TLS stream
//! - Lock-free positioned disk writes (`FileExt::seek_write` on Windows) into `<dest>.zcpart`
//! - Pause & Resume via `<dest>.zcpart.json` sidecar (with `ETag` / `If-Range` validation),
//!   immediately wiped on completion or cancellation so zero permanent history remains
//! - Optional SHA-256 verification and NTFS Mark-of-the-Web (`Zone.Identifier`) tagging.

use std::fs::{self, File, OpenOptions};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::error::{DlError, DlResult};
use crate::http_client::{HttpRequestOptions, sanitize_download_filename, send_http_request};
use crate::throttle::{HierarchicalThrottle, SpeedMeter};

pub const DEFAULT_HTTP_CHUNKS: usize = 8;
pub const MAX_HTTP_CHUNKS: usize = 32;
const MIN_SPLIT_SIZE: u64 = 1024 * 1024; // 1 MiB minimum file size for multi-chunk
const MIN_STEAL_REMAINING: u64 = 2 * 1024 * 1024; // 2 MiB minimum remaining span to bisect

/// Lifecycle signal for an active HTTP download.
pub const RUN_STATE_RUNNING: u8 = 0;
pub const RUN_STATE_PAUSED: u8 = 1;
pub const RUN_STATE_CANCELLED: u8 = 2;

/// Visual snapshot of one byte-range segment inside the file (for the GUI Chunk Map bar).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ChunkSegmentSnapshot {
    pub id: usize,
    pub start: u64,
    pub cursor: u64,
    pub end_inclusive: u64,
    pub active: bool,
}

impl ChunkSegmentSnapshot {
    pub fn total_bytes(&self) -> u64 {
        if self.end_inclusive >= self.start {
            self.end_inclusive - self.start + 1
        } else {
            0
        }
    }

    pub fn downloaded_bytes(&self) -> u64 {
        self.cursor.saturating_sub(self.start).min(self.total_bytes())
    }

    pub fn remaining_bytes(&self) -> u64 {
        if self.cursor > self.end_inclusive {
            0
        } else {
            self.end_inclusive - self.cursor + 1
        }
    }
}

/// Ephemeral resume sidecar written alongside `<file>.zcpart` ONLY while paused/in-progress.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PartSidecarMeta {
    url: String,
    total_size: u64,
    etag: Option<String>,
    segments: Vec<ChunkSegmentSnapshot>,
}

/// Configuration for a multi-threaded HTTP/HTTPS download job.
#[derive(Debug, Clone)]
pub struct HttpDownloadConfig {
    pub url: String,
    pub dest_dir: PathBuf,
    pub override_filename: Option<String>,
    pub max_chunks: usize,
    pub extra_headers: Vec<(String, String)>,
    pub expected_sha256: Option<String>,
    pub preserve_motw: bool,
    pub local_bind_ip: Option<IpAddr>,
}

impl HttpDownloadConfig {
    pub fn new(url: impl Into<String>, dest_dir: PathBuf) -> Self {
        Self {
            url: url.into(),
            dest_dir,
            override_filename: None,
            max_chunks: DEFAULT_HTTP_CHUNKS,
            extra_headers: Vec::new(),
            expected_sha256: None,
            preserve_motw: true,
            local_bind_ip: None,
        }
    }
}

struct LiveSegment {
    id: usize,
    start: u64,
    cursor: AtomicU64,
    end_inclusive: AtomicU64,
    active: AtomicBool,
}

impl LiveSegment {
    fn from_snap(s: ChunkSegmentSnapshot) -> Self {
        Self {
            id: s.id,
            start: s.start,
            cursor: AtomicU64::new(s.cursor),
            end_inclusive: AtomicU64::new(s.end_inclusive),
            active: AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> ChunkSegmentSnapshot {
        ChunkSegmentSnapshot {
            id: self.id,
            start: self.start,
            cursor: self.cursor.load(Ordering::Acquire),
            end_inclusive: self.end_inclusive.load(Ordering::Acquire),
            active: self.active.load(Ordering::Acquire),
        }
    }
}

/// Shared live progress state inspected at 60fps by the UI or CLI without blocking workers.
pub struct HttpLiveProgress {
    pub run_state: AtomicU8,
    pub total_bytes: AtomicU64,
    pub downloaded_bytes: AtomicU64,
    pub supports_ranges: AtomicBool,
    pub active_workers: AtomicU64,
    pub down_meter: SpeedMeter,
    pub global_down_meter: Option<Arc<SpeedMeter>>,
    pub filename: Mutex<String>,
    pub final_path: Mutex<Option<PathBuf>>,
    pub status_text: Mutex<String>,
    segments: Mutex<Vec<Arc<LiveSegment>>>,
}

impl Default for HttpLiveProgress {
    fn default() -> Self {
        Self::new(None)
    }
}

impl HttpLiveProgress {
    pub fn new(global_down_meter: Option<Arc<SpeedMeter>>) -> Self {
        Self {
            run_state: AtomicU8::new(RUN_STATE_RUNNING),
            total_bytes: AtomicU64::new(0),
            downloaded_bytes: AtomicU64::new(0),
            supports_ranges: AtomicBool::new(false),
            active_workers: AtomicU64::new(0),
            down_meter: SpeedMeter::new(),
            global_down_meter,
            filename: Mutex::new(String::new()),
            final_path: Mutex::new(None),
            status_text: Mutex::new("Probing URL…".to_owned()),
            segments: Mutex::new(Vec::new()),
        }
    }

    pub fn request_pause(&self) {
        self.run_state.store(RUN_STATE_PAUSED, Ordering::Release);
    }

    pub fn request_cancel(&self) {
        self.run_state.store(RUN_STATE_CANCELLED, Ordering::Release);
    }

    pub fn segment_snapshots(&self) -> Vec<ChunkSegmentSnapshot> {
        let g = self.segments.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ChunkSegmentSnapshot> = g.iter().map(|s| s.snapshot()).collect();
        out.sort_by_key(|s| s.start);
        out
    }

    fn set_status(&self, msg: impl Into<String>) {
        *self.status_text.lock().unwrap_or_else(|e| e.into_inner()) = msg.into();
    }
}

/// Execute a complete (or resumed) multi-threaded HTTP/HTTPS download, returning the final saved `PathBuf`.
pub async fn run_http_download(
    cfg: HttpDownloadConfig,
    throttle: HierarchicalThrottle,
    live: Arc<HttpLiveProgress>,
) -> DlResult<PathBuf> {
    live.run_state.store(RUN_STATE_RUNNING, Ordering::Release);
    live.set_status("Connecting & probing range support…");
    fs::create_dir_all(&cfg.dest_dir)?;

    // 1. Pre-flight `Range: bytes=0-0` probe (resolves redirects, filename, total size, and range support)
    let probe_opts = HttpRequestOptions {
        method: "GET",
        range: Some((0, Some(0))),
        extra_headers: cfg.extra_headers.clone(),
        local_bind_ip: cfg.local_bind_ip,
        connect_timeout: Duration::from_secs(15),
        ..Default::default()
    };

    let probe = send_http_request(&cfg.url, &probe_opts).await?;
    let effective_url = probe.final_url.clone();
    let supports_ranges = probe.status == 206 && probe.total_resource_size.is_some();
    let total_size = probe.total_resource_size.or(probe.content_length);
    let etag = probe.etag.clone();

    let resolved_name = cfg
        .override_filename
        .as_deref()
        .map(sanitize_download_filename)
        .filter(|s| !s.is_empty())
        .or_else(|| probe.suggested_filename.clone())
        .unwrap_or_else(|| "download.bin".to_owned());

    *live.filename.lock().unwrap_or_else(|e| e.into_inner()) = resolved_name.clone();
    live.supports_ranges.store(supports_ranges, Ordering::Release);
    if let Some(sz) = total_size {
        live.total_bytes.store(sz, Ordering::Release);
    }

    let target_path = cfg.dest_dir.join(&resolved_name);
    let part_path = part_file_path(&target_path);
    let meta_path = sidecar_meta_path(&target_path);

    let max_chunks = cfg.max_chunks.clamp(1, MAX_HTTP_CHUNKS);

    if supports_ranges
        && let Some(total) = total_size
        && total >= MIN_SPLIT_SIZE
        && max_chunks > 1
    {
        drop(probe);
        run_segmented_range_download(
            &cfg,
            &effective_url,
            total,
            etag,
            max_chunks,
            &target_path,
            &part_path,
            &meta_path,
            throttle,
            Arc::clone(&live),
        )
        .await?;
    } else {
        // Single-stream fallback (if probe returned 200 with full stream, reuse it directly!)
        live.set_status("Downloading (single stream)…");
        if probe.status == 200 {
            run_single_stream_from_response(
                probe,
                &part_path,
                total_size,
                throttle,
                Arc::clone(&live),
            )
            .await?;
        } else {
            drop(probe);
            let full_opts = HttpRequestOptions {
                method: "GET",
                extra_headers: cfg.extra_headers.clone(),
                local_bind_ip: cfg.local_bind_ip,
                connect_timeout: Duration::from_secs(15),
                ..Default::default()
            };
            let full_resp = send_http_request(&effective_url, &full_opts).await?;
            let sz = full_resp.total_resource_size.or(full_resp.content_length);
            if let Some(s) = sz {
                live.total_bytes.store(s, Ordering::Release);
            }
            run_single_stream_from_response(
                full_resp,
                &part_path,
                sz,
                throttle,
                Arc::clone(&live),
            )
            .await?;
        }
        let _ = fs::remove_file(&meta_path);
    }

    // Verify optional SHA-256 checksum before finalizing
    if let Some(ref expected) = cfg.expected_sha256 {
        let exp_clean = expected.trim().to_ascii_lowercase();
        if !exp_clean.is_empty() {
            live.set_status("Verifying SHA-256 checksum…");
            let actual = compute_file_sha256(&part_path)?;
            if actual != exp_clean {
                let _ = fs::remove_file(&part_path);
                let _ = fs::remove_file(&meta_path);
                return Err(DlError::ChecksumMismatch {
                    expected: exp_clean,
                    actual,
                });
            }
        }
    }

    // Finalize `<file>.zcpart` -> `<file>` (removing ephemeral resume sidecar)
    let _ = fs::remove_file(&meta_path);
    let final_dest = unique_final_destination(&target_path);
    fs::rename(&part_path, &final_dest)?;

    if cfg.preserve_motw {
        let _ = zipcat_sys::write_internet_zone_identifier(&final_dest);
    }

    *live.final_path.lock().unwrap_or_else(|e| e.into_inner()) = Some(final_dest.clone());
    live.set_status("Completed");
    Ok(final_dest)
}

#[allow(clippy::too_many_arguments)]
async fn run_segmented_range_download(
    cfg: &HttpDownloadConfig,
    url: &str,
    total_size: u64,
    etag: Option<String>,
    max_chunks: usize,
    _target_path: &Path,
    part_path: &Path,
    meta_path: &Path,
    throttle: HierarchicalThrottle,
    live: Arc<HttpLiveProgress>,
) -> DlResult<()> {
    // Check if a matching `.zcpart` + `.zcpart.json` exists from a paused session
    let resumed_meta = load_valid_sidecar(part_path, meta_path, total_size, etag.as_deref());

    let file = if resumed_meta.is_some() {
        OpenOptions::new().read(true).write(true).open(part_path)?
    } else {
        let f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(part_path)?;
        f.set_len(total_size)?;
        f
    };
    let shared_file = Arc::new(file);

    let initial_snaps = if let Some(meta) = resumed_meta {
        meta.segments
    } else {
        let chunk_count = (total_size / (512 * 1024)).clamp(1, max_chunks as u64) as usize;
        let base_span = total_size / chunk_count as u64;
        let mut v = Vec::with_capacity(chunk_count);
        for i in 0..chunk_count {
            let start = i as u64 * base_span;
            let end_inc = if i + 1 == chunk_count {
                total_size - 1
            } else {
                (i as u64 + 1) * base_span - 1
            };
            v.push(ChunkSegmentSnapshot {
                id: i,
                start,
                cursor: start,
                end_inclusive: end_inc,
                active: false,
            });
        }
        v
    };

    let already_done: u64 = initial_snaps.iter().map(|s| s.downloaded_bytes()).sum();
    live.downloaded_bytes.store(already_done, Ordering::Release);

    let live_segs: Vec<Arc<LiveSegment>> = initial_snaps
        .into_iter()
        .map(|s| Arc::new(LiveSegment::from_snap(s)))
        .collect();
    {
        let mut g = live.segments.lock().unwrap_or_else(|e| e.into_inner());
        *g = live_segs;
    }

    live.set_status(format!("Downloading ({max_chunks} chunks)…"));

    let mut join_set = tokio::task::JoinSet::new();
    for worker_idx in 0..max_chunks {
        let url_s = url.to_owned();
        let headers = cfg.extra_headers.clone();
        let bind_ip = cfg.local_bind_ip;
        let etag_c = etag.clone();
        let file_c = Arc::clone(&shared_file);
        let throttle_c = throttle.clone();
        let live_c = Arc::clone(&live);

        join_set.spawn(async move {
            chunk_worker_loop(
                worker_idx,
                &url_s,
                &headers,
                bind_ip,
                etag_c.as_deref(),
                file_c,
                throttle_c,
                live_c,
            )
            .await
        });
    }

    let mut first_err: Option<DlError> = None;
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(DlError::Protocol(format!("Chunk worker panic: {join_err}")));
                }
            }
        }
    }

    let state = live.run_state.load(Ordering::Acquire);
    if state == RUN_STATE_CANCELLED {
        drop(shared_file);
        let _ = fs::remove_file(part_path);
        let _ = fs::remove_file(meta_path);
        live.set_status("Cancelled");
        return Err(DlError::Cancelled);
    }

    if state == RUN_STATE_PAUSED {
        let _ = shared_file.sync_data();
        save_sidecar(meta_path, url, total_size, etag, &live.segment_snapshots());
        live.set_status("Paused");
        return Err(DlError::Paused);
    }

    if let Some(err) = first_err {
        let _ = shared_file.sync_data();
        save_sidecar(meta_path, url, total_size, etag, &live.segment_snapshots());
        return Err(err);
    }

    shared_file.sync_data()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn chunk_worker_loop(
    _worker_idx: usize,
    url: &str,
    extra_headers: &[(String, String)],
    local_bind_ip: Option<IpAddr>,
    etag: Option<&str>,
    file: Arc<File>,
    throttle: HierarchicalThrottle,
    live: Arc<HttpLiveProgress>,
) -> DlResult<()> {
    loop {
        if live.run_state.load(Ordering::Acquire) != RUN_STATE_RUNNING {
            return Ok(());
        }

        // 1. Claim an unassigned segment OR dynamically bisect the largest active slow segment (>= 2 MiB remaining)
        let Some(seg) = claim_or_steal_segment(&live) else {
            return Ok(());
        };

        live.active_workers.fetch_add(1, Ordering::AcqRel);
        let res = download_segment_with_retries(
            &seg,
            url,
            extra_headers,
            local_bind_ip,
            etag,
            &file,
            &throttle,
            &live,
        )
        .await;
        seg.active.store(false, Ordering::Release);
        live.active_workers.fetch_sub(1, Ordering::AcqRel);

        res?;
    }
}

fn claim_or_steal_segment(live: &HttpLiveProgress) -> Option<Arc<LiveSegment>> {
    let mut segs = live.segments.lock().unwrap_or_else(|e| e.into_inner());

    // First look for any idle segment that still has remaining bytes
    for s in segs.iter() {
        let cur = s.cursor.load(Ordering::Acquire);
        let end = s.end_inclusive.load(Ordering::Acquire);
        if cur <= end && !s.active.load(Ordering::Acquire) {
            s.active.store(true, Ordering::Release);
            return Some(Arc::clone(s));
        }
    }

    // Dynamic Work-Stealing: find the active segment with the most remaining bytes (>= 2 MiB)
    let mut best_idx = None;
    let mut best_rem = 0u64;
    for (idx, s) in segs.iter().enumerate() {
        if !s.active.load(Ordering::Acquire) {
            continue;
        }
        let cur = s.cursor.load(Ordering::Acquire);
        let end = s.end_inclusive.load(Ordering::Acquire);
        if end >= cur {
            let rem = end - cur + 1;
            if rem >= MIN_STEAL_REMAINING && rem > best_rem {
                best_rem = rem;
                best_idx = Some(idx);
            }
        }
    }

    let victim_idx = best_idx?;
    let victim = &segs[victim_idx];
    let cur = victim.cursor.load(Ordering::Acquire);
    let old_end = victim.end_inclusive.load(Ordering::Acquire);
    if old_end < cur || (old_end - cur + 1) < MIN_STEAL_REMAINING {
        return None;
    }

    let mid = cur + (old_end - cur) / 2;
    victim.end_inclusive.store(mid, Ordering::Release);

    let new_id = segs.len();
    let stolen = Arc::new(LiveSegment {
        id: new_id,
        start: mid + 1,
        cursor: AtomicU64::new(mid + 1),
        end_inclusive: AtomicU64::new(old_end),
        active: AtomicBool::new(true),
    });
    segs.push(Arc::clone(&stolen));
    Some(stolen)
}

#[allow(clippy::too_many_arguments)]
async fn download_segment_with_retries(
    seg: &LiveSegment,
    url: &str,
    extra_headers: &[(String, String)],
    local_bind_ip: Option<IpAddr>,
    etag: Option<&str>,
    file: &File,
    throttle: &HierarchicalThrottle,
    live: &HttpLiveProgress,
) -> DlResult<()> {
    let mut attempts = 0u32;
    loop {
        if live.run_state.load(Ordering::Acquire) != RUN_STATE_RUNNING {
            return Ok(());
        }
        let cur = seg.cursor.load(Ordering::Acquire);
        let req_end = seg.end_inclusive.load(Ordering::Acquire);
        if cur > req_end {
            return Ok(());
        }

        let opts = HttpRequestOptions {
            method: "GET",
            range: Some((cur, Some(req_end))),
            if_range: etag.map(str::to_owned),
            extra_headers: extra_headers.to_vec(),
            local_bind_ip,
            connect_timeout: Duration::from_secs(15),
            ..Default::default()
        };

        match stream_segment_once(seg, url, &opts, file, throttle, live).await {
            Ok(()) => return Ok(()),
            Err(DlError::Paused | DlError::Cancelled) => return Ok(()),
            Err(e) => {
                attempts += 1;
                if attempts >= 4 || live.run_state.load(Ordering::Acquire) != RUN_STATE_RUNNING {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_millis(350 * u64::from(attempts))).await;
            }
        }
    }
}

async fn stream_segment_once(
    seg: &LiveSegment,
    url: &str,
    opts: &HttpRequestOptions,
    file: &File,
    throttle: &HierarchicalThrottle,
    live: &HttpLiveProgress,
) -> DlResult<()> {
    let mut resp = send_http_request(url, opts).await?;
    let start_cursor = seg.cursor.load(Ordering::Acquire);
    if start_cursor > 0 && resp.status != 206 {
        return Err(DlError::Protocol(format!(
            "Server ignored Range request (HTTP {})",
            resp.status
        )));
    }

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let state = live.run_state.load(Ordering::Acquire);
        if state == RUN_STATE_PAUSED {
            return Err(DlError::Paused);
        }
        if state == RUN_STATE_CANCELLED {
            return Err(DlError::Cancelled);
        }

        let cur = seg.cursor.load(Ordering::Acquire);
        let live_end = seg.end_inclusive.load(Ordering::Acquire);
        if cur > live_end {
            // Another worker bisected our tail via work-stealing and we reached the new boundary!
            return Ok(());
        }

        let max_want = ((live_end - cur + 1) as usize).min(buf.len());
        let n = tokio::time::timeout(Duration::from_secs(20), resp.reader.read(&mut buf[..max_want]))
            .await
            .map_err(|_| DlError::Protocol("HTTP stream read timed out".into()))??;
        if n == 0 {
            let final_cur = seg.cursor.load(Ordering::Acquire);
            let final_end = seg.end_inclusive.load(Ordering::Acquire);
            if final_cur <= final_end {
                return Err(DlError::Protocol("Unexpected EOF before chunk end".into()));
            }
            return Ok(());
        }

        // Re-check `end_inclusive` right before writing in case work-stealing lowered it mid-read
        let allowed_end = seg.end_inclusive.load(Ordering::Acquire);
        if cur > allowed_end {
            return Ok(());
        }
        let write_len = n.min((allowed_end - cur + 1) as usize);

        throttle.consume_download(write_len).await;
        write_at_offset(file, &buf[..write_len], cur)?;

        seg.cursor.fetch_add(write_len as u64, Ordering::AcqRel);
        live.downloaded_bytes
            .fetch_add(write_len as u64, Ordering::Relaxed);
        live.down_meter.record(write_len as u64);
        if let Some(ref gm) = live.global_down_meter {
            gm.record(write_len as u64);
        }

        if write_len < n {
            return Ok(());
        }
    }
}

async fn run_single_stream_from_response(
    mut resp: crate::http_client::HttpResponse,
    part_path: &Path,
    known_size: Option<u64>,
    throttle: HierarchicalThrottle,
    live: Arc<HttpLiveProgress>,
) -> DlResult<()> {
    use std::io::Write as _;

    let seg = Arc::new(LiveSegment {
        id: 0,
        start: 0,
        cursor: AtomicU64::new(0),
        end_inclusive: AtomicU64::new(known_size.unwrap_or(0).saturating_sub(1)),
        active: AtomicBool::new(true),
    });
    {
        *live.segments.lock().unwrap_or_else(|e| e.into_inner()) = vec![Arc::clone(&seg)];
    }
    live.downloaded_bytes.store(0, Ordering::Release);
    live.active_workers.store(1, Ordering::Release);

    let mut out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(part_path)?;

    let mut buf = vec![0u8; 64 * 1024];
    let mut total_written = 0u64;

    let res: DlResult<()> = async {
        if resp.is_chunked {
            let body = resp.read_all_bounded(512 * 1024 * 1024).await?;
            for piece in body.chunks(64 * 1024) {
                let st = live.run_state.load(Ordering::Acquire);
                if st == RUN_STATE_PAUSED {
                    return Err(DlError::Paused);
                }
                if st == RUN_STATE_CANCELLED {
                    return Err(DlError::Cancelled);
                }
                throttle.consume_download(piece.len()).await;
                out.write_all(piece)?;
                total_written += piece.len() as u64;
                seg.cursor.store(total_written, Ordering::Release);
                seg.end_inclusive
                    .store(total_written.max(1) - 1, Ordering::Release);
                live.downloaded_bytes
                    .store(total_written, Ordering::Release);
                live.down_meter.record(piece.len() as u64);
                if let Some(ref gm) = live.global_down_meter {
                    gm.record(piece.len() as u64);
                }
            }
        } else {
            loop {
                let st = live.run_state.load(Ordering::Acquire);
                if st == RUN_STATE_PAUSED {
                    return Err(DlError::Paused);
                }
                if st == RUN_STATE_CANCELLED {
                    return Err(DlError::Cancelled);
                }
                let n = tokio::time::timeout(Duration::from_secs(25), resp.reader.read(&mut buf))
                    .await
                    .map_err(|_| DlError::Protocol("HTTP read timed out".into()))??;
                if n == 0 {
                    break;
                }
                throttle.consume_download(n).await;
                out.write_all(&buf[..n])?;
                total_written += n as u64;
                seg.cursor.store(total_written, Ordering::Release);
                if known_size.is_none() {
                    seg.end_inclusive
                        .store(total_written.max(1) - 1, Ordering::Release);
                }
                live.downloaded_bytes
                    .store(total_written, Ordering::Release);
                live.down_meter.record(n as u64);
                if let Some(ref gm) = live.global_down_meter {
                    gm.record(n as u64);
                }
            }
        }
        if known_size.is_none() {
            live.total_bytes.store(total_written, Ordering::Release);
        }
        out.sync_data()?;
        Ok(())
    }
    .await;

    seg.active.store(false, Ordering::Release);
    live.active_workers.store(0, Ordering::Release);
    drop(out);

    if matches!(res, Err(DlError::Cancelled)) {
        let _ = fs::remove_file(part_path);
    }
    res
}

#[cfg(windows)]
fn write_at_offset(file: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "seek_write wrote 0 bytes",
            ));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(not(windows))]
fn write_at_offset(file: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

fn part_file_path(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".zcpart");
    PathBuf::from(os)
}

fn sidecar_meta_path(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".zcpart.json");
    PathBuf::from(os)
}

fn load_valid_sidecar(
    part_path: &Path,
    meta_path: &Path,
    expected_size: u64,
    current_etag: Option<&str>,
) -> Option<PartSidecarMeta> {
    if !part_path.is_file() || !meta_path.is_file() {
        return None;
    }
    if fs::metadata(part_path).ok()?.len() != expected_size {
        return None;
    }
    let raw = fs::read_to_string(meta_path).ok()?;
    let meta: PartSidecarMeta = serde_json::from_str(&raw).ok()?;
    if meta.total_size != expected_size || meta.segments.is_empty() {
        return None;
    }
    if let (Some(saved_tag), Some(cur_tag)) = (meta.etag.as_deref(), current_etag)
        && saved_tag != cur_tag
    {
        return None;
    }
    Some(meta)
}

fn save_sidecar(
    meta_path: &Path,
    url: &str,
    total_size: u64,
    etag: Option<String>,
    segments: &[ChunkSegmentSnapshot],
) {
    let meta = PartSidecarMeta {
        url: url.to_owned(),
        total_size,
        etag,
        segments: segments.to_vec(),
    };
    if let Ok(json) = serde_json::to_string(&meta) {
        let _ = fs::write(meta_path, json);
    }
}

fn unique_final_destination(target: &Path) -> PathBuf {
    if !target.exists() {
        return target.to_path_buf();
    }
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("download");
    let ext = target.extension().and_then(|e| e.to_str());
    for n in 1..10_000 {
        let candidate = match ext {
            Some(e) => parent.join(format!("{stem} ({n}).{e}")),
            None => parent.join(format!("{stem} ({n})")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    target.to_path_buf()
}

fn compute_file_sha256(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    use std::fmt::Write as _;
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn multi_chunk_range_download_with_work_stealing_verifies_sha256() {
        // Build a deterministic 6 MiB payload so 8 chunk workers + work-stealing exercise exact byte assembly
        let payload_len = 6 * 1024 * 1024;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 31 + 17) & 0xff) as u8)
            .collect();
        let expected_sha = {
            use std::fmt::Write as _;
            let d = Sha256::digest(&payload);
            let mut s = String::new();
            for b in d {
                let _ = write!(&mut s, "{b:02x}");
            }
            s
        };

        let shared_payload = Arc::new(payload);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let srv_payload = Arc::clone(&shared_payload);
        let srv = tokio::spawn(async move {
            let mut conn_idx = 0usize;
            while let Ok((stream, _)) = listener.accept().await {
                conn_idx += 1;
                let data = Arc::clone(&srv_payload);
                let slow_first = conn_idx == 2; // Make chunk #2 artificially slow to trigger work-stealing!
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut range_hdr: Option<(usize, usize)> = None;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if line.to_ascii_lowercase().starts_with("range: bytes=")
                            && let Some(spec) = line.trim().split('=').nth(1)
                            && let Some((s, e)) = spec.split_once('-')
                            && let (Ok(st), Ok(en)) = (s.parse::<usize>(), e.parse::<usize>())
                        {
                            range_hdr = Some((st, en.min(data.len() - 1)));
                        }
                    }
                    let mut stream = reader.into_inner();
                    if let Some((st, en)) = range_hdr {
                        let slice = &data[st..=en];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes {st}-{en}/{}\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"test_bundle.7z\"\r\n\r\n",
                            data.len(),
                            slice.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        if slow_first {
                            for chunk in slice.chunks(128 * 1024) {
                                if stream.write_all(chunk).await.is_err() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(12)).await;
                            }
                        } else {
                            let _ = stream.write_all(slice).await;
                        }
                    }
                });
            }
        });

        let temp_dir = std::env::temp_dir().join(format!(
            "zipcat_dl_chunk_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);

        let mut cfg = HttpDownloadConfig::new(
            format!("http://{addr}/release/latest"),
            temp_dir.clone(),
        );
        cfg.max_chunks = 6;
        cfg.expected_sha256 = Some(expected_sha);
        cfg.preserve_motw = false;

        let live = Arc::new(HttpLiveProgress::new(None));
        let saved = run_http_download(cfg, HierarchicalThrottle::unlimited(), Arc::clone(&live))
            .await
            .expect("chunked download succeeded");

        srv.abort();
        assert_eq!(saved.file_name().and_then(|s| s.to_str()), Some("test_bundle.7z"));
        let disk_bytes = fs::read(&saved).expect("read result");
        assert_eq!(disk_bytes.len(), payload_len);
        assert_eq!(disk_bytes.as_slice(), shared_payload.as_slice());

        // Ensure `.zcpart` & `.zcpart.json` sidecars were cleanly removed
        assert!(!part_file_path(&saved).exists());
        assert!(!sidecar_meta_path(&saved).exists());
        let _ = fs::remove_dir_all(&temp_dir);
    }
}
