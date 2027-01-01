//! High-level non-blocking `NetManager` bridging the background `tokio` I/O reactor,
//! active SSH/SFTP & FTP/FTPS sessions, Dual-Pane same-server cloning, remote `.zip`
//! sparse Central-Directory browsing, and the Multi-Threaded `TransferManager`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use zipcat_core::ArchiveSummary;
use zipcat_core::archive::{list_zip_from_reader, preview_zip_from_reader};
use zipcat_core::crypto::Passphrase;
use zipcat_core::fs_nav::format_preview_bytes;

use crate::ftp_driver::FtpConnection;
use crate::known_hosts::KnownHostsStore;
use crate::sftp_driver::{SparseRemoteSftpReader, SshConnection};
use crate::transfer::{TransferManager, TransferRequest};
use crate::types::{
    NetError, NetResult, ProtocolKind, RemoteEntry, ServerIdentity, ServerSideOpReport,
    SiteProfile, normalize_remote_path,
};

pub type SessionId = u64;

/// Polymorphic live connection shared across one or both Dual-Pane views and worker threads.
pub enum RemoteConnection {
    Ssh(Arc<SshConnection>),
    Ftp(Arc<FtpConnection>),
}

impl RemoteConnection {
    pub fn site(&self) -> &SiteProfile {
        match self {
            Self::Ssh(s) => &s.site,
            Self::Ftp(f) => &f.site,
        }
    }

    pub fn protocol(&self) -> ProtocolKind {
        self.site().protocol
    }

    pub fn identity(&self) -> ServerIdentity {
        self.site().identity()
    }

    pub async fn initial_dir(&self) -> String {
        let configured = self.site().default_remote_dir.trim();
        if !configured.is_empty() && configured != "/" {
            return normalize_remote_path(configured);
        }
        match self {
            Self::Ssh(s) => s.canonicalize(".").await.unwrap_or_else(|_| "/".to_owned()),
            Self::Ftp(f) => f.pwd().await.unwrap_or_else(|_| "/".to_owned()),
        }
    }

    pub async fn list_dir(&self, remote_dir: &str) -> NetResult<Vec<RemoteEntry>> {
        match self {
            Self::Ssh(s) => s.list_dir(remote_dir).await,
            Self::Ftp(f) => f.list_dir(remote_dir).await,
        }
    }

    pub async fn mkdir_all(&self, remote_dir: &str) -> NetResult<()> {
        match self {
            Self::Ssh(s) => s.mkdir_all(remote_dir).await,
            Self::Ftp(f) => f.mkdir_all(remote_dir).await,
        }
    }

    pub async fn remove_recursive(&self, path: &str, is_dir: bool) -> NetResult<()> {
        match self {
            Self::Ssh(s) => s.remove_recursive(path, is_dir).await,
            Self::Ftp(f) => f.remove_recursive(path, is_dir).await,
        }
    }

    pub async fn read_preview(&self, path: &str, max_bytes: usize) -> NetResult<Vec<u8>> {
        match self {
            Self::Ssh(s) => s.read_preview(path, max_bytes).await,
            Self::Ftp(f) => f.read_preview(path, max_bytes).await,
        }
    }

    pub async fn server_side_move(
        &self,
        sources: &[String],
        dest_dir: &str,
    ) -> NetResult<ServerSideOpReport> {
        match self {
            Self::Ssh(s) => s.server_side_move(sources, dest_dir).await,
            Self::Ftp(f) => f.server_side_move(sources, dest_dir).await,
        }
    }

    pub async fn server_side_copy(
        &self,
        sources: &[String],
        dest_dir: &str,
    ) -> NetResult<ServerSideOpReport> {
        match self {
            Self::Ssh(s) => s.server_side_copy(sources, dest_dir).await,
            Self::Ftp(f) => f.server_side_copy(sources, dest_dir).await,
        }
    }

    pub async fn disconnect(&self) {
        match self {
            Self::Ssh(s) => s.disconnect().await,
            Self::Ftp(f) => f.disconnect().await,
        }
    }
}

/// Asynchronous events emitted from `NetManager` back to `zipcat-gui`.
pub enum NetUiEvent {
    Connected {
        session_id: SessionId,
        target_secondary_pane: bool,
        site: SiteProfile,
        remote_dir: String,
        items: Vec<RemoteEntry>,
    },
    ConnectFailed {
        target_secondary_pane: bool,
        site: SiteProfile,
        error: NetError,
    },
    DirListed {
        session_id: SessionId,
        target_secondary_pane: bool,
        remote_dir: String,
        result: NetResult<Vec<RemoteEntry>>,
    },
    RemoteZipOpened {
        session_id: SessionId,
        target_secondary_pane: bool,
        remote_zip_path: String,
        remote_zip_size: u64,
        result: Result<ArchiveSummary, String>,
    },
    OperationDone {
        message: String,
        refresh_panes: bool,
    },
    OperationFailed {
        error: String,
    },
}

pub struct NetManager {
    runtime: tokio::runtime::Runtime,
    pub known_hosts: Arc<KnownHostsStore>,
    pub transfers: Arc<TransferManager>,
    next_session_id: AtomicU64,
    sessions: Arc<Mutex<HashMap<SessionId, Arc<RemoteConnection>>>>,
    ui_tx: mpsc::Sender<NetUiEvent>,
    ui_rx: Mutex<mpsc::Receiver<NetUiEvent>>,
}

impl NetManager {
    pub fn new() -> Self {
        #[allow(deprecated)]
        {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("zipcat-net-io")
            .enable_all()
            .build()
            .expect("initialize zipcat-net tokio runtime");

        let transfers = TransferManager::new(runtime.handle().clone());
        let (ui_tx, ui_rx) = mpsc::channel();

        Self {
            runtime,
            known_hosts: Arc::new(KnownHostsStore::load_default()),
            transfers,
            next_session_id: AtomicU64::new(1),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            ui_tx,
            ui_rx: Mutex::new(ui_rx),
        }
    }

    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.runtime.handle().clone()
    }

    pub fn drain_events(&self) -> Vec<NetUiEvent> {
        let mut out = Vec::new();
        if let Ok(rx) = self.ui_rx.lock() {
            while let Ok(ev) = rx.try_recv() {
                out.push(ev);
            }
        }
        out
    }

    pub fn get_connection(&self, session_id: SessionId) -> Option<Arc<RemoteConnection>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .cloned()
    }

    /// Returns `true` if `sess_a` and `sess_b` are either the exact same `SessionId`
    /// OR point to the exact same `(protocol_family, host, port, username)` endpoint!
    /// When `true`, Dual-Pane Copy/Move runs **server-side instantaneously** without
    /// downloading or uploading files locally.
    pub fn are_same_server(&self, sess_a: SessionId, sess_b: SessionId) -> bool {
        if sess_a == sess_b {
            return self.get_connection(sess_a).is_some();
        }
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let (Some(a), Some(b)) = (guard.get(&sess_a), guard.get(&sess_b)) else {
            return false;
        };
        a.identity() == b.identity()
    }

    /// Connect synchronously (used by `zc net` CLI commands).
    pub fn connect_blocking(&self, site: SiteProfile) -> NetResult<(SessionId, Arc<RemoteConnection>)> {
        let kh = Arc::clone(&self.known_hosts);
        let conn = self.runtime.block_on(async move {
            if site.protocol.is_ssh_family() {
                Ok::<RemoteConnection, NetError>(RemoteConnection::Ssh(
                    SshConnection::connect(site, kh).await?,
                ))
            } else {
                Ok(RemoteConnection::Ftp(FtpConnection::connect(site).await?))
            }
        })?;
        let arc_conn = Arc::new(conn);
        let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::clone(&arc_conn));
        Ok((id, arc_conn))
    }

    /// Connect asynchronously from the GUI, listing the initial directory automatically.
    pub fn connect_async(
        &self,
        site: SiteProfile,
        explicit_dir: Option<String>,
        target_secondary_pane: bool,
    ) {
        // Reuse existing live connection if already authenticated to the exact same server!
        let existing = {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .find(|(_, c)| {
                    c.identity() == site.identity() && c.protocol() == site.protocol
                })
                .map(|(id, c)| (*id, Arc::clone(c)))
        };

        let tx = self.ui_tx.clone();
        if let Some((session_id, conn)) = existing {
            self.runtime.spawn(async move {
                let dir = match explicit_dir {
                    Some(d) if !d.trim().is_empty() => normalize_remote_path(&d),
                    _ => conn.initial_dir().await,
                };
                match conn.list_dir(&dir).await {
                    Ok(items) => {
                        let _ = tx.send(NetUiEvent::Connected {
                            session_id,
                            target_secondary_pane,
                            site: conn.site().clone(),
                            remote_dir: dir,
                            items,
                        });
                    }
                    Err(error) => {
                        let _ = tx.send(NetUiEvent::ConnectFailed {
                            target_secondary_pane,
                            site,
                            error,
                        });
                    }
                }
            });
            return;
        }

        let kh = Arc::clone(&self.known_hosts);
        let sessions = Arc::clone(&self.sessions);
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let site_on_panic = site.clone();
        let tx_panic = tx.clone();

        let join = self.runtime.spawn(async move {
            let conn_res = if site.protocol.is_ssh_family() {
                SshConnection::connect(site.clone(), kh)
                    .await
                    .map(RemoteConnection::Ssh)
            } else {
                FtpConnection::connect(site.clone())
                    .await
                    .map(RemoteConnection::Ftp)
            };

            match conn_res {
                Ok(conn) => {
                    let conn = Arc::new(conn);
                    let dir = match explicit_dir {
                        Some(d) if !d.trim().is_empty() => normalize_remote_path(&d),
                        _ => conn.initial_dir().await,
                    };
                    match conn.list_dir(&dir).await {
                        Ok(items) => {
                            sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(session_id, Arc::clone(&conn));
                            let _ = tx.send(NetUiEvent::Connected {
                                session_id,
                                target_secondary_pane,
                                site,
                                remote_dir: dir,
                                items,
                            });
                        }
                        Err(error) => {
                            let _ = tx.send(NetUiEvent::ConnectFailed {
                                target_secondary_pane,
                                site,
                                error,
                            });
                        }
                    }
                }
                Err(error) => {
                    let _ = tx.send(NetUiEvent::ConnectFailed {
                        target_secondary_pane,
                        site,
                        error,
                    });
                }
            }
        });
        self.runtime.spawn(async move {
            if let Err(err) = join.await
                && err.is_panic()
            {
                let err_val = if site_on_panic.protocol.is_ssh_family() {
                    NetError::Ssh("Internal driver error during SSH handshake".into())
                } else {
                    NetError::Ftp("Internal driver error during FTP/FTPS handshake".into())
                };
                let _ = tx_panic.send(NetUiEvent::ConnectFailed {
                    target_secondary_pane,
                    site: site_on_panic,
                    error: err_val,
                });
            }
        });
    }

    pub fn list_dir_async(
        &self,
        session_id: SessionId,
        remote_dir: String,
        target_secondary_pane: bool,
    ) {
        let Some(conn) = self.get_connection(session_id) else {
            return;
        };
        let tx = self.ui_tx.clone();
        let clean = normalize_remote_path(&remote_dir);
        self.runtime.spawn(async move {
            let result = conn.list_dir(&clean).await;
            let _ = tx.send(NetUiEvent::DirListed {
                session_id,
                target_secondary_pane,
                remote_dir: clean,
                result,
            });
        });
    }

    pub fn mkdir_async(&self, session_id: SessionId, new_dir_path: String) {
        let Some(conn) = self.get_connection(session_id) else {
            return;
        };
        let tx = self.ui_tx.clone();
        self.runtime.spawn(async move {
            match conn.mkdir_all(&new_dir_path).await {
                Ok(()) => {
                    let _ = tx.send(NetUiEvent::OperationDone {
                        message: format!("Created remote folder {new_dir_path}"),
                        refresh_panes: true,
                    });
                }
                Err(e) => {
                    let _ = tx.send(NetUiEvent::OperationFailed {
                        error: e.to_string(),
                    });
                }
            }
        });
    }

    pub fn delete_entries_async(&self, session_id: SessionId, entries: Vec<RemoteEntry>) {
        let Some(conn) = self.get_connection(session_id) else {
            return;
        };
        let tx = self.ui_tx.clone();
        self.runtime.spawn(async move {
            let count = entries.len();
            for entry in entries {
                if let Err(e) = conn.remove_recursive(&entry.full_path, entry.is_dir).await {
                    let _ = tx.send(NetUiEvent::OperationFailed {
                        error: format!("Delete {} failed: {e}", entry.name),
                    });
                    return;
                }
            }
            let _ = tx.send(NetUiEvent::OperationDone {
                message: format!("Deleted {count} remote item(s)"),
                refresh_panes: true,
            });
        });
    }

    /// Execute an **instantaneous server-side Copy or Move** when both Dual-Pane views
    /// point to the same remote server—without downloading or uploading locally!
    pub fn execute_server_side_transfer(
        &self,
        session_id: SessionId,
        sources: Vec<RemoteEntry>,
        remote_dest_dir: String,
        is_move: bool,
    ) {
        let Some(conn) = self.get_connection(session_id) else {
            return;
        };
        let tx = self.ui_tx.clone();
        let transfers = Arc::clone(&self.transfers);
        self.runtime.spawn(async move {
            let paths: Vec<String> = sources.iter().map(|s| s.full_path.clone()).collect();
            let res = if is_move {
                conn.server_side_move(&paths, &remote_dest_dir).await
            } else {
                conn.server_side_copy(&paths, &remote_dest_dir).await
            };

            match res {
                Ok(report) => {
                    let verb = if is_move { "Moved" } else { "Copied" };
                    let _ = tx.send(NetUiEvent::OperationDone {
                        message: format!(
                            "{verb} {} item(s) instantly on server ({})",
                            report.items_affected, report.method_used
                        ),
                        refresh_panes: true,
                    });
                }
                Err(NetError::ServerSideUnsupported(_)) if !is_move => {
                    // Enqueue into the multi-threaded transfer manager as an in-memory server relay
                    transfers.enqueue(TransferRequest::RemoteRelay {
                        src_conn: Arc::clone(&conn),
                        dst_conn: Arc::clone(&conn),
                        entries: sources,
                        remote_dest_dir,
                    });
                    let _ = tx.send(NetUiEvent::OperationDone {
                        message: "Server lacks native remote-copy extension — streaming in-memory via Transfer Manager".into(),
                        refresh_panes: false,
                    });
                }
                Err(e) => {
                    let _ = tx.send(NetUiEvent::OperationFailed {
                        error: e.to_string(),
                    });
                }
            }
        });
    }

    /// Spawn a non-blocking 8 KiB preview fetch for the Inspector panel.
    pub fn spawn_remote_preview(
        &self,
        session_id: SessionId,
        remote_path: String,
        total_size: u64,
        max_bytes: usize,
    ) -> Option<mpsc::Receiver<String>> {
        let conn = self.get_connection(session_id)?;
        let (tx, rx) = mpsc::channel();
        self.runtime.spawn(async move {
            let text = match conn.read_preview(&remote_path, max_bytes).await {
                Ok(bytes) => format_preview_bytes(&bytes, total_size),
                Err(e) => format!("Remote preview unavailable: {e}"),
            };
            let _ = tx.send(text);
        });
        Some(rx)
    }

    /// Browse a remote `.zip` archive over SFTP in milliseconds via sparse `64 KiB`
    /// Central-Directory range reads (without downloading the entire archive!).
    pub fn open_remote_zip_async(
        &self,
        session_id: SessionId,
        remote_zip_path: String,
        remote_zip_size: u64,
        target_secondary_pane: bool,
    ) {
        let Some(conn) = self.get_connection(session_id) else {
            return;
        };
        let RemoteConnection::Ssh(ssh) = conn.as_ref() else {
            let _ = self.ui_tx.send(NetUiEvent::OperationFailed {
                error: "Direct remote ZIP range-browsing requires SFTP/SSH; download the archive to inspect over FTP.".into(),
            });
            return;
        };
        let ssh_c = Arc::clone(ssh);
        let rt = self.runtime.handle().clone();
        let tx = self.ui_tx.clone();

        std::thread::spawn(move || {
            let zip_for_reader = remote_zip_path.clone();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let reader = SparseRemoteSftpReader::new(
                    rt,
                    ssh_c,
                    zip_for_reader,
                    remote_zip_size,
                );
                list_zip_from_reader(reader).map_err(|e| e.to_string())
            }))
            .unwrap_or_else(|_| Err("Remote ZIP stream encountered an internal error".into()));
            let _ = tx.send(NetUiEvent::RemoteZipOpened {
                session_id,
                target_secondary_pane,
                remote_zip_path,
                remote_zip_size,
                result,
            });
        });
    }

    /// Preview a single entry inside a remote `.zip` archive using sparse range reads.
    pub fn spawn_remote_zip_entry_preview(
        &self,
        session_id: SessionId,
        remote_zip_path: String,
        remote_zip_size: u64,
        entry_path: String,
        passphrase: Option<Passphrase>,
        max_bytes: usize,
    ) -> Option<mpsc::Receiver<String>> {
        let conn = self.get_connection(session_id)?;
        let RemoteConnection::Ssh(ssh) = conn.as_ref() else {
            return None;
        };
        let ssh_c = Arc::clone(ssh);
        let rt = self.runtime.handle().clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let reader = SparseRemoteSftpReader::new(rt, ssh_c, remote_zip_path, remote_zip_size);
            let text = preview_zip_from_reader(reader, &entry_path, passphrase.as_ref(), max_bytes)
                .unwrap_or_else(|e| format!("Preview unavailable: {e}"));
            let _ = tx.send(text);
        });
        Some(rx)
    }

    pub fn disconnect_session(&self, session_id: SessionId) {
        let removed = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&session_id);
        if let Some(conn) = removed {
            self.runtime.spawn(async move {
                conn.disconnect().await;
            });
        }
    }
}

impl Default for NetManager {
    fn default() -> Self {
        Self::new()
    }
}
