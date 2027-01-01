use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::thread;

use aether_proto::{
    AgentId, AuditCheckpointRecord, AuditEntryView, AuditVerifyResult, MAX_FRAME_BYTES,
};
use rusqlite::types::Value;
use rusqlite::types::ValueRef;
use rusqlite::{params, params_from_iter, Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};

use crate::config::read_private_file_0600;
use crate::migrations::{
    check_existing_user_version_ro, migrate_audit_db, verify_quick_check, AUDIT_SCHEMA_VERSION,
};
use crate::{enforce_sqlite_sidecar_0600, open_sqlite_0600};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const AUDIT_CHANNEL_CAPACITY: usize = 1024;
pub const MAX_AUDIT_EXPORT_LIMIT: usize = 5000;
pub const MAX_AUDIT_EXPORT_BYTES: usize = 768 * 1024;
pub const MAX_HMAC_KEY_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("audit writer channel closed")]
    Closed,
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit task join error: {0}")]
    Join(String),
    #[error("audit initialization error: {0}")]
    Init(String),
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub timestamp_ms: i64,
    pub agent_id: Option<AgentId>,
    pub actor_uid: u32,
    pub event_type: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Default)]
pub struct AuditQueryParams {
    pub agent_id: Option<AgentId>,
    pub event_type: Option<String>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    pub after_seq: Option<i64>,
    pub limit: usize,
}

/// Deterministic length-prefixed column SHA-256 hash per the AetherOS spec:
/// `prev_hash|seq|timestamp_ms|agent_id_or_empty|actor_uid|event_type|len:payload_json`.
pub fn compute_entry_hash(
    prev_hash: &str,
    seq: i64,
    timestamp_ms: i64,
    agent_id: Option<&str>,
    actor_uid: u32,
    event_type: &str,
    payload_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    let aid = agent_id.unwrap_or("");
    let header = format!(
        "{prev_hash}|{seq}|{timestamp_ms}|{aid}|{actor_uid}|{event_type}|{}:",
        payload_json.len()
    );
    hasher.update(header.as_bytes());
    hasher.update(payload_json.as_bytes());
    hex::encode(hasher.finalize())
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256_bytes(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    hex::encode(hmac_sha256_bytes(key, message))
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn compute_checkpoint_anchor(
    last_seq: i64,
    tip_hash: &str,
    hmac_key: Option<&[u8]>,
) -> (&'static str, String) {
    let msg = format!("{last_seq}|{tip_hash}");
    if let Some(key) = hmac_key {
        ("hmac-sha256", hmac_sha256_hex(key, msg.as_bytes()))
    } else {
        let digest = Sha256::digest(msg.as_bytes());
        ("sha256", hex::encode(digest))
    }
}

enum AuditCommand {
    Append {
        entry: AuditEntry,
        ack: Option<oneshot::Sender<Result<i64, AuditError>>>,
        retry_later: bool,
    },
    Checkpoint {
        created_at_ms: i64,
        ack: oneshot::Sender<Result<AuditCheckpointRecord, AuditError>>,
    },
    BackupTo {
        dest: PathBuf,
        ack: oneshot::Sender<Result<(), AuditError>>,
    },
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

fn run_writer_loop(
    db_path: PathBuf,
    hmac_key: Option<Vec<u8>>,
    init_tx: oneshot::Sender<Result<(), AuditError>>,
    mut rx: mpsc::Receiver<AuditCommand>,
) {
    let conn_res = (|| -> Result<(Connection, i64, String), AuditError> {
        check_existing_user_version_ro(&db_path, "audit.db", AUDIT_SCHEMA_VERSION)
            .map_err(|e| AuditError::Init(e.to_string()))?;
        let conn = open_sqlite_0600(&db_path)?;
        conn.execute_batch("PRAGMA synchronous = FULL;")?;
        verify_quick_check(&conn, "audit.db").map_err(|e| AuditError::Init(e.to_string()))?;
        migrate_audit_db(&conn).map_err(|e| AuditError::Init(e.to_string()))?;
        enforce_sqlite_sidecar_0600(&db_path);
        let tip: Option<(i64, String)> = conn
            .query_row(
                "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (last_seq, last_hash) = tip.unwrap_or_else(|| (0, GENESIS_HASH.to_string()));
        Ok((conn, last_seq, last_hash))
    })();

    let (conn, mut last_seq, mut last_hash) = match conn_res {
        Ok(state) => {
            let _ = init_tx.send(Ok(()));
            state
        }
        Err(err) => {
            let _ = init_tx.send(Err(err));
            return;
        }
    };

    // Entries that could not be written but must not be lost, oldest first.
    let mut unwritten: VecDeque<AuditEntry> = VecDeque::new();

    while let Some(cmd) = rx.blocking_recv() {
        while let Some(entry) = unwritten.front() {
            let Ok((seq, hash)) = append_single(&conn, last_seq, &last_hash, entry) else {
                break;
            };
            last_seq = seq;
            last_hash = hash;
            enforce_sqlite_sidecar_0600(&db_path);
            tracing::info!(event_type = %entry.event_type, "wrote an audit entry that failed before");
            unwritten.pop_front();
        }

        match cmd {
            AuditCommand::Append {
                entry,
                ack,
                retry_later,
            } => {
                let res = append_single(&conn, last_seq, &last_hash, &entry);
                match res {
                    Ok((new_seq, new_hash)) => {
                        last_seq = new_seq;
                        last_hash = new_hash;
                        enforce_sqlite_sidecar_0600(&db_path);
                        if let Some(tx) = ack {
                            let _ = tx.send(Ok(new_seq));
                        }
                    }
                    Err(err) => {
                        tracing::error!(error = %err, event_type = %entry.event_type, "audit append failed");
                        if let Some(tx) = ack {
                            let _ = tx.send(Err(err));
                        }
                        if retry_later {
                            unwritten.push_back(entry);
                        }
                    }
                }
            }
            AuditCommand::Checkpoint { created_at_ms, ack } => {
                let res = insert_checkpoint(
                    &conn,
                    created_at_ms,
                    last_seq,
                    &last_hash,
                    hmac_key.as_deref(),
                );
                if res.is_ok() {
                    enforce_sqlite_sidecar_0600(&db_path);
                }
                let _ = ack.send(res);
            }
            AuditCommand::BackupTo { dest, ack } => {
                let res = match dest.to_str() {
                    Some(s) => conn
                        .execute("VACUUM INTO ?1", params![s])
                        .map(|_| ())
                        .map_err(AuditError::Sqlite),
                    None => Err(AuditError::Init("backup path is not valid UTF-8".into())),
                };
                let _ = ack.send(res);
            }
            AuditCommand::Flush(tx) => {
                let _ = tx.send(());
            }
            AuditCommand::Shutdown(tx) => {
                let _ = tx.send(());
                break;
            }
        }
    }
}

fn append_single(
    conn: &Connection,
    last_seq: i64,
    last_hash: &str,
    entry: &AuditEntry,
) -> Result<(i64, String), AuditError> {
    let payload_json = serde_json::to_string(&entry.payload)?;
    let agent_id_str = entry.agent_id.map(|id| id.to_string());

    conn.execute_batch("BEGIN IMMEDIATE")?;
    let tx_res = (|| -> Result<(i64, String), AuditError> {
        let seq = last_seq + 1;
        let entry_hash = compute_entry_hash(
            last_hash,
            seq,
            entry.timestamp_ms,
            agent_id_str.as_deref(),
            entry.actor_uid,
            &entry.event_type,
            &payload_json,
        );
        conn.execute(
            "INSERT INTO audit_events (seq, timestamp_ms, agent_id, actor_uid, event_type, payload_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                seq,
                entry.timestamp_ms,
                agent_id_str,
                entry.actor_uid,
                entry.event_type,
                payload_json,
                last_hash,
                entry_hash,
            ],
        )?;
        conn.execute_batch("COMMIT")?;
        Ok((seq, entry_hash))
    })();

    if tx_res.is_err() {
        let _ = conn.execute_batch("ROLLBACK");
    }
    tx_res
}

fn insert_checkpoint(
    conn: &Connection,
    created_at_ms: i64,
    last_seq: i64,
    tip_hash: &str,
    hmac_key: Option<&[u8]>,
) -> Result<AuditCheckpointRecord, AuditError> {
    let (anchor_alg, anchor_hex) = compute_checkpoint_anchor(last_seq, tip_hash, hmac_key);
    conn.execute(
        "INSERT INTO audit_checkpoints (created_at_ms, last_seq, tip_hash, anchor_alg, anchor_hex)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![created_at_ms, last_seq, tip_hash, anchor_alg, anchor_hex],
    )?;
    let checkpoint_id = conn.last_insert_rowid();
    Ok(AuditCheckpointRecord {
        checkpoint_id,
        created_at_ms,
        last_seq,
        tip_hash: tip_hash.to_string(),
        anchor_alg: anchor_alg.to_string(),
        anchor_hex,
    })
}

/// Handle to the dedicated single-writer `audit.db` MPSC actor thread.
#[derive(Clone)]
pub struct AuditActor {
    tx: mpsc::Sender<AuditCommand>,
    db_path: PathBuf,
    hmac_key: Option<Vec<u8>>,
}

impl AuditActor {
    /// Opens `audit.db` without an HMAC checkpoint key.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::open_with_hmac_key(db_path, None)
    }

    /// Opens `audit.db`, optionally loading an exact-`0o600` HMAC key file via `O_NOFOLLOW`.
    pub fn open_with_hmac_key(
        db_path: impl AsRef<Path>,
        hmac_key_path: Option<&Path>,
    ) -> Result<Self, AuditError> {
        let hmac_key = match hmac_key_path {
            Some(kp) => {
                let bytes = read_private_file_0600(kp, MAX_HMAC_KEY_BYTES, "audit HMAC key")
                    .map_err(|e| AuditError::Init(e.to_string()))?;
                if bytes.is_empty() {
                    return Err(AuditError::Init("audit HMAC key file is empty".to_string()));
                }
                Some(bytes)
            }
            None => None,
        };

        let db_path = db_path.as_ref().to_path_buf();
        let (tx, rx) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
        let (init_tx, init_rx) = oneshot::channel();
        let thread_path = db_path.clone();
        let thread_key = hmac_key.clone();

        thread::Builder::new()
            .name("aetherd-audit".to_string())
            .spawn(move || run_writer_loop(thread_path, thread_key, init_tx, rx))
            .map_err(|e| AuditError::Init(format!("spawn audit thread: {e}")))?;

        init_rx
            .blocking_recv()
            .map_err(|_| AuditError::Init("audit writer exited before ready".to_string()))??;

        Ok(Self {
            tx,
            db_path,
            hmac_key,
        })
    }

    pub fn has_hmac_key(&self) -> bool {
        self.hmac_key.is_some()
    }

    pub(crate) fn hmac_key(&self) -> Option<&[u8]> {
        self.hmac_key.as_deref()
    }

    pub async fn log_critical(&self, entry: AuditEntry) -> Result<i64, AuditError> {
        self.append(entry, false).await
    }

    /// Like `log_critical`, for a revoke or kill. Those are already in force, so if the entry can't
    /// be written now, it is kept and written before the next one.
    pub async fn log_critical_or_retry_later(&self, entry: AuditEntry) -> Result<i64, AuditError> {
        self.append(entry, true).await
    }

    async fn append(&self, entry: AuditEntry, retry_later: bool) -> Result<i64, AuditError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(AuditCommand::Append {
                entry,
                ack: Some(ack_tx),
                retry_later,
            })
            .await
            .map_err(|_| AuditError::Closed)?;
        ack_rx.await.map_err(|_| AuditError::Closed)?
    }

    pub async fn log_normal(&self, entry: AuditEntry) -> Result<(), AuditError> {
        self.tx
            .send(AuditCommand::Append {
                entry,
                ack: None,
                retry_later: false,
            })
            .await
            .map_err(|_| AuditError::Closed)
    }

    pub async fn checkpoint(
        &self,
        created_at_ms: i64,
    ) -> Result<AuditCheckpointRecord, AuditError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(AuditCommand::Checkpoint {
                created_at_ms,
                ack: ack_tx,
            })
            .await
            .map_err(|_| AuditError::Closed)?;
        ack_rx.await.map_err(|_| AuditError::Closed)?
    }

    pub async fn backup_to(&self, dest: PathBuf) -> Result<(), AuditError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(AuditCommand::BackupTo { dest, ack: ack_tx })
            .await
            .map_err(|_| AuditError::Closed)?;
        ack_rx.await.map_err(|_| AuditError::Closed)?
    }

    /// Waits until the entries sent so far have been handled, and retries those that are kept.
    pub async fn flush(&self) -> Result<(), AuditError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(AuditCommand::Flush(tx))
            .await
            .map_err(|_| AuditError::Closed)?;
        rx.await.map_err(|_| AuditError::Closed)
    }

    pub async fn shutdown(&self) -> Result<(), AuditError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(AuditCommand::Shutdown(tx))
            .await
            .map_err(|_| AuditError::Closed)?;
        rx.await.map_err(|_| AuditError::Closed)
    }

    pub async fn health_check(&self) -> bool {
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || {
            let Ok(conn) = open_read_only(&db_path) else {
                return false;
            };
            conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
                .map(|v| v == 1)
                .unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    }

    pub async fn tail(&self, limit: usize) -> Result<Vec<AuditEntryView>, AuditError> {
        self.flush().await?;
        let db_path = self.db_path.clone();
        let limit_i64 = limit.min(i64::MAX as usize) as i64;
        tokio::task::spawn_blocking(move || read_tail_sync(&db_path, limit_i64))
            .await
            .map_err(|e| AuditError::Join(e.to_string()))?
    }

    pub async fn export_jsonl(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<(String, u64, Option<i64>, bool), AuditError> {
        self.flush().await?;
        if limit == 0 {
            return Ok((String::new(), 0, None, false));
        }
        let capped_limit = limit.clamp(1, MAX_AUDIT_EXPORT_LIMIT);
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || export_jsonl_sync(&db_path, after_seq, capped_limit))
            .await
            .map_err(|e| AuditError::Join(e.to_string()))?
    }

    /// Executes a filtered read-only audit query with zero writes or chain mutations.
    /// Callers are responsible for validating query parameters and calling `flush()` first.
    pub async fn query_events(
        &self,
        params: AuditQueryParams,
    ) -> Result<(Vec<AuditEntryView>, bool, Option<i64>), AuditError> {
        if params.limit == 0 {
            return Ok((Vec::new(), false, None));
        }
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || query_events_sync(&db_path, &params))
            .await
            .map_err(|e| AuditError::Join(e.to_string()))?
    }

    pub async fn verify_chain(&self) -> Result<AuditVerifyResult, AuditError> {
        self.verify_chain_with_tip(None).await
    }

    pub async fn verify_chain_with_tip(
        &self,
        expected_tip: Option<(i64, String)>,
    ) -> Result<AuditVerifyResult, AuditError> {
        self.flush().await?;
        let db_path = self.db_path.clone();
        let hmac_key = self.hmac_key.clone();
        tokio::task::spawn_blocking(move || {
            verify_chain_sync(&db_path, hmac_key.as_deref(), expected_tip.as_ref())
        })
        .await
        .map_err(|e| AuditError::Join(e.to_string()))?
    }
}

fn open_read_only(db_path: &Path) -> Result<Connection, AuditError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    Ok(conn)
}

fn row_to_audit_entry_view(row: &rusqlite::Row<'_>) -> Result<AuditEntryView, rusqlite::Error> {
    let seq: i64 = row.get(0)?;
    let timestamp_ms: i64 = row.get(1)?;
    let agent_id_opt: Option<String> = row.get(2)?;
    let actor_uid: u32 = row.get(3)?;
    let event_type: String = row.get(4)?;
    let payload_json: String = row.get(5)?;
    let prev_hash: String = row.get(6)?;
    let entry_hash: String = row.get(7)?;
    let agent_id = agent_id_opt
        .as_deref()
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .map(AgentId);
    let payload = serde_json::from_str::<serde_json::Value>(&payload_json)
        .unwrap_or(serde_json::Value::String(payload_json));
    Ok(AuditEntryView {
        seq,
        timestamp_ms,
        agent_id,
        actor_uid,
        event_type,
        payload,
        prev_hash,
        entry_hash,
    })
}

fn read_tail_sync(db_path: &Path, limit: i64) -> Result<Vec<AuditEntryView>, AuditError> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    let conn = open_read_only(db_path)?;
    conn.execute_batch("BEGIN DEFERRED")?;
    let res = (|| -> Result<Vec<AuditEntryView>, AuditError> {
        let mut stmt = conn.prepare(
            "SELECT seq, timestamp_ms, agent_id, actor_uid, event_type, payload_json, prev_hash, entry_hash
             FROM audit_events
             ORDER BY seq DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], row_to_audit_entry_view)?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        entries.reverse();
        Ok(entries)
    })();
    let _ = conn.execute_batch("COMMIT");
    res
}

fn export_jsonl_sync(
    db_path: &Path,
    after_seq: i64,
    limit: usize,
) -> Result<(String, u64, Option<i64>, bool), AuditError> {
    let conn = open_read_only(db_path)?;
    conn.execute_batch("BEGIN DEFERRED")?;
    let res = (|| -> Result<(String, u64, Option<i64>, bool), AuditError> {
        let mut stmt = conn.prepare(
            "SELECT seq, timestamp_ms, agent_id, actor_uid, event_type, payload_json, prev_hash, entry_hash
             FROM audit_events
             WHERE seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
        )?;
        let fetch_limit = (limit as i64).saturating_add(1);
        let mut rows = stmt.query(params![after_seq, fetch_limit])?;
        let mut out = String::new();
        let mut count = 0u64;
        let mut last_seq: Option<i64> = None;
        let mut truncated = false;

        while let Some(row) = rows.next()? {
            if count as usize >= limit {
                truncated = true;
                break;
            }
            let view = row_to_audit_entry_view(row)?;
            let seq = view.seq;
            let line = serde_json::to_string(&view)?;
            let extra = line.len() + usize::from(!out.is_empty());
            if out.len().saturating_add(extra) > MAX_AUDIT_EXPORT_BYTES {
                truncated = true;
                break;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&line);
            count += 1;
            last_seq = Some(seq);
        }

        Ok((out, count, last_seq, truncated))
    })();
    let _ = conn.execute_batch("COMMIT");
    res
}

fn query_events_sync(
    db_path: &Path,
    query: &AuditQueryParams,
) -> Result<(Vec<AuditEntryView>, bool, Option<i64>), AuditError> {
    if query.limit == 0 {
        return Ok((Vec::new(), false, None));
    }
    let max_single_bytes = MAX_FRAME_BYTES.saturating_sub(4096);
    let conn = open_read_only(db_path)?;
    conn.execute_batch("BEGIN DEFERRED")?;
    let res = (|| -> Result<(Vec<AuditEntryView>, bool, Option<i64>), AuditError> {
        let mut sql = String::from(
            "SELECT seq, timestamp_ms, agent_id, actor_uid, event_type, payload_json, prev_hash, entry_hash
             FROM audit_events",
        );
        let mut clauses: Vec<&'static str> = Vec::new();
        let mut bind: Vec<Value> = Vec::new();

        if let Some(aid) = query.agent_id {
            clauses.push("agent_id = ?");
            bind.push(Value::Text(aid.to_string()));
        }
        if let Some(ref et) = query.event_type {
            clauses.push("event_type = ?");
            bind.push(Value::Text(et.clone()));
        }
        if let Some(since) = query.since_ms {
            clauses.push("timestamp_ms >= ?");
            bind.push(Value::Integer(since));
        }
        if let Some(until) = query.until_ms {
            clauses.push("timestamp_ms <= ?");
            bind.push(Value::Integer(until));
        }
        if let Some(after) = query.after_seq {
            clauses.push("seq > ?");
            bind.push(Value::Integer(after));
        }
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY seq ASC LIMIT ?");
        let fetch_limit = (query.limit.min(i64::MAX as usize) as i64).saturating_add(1);
        bind.push(Value::Integer(fetch_limit));

        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(params_from_iter(bind))?;

        let mut entries = Vec::new();
        let mut used_bytes = 0usize;
        let mut last_seq: Option<i64> = None;
        let mut truncated = false;

        while let Some(row) = rows.next()? {
            if entries.len() >= query.limit {
                truncated = true;
                break;
            }
            let view = row_to_audit_entry_view(row)?;
            let seq = view.seq;
            let serialized_len = serde_json::to_string(&view)?.len();
            let extra = serialized_len.saturating_add(usize::from(!entries.is_empty()));
            if used_bytes.saturating_add(extra) > MAX_AUDIT_EXPORT_BYTES {
                if entries.is_empty() {
                    if serialized_len <= max_single_bytes {
                        last_seq = Some(seq);
                        entries.push(view);
                        truncated = true;
                        break;
                    }
                    return Err(AuditError::Init(format!(
                        "single audit entry seq {seq} exceeds max response frame size ({serialized_len} > {max_single_bytes})"
                    )));
                }
                truncated = true;
                break;
            }
            used_bytes = used_bytes.saturating_add(extra);
            last_seq = Some(seq);
            entries.push(view);
        }

        Ok((entries, truncated, last_seq))
    })();
    let _ = conn.execute_batch("COMMIT");
    res
}

fn val_i64(row: &rusqlite::Row<'_>, idx: usize, col: &str) -> Result<i64, String> {
    match row.get_ref(idx).map_err(|e| format!("{col}: {e}"))? {
        ValueRef::Integer(v) => Ok(v),
        other => Err(format!(
            "column '{col}' expected INTEGER, found {:?}",
            other.data_type()
        )),
    }
}

fn val_text<'a>(row: &'a rusqlite::Row<'a>, idx: usize, col: &str) -> Result<&'a str, String> {
    match row.get_ref(idx).map_err(|e| format!("{col}: {e}"))? {
        ValueRef::Text(b) => std::str::from_utf8(b)
            .map_err(|e| format!("column '{col}' contains invalid UTF-8: {e}")),
        other => Err(format!(
            "column '{col}' expected TEXT, found {:?}",
            other.data_type()
        )),
    }
}

fn val_opt_text<'a>(
    row: &'a rusqlite::Row<'a>,
    idx: usize,
    col: &str,
) -> Result<Option<&'a str>, String> {
    match row.get_ref(idx).map_err(|e| format!("{col}: {e}"))? {
        ValueRef::Null => Ok(None),
        ValueRef::Text(b) => std::str::from_utf8(b)
            .map(Some)
            .map_err(|e| format!("column '{col}' contains invalid UTF-8: {e}")),
        other => Err(format!(
            "column '{col}' expected TEXT or NULL, found {:?}",
            other.data_type()
        )),
    }
}

pub(crate) fn verify_chain_on_conn(
    conn: &Connection,
    hmac_key: Option<&[u8]>,
    expected_tip: Option<&(i64, String)>,
) -> Result<(AuditVerifyResult, u64), AuditError> {
    conn.execute_batch("BEGIN DEFERRED")?;
    let mut checkpoints_checked: u64 = 0;
    let res = (|| -> Result<AuditVerifyResult, AuditError> {
        let mut stmt = conn.prepare(
            "SELECT seq, timestamp_ms, agent_id, actor_uid, event_type, payload_json, prev_hash, entry_hash
             FROM audit_events
             ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut expected_seq: i64 = 1;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut checked: u64 = 0;
        let mut seq_hashes: HashMap<i64, String> = HashMap::new();

        while let Some(row) = rows.next()? {
            checked += 1;
            let seq = match val_i64(row, 0, "seq") {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(expected_seq),
                        reason: Some(reason),
                    });
                }
            };
            let timestamp_ms = match val_i64(row, 1, "timestamp_ms") {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(seq),
                        reason: Some(reason),
                    });
                }
            };
            let agent_id_opt = match val_opt_text(row, 2, "agent_id") {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(seq),
                        reason: Some(reason),
                    });
                }
            };
            let actor_uid_i64 = match val_i64(row, 3, "actor_uid") {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(seq),
                        reason: Some(reason),
                    });
                }
            };
            let actor_uid = match u32::try_from(actor_uid_i64) {
                Ok(v) => v,
                Err(_) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(seq),
                        reason: Some(format!("actor_uid out of u32 range: {actor_uid_i64}")),
                    });
                }
            };
            let event_type = match val_text(row, 4, "event_type") {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(seq),
                        reason: Some(reason),
                    });
                }
            };
            let payload_json = match val_text(row, 5, "payload_json") {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(seq),
                        reason: Some(reason),
                    });
                }
            };
            let prev_hash = match val_text(row, 6, "prev_hash") {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(seq),
                        reason: Some(reason),
                    });
                }
            };
            let entry_hash = match val_text(row, 7, "entry_hash") {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(seq),
                        reason: Some(reason),
                    });
                }
            };

            if seq != expected_seq {
                return Ok(AuditVerifyResult {
                    valid: false,
                    checked_entries: checked,
                    first_corrupt_seq: Some(seq),
                    reason: Some(format!("expected seq {expected_seq}, found {seq}")),
                });
            }
            if let Err(e) = serde_json::from_str::<serde_json::Value>(payload_json) {
                return Ok(AuditVerifyResult {
                    valid: false,
                    checked_entries: checked,
                    first_corrupt_seq: Some(seq),
                    reason: Some(format!("malformed payload_json: {e}")),
                });
            }
            if prev_hash != expected_prev {
                return Ok(AuditVerifyResult {
                    valid: false,
                    checked_entries: checked,
                    first_corrupt_seq: Some(seq),
                    reason: Some("prev_hash mismatch".to_string()),
                });
            }
            let computed = compute_entry_hash(
                prev_hash,
                seq,
                timestamp_ms,
                agent_id_opt,
                actor_uid,
                event_type,
                payload_json,
            );
            if entry_hash != computed {
                return Ok(AuditVerifyResult {
                    valid: false,
                    checked_entries: checked,
                    first_corrupt_seq: Some(seq),
                    reason: Some("entry_hash mismatch".to_string()),
                });
            }

            seq_hashes.insert(seq, entry_hash.to_string());
            expected_seq += 1;
            expected_prev = entry_hash.to_string();
        }
        drop(rows);
        drop(stmt);

        let tip_seq = expected_seq - 1;
        let tip_hash = expected_prev;

        // Verify audit_checkpoints table if it exists (dynamic ValueRef guard per N3).
        let has_checkpoints: bool = conn
            .query_row(
                "SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'audit_checkpoints'",
                [],
                |r| r.get(0),
            )?;
        if !has_checkpoints && hmac_key.is_some() {
            return Ok(AuditVerifyResult {
                valid: false,
                checked_entries: checked,
                first_corrupt_seq: Some(tip_seq),
                reason: Some(
                    "audit_checkpoints table missing while HMAC key is configured".to_string(),
                ),
            });
        }
        if has_checkpoints {
            let mut cp_stmt = conn.prepare(
                "SELECT checkpoint_id, created_at_ms, last_seq, tip_hash, anchor_alg, anchor_hex
                 FROM audit_checkpoints
                 ORDER BY checkpoint_id ASC",
            )?;
            let mut cp_rows = cp_stmt.query([])?;
            while let Some(row) = cp_rows.next()? {
                let cp_id = match val_i64(row, 0, "checkpoint_id") {
                    Ok(v) => v,
                    Err(reason) => {
                        return Ok(AuditVerifyResult {
                            valid: false,
                            checked_entries: checked,
                            first_corrupt_seq: Some(tip_seq),
                            reason: Some(format!("audit_checkpoints tamper: {reason}")),
                        });
                    }
                };
                if let Err(reason) = val_i64(row, 1, "created_at_ms") {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(tip_seq),
                        reason: Some(format!("checkpoint {cp_id} tamper: {reason}")),
                    });
                }
                let cp_last_seq = match val_i64(row, 2, "last_seq") {
                    Ok(v) => v,
                    Err(reason) => {
                        return Ok(AuditVerifyResult {
                            valid: false,
                            checked_entries: checked,
                            first_corrupt_seq: Some(tip_seq),
                            reason: Some(format!("checkpoint {cp_id} tamper: {reason}")),
                        });
                    }
                };
                let cp_tip_hash = match val_text(row, 3, "tip_hash") {
                    Ok(v) => v,
                    Err(reason) => {
                        return Ok(AuditVerifyResult {
                            valid: false,
                            checked_entries: checked,
                            first_corrupt_seq: Some(cp_last_seq),
                            reason: Some(format!("checkpoint {cp_id} tamper: {reason}")),
                        });
                    }
                };
                let cp_alg = match val_text(row, 4, "anchor_alg") {
                    Ok(v) => v,
                    Err(reason) => {
                        return Ok(AuditVerifyResult {
                            valid: false,
                            checked_entries: checked,
                            first_corrupt_seq: Some(cp_last_seq),
                            reason: Some(format!("checkpoint {cp_id} tamper: {reason}")),
                        });
                    }
                };
                let cp_anchor = match val_text(row, 5, "anchor_hex") {
                    Ok(v) => v,
                    Err(reason) => {
                        return Ok(AuditVerifyResult {
                            valid: false,
                            checked_entries: checked,
                            first_corrupt_seq: Some(cp_last_seq),
                            reason: Some(format!("checkpoint {cp_id} tamper: {reason}")),
                        });
                    }
                };

                // Ensure anchored tip matches event chain history.
                let tip_matches = if cp_last_seq == 0 {
                    cp_tip_hash == GENESIS_HASH
                } else {
                    seq_hashes.get(&cp_last_seq).map(String::as_str) == Some(cp_tip_hash)
                };
                if !tip_matches {
                    return Ok(AuditVerifyResult {
                        valid: false,
                        checked_entries: checked,
                        first_corrupt_seq: Some(cp_last_seq),
                        reason: Some(format!(
                            "checkpoint {cp_id} tip_hash mismatch at seq {cp_last_seq}"
                        )),
                    });
                }

                match cp_alg {
                    "hmac-sha256" => {
                        let Some(key) = hmac_key else {
                            return Ok(AuditVerifyResult {
                                valid: false,
                                checked_entries: checked,
                                first_corrupt_seq: Some(cp_last_seq),
                                reason: Some(format!(
                                    "checkpoint {cp_id} uses hmac-sha256 but no HMAC key is loaded"
                                )),
                            });
                        };
                        let (_, expected) =
                            compute_checkpoint_anchor(cp_last_seq, cp_tip_hash, Some(key));
                        if !ct_eq_str(cp_anchor, &expected) {
                            return Ok(AuditVerifyResult {
                                valid: false,
                                checked_entries: checked,
                                first_corrupt_seq: Some(cp_last_seq),
                                reason: Some(format!("checkpoint {cp_id} HMAC mismatch")),
                            });
                        }
                    }
                    "sha256" => {
                        if hmac_key.is_some() {
                            return Ok(AuditVerifyResult {
                                valid: false,
                                checked_entries: checked,
                                first_corrupt_seq: Some(cp_last_seq),
                                reason: Some(format!(
                                    "checkpoint {cp_id} downgrade to sha256 while HMAC key is loaded"
                                )),
                            });
                        }
                        let (_, expected) =
                            compute_checkpoint_anchor(cp_last_seq, cp_tip_hash, None);
                        if !ct_eq_str(cp_anchor, &expected) {
                            return Ok(AuditVerifyResult {
                                valid: false,
                                checked_entries: checked,
                                first_corrupt_seq: Some(cp_last_seq),
                                reason: Some(format!("checkpoint {cp_id} sha256 anchor mismatch")),
                            });
                        }
                    }
                    other => {
                        return Ok(AuditVerifyResult {
                            valid: false,
                            checked_entries: checked,
                            first_corrupt_seq: Some(cp_last_seq),
                            reason: Some(format!(
                                "checkpoint {cp_id} invalid anchor_alg '{other}'"
                            )),
                        });
                    }
                }
                checkpoints_checked += 1;
            }
        }

        // Optional out-of-band expected tip verification.
        if let Some((exp_seq, exp_hash)) = expected_tip {
            if tip_seq != *exp_seq || tip_hash != *exp_hash {
                return Ok(AuditVerifyResult {
                    valid: false,
                    checked_entries: checked,
                    first_corrupt_seq: Some(*exp_seq),
                    reason: Some(format!(
                        "expected tip ({exp_seq}, {exp_hash}) does not match actual tip ({tip_seq}, {tip_hash})"
                    )),
                });
            }
        }

        Ok(AuditVerifyResult {
            valid: true,
            checked_entries: checked,
            first_corrupt_seq: None,
            reason: None,
        })
    })();
    let _ = conn.execute_batch("COMMIT");
    res.map(|v| (v, checkpoints_checked))
}

pub(crate) fn verify_chain_sync(
    db_path: &Path,
    hmac_key: Option<&[u8]>,
    expected_tip: Option<&(i64, String)>,
) -> Result<AuditVerifyResult, AuditError> {
    let conn = open_read_only(db_path)?;
    verify_chain_on_conn(&conn, hmac_key, expected_tip).map(|(r, _)| r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn mk_entry(event_type: &str, payload: serde_json::Value, ts: i64) -> AuditEntry {
        AuditEntry {
            timestamp_ms: ts,
            agent_id: None,
            actor_uid: 1000,
            event_type: event_type.to_string(),
            payload,
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vectors() {
        // Test Case 1
        let k1 = [0x0bu8; 20];
        let d1 = b"Hi There";
        assert_eq!(
            hmac_sha256_hex(&k1, d1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2 (Jefe)
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 6 (key > 64-byte block size)
        let k6 = [0xaau8; 131];
        let d6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hmac_sha256_hex(&k6, d6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[tokio::test]
    async fn append_tail_verify_and_resume_across_restart() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("audit.db");

        {
            let actor = tokio::task::spawn_blocking({
                let db = db.clone();
                move || AuditActor::open(&db)
            })
            .await
            .unwrap()
            .unwrap();

            let s1 = actor
                .log_critical(mk_entry("DaemonStarted", serde_json::json!({"v": 1}), 10))
                .await
                .unwrap();
            assert_eq!(s1, 1);
            actor
                .log_normal(mk_entry("AgentSpawned", serde_json::json!({"n": "a"}), 20))
                .await
                .unwrap();
            let s3 = actor
                .log_critical(mk_entry("CapGranted", serde_json::json!({"k": "v"}), 30))
                .await
                .unwrap();
            assert_eq!(s3, 3);

            let tail = actor.tail(2).await.unwrap();
            assert_eq!(tail.len(), 2);
            assert_eq!(tail[0].seq, 2);
            assert_eq!(tail[1].seq, 3);

            let v = actor.verify_chain().await.unwrap();
            assert!(v.valid);
            assert_eq!(v.checked_entries, 3);
            assert_eq!(v.first_corrupt_seq, None);

            actor.shutdown().await.unwrap();
        }

        let actor2 = tokio::task::spawn_blocking({
            let db = db.clone();
            move || AuditActor::open(&db)
        })
        .await
        .unwrap()
        .unwrap();
        let s4 = actor2
            .log_critical(mk_entry("ToolExec", serde_json::json!({"ok": true}), 40))
            .await
            .unwrap();
        assert_eq!(s4, 4);
        let v2 = actor2.verify_chain().await.unwrap();
        assert!(v2.valid);
        assert_eq!(v2.checked_entries, 4);
        actor2.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn kept_entries_are_written_before_the_next_one() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("audit.db");
        let actor = tokio::task::spawn_blocking({
            let db = db.clone();
            move || AuditActor::open(&db)
        })
        .await
        .unwrap()
        .unwrap();
        let entry = |event_type: &str, ts| mk_entry(event_type, serde_json::json!({}), ts);

        let other = Connection::open(&db).unwrap();
        other
            .execute_batch(
                "CREATE TRIGGER full_disk BEFORE INSERT ON audit_events
                 BEGIN SELECT RAISE(ABORT, 'simulated full disk'); END;",
            )
            .unwrap();
        for (kind, ts) in [("AgentRevoked", 10), ("CapRevoked", 20)] {
            let res = actor.log_critical_or_retry_later(entry(kind, ts)).await;
            assert!(res.is_err());
        }
        // Other entries are not kept: their caller refuses the operation instead.
        assert!(actor.log_critical(entry("FsRead", 30)).await.is_err());
        actor.flush().await.unwrap();

        other.execute_batch("DROP TRIGGER full_disk;").unwrap();
        let seq = actor.log_critical(entry("ToolExec", 40)).await.unwrap();
        assert_eq!(seq, 3);
        let written: Vec<_> = actor
            .tail(10)
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.event_type, e.timestamp_ms))
            .collect();
        assert_eq!(
            written,
            [
                ("AgentRevoked".to_string(), 10),
                ("CapRevoked".to_string(), 20),
                ("ToolExec".to_string(), 40),
            ]
        );
        assert!(actor.verify_chain().await.unwrap().valid);
        actor.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn detects_payload_tamper_malformed_json_seq_gap_and_type_tamper() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("audit.db");

        let actor = tokio::task::spawn_blocking({
            let db = db.clone();
            move || AuditActor::open(&db)
        })
        .await
        .unwrap()
        .unwrap();

        for i in 1..=3 {
            actor
                .log_critical(mk_entry("Ev", serde_json::json!({"i": i}), i * 100))
                .await
                .unwrap();
        }
        assert!(actor.verify_chain().await.unwrap().valid);

        // N3 dynamic type tamper in audit_events (BLOB instead of TEXT) returns valid: false.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE audit_events SET payload_json = X'deadbeef' WHERE seq = 3",
                [],
            )
            .unwrap();
        }
        let v_type = actor.verify_chain().await.unwrap();
        assert!(!v_type.valid);
        assert_eq!(v_type.first_corrupt_seq, Some(3));

        // Tamper payload_json on seq 2 (valid JSON, wrong hash).
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE audit_events SET payload_json = ?1 WHERE seq = 2",
                params![r#"{"i":999}"#],
            )
            .unwrap();
        }
        let v = actor.verify_chain().await.unwrap();
        assert!(!v.valid);
        assert_eq!(v.first_corrupt_seq, Some(2));

        // Malformed JSON on seq 1.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE audit_events SET payload_json = ?1 WHERE seq = 1",
                params!["{not-json"],
            )
            .unwrap();
        }
        let v_mal = actor.verify_chain().await.unwrap();
        assert!(!v_mal.valid);
        assert_eq!(v_mal.first_corrupt_seq, Some(1));

        // Delete seq 1 to introduce a contiguous-seq gap.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute("DELETE FROM audit_events WHERE seq = 1", [])
                .unwrap();
        }
        let v_gap = actor.verify_chain().await.unwrap();
        assert!(!v_gap.valid);
        assert_eq!(v_gap.first_corrupt_seq, Some(2));

        actor.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn checkpoint_hmac_downgrade_missing_key_type_tamper_and_export() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("audit.db");
        let key_path = dir.path().join("hmac.key");
        std::fs::write(&key_path, b"super-secret-hmac-key-32bytes!!!").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let cp = {
            let db_c = db.clone();
            let kp = key_path.clone();
            let actor = tokio::task::spawn_blocking(move || {
                AuditActor::open_with_hmac_key(&db_c, Some(&kp))
            })
            .await
            .unwrap()
            .unwrap();

            actor
                .log_critical(mk_entry("E1", serde_json::json!({"a": 1}), 100))
                .await
                .unwrap();
            let cp = actor.checkpoint(200).await.unwrap();
            assert_eq!(cp.anchor_alg, "hmac-sha256");
            assert_eq!(cp.last_seq, 1);

            assert!(actor.verify_chain().await.unwrap().valid);
            assert!(
                actor
                    .verify_chain_with_tip(Some((cp.last_seq, cp.tip_hash.clone())))
                    .await
                    .unwrap()
                    .valid
            );
            assert!(
                !actor
                    .verify_chain_with_tip(Some((cp.last_seq, "deadbeef".into())))
                    .await
                    .unwrap()
                    .valid
            );

            // Export JSONL
            let (empty, count0, last0, trunc0) = actor.export_jsonl(0, 0).await.unwrap();
            assert!(empty.is_empty());
            assert_eq!(count0, 0);
            assert_eq!(last0, None);
            assert!(!trunc0);

            let (jsonl, count, last, trunc) = actor.export_jsonl(0, 10).await.unwrap();
            assert_eq!(count, 1);
            assert_eq!(last, Some(1));
            assert!(!trunc);
            let parsed: AuditEntryView = serde_json::from_str(&jsonl).unwrap();
            assert_eq!(parsed.seq, 1);

            actor.shutdown().await.unwrap();
            cp
        };

        // Reopen WITHOUT key -> must fail closed on hmac-sha256 checkpoint.
        {
            let db_c = db.clone();
            let actor_nokey = tokio::task::spawn_blocking(move || AuditActor::open(&db_c))
                .await
                .unwrap()
                .unwrap();
            let v = actor_nokey.verify_chain().await.unwrap();
            assert!(!v.valid);
            assert_eq!(v.first_corrupt_seq, Some(cp.last_seq));
            actor_nokey.shutdown().await.unwrap();
        }

        // Insert downgraded 'sha256' checkpoint and reopen WITH key -> must fail closed.
        {
            let conn = Connection::open(&db).unwrap();
            let (_, sha_hex) = compute_checkpoint_anchor(cp.last_seq, &cp.tip_hash, None);
            conn.execute(
                "INSERT INTO audit_checkpoints (created_at_ms, last_seq, tip_hash, anchor_alg, anchor_hex)
                 VALUES (300, ?1, ?2, 'sha256', ?3)",
                params![cp.last_seq, cp.tip_hash, sha_hex],
            )
            .unwrap();
        }
        {
            let db_c = db.clone();
            let kp = key_path.clone();
            let actor_key = tokio::task::spawn_blocking(move || {
                AuditActor::open_with_hmac_key(&db_c, Some(&kp))
            })
            .await
            .unwrap()
            .unwrap();
            assert!(!actor_key.verify_chain().await.unwrap().valid);

            // N3 dynamic type tamper on audit_checkpoints returns valid: false.
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "UPDATE audit_checkpoints SET anchor_hex = X'abcd' WHERE checkpoint_id = 1",
                [],
            )
            .unwrap();
            assert!(!actor_key.verify_chain().await.unwrap().valid);
            actor_key.shutdown().await.unwrap();
        }
    }

    #[test]
    fn length_prefixed_hash_is_deterministic_and_unambiguous() {
        let h1 = compute_entry_hash(GENESIS_HASH, 1, 100, None, 1000, "A|B", "c");
        let h2 = compute_entry_hash(GENESIS_HASH, 1, 100, None, 1000, "A|B", "c");
        assert_eq!(h1, h2);
        let h3 = compute_entry_hash(GENESIS_HASH, 1, 100, None, 1000, "A", "B|c");
        assert_ne!(h1, h3);
    }

    #[tokio::test]
    async fn query_events_filters_limit_pagination_and_preserves_chain() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("audit.db");
        let actor = tokio::task::spawn_blocking({
            let db = db.clone();
            move || AuditActor::open(&db)
        })
        .await
        .unwrap()
        .unwrap();

        let a1 = AgentId::new();
        let a2 = AgentId::new();
        for (aid, ev, ts) in [
            (Some(a1), "Spawn", 100),
            (Some(a2), "Spawn", 200),
            (Some(a1), "Exec", 300),
            (None, "SecretStored", 400),
            (Some(a1), "Exec", 500),
        ] {
            actor
                .log_critical(AuditEntry {
                    timestamp_ms: ts,
                    agent_id: aid,
                    actor_uid: 1000,
                    event_type: ev.to_string(),
                    payload: serde_json::json!({"ts": ts}),
                })
                .await
                .unwrap();
        }
        actor.flush().await.unwrap();
        let before = std::fs::read(&db).unwrap();

        // limit == 0 returns empty immediately.
        let (e0, t0, l0) = actor
            .query_events(AuditQueryParams {
                limit: 0,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(e0.is_empty());
        assert!(!t0);
        assert_eq!(l0, None);

        // Filter by agent_id + event_type + time window.
        let (e1, t1, l1) = actor
            .query_events(AuditQueryParams {
                agent_id: Some(a1),
                event_type: Some("Exec".into()),
                since_ms: Some(250),
                until_ms: Some(450),
                after_seq: None,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(e1.len(), 1);
        assert_eq!(e1[0].seq, 3);
        assert!(!t1);
        assert_eq!(l1, Some(3));

        // Pagination via limit + after_seq.
        let (p1, tp1, lp1) = actor
            .query_events(AuditQueryParams {
                limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(p1.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2]);
        assert!(tp1);
        assert_eq!(lp1, Some(2));

        let (p2, tp2, lp2) = actor
            .query_events(AuditQueryParams {
                after_seq: lp1,
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(p2.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3, 4, 5]);
        assert!(!tp2);
        assert_eq!(lp2, Some(5));

        // Verify zero file mutation and intact hash chain.
        assert_eq!(std::fs::read(&db).unwrap(), before);
        let v = actor.verify_chain().await.unwrap();
        assert!(v.valid);
        assert_eq!(v.checked_entries, 5);
        actor.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn query_events_byte_cap_and_oversized_first_row() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("audit.db");
        let actor = tokio::task::spawn_blocking({
            let db = db.clone();
            move || AuditActor::open(&db)
        })
        .await
        .unwrap()
        .unwrap();

        // Two 450 KiB entries: together exceed MAX_AUDIT_EXPORT_BYTES (768 KiB).
        let medium = "x".repeat(450 * 1024);
        actor
            .log_critical(mk_entry("Big", serde_json::json!({"d": medium}), 10))
            .await
            .unwrap();
        actor
            .log_critical(mk_entry("Big", serde_json::json!({"d": medium}), 20))
            .await
            .unwrap();
        // Single 800 KiB entry (> 768 KiB, <= MAX_FRAME_BYTES - 4096): admitted alone with truncated=true.
        let large = "y".repeat(800 * 1024);
        actor
            .log_critical(mk_entry("Huge", serde_json::json!({"d": large}), 30))
            .await
            .unwrap();
        // Single > (MAX_FRAME_BYTES - 4096) entry: returns AuditError.
        let too_large = "z".repeat(MAX_FRAME_BYTES);
        actor
            .log_critical(mk_entry("TooHuge", serde_json::json!({"d": too_large}), 40))
            .await
            .unwrap();
        actor.flush().await.unwrap();

        let (e1, t1, l1) = actor
            .query_events(AuditQueryParams {
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(e1.len(), 1);
        assert_eq!(e1[0].seq, 1);
        assert!(t1);
        assert_eq!(l1, Some(1));

        // Advancing past seq 2 hits the 800 KiB row as first row -> admitted with truncated=true.
        let (e3, t3, l3) = actor
            .query_events(AuditQueryParams {
                after_seq: Some(2),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(e3.len(), 1);
        assert_eq!(e3[0].seq, 3);
        assert!(t3);
        assert_eq!(l3, Some(3));

        // Advancing past seq 3 hits the oversized row as first row -> AuditError.
        let err = actor
            .query_events(AuditQueryParams {
                after_seq: Some(3),
                limit: 10,
                ..Default::default()
            })
            .await
            .expect_err("row exceeding MAX_FRAME_BYTES - 4096 must error");
        assert!(err.to_string().contains("exceeds max response frame size"));

        assert!(actor.verify_chain().await.unwrap().valid);
        actor.shutdown().await.unwrap();
    }
}
