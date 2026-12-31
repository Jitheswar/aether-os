use std::path::{Path, PathBuf};
use std::thread;

use aether_proto::{AgentId, AuditEntryView, AuditVerifyResult};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};

use crate::{enforce_sqlite_sidecar_0600, open_sqlite_0600};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const AUDIT_CHANNEL_CAPACITY: usize = 1024;

const AUDIT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS audit_events (
    seq           INTEGER PRIMARY KEY,
    timestamp_ms  INTEGER NOT NULL,
    agent_id      TEXT,
    actor_uid     INTEGER NOT NULL,
    event_type    TEXT NOT NULL,
    payload_json  TEXT NOT NULL,
    prev_hash     TEXT NOT NULL,
    entry_hash    TEXT NOT NULL
);
";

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

enum AuditCommand {
    Append {
        entry: AuditEntry,
        ack: Option<oneshot::Sender<Result<i64, AuditError>>>,
    },
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

fn run_writer_loop(
    db_path: PathBuf,
    init_tx: oneshot::Sender<Result<(), AuditError>>,
    mut rx: mpsc::Receiver<AuditCommand>,
) {
    let conn_res = (|| -> Result<(Connection, i64, String), AuditError> {
        let conn = open_sqlite_0600(&db_path)?;
        conn.execute_batch("PRAGMA synchronous = FULL;")?;
        conn.execute_batch(AUDIT_SCHEMA)?;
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

    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            AuditCommand::Append { entry, ack } => {
                let res = append_single(&conn, last_seq, &last_hash, &entry);
                match res {
                    Ok((new_seq, new_hash)) => {
                        // Advance cached chain tip ONLY after COMMIT succeeds.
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
                    }
                }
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

/// Handle to the dedicated single-writer `audit.db` MPSC actor thread.
#[derive(Clone)]
pub struct AuditActor {
    tx: mpsc::Sender<AuditCommand>,
    db_path: PathBuf,
}

impl AuditActor {
    /// Opens `audit.db`, spawns the dedicated writer thread, and waits for initialization.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let db_path = db_path.as_ref().to_path_buf();
        let (tx, rx) = mpsc::channel(AUDIT_CHANNEL_CAPACITY);
        let (init_tx, init_rx) = oneshot::channel();
        let thread_path = db_path.clone();

        thread::Builder::new()
            .name("aetherd-audit".to_string())
            .spawn(move || run_writer_loop(thread_path, init_tx, rx))
            .map_err(|e| AuditError::Init(format!("spawn audit thread: {e}")))?;

        init_rx
            .blocking_recv()
            .map_err(|_| AuditError::Init("audit writer exited before ready".to_string()))??;

        Ok(Self { tx, db_path })
    }

    /// Appends a critical event and waits until SQLite `COMMIT` completes (`synchronous = FULL`).
    pub async fn log_critical(&self, entry: AuditEntry) -> Result<i64, AuditError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(AuditCommand::Append {
                entry,
                ack: Some(ack_tx),
            })
            .await
            .map_err(|_| AuditError::Closed)?;
        ack_rx.await.map_err(|_| AuditError::Closed)?
    }

    /// Enqueues a normal event asynchronously (applies backpressure if channel is full).
    pub async fn log_normal(&self, entry: AuditEntry) -> Result<(), AuditError> {
        self.tx
            .send(AuditCommand::Append { entry, ack: None })
            .await
            .map_err(|_| AuditError::Closed)
    }

    /// Waits until all previously enqueued appends have been committed.
    pub async fn flush(&self) -> Result<(), AuditError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(AuditCommand::Flush(tx))
            .await
            .map_err(|_| AuditError::Closed)?;
        rx.await.map_err(|_| AuditError::Closed)
    }

    /// Flushes all pending appends and cleanly stops the writer thread.
    pub async fn shutdown(&self) -> Result<(), AuditError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(AuditCommand::Shutdown(tx))
            .await
            .map_err(|_| AuditError::Closed)?;
        rx.await.map_err(|_| AuditError::Closed)
    }

    /// Flushes queued writes and returns the last `limit` audit entries in chronological `seq ASC` order.
    pub async fn tail(&self, limit: usize) -> Result<Vec<AuditEntryView>, AuditError> {
        self.flush().await?;
        let db_path = self.db_path.clone();
        let limit_i64 = limit.min(i64::MAX as usize) as i64;
        tokio::task::spawn_blocking(move || read_tail_sync(&db_path, limit_i64))
            .await
            .map_err(|e| AuditError::Join(e.to_string()))?
    }

    /// Flushes queued writes and verifies contiguous `seq`, valid JSON payloads, and SHA-256 hash linkage.
    /// Returns `Ok(AuditVerifyResult { valid: false, first_corrupt_seq: Some(seq), .. })` on tampering.
    pub async fn verify_chain(&self) -> Result<AuditVerifyResult, AuditError> {
        self.flush().await?;
        let db_path = self.db_path.clone();
        tokio::task::spawn_blocking(move || verify_chain_sync(&db_path))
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
        let rows = stmt.query_map(params![limit], |row| {
            let seq: i64 = row.get(0)?;
            let timestamp_ms: i64 = row.get(1)?;
            let agent_id_opt: Option<String> = row.get(2)?;
            let actor_uid: u32 = row.get(3)?;
            let event_type: String = row.get(4)?;
            let payload_json: String = row.get(5)?;
            let prev_hash: String = row.get(6)?;
            let entry_hash: String = row.get(7)?;
            Ok((
                seq,
                timestamp_ms,
                agent_id_opt,
                actor_uid,
                event_type,
                payload_json,
                prev_hash,
                entry_hash,
            ))
        })?;
        let mut entries = Vec::new();
        for row in rows {
            let (
                seq,
                timestamp_ms,
                agent_id_opt,
                actor_uid,
                event_type,
                payload_json,
                prev_hash,
                entry_hash,
            ) = row?;
            let agent_id = agent_id_opt
                .as_deref()
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .map(AgentId);
            let payload = serde_json::from_str::<serde_json::Value>(&payload_json)
                .unwrap_or(serde_json::Value::String(payload_json));
            entries.push(AuditEntryView {
                seq,
                timestamp_ms,
                agent_id,
                actor_uid,
                event_type,
                payload,
                prev_hash,
                entry_hash,
            });
        }
        entries.reverse();
        Ok(entries)
    })();
    let _ = conn.execute_batch("COMMIT");
    res
}

fn verify_chain_sync(db_path: &Path) -> Result<AuditVerifyResult, AuditError> {
    let conn = open_read_only(db_path)?;
    conn.execute_batch("BEGIN DEFERRED")?;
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

        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let timestamp_ms: i64 = row.get(1)?;
            let agent_id_opt: Option<String> = row.get(2)?;
            let actor_uid: u32 = row.get(3)?;
            let event_type: String = row.get(4)?;
            let payload_json: String = row.get(5)?;
            let prev_hash: String = row.get(6)?;
            let entry_hash: String = row.get(7)?;
            checked += 1;

            if seq != expected_seq {
                return Ok(AuditVerifyResult {
                    valid: false,
                    checked_entries: checked,
                    first_corrupt_seq: Some(seq),
                    reason: Some(format!("expected seq {expected_seq}, found {seq}")),
                });
            }
            if let Err(e) = serde_json::from_str::<serde_json::Value>(&payload_json) {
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
                &prev_hash,
                seq,
                timestamp_ms,
                agent_id_opt.as_deref(),
                actor_uid,
                &event_type,
                &payload_json,
            );
            if entry_hash != computed {
                return Ok(AuditVerifyResult {
                    valid: false,
                    checked_entries: checked,
                    first_corrupt_seq: Some(seq),
                    reason: Some("entry_hash mismatch".to_string()),
                });
            }

            expected_seq += 1;
            expected_prev = entry_hash;
        }

        Ok(AuditVerifyResult {
            valid: true,
            checked_entries: checked,
            first_corrupt_seq: None,
            reason: None,
        })
    })();
    let _ = conn.execute_batch("COMMIT");
    res
}

#[cfg(test)]
mod tests {
    use super::*;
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

        // Re-open and continue chain seamlessly.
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
    async fn detects_payload_tamper_malformed_json_and_seq_gap() {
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

    #[test]
    fn length_prefixed_hash_is_deterministic_and_unambiguous() {
        let h1 = compute_entry_hash(GENESIS_HASH, 1, 100, None, 1000, "A|B", "c");
        let h2 = compute_entry_hash(GENESIS_HASH, 1, 100, None, 1000, "A|B", "c");
        assert_eq!(h1, h2);
        let h3 = compute_entry_hash(GENESIS_HASH, 1, 100, None, 1000, "A", "B|c");
        assert_ne!(h1, h3);
    }
}
