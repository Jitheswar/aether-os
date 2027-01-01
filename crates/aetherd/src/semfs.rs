use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aether_kernel::{KernelError, ProtectedPaths};
use aether_proto::{AgentId, PageId, SemFsHit};
use aether_sandbox::openat2::{open_dir_path_nosymlink, read_confined_file, SEMFS_MAX_FILE_BYTES};
use aether_sandbox::SandboxError;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::migrations::{
    check_existing_user_version_ro, migrate_semfs_db, verify_quick_check, SEMFS_SCHEMA_VERSION,
};
use crate::{enforce_sqlite_sidecar_0600, open_sqlite_0600};

pub const EMBEDDER_ID: &str = "hashed-ngram-v1";
pub const EMBED_DIMS: usize = 256;
pub const CHUNK_CHARS: usize = 1024;
pub const CHUNK_OVERLAP_CHARS: usize = 128;
pub const CHUNK_STEP_CHARS: usize = 896;
pub const BINARY_SNIFF_BYTES: usize = 4096;
pub const MAX_CANDIDATES: usize = 50;
pub const RRF_K: f64 = 60.0;
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules"];
const SQL_IN_BATCH_SIZE: usize = 900;
const MAX_INDEX_FILES: u64 = 10_000;
const MAX_INDEX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SemFsIndexStats {
    pub files_scanned: u64,
    pub files_updated: u64,
    pub files_skipped: u64,
    pub files_removed: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum SemFsError {
    #[error(transparent)]
    Kernel(#[from] KernelError),
    #[error("capability denied: {0}")]
    CapabilityDenied(String),
    #[error("sandbox error: {0}")]
    Sandbox(#[from] SandboxError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("semfs lock poisoned")]
    Poisoned,
}

/// Splits UTF-8 text into `1024`-char windows with `128`-char overlap (`step = 896`).
/// Empty text produces zero chunks.
pub fn chunk_text(text: &str) -> Vec<(u32, String, usize, usize)> {
    if text.is_empty() {
        return Vec::new();
    }
    let char_offsets: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    let n = char_offsets.len();
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut idx = 0u32;

    loop {
        let end = (start + CHUNK_CHARS).min(n);
        let byte_start = char_offsets[start];
        let byte_end = if end < n {
            char_offsets[end]
        } else {
            text.len()
        };
        chunks.push((
            idx,
            text[byte_start..byte_end].to_string(),
            byte_start,
            byte_end,
        ));
        if end == n {
            break;
        }
        start += CHUNK_STEP_CHARS;
        idx += 1;
    }

    chunks
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn accumulate_feature(vec: &mut [f32; EMBED_DIMS], feature: &str) {
    let mut hasher = Sha256::new();
    hasher.update(feature.as_bytes());
    let h = hasher.finalize();
    let bucket = (u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize) % EMBED_DIMS;
    let sign = if h[4] & 1 == 0 { 1.0f32 } else { -1.0f32 };
    vec[bucket] += sign;
}

/// Deterministic `hashed-ngram-v1` 256-dim SHA-256 signed-hashing embedder, L2-normalized.
pub fn embed_hashed_ngram(text: &str) -> [f32; EMBED_DIMS] {
    let mut vec = [0.0f32; EMBED_DIMS];
    let lower = text.to_lowercase();
    for word in lower.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if word.is_empty() {
            continue;
        }
        accumulate_feature(&mut vec, &format!("w:{word}"));
        let chars: Vec<char> = word.chars().collect();
        if chars.len() >= 3 {
            for w in chars.windows(3) {
                let tri: String = w.iter().collect();
                accumulate_feature(&mut vec, &format!("c:{tri}"));
            }
        }
    }
    let norm_sq: f32 = vec.iter().map(|v| v * v).sum();
    if norm_sq > 0.0 {
        let norm = norm_sq.sqrt();
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

fn encode_vec_le(vec: &[f32; EMBED_DIMS]) -> Vec<u8> {
    let mut out = Vec::with_capacity(EMBED_DIMS * 4);
    for v in vec {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn dot_with_blob(query: &[f32; EMBED_DIMS], blob: &[u8]) -> Option<f32> {
    if blob.len() != EMBED_DIMS * 4 {
        return None;
    }
    let mut acc = 0.0f32;
    for (i, q) in query.iter().enumerate() {
        let o = i * 4;
        let val = f32::from_le_bytes([blob[o], blob[o + 1], blob[o + 2], blob[o + 3]]);
        acc += q * val;
    }
    Some(acc)
}

fn tokenize_query(query: &str) -> Vec<String> {
    let lower = query.to_lowercase();
    lower
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .map(String::from)
        .collect()
}

fn build_fts_query(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|t| format!("\"{t}\""))
        .collect::<Vec<_>>()
        .join(" OR ")
}

fn mtime_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Decoupled SQLite WAL semantic filesystem index with separate write and read-only connections.
#[derive(Clone)]
pub struct SemFsStore {
    write_conn: Arc<Mutex<Connection>>,
    read_conn: Arc<Mutex<Connection>>,
    db_path: PathBuf,
}

struct DocUpsert<'a> {
    path: &'a str,
    namespace: &'a str,
    sha256: &'a str,
    size_bytes: u64,
    mtime_ms: i64,
    now_ms: i64,
    text: &'a str,
}

impl SemFsStore {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, SemFsError> {
        let db_path = db_path.as_ref().to_path_buf();
        check_existing_user_version_ro(&db_path, "semfs.db", SEMFS_SCHEMA_VERSION)
            .map_err(|e| SemFsError::Io(std::io::Error::other(e.to_string())))?;
        let write_conn = open_sqlite_0600(&db_path)?;
        write_conn.execute_batch("PRAGMA synchronous = NORMAL;")?;
        if let Err(err) = verify_quick_check(&write_conn, "semfs.db") {
            tracing::warn!(
                error = %err,
                path = %db_path.display(),
                "semfs.db quick_check failed; consider removing semfs.db and rebuilding the index"
            );
        }
        migrate_semfs_db(&write_conn)
            .map_err(|e| SemFsError::Io(std::io::Error::other(e.to_string())))?;
        enforce_sqlite_sidecar_0600(&db_path);

        let read_conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        read_conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        read_conn.execute_batch("PRAGMA foreign_keys = ON;")?;

        Ok(Self {
            write_conn: Arc::new(Mutex::new(write_conn)),
            read_conn: Arc::new(Mutex::new(read_conn)),
            db_path,
        })
    }

    pub fn health_check(&self) -> bool {
        let Ok(conn) = self.read_conn.lock() else {
            return false;
        };
        conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
            .map(|v| v == 1)
            .unwrap_or(false)
    }

    /// Creates a consistent standalone snapshot via parameterized `VACUUM INTO ?1`.
    pub fn backup_to(&self, dest: &Path) -> Result<(), SemFsError> {
        let dest_str = dest
            .to_str()
            .ok_or_else(|| SemFsError::Io(std::io::Error::other("backup path not UTF-8")))?;
        let conn = self.write_conn.lock().map_err(|_| SemFsError::Poisoned)?;
        conn.execute("VACUUM INTO ?1", params![dest_str])?;
        Ok(())
    }

    fn upsert_doc_chunks(conn: &Connection, doc: &DocUpsert<'_>) -> Result<(), SemFsError> {
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> Result<(), SemFsError> {
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT doc_id FROM semfs_docs WHERE path = ?1",
                    params![doc.path],
                    |row| row.get(0),
                )
                .optional()?;

            let doc_id = if let Some(id) = existing {
                // Deleting chunks fires semfs_chunks_ad and cascades semfs_vectors.
                conn.execute("DELETE FROM semfs_chunks WHERE doc_id = ?1", params![id])?;
                conn.execute(
                    "UPDATE semfs_docs
                     SET namespace = ?1, content_sha256 = ?2, size_bytes = ?3, mtime_ms = ?4, indexed_at_ms = ?5
                     WHERE doc_id = ?6",
                    params![
                        doc.namespace,
                        doc.sha256,
                        doc.size_bytes as i64,
                        doc.mtime_ms,
                        doc.now_ms,
                        id
                    ],
                )?;
                id
            } else {
                conn.execute(
                    "INSERT INTO semfs_docs (path, namespace, content_sha256, size_bytes, mtime_ms, indexed_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        doc.path,
                        doc.namespace,
                        doc.sha256,
                        doc.size_bytes as i64,
                        doc.mtime_ms,
                        doc.now_ms
                    ],
                )?;
                conn.last_insert_rowid()
            };

            let chunks = chunk_text(doc.text);
            let mut chunk_stmt = conn.prepare(
                "INSERT INTO semfs_chunks (doc_id, chunk_index, text, byte_start, byte_end)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            let mut vec_stmt = conn.prepare(
                "INSERT INTO semfs_vectors (chunk_id, embedder_id, dims, vector_blob)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;

            for (chunk_index, chunk_str, byte_start, byte_end) in chunks {
                chunk_stmt.execute(params![
                    doc_id,
                    chunk_index,
                    chunk_str,
                    byte_start as i64,
                    byte_end as i64,
                ])?;
                let chunk_id = conn.last_insert_rowid();
                let emb = embed_hashed_ngram(&chunk_str);
                let blob = encode_vec_le(&emb);
                vec_stmt.execute(params![chunk_id, EMBEDDER_ID, EMBED_DIMS as i64, blob])?;
            }
            drop(chunk_stmt);
            drop(vec_stmt);

            conn.execute_batch("COMMIT")?;
            Ok(())
        })();

        if res.is_err() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        res
    }

    /// Recursively indexes regular UTF-8 text files under `root`, rejecting protected paths,
    /// skipping `.git`/`target`/`node_modules`, symlinks, files > 4 MiB, and NUL binary files.
    /// Uses SHA-256 delta detection and exact Rust `Path::starts_with` pruning.
    pub fn index_directory(
        &self,
        root: &Path,
        protected_paths: &ProtectedPaths,
        now_ms: i64,
    ) -> Result<SemFsIndexStats, SemFsError> {
        // Validate root directory via openat2 (no symlinks/magiclinks).
        let _root_fd = open_dir_path_nosymlink(root)?;
        let canonical_root = std::fs::canonicalize(root)?;
        protected_paths.check(&canonical_root)?;

        let mut stats = SemFsIndexStats::default();
        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(canonical_root.clone(), 0)];

        let conn = self.write_conn.lock().map_err(|_| SemFsError::Poisoned)?;

        while let Some((dir, depth)) = stack.pop() {
            if stats.files_scanned >= MAX_INDEX_FILES {
                tracing::warn!(
                    limit = MAX_INDEX_FILES,
                    root = %canonical_root.display(),
                    "semfs index_directory reached MAX_INDEX_FILES cap"
                );
                break;
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(_) => {
                    stats.files_scanned += 1;
                    stats.files_skipped += 1;
                    continue;
                }
            };
            for entry_res in entries {
                if stats.files_scanned >= MAX_INDEX_FILES {
                    break;
                }
                let Ok(entry) = entry_res else {
                    stats.files_scanned += 1;
                    stats.files_skipped += 1;
                    continue;
                };
                let Ok(ft) = entry.file_type() else {
                    stats.files_scanned += 1;
                    stats.files_skipped += 1;
                    continue;
                };
                if ft.is_symlink() {
                    stats.files_scanned += 1;
                    stats.files_skipped += 1;
                    continue;
                }
                let path = entry.path();
                if ft.is_dir() {
                    let name = entry.file_name();
                    if SKIP_DIRS.iter().any(|s| name == *s) {
                        continue;
                    }
                    if depth >= MAX_INDEX_DEPTH {
                        stats.files_skipped += 1;
                        continue;
                    }
                    stack.push((path, depth + 1));
                    continue;
                }
                if !ft.is_file() {
                    stats.files_scanned += 1;
                    stats.files_skipped += 1;
                    continue;
                }

                stats.files_scanned += 1;
                let Ok(meta) = entry.metadata() else {
                    stats.files_skipped += 1;
                    continue;
                };
                if meta.len() > SEMFS_MAX_FILE_BYTES as u64 {
                    stats.files_skipped += 1;
                    continue;
                }

                let Ok(rel) = path.strip_prefix(&canonical_root) else {
                    stats.files_skipped += 1;
                    continue;
                };
                let rel_str = rel.to_string_lossy();
                let bytes =
                    match read_confined_file(&canonical_root, &rel_str, SEMFS_MAX_FILE_BYTES) {
                        Ok(b) => b,
                        Err(
                            SandboxError::SizeLimitExceeded { .. }
                            | SandboxError::NonRegularFile(_)
                            | SandboxError::PathEscape(_)
                            | SandboxError::NotFound(_)
                            | SandboxError::PermissionDenied(_),
                        ) => {
                            stats.files_skipped += 1;
                            continue;
                        }
                        Err(e) => return Err(SemFsError::Sandbox(e)),
                    };

                let sniff_len = bytes.len().min(BINARY_SNIFF_BYTES);
                if bytes[..sniff_len].contains(&0) {
                    stats.files_skipped += 1;
                    continue;
                }
                let Ok(text) = String::from_utf8(bytes) else {
                    stats.files_skipped += 1;
                    continue;
                };

                let path_str = path.to_string_lossy().into_owned();
                let hash = sha256_hex(text.as_bytes());
                seen_paths.insert(path_str.clone());

                let existing_hash: Option<String> = conn
                    .query_row(
                        "SELECT content_sha256 FROM semfs_docs WHERE path = ?1 AND namespace = 'fs'",
                        params![path_str],
                        |row| row.get(0),
                    )
                    .optional()?;
                if existing_hash.as_deref() == Some(hash.as_str()) {
                    stats.files_skipped += 1;
                    continue;
                }

                Self::upsert_doc_chunks(
                    &conn,
                    &DocUpsert {
                        path: &path_str,
                        namespace: "fs",
                        sha256: &hash,
                        size_bytes: text.len() as u64,
                        mtime_ms: mtime_ms(&meta),
                        now_ms,
                        text: &text,
                    },
                )?;
                stats.files_updated += 1;
            }
        }

        // Prune deleted files under canonical_root using exact Path::starts_with in Rust.
        stats.files_removed = Self::delete_files(&conn, |path| {
            Path::new(path).starts_with(&canonical_root) && !seen_paths.contains(path)
        })?;

        enforce_sqlite_sidecar_0600(&self.db_path);
        Ok(stats)
    }

    /// Removes the indexed files whose path `obsolete` picks, and returns how many there were.
    fn delete_files(conn: &Connection, obsolete: impl Fn(&str) -> bool) -> Result<u64, SemFsError> {
        let mut to_remove = Vec::new();
        {
            let mut stmt =
                conn.prepare("SELECT doc_id, path FROM semfs_docs WHERE namespace = 'fs'")?;
            let rows = stmt.query_map([], |row| {
                let id: i64 = row.get(0)?;
                let path: String = row.get(1)?;
                Ok((id, path))
            })?;
            for row in rows {
                let (doc_id, doc_path) = row?;
                if obsolete(&doc_path) {
                    to_remove.push(doc_id);
                }
            }
        }
        if !to_remove.is_empty() {
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let del_res = (|| -> Result<(), SemFsError> {
                let mut del_stmt = conn.prepare("DELETE FROM semfs_docs WHERE doc_id = ?1")?;
                for doc_id in &to_remove {
                    del_stmt.execute(params![doc_id])?;
                }
                drop(del_stmt);
                conn.execute_batch("COMMIT")?;
                Ok(())
            })();
            if del_res.is_err() {
                let _ = conn.execute_batch("ROLLBACK");
            }
            del_res?;
        }
        Ok(to_remove.len() as u64)
    }

    /// Forgets the files in `dirs`, and returns how many there were. Nothing of them stays in the
    /// database: neither their words in the full-text index, which keeps those of a deleted file
    /// until it is merged, nor their text in free pages.
    pub fn forget_files_in(&self, dirs: &[PathBuf]) -> Result<u64, SemFsError> {
        let conn = self.write_conn.lock().map_err(|_| SemFsError::Poisoned)?;
        conn.execute_batch("PRAGMA secure_delete = ON")?;
        let removed = Self::delete_files(&conn, |path| {
            dirs.iter().any(|d| Path::new(path).starts_with(d))
        })?;
        if removed > 0 {
            conn.execute_batch(
                "INSERT INTO semfs_fts(semfs_fts) VALUES('optimize');
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )?;
        }
        Ok(removed)
    }

    /// Indexes an evicted Zone 1 VCM page under `vcm:<agent_id>/<page_id>`.
    pub fn index_vcm_page(
        &self,
        agent_id: AgentId,
        page_id: PageId,
        text: &str,
        now_ms: i64,
    ) -> Result<(), SemFsError> {
        let path = format!("vcm:{agent_id}/{page_id}");
        let hash = sha256_hex(text.as_bytes());
        let conn = self.write_conn.lock().map_err(|_| SemFsError::Poisoned)?;
        Self::upsert_doc_chunks(
            &conn,
            &DocUpsert {
                path: &path,
                namespace: "vcm",
                sha256: &hash,
                size_bytes: text.len() as u64,
                mtime_ms: now_ms,
                now_ms,
                text,
            },
        )?;
        enforce_sqlite_sidecar_0600(&self.db_path);
        Ok(())
    }

    /// Deletes all indexed VCM pages owned by `agent_id` (cascades to chunks, vectors, and FTS5).
    pub fn delete_vcm_for_agent(&self, agent_id: AgentId) -> Result<u64, SemFsError> {
        let conn = self.write_conn.lock().map_err(|_| SemFsError::Poisoned)?;
        // UUIDs contain only hex digits and hyphens, so LIKE is exact.
        let pattern = format!("vcm:{agent_id}/%");
        let deleted = conn.execute(
            "DELETE FROM semfs_docs WHERE namespace = 'vcm' AND path LIKE ?1",
            params![pattern],
        )?;
        enforce_sqlite_sidecar_0600(&self.db_path);
        Ok(deleted as u64)
    }

    /// Deletes a specific set of indexed VCM pages owned by `agent_id` in batches of `SQL_IN_BATCH_SIZE`.
    pub fn delete_vcm_pages(
        &self,
        agent_id: AgentId,
        page_ids: &[PageId],
    ) -> Result<u64, SemFsError> {
        if page_ids.is_empty() {
            return Ok(0);
        }
        let conn = self.write_conn.lock().map_err(|_| SemFsError::Poisoned)?;
        let mut total_deleted = 0u64;
        for chunk in page_ids.chunks(SQL_IN_BATCH_SIZE) {
            let paths: Vec<String> = chunk
                .iter()
                .map(|pid| format!("vcm:{agent_id}/{pid}"))
                .collect();
            let placeholders = (0..paths.len())
                .map(|i| format!("?{}", i + 1))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "DELETE FROM semfs_docs WHERE namespace = 'vcm' AND path IN ({placeholders})"
            );
            let mut stmt = conn.prepare(&sql)?;
            let params_slice: Vec<&dyn rusqlite::ToSql> =
                paths.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
            total_deleted =
                total_deleted.saturating_add(stmt.execute(params_slice.as_slice())? as u64);
        }
        enforce_sqlite_sidecar_0600(&self.db_path);
        Ok(total_deleted)
    }

    /// Executes pre-ranking capability-filtered hybrid FTS5 (`bm25 ASC`) + cosine RRF (`k = 60`).
    ///
    /// Authorized `doc_id`s are computed strictly *before* top-50 FTS5 and vector ranking so
    /// unauthorized documents can never leak into or crowd out authorized results.
    pub fn query(
        &self,
        agent_id: AgentId,
        query: &str,
        fs_roots: &[PathBuf],
        query_prefixes: &[PathBuf],
        top_k: usize,
    ) -> Result<Vec<SemFsHit>, SemFsError> {
        if query_prefixes.is_empty() {
            return Err(SemFsError::CapabilityDenied(
                "SemFsQuery requires at least one active SemFsQuery capability".to_string(),
            ));
        }
        if top_k == 0 {
            return Ok(Vec::new());
        }
        let tokens = tokenize_query(query);
        if tokens.is_empty() {
            return Ok(Vec::new());
        }

        let fts_match = build_fts_query(&tokens);
        let query_vec = embed_hashed_ngram(query);
        let vcm_pattern = format!("vcm:{agent_id}/%");

        let conn = self.read_conn.lock().map_err(|_| SemFsError::Poisoned)?;
        conn.execute_batch("BEGIN DEFERRED")?;
        let res = (|| -> Result<Vec<SemFsHit>, SemFsError> {
            // 1. Pre-filter authorized doc_ids strictly before ranking.
            let mut authorized_doc_ids = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT doc_id, path, namespace
                     FROM semfs_docs
                     WHERE (namespace = 'vcm' AND path LIKE ?1) OR namespace = 'fs'",
                )?;
                let rows = stmt.query_map(params![vcm_pattern], |row| {
                    let id: i64 = row.get(0)?;
                    let path: String = row.get(1)?;
                    let ns: String = row.get(2)?;
                    Ok((id, path, ns))
                })?;
                for row in rows {
                    let (doc_id, path, ns) = row?;
                    if ns == "vcm" {
                        authorized_doc_ids.push(doc_id);
                    } else {
                        let p = Path::new(&path);
                        let fs_ok = fs_roots.iter().any(|r| p.starts_with(r));
                        let q_ok = query_prefixes.iter().any(|qp| p.starts_with(qp));
                        if fs_ok && q_ok {
                            authorized_doc_ids.push(doc_id);
                        }
                    }
                }
            }

            if authorized_doc_ids.is_empty() {
                return Ok(Vec::new());
            }

            #[derive(Clone)]
            struct ChunkMeta {
                path: String,
                namespace: String,
                chunk_index: u32,
                text: String,
            }

            // 2. FTS5 search restricted to authorized doc_ids (bm25 ASC: lower is better).
            let mut fts_candidates: Vec<(i64, f64, ChunkMeta)> = Vec::new();
            for batch in authorized_doc_ids.chunks(SQL_IN_BATCH_SIZE) {
                let placeholders = (0..batch.len())
                    .map(|i| format!("?{}", i + 2))
                    .collect::<Vec<_>>()
                    .join(",");
                let sql = format!(
                    "SELECT c.chunk_id, d.path, d.namespace, c.chunk_index, c.text, bm25(semfs_fts) AS score
                     FROM semfs_fts
                     JOIN semfs_chunks c ON c.chunk_id = semfs_fts.rowid
                     JOIN semfs_docs d ON d.doc_id = c.doc_id
                     WHERE semfs_fts MATCH ?1 AND d.doc_id IN ({placeholders})
                     ORDER BY bm25(semfs_fts) ASC
                     LIMIT {MAX_CANDIDATES}"
                );
                let mut stmt = conn.prepare(&sql)?;
                let mut dyn_params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(batch.len() + 1);
                dyn_params.push(&fts_match);
                for id in batch {
                    dyn_params.push(id);
                }
                let rows = stmt.query_map(dyn_params.as_slice(), |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, f64>(5)?,
                        ChunkMeta {
                            path: row.get(1)?,
                            namespace: row.get(2)?,
                            chunk_index: row.get(3)?,
                            text: row.get(4)?,
                        },
                    ))
                })?;
                for row in rows {
                    fts_candidates.push(row?);
                }
            }
            fts_candidates.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            fts_candidates.truncate(MAX_CANDIDATES);

            // 3. Vector cosine dot-product scan restricted to authorized doc_ids.
            let mut vec_candidates: Vec<(i64, f32, ChunkMeta)> = Vec::new();
            for batch in authorized_doc_ids.chunks(SQL_IN_BATCH_SIZE) {
                let placeholders = (0..batch.len())
                    .map(|i| format!("?{}", i + 1))
                    .collect::<Vec<_>>()
                    .join(",");
                let sql = format!(
                    "SELECT c.chunk_id, d.path, d.namespace, c.chunk_index, c.text, v.vector_blob
                     FROM semfs_vectors v
                     JOIN semfs_chunks c ON c.chunk_id = v.chunk_id
                     JOIN semfs_docs d ON d.doc_id = c.doc_id
                     WHERE v.embedder_id = '{EMBEDDER_ID}'
                       AND v.dims = {EMBED_DIMS}
                       AND d.doc_id IN ({placeholders})"
                );
                let mut stmt = conn.prepare(&sql)?;
                let dyn_params: Vec<&dyn rusqlite::ToSql> =
                    batch.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
                let rows = stmt.query_map(dyn_params.as_slice(), |row| {
                    let chunk_id: i64 = row.get(0)?;
                    let meta = ChunkMeta {
                        path: row.get(1)?,
                        namespace: row.get(2)?,
                        chunk_index: row.get(3)?,
                        text: row.get(4)?,
                    };
                    let blob: Vec<u8> = row.get(5)?;
                    Ok((chunk_id, meta, blob))
                })?;
                for row in rows {
                    let (chunk_id, meta, blob) = row?;
                    if let Some(score) = dot_with_blob(&query_vec, &blob) {
                        if score > 0.0 {
                            vec_candidates.push((chunk_id, score, meta));
                        }
                    }
                }
            }
            vec_candidates.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            vec_candidates.truncate(MAX_CANDIDATES);

            // 4. Fuse via Reciprocal Rank Fusion (k = 60.0).
            struct FusedEntry {
                chunk_id: i64,
                meta: ChunkMeta,
                fts_rank: Option<u32>,
                vec_rank: Option<u32>,
            }
            let mut fused: HashMap<i64, FusedEntry> = HashMap::new();
            for (idx, (chunk_id, _, meta)) in fts_candidates.into_iter().enumerate() {
                let rank = (idx + 1) as u32;
                fused
                    .entry(chunk_id)
                    .and_modify(|e| e.fts_rank = Some(rank))
                    .or_insert(FusedEntry {
                        chunk_id,
                        meta,
                        fts_rank: Some(rank),
                        vec_rank: None,
                    });
            }
            for (idx, (chunk_id, _, meta)) in vec_candidates.into_iter().enumerate() {
                let rank = (idx + 1) as u32;
                fused
                    .entry(chunk_id)
                    .and_modify(|e| e.vec_rank = Some(rank))
                    .or_insert(FusedEntry {
                        chunk_id,
                        meta,
                        fts_rank: None,
                        vec_rank: Some(rank),
                    });
            }

            let mut hits: Vec<(i64, SemFsHit)> = fused
                .into_values()
                .map(|e| {
                    let rrf_score = e.fts_rank.map(|r| 1.0 / (RRF_K + r as f64)).unwrap_or(0.0)
                        + e.vec_rank.map(|r| 1.0 / (RRF_K + r as f64)).unwrap_or(0.0);
                    (
                        e.chunk_id,
                        SemFsHit {
                            path: e.meta.path,
                            namespace: e.meta.namespace,
                            chunk_index: e.meta.chunk_index,
                            text: e.meta.text,
                            rrf_score,
                            fts_rank: e.fts_rank,
                            vec_rank: e.vec_rank,
                        },
                    )
                })
                .collect();

            hits.sort_by(|a, b| {
                b.1.rrf_score
                    .total_cmp(&a.1.rrf_score)
                    .then_with(|| a.0.cmp(&b.0))
            });
            hits.truncate(top_k);
            Ok(hits.into_iter().map(|(_, h)| h).collect())
        })();
        let _ = conn.execute_batch("COMMIT");
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn chunking_overlap_and_empty() {
        assert!(chunk_text("").is_empty());

        let short = "hello world";
        let c = chunk_text(short);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].0, 0);
        assert_eq!(c[0].1, short);

        let long: String = std::iter::repeat_n('a', 2000).collect();
        let chunks = chunk_text(&long);
        assert_eq!(chunks.len(), 3); // [0..1024], [896..1920], [1792..2000]
        assert_eq!(chunks[0].2, 0);
        assert_eq!(chunks[0].3, 1024);
        assert_eq!(chunks[1].2, 896);
        assert_eq!(chunks[1].3, 1920);
        assert_eq!(chunks[2].2, 1792);
        assert_eq!(chunks[2].3, 2000);
    }

    #[test]
    fn embedder_deterministic_and_normalized() {
        let zero = embed_hashed_ngram("   ...   ");
        assert!(zero.iter().all(|&v| v == 0.0));

        let v1 = embed_hashed_ngram("AetherOS capability kernel");
        let v2 = embed_hashed_ngram("aetheros CAPABILITY kernel");
        assert_eq!(v1, v2);
        let norm: f32 = v1.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-4, "norm={norm}");
    }

    #[test]
    fn index_skips_ignored_symlinks_binary_and_prunes_safely() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        let ws2 = dir.path().join("ws2");
        let state = dir.path().join("state");
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("target")).unwrap();
        std::fs::create_dir_all(ws.join("node_modules")).unwrap();
        std::fs::create_dir_all(&ws2).unwrap();
        std::fs::create_dir_all(&state).unwrap();

        std::fs::write(ws.join("good.txt"), "rust capability kernel").unwrap();
        std::fs::write(ws.join(".git/config"), "ignored git").unwrap();
        std::fs::write(ws.join("target/build.log"), "ignored target").unwrap();
        std::fs::write(ws.join("node_modules/pkg.js"), "ignored nm").unwrap();
        std::fs::write(ws.join("bin.dat"), b"abc\0def").unwrap();
        std::fs::write(ws.join("empty.txt"), "").unwrap();
        std::fs::write(ws2.join("sibling.txt"), "sibling workspace").unwrap();
        symlink(ws2.join("sibling.txt"), ws.join("link.txt")).unwrap();

        let store = SemFsStore::open(state.join("semfs.db")).unwrap();

        // Protected path rejected.
        let protected = ProtectedPaths::new(vec![state.clone()], vec![]);
        assert!(matches!(
            store.index_directory(&state, &protected, 100),
            Err(SemFsError::Kernel(KernelError::SandboxDenied(_)))
        ));

        let s1 = store.index_directory(&ws, &protected, 100).unwrap();
        assert_eq!(s1.files_updated, 2); // good.txt + empty.txt
        assert_eq!(s1.files_removed, 0);

        // Index sibling workspace ws2.
        store.index_directory(&ws2, &protected, 101).unwrap();

        // Re-index ws unchanged: delta skips good.txt and empty.txt.
        let s2 = store.index_directory(&ws, &protected, 102).unwrap();
        assert_eq!(s2.files_updated, 0);
        assert_eq!(s2.files_removed, 0);

        // Modify good.txt and delete empty.txt -> updates 1, removes 1, does NOT prune ws2!
        std::fs::write(ws.join("good.txt"), "rust capability kernel updated").unwrap();
        std::fs::remove_file(ws.join("empty.txt")).unwrap();
        let s3 = store.index_directory(&ws, &protected, 103).unwrap();
        assert_eq!(s3.files_updated, 1);
        assert_eq!(s3.files_removed, 1);

        let aid = AgentId::new();
        let ws2_hits = store
            .query(
                aid,
                "sibling",
                std::slice::from_ref(&ws2),
                std::slice::from_ref(&ws2),
                10,
            )
            .unwrap();
        assert_eq!(ws2_hits.len(), 1);
    }

    #[test]
    fn forgotten_files_leave_nothing_in_the_database() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        let login = ws.join("login");
        std::fs::create_dir_all(&login).unwrap();
        std::fs::write(login.join("auth.json"), "refresh tok5f2c81").unwrap();
        std::fs::write(ws.join("login-notes"), "refresh weekly").unwrap();
        let db = dir.path().join("semfs.db");
        let store = SemFsStore::open(&db).unwrap();
        store
            .index_directory(&ws, &ProtectedPaths::default(), 100)
            .unwrap();
        let in_database = || {
            [&db, &dir.path().join("semfs.db-wal")]
                .into_iter()
                .any(|file| {
                    let bytes = std::fs::read(file).unwrap_or_default();
                    String::from_utf8_lossy(&bytes).contains("tok5f2c81")
                })
        };
        assert!(in_database());

        let login = [login];
        assert_eq!(store.forget_files_in(&login).unwrap(), 1);
        assert!(!in_database());
        let ws = [ws];
        let hits = store
            .query(AgentId::new(), "refresh", &ws, &ws, 10)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].path.ends_with("login-notes"), "{hits:?}");
        assert_eq!(store.forget_files_in(&login).unwrap(), 0);
    }

    #[test]
    fn pre_ranking_capability_filter_blocks_unauthorized_crowd_out() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        let public = ws.join("public");
        let private = ws.join("private");
        std::fs::create_dir_all(&public).unwrap();
        std::fs::create_dir_all(&private).unwrap();

        // Create >50 files in private/ matching the query term strongly.
        for i in 0..60 {
            std::fs::write(
                private.join(format!("secret_{i}.txt")),
                format!("alpha_needle alpha_needle alpha_needle secret {i}"),
            )
            .unwrap();
        }
        std::fs::write(public.join("doc.txt"), "public alpha_needle note").unwrap();

        let store = SemFsStore::open(dir.path().join("semfs.db")).unwrap();
        store
            .index_directory(&ws, &ProtectedPaths::default(), 100)
            .unwrap();

        let aid = AgentId::new();
        // Missing SemFsQuery prefix fails closed.
        assert!(matches!(
            store.query(aid, "alpha_needle", std::slice::from_ref(&public), &[], 10),
            Err(SemFsError::CapabilityDenied(_))
        ));

        // Authorized only for public/ (FsRead=public, SemFsQuery=ws): zero leakage, public hit returned.
        let hits = store
            .query(
                aid,
                "alpha_needle",
                std::slice::from_ref(&public),
                std::slice::from_ref(&ws),
                10,
            )
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].path.contains("/public/doc.txt"));
        assert!(!hits[0].text.contains("secret"));
    }

    #[test]
    fn vcm_indexing_isolation_and_delete_cleanup() {
        let dir = TempDir::new().unwrap();
        let store = SemFsStore::open(dir.path().join("semfs.db")).unwrap();
        let a1 = AgentId::new();
        let a2 = AgentId::new();
        let p1 = PageId::new();
        let p2 = PageId::new();

        store
            .index_vcm_page(a1, p1, "evicted alpha memory for agent one", 10)
            .unwrap();
        store
            .index_vcm_page(a2, p2, "evicted alpha memory for agent two", 11)
            .unwrap();

        let hits1 = store
            .query(a1, "alpha memory", &[], &[PathBuf::from("/tmp")], 10)
            .unwrap();
        assert_eq!(hits1.len(), 1);
        assert_eq!(hits1[0].namespace, "vcm");
        assert!(hits1[0].path.starts_with(&format!("vcm:{a1}/")));

        let deleted = store.delete_vcm_for_agent(a1).unwrap();
        assert_eq!(deleted, 1);

        let hits1_after = store
            .query(a1, "alpha memory", &[], &[PathBuf::from("/tmp")], 10)
            .unwrap();
        assert!(hits1_after.is_empty());

        let hits2_after = store
            .query(a2, "alpha memory", &[], &[PathBuf::from("/tmp")], 10)
            .unwrap();
        assert_eq!(hits2_after.len(), 1);
    }
}
