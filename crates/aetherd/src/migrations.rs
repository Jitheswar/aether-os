use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

pub const STATE_SCHEMA_VERSION: i32 = 5;
pub const AUDIT_SCHEMA_VERSION: i32 = 1;
pub const SEMFS_SCHEMA_VERSION: i32 = 1;

pub const STATE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS agents (
    agent_id           TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    role               TEXT NOT NULL CHECK(role IN ('Elephant', 'Goldfish')),
    parent_id          TEXT REFERENCES agents(agent_id),
    state              TEXT NOT NULL CHECK(state IN ('Ready','Inferring','WaitingTool','Paused','Preempted','Interrupted','Terminated')),
    priority           INTEGER NOT NULL,
    token_budget_total INTEGER NOT NULL,
    token_budget_used  INTEGER NOT NULL,
    max_context_tokens INTEGER NOT NULL,
    current_turn       INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS capabilities (
    cap_id         TEXT PRIMARY KEY,
    owner_agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    parent_cap_id  TEXT REFERENCES capabilities(cap_id),
    scope_json     TEXT NOT NULL,
    expires_at_ms  INTEGER NOT NULL,
    revoked        INTEGER NOT NULL DEFAULT 0,
    created_at_ms  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vcm_pages (
    page_id            TEXT PRIMARY KEY,
    agent_id           TEXT NOT NULL REFERENCES agents(agent_id),
    zone               TEXT NOT NULL CHECK(zone IN ('PinnedSystem', 'AppendOnlyHistory')),
    seq                INTEGER NOT NULL,
    role               TEXT NOT NULL CHECK(role IN ('System', 'User', 'Assistant', 'Tool')),
    content            TEXT NOT NULL,
    tool_calls_json    TEXT,
    tool_call_id       TEXT,
    tool_group_id      TEXT,
    token_count        INTEGER NOT NULL,
    priority           INTEGER NOT NULL,
    last_accessed_turn INTEGER NOT NULL,
    evicted            INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vcm_pages_agent_zone_seq
    ON vcm_pages(agent_id, zone, seq);

CREATE TABLE IF NOT EXISTS daemon_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
";

pub const STATE_SCHEMA_V2: &str = "
CREATE TABLE IF NOT EXISTS swarms (
    swarm_id       TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    coordinator_id TEXT NOT NULL REFERENCES agents(agent_id),
    state          TEXT NOT NULL CHECK(state IN ('Active', 'Closed')),
    max_members    INTEGER NOT NULL,
    max_posts      INTEGER NOT NULL,
    post_count     INTEGER NOT NULL DEFAULT 0,
    created_at_ms  INTEGER NOT NULL,
    updated_at_ms  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS swarm_members (
    swarm_id     TEXT NOT NULL REFERENCES swarms(swarm_id),
    agent_id     TEXT NOT NULL REFERENCES agents(agent_id),
    role_label   TEXT NOT NULL,
    active       INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
    joined_at_ms INTEGER NOT NULL,
    PRIMARY KEY (swarm_id, agent_id)
);

CREATE TABLE IF NOT EXISTS swarm_posts (
    swarm_id      TEXT NOT NULL REFERENCES swarms(swarm_id),
    seq           INTEGER NOT NULL,
    agent_id      TEXT NOT NULL REFERENCES agents(agent_id),
    body          TEXT NOT NULL,
    mentions_json TEXT NOT NULL DEFAULT '[]',
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (swarm_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_swarm_posts_swarm_seq
    ON swarm_posts(swarm_id, seq);
";

pub const STATE_SCHEMA_V3: &str = "
CREATE TABLE IF NOT EXISTS agent_checkpoints (
    checkpoint_id           TEXT PRIMARY KEY,
    agent_id                TEXT NOT NULL REFERENCES agents(agent_id),
    label                   TEXT NOT NULL,
    cutoff_seq              INTEGER NOT NULL,
    current_turn            INTEGER NOT NULL,
    token_budget_used_at_cp INTEGER NOT NULL,
    chars_per_token_milli   INTEGER NOT NULL,
    resident_page_ids_json  TEXT NOT NULL,
    created_at_ms           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_checkpoints_agent_seq
    ON agent_checkpoints(agent_id, cutoff_seq, created_at_ms);

CREATE TABLE IF NOT EXISTS pending_approvals (
    approval_id   TEXT PRIMARY KEY,
    agent_id      TEXT NOT NULL REFERENCES agents(agent_id),
    cap_id        TEXT NOT NULL REFERENCES capabilities(cap_id),
    tool_name     TEXT NOT NULL,
    action_summary TEXT NOT NULL,
    args_sha256   TEXT NOT NULL,
    turn_gen      INTEGER NOT NULL,
    status        TEXT NOT NULL CHECK(status IN ('Pending','Approved','Denied','Expired','Cancelled')),
    decision_note TEXT,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    decided_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_status_expires
    ON pending_approvals(status, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_pending_approvals_agent_status
    ON pending_approvals(agent_id, status);

CREATE TABLE IF NOT EXISTS agent_triggers (
    trigger_id           TEXT PRIMARY KEY,
    agent_id             TEXT NOT NULL REFERENCES agents(agent_id),
    name                 TEXT NOT NULL,
    kind_json            TEXT NOT NULL,
    swarm_id             TEXT REFERENCES swarms(swarm_id),
    prompt               TEXT NOT NULL,
    state                TEXT NOT NULL CHECK(state IN ('Active','Paused','Disabled')),
    cooldown_ms          INTEGER NOT NULL,
    max_fires            INTEGER NOT NULL,
    fire_count           INTEGER NOT NULL DEFAULT 0,
    max_steps            INTEGER NOT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_fired_at_ms     INTEGER,
    next_fire_ms         INTEGER,
    last_seen_seq        INTEGER NOT NULL DEFAULT 0,
    created_at_ms        INTEGER NOT NULL,
    updated_at_ms        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_triggers_state_next
    ON agent_triggers(state, next_fire_ms);
CREATE INDEX IF NOT EXISTS idx_agent_triggers_agent
    ON agent_triggers(agent_id);
CREATE INDEX IF NOT EXISTS idx_agent_triggers_swarm
    ON agent_triggers(swarm_id);
";

pub const STATE_SCHEMA_V4: &str = "
CREATE TABLE IF NOT EXISTS secrets (
    name               TEXT PRIMARY KEY,
    value              TEXT NOT NULL,
    sha256_fingerprint TEXT NOT NULL,
    byte_len           INTEGER NOT NULL CHECK(byte_len >= 8),
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);
";

pub const AUDIT_SCHEMA: &str = "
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

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at_ms INTEGER NOT NULL,
    last_seq      INTEGER NOT NULL,
    tip_hash      TEXT NOT NULL,
    anchor_alg    TEXT NOT NULL CHECK(anchor_alg IN ('sha256', 'hmac-sha256')),
    anchor_hex    TEXT NOT NULL
);
";

pub const SEMFS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS semfs_docs (
    doc_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    path           TEXT NOT NULL UNIQUE,
    namespace      TEXT NOT NULL CHECK(namespace IN ('fs', 'vcm')),
    content_sha256 TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    mtime_ms       INTEGER NOT NULL,
    indexed_at_ms  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS semfs_chunks (
    chunk_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id      INTEGER NOT NULL REFERENCES semfs_docs(doc_id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL,
    text        TEXT NOT NULL,
    byte_start  INTEGER NOT NULL,
    byte_end    INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS semfs_fts USING fts5(
    text,
    content='semfs_chunks',
    content_rowid='chunk_id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS semfs_chunks_ai AFTER INSERT ON semfs_chunks BEGIN
    INSERT INTO semfs_fts(rowid, text) VALUES (new.chunk_id, new.text);
END;
CREATE TRIGGER IF NOT EXISTS semfs_chunks_ad AFTER DELETE ON semfs_chunks BEGIN
    INSERT INTO semfs_fts(semfs_fts, rowid, text) VALUES ('delete', old.chunk_id, old.text);
END;
CREATE TRIGGER IF NOT EXISTS semfs_chunks_au AFTER UPDATE ON semfs_chunks BEGIN
    INSERT INTO semfs_fts(semfs_fts, rowid, text) VALUES ('delete', old.chunk_id, old.text);
    INSERT INTO semfs_fts(rowid, text) VALUES (new.chunk_id, new.text);
END;

CREATE TABLE IF NOT EXISTS semfs_vectors (
    chunk_id    INTEGER PRIMARY KEY REFERENCES semfs_chunks(chunk_id) ON DELETE CASCADE,
    embedder_id TEXT NOT NULL,
    dims        INTEGER NOT NULL,
    vector_blob BLOB NOT NULL
);
";

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error("unsupported {db_name} schema version {found} (supported: 0..={max_supported})")]
    UnsupportedVersion {
        db_name: &'static str,
        found: i32,
        max_supported: i32,
    },
    #[error("{db_name} integrity check failed: {detail}")]
    IntegrityFailed {
        db_name: &'static str,
        detail: String,
    },
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Checks `PRAGMA user_version` strictly read-only on an existing regular database file
/// BEFORE opening it in read-write WAL mode, ensuring incompatible DBs, symlinks, and
/// non-regular files (e.g. FIFOs) are rejected without mutation or blocking.
pub fn check_existing_user_version_ro(
    path: &Path,
    db_name: &'static str,
    max_version: i32,
) -> Result<(), MigrationError> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(MigrationError::IntegrityFailed {
                db_name,
                detail: "database path must not be a symlink".to_string(),
            });
        }
        Err(e) => {
            return Err(MigrationError::IntegrityFailed {
                db_name,
                detail: format!("open failed: {e}"),
            });
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| MigrationError::IntegrityFailed {
            db_name,
            detail: format!("fstat failed: {e}"),
        })?;
    if !meta.is_file() {
        return Err(MigrationError::IntegrityFailed {
            db_name,
            detail: "database path must be a regular file".to_string(),
        });
    }
    if meta.len() == 0 {
        return Ok(());
    }
    let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let conn = Connection::open_with_flags(
        fd_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let version: i32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    if version < 0 || version > max_version {
        return Err(MigrationError::UnsupportedVersion {
            db_name,
            found: version,
            max_supported: max_version,
        });
    }
    Ok(())
}

/// Runs `PRAGMA quick_check;` and requires a single `"ok"` row.
pub fn verify_quick_check(conn: &Connection, db_name: &'static str) -> Result<(), MigrationError> {
    let mut stmt = conn.prepare("PRAGMA quick_check;")?;
    let mut rows = stmt.query([])?;
    let mut details = Vec::new();
    while let Some(row) = rows.next()? {
        let msg: String = row.get(0)?;
        details.push(msg);
    }
    if details.len() == 1 && details[0].eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(MigrationError::IntegrityFailed {
            db_name,
            detail: details.join("; "),
        })
    }
}

fn read_user_version(conn: &Connection) -> Result<i32, MigrationError> {
    Ok(conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?)
}

fn set_user_version(conn: &Connection, version: i32) -> Result<(), MigrationError> {
    conn.execute_batch(&format!("PRAGMA user_version = {version};"))?;
    Ok(())
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, MigrationError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table});"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_required_base_columns(conn: &Connection) -> Result<(), MigrationError> {
    const REQUIRED: &[(&str, &[&str])] = &[
        (
            "agents",
            &[
                "agent_id",
                "name",
                "role",
                "parent_id",
                "state",
                "priority",
                "token_budget_total",
                "token_budget_used",
                "max_context_tokens",
                "current_turn",
                "created_at_ms",
                "updated_at_ms",
            ],
        ),
        (
            "capabilities",
            &[
                "cap_id",
                "owner_agent_id",
                "parent_cap_id",
                "scope_json",
                "expires_at_ms",
                "revoked",
                "created_at_ms",
            ],
        ),
        (
            "vcm_pages",
            &[
                "page_id",
                "agent_id",
                "zone",
                "seq",
                "role",
                "content",
                "tool_calls_json",
                "tool_call_id",
                "tool_group_id",
                "token_count",
                "priority",
                "last_accessed_turn",
                "evicted",
                "created_at_ms",
            ],
        ),
    ];
    for &(table, cols) in REQUIRED {
        for &col in cols {
            if !column_exists(conn, table, col)? {
                return Err(MigrationError::IntegrityFailed {
                    db_name: "state.db",
                    detail: format!("table '{table}' is missing required base column '{col}'"),
                });
            }
        }
    }
    Ok(())
}

/// Migrates `state.db` losslessly (`0/1/2/3/4 -> 5`) inside `BEGIN IMMEDIATE ... COMMIT`.
pub fn migrate_state_db(conn: &Connection) -> Result<(), MigrationError> {
    let version = read_user_version(conn)?;
    if !(0..=STATE_SCHEMA_VERSION).contains(&version) {
        return Err(MigrationError::UnsupportedVersion {
            db_name: "state.db",
            found: version,
            max_supported: STATE_SCHEMA_VERSION,
        });
    }
    if version < STATE_SCHEMA_VERSION {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), MigrationError> {
            if version == 0 {
                conn.execute_batch(STATE_SCHEMA)?;
            }
            verify_required_base_columns(conn)?;
            if version <= 1 {
                conn.execute_batch(STATE_SCHEMA_V2)?;
            }
            if version <= 2 {
                if !column_exists(conn, "agents", "chars_per_token_milli")? {
                    conn.execute_batch(
                        "ALTER TABLE agents ADD COLUMN chars_per_token_milli INTEGER NOT NULL DEFAULT 4000 CHECK(chars_per_token_milli BETWEEN 1000 AND 8000);",
                    )?;
                }
                if !column_exists(conn, "capabilities", "require_approval")? {
                    conn.execute_batch(
                        "ALTER TABLE capabilities ADD COLUMN require_approval INTEGER NOT NULL DEFAULT 0 CHECK(require_approval IN (0, 1));",
                    )?;
                }
                if !column_exists(conn, "vcm_pages", "summary_covers_until_seq")? {
                    conn.execute_batch(
                        "ALTER TABLE vcm_pages ADD COLUMN summary_covers_until_seq INTEGER;",
                    )?;
                }
                conn.execute_batch(STATE_SCHEMA_V3)?;
            }
            if version <= 3 {
                if !column_exists(conn, "agents", "model")? {
                    conn.execute_batch("ALTER TABLE agents ADD COLUMN model TEXT;")?;
                }
                if !column_exists(conn, "capabilities", "max_calls_per_minute")? {
                    conn.execute_batch(
                        "ALTER TABLE capabilities ADD COLUMN max_calls_per_minute INTEGER CHECK(max_calls_per_minute IS NULL OR max_calls_per_minute >= 1);",
                    )?;
                }
                conn.execute_batch(STATE_SCHEMA_V4)?;
            }
            // Without a `CHECK`, which could only be changed by rebuilding the table.
            if version <= 4 && !column_exists(conn, "agents", "effort")? {
                conn.execute_batch("ALTER TABLE agents ADD COLUMN effort TEXT;")?;
            }
            set_user_version(conn, STATE_SCHEMA_VERSION)?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                conn.execute_batch("COMMIT;")?;
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Migrates `audit.db` from v0 (`user_version = 0`) to `AUDIT_SCHEMA_VERSION = 1`.
pub fn migrate_audit_db(conn: &Connection) -> Result<(), MigrationError> {
    let version = read_user_version(conn)?;
    if !(0..=AUDIT_SCHEMA_VERSION).contains(&version) {
        return Err(MigrationError::UnsupportedVersion {
            db_name: "audit.db",
            found: version,
            max_supported: AUDIT_SCHEMA_VERSION,
        });
    }
    if version == 0 {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), MigrationError> {
            conn.execute_batch(AUDIT_SCHEMA)?;
            set_user_version(conn, AUDIT_SCHEMA_VERSION)?;
            Ok(())
        })();
        match res {
            Ok(()) => conn.execute_batch("COMMIT;")?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Migrates `semfs.db` from v0 (`user_version = 0`) to `SEMFS_SCHEMA_VERSION = 1`.
pub fn migrate_semfs_db(conn: &Connection) -> Result<(), MigrationError> {
    let version = read_user_version(conn)?;
    if !(0..=SEMFS_SCHEMA_VERSION).contains(&version) {
        return Err(MigrationError::UnsupportedVersion {
            db_name: "semfs.db",
            found: version,
            max_supported: SEMFS_SCHEMA_VERSION,
        });
    }
    if version == 0 {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res = (|| -> Result<(), MigrationError> {
            conn.execute_batch(SEMFS_SCHEMA)?;
            set_user_version(conn, SEMFS_SCHEMA_VERSION)?;
            Ok(())
        })();
        match res {
            Ok(()) => conn.execute_batch("COMMIT;")?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(e);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn rejects_future_and_negative_versions_without_modifying_file() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("state.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch("CREATE TABLE sentinel (x INT); PRAGMA user_version = 99;")
                .unwrap();
        }
        let before = std::fs::read(&db).unwrap();
        let err = check_existing_user_version_ro(&db, "state.db", STATE_SCHEMA_VERSION)
            .expect_err("future version must fail");
        assert!(matches!(
            err,
            MigrationError::UnsupportedVersion { found: 99, .. }
        ));
        assert_eq!(std::fs::read(&db).unwrap(), before);

        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch("PRAGMA user_version = -1;").unwrap();
        }
        let err = check_existing_user_version_ro(&db, "state.db", STATE_SCHEMA_VERSION)
            .expect_err("negative version must fail");
        assert!(matches!(
            err,
            MigrationError::UnsupportedVersion { found: -1, .. }
        ));
    }

    #[test]
    fn migrates_v0_state_audit_semfs_cleanly() {
        let dir = TempDir::new().unwrap();

        let state_db = dir.path().join("state.db");
        let conn = Connection::open(&state_db).unwrap();
        conn.execute_batch(STATE_SCHEMA).unwrap();
        conn.execute(
            "INSERT INTO agents (agent_id, name, role, state, priority, token_budget_total, token_budget_used, max_context_tokens, current_turn, created_at_ms, updated_at_ms)
             VALUES ('a1', 'ele', 'Elephant', 'Ready', 100, 1000, 0, 4096, 0, 10, 10)",
            [],
        )
        .unwrap();
        migrate_state_db(&conn).unwrap();
        assert_eq!(read_user_version(&conn).unwrap(), STATE_SCHEMA_VERSION);
        verify_quick_check(&conn, "state.db").unwrap();
        let name: String = conn
            .query_row("SELECT name FROM agents WHERE agent_id = 'a1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(name, "ele");
        conn.execute("INSERT INTO daemon_meta VALUES ('last_seen_ms', '123')", [])
            .unwrap();

        let audit_db = dir.path().join("audit.db");
        let aconn = Connection::open(&audit_db).unwrap();
        aconn
            .execute_batch(
                "CREATE TABLE audit_events (seq INTEGER PRIMARY KEY, timestamp_ms INTEGER NOT NULL, agent_id TEXT, actor_uid INTEGER NOT NULL, event_type TEXT NOT NULL, payload_json TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);",
            )
            .unwrap();
        migrate_audit_db(&aconn).unwrap();
        assert_eq!(read_user_version(&aconn).unwrap(), AUDIT_SCHEMA_VERSION);
        verify_quick_check(&aconn, "audit.db").unwrap();
        let count: i64 = aconn
            .query_row("SELECT count(*) FROM audit_checkpoints", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);

        let semfs_db = dir.path().join("semfs.db");
        let sconn = Connection::open(&semfs_db).unwrap();
        migrate_semfs_db(&sconn).unwrap();
        assert_eq!(read_user_version(&sconn).unwrap(), SEMFS_SCHEMA_VERSION);
        verify_quick_check(&sconn, "semfs.db").unwrap();
    }

    #[test]
    fn migrates_v1_state_to_v5_cleanly() {
        let dir = TempDir::new().unwrap();
        let state_db = dir.path().join("state.db");
        let conn = Connection::open(&state_db).unwrap();
        conn.execute_batch(STATE_SCHEMA).unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        migrate_state_db(&conn).unwrap();
        assert_eq!(read_user_version(&conn).unwrap(), STATE_SCHEMA_VERSION);
        verify_quick_check(&conn, "state.db").unwrap();
        assert!(column_exists(&conn, "agents", "chars_per_token_milli").unwrap());
        assert!(column_exists(&conn, "capabilities", "require_approval").unwrap());
        assert!(column_exists(&conn, "vcm_pages", "summary_covers_until_seq").unwrap());
        assert!(column_exists(&conn, "agents", "model").unwrap());
        assert!(column_exists(&conn, "capabilities", "max_calls_per_minute").unwrap());
        assert!(column_exists(&conn, "agents", "effort").unwrap());
        for table in [
            "swarms",
            "agent_checkpoints",
            "pending_approvals",
            "agent_triggers",
            "secrets",
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0);
        }
    }

    #[test]
    fn migrates_v2_state_to_v5_losslessly() {
        let dir = TempDir::new().unwrap();
        let state_db = dir.path().join("state.db");
        let conn = Connection::open(&state_db).unwrap();
        conn.execute_batch(STATE_SCHEMA).unwrap();
        conn.execute_batch(STATE_SCHEMA_V2).unwrap();
        conn.execute(
            "INSERT INTO agents (agent_id, name, role, state, priority, token_budget_total, token_budget_used, max_context_tokens, current_turn, created_at_ms, updated_at_ms)
             VALUES ('a1', 'ele', 'Elephant', 'Ready', 100, 1000, 0, 4096, 2, 10, 20)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO capabilities (cap_id, owner_agent_id, scope_json, expires_at_ms, revoked, created_at_ms)
             VALUES ('c1', 'a1', '{\"Infer\":{\"max_tokens_per_turn\":64}}', 99999, 0, 10)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO vcm_pages (page_id, agent_id, zone, seq, role, content, token_count, priority, last_accessed_turn, evicted, created_at_ms)
             VALUES ('p1', 'a1', 'AppendOnlyHistory', 1, 'User', 'hi', 1, 100, 1, 0, 10)",
            [],
        )
        .unwrap();
        conn.execute_batch("PRAGMA user_version = 2;").unwrap();

        migrate_state_db(&conn).unwrap();
        assert_eq!(read_user_version(&conn).unwrap(), 5);
        verify_quick_check(&conn, "state.db").unwrap();

        let cpt: i64 = conn
            .query_row(
                "SELECT chars_per_token_milli FROM agents WHERE agent_id = 'a1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cpt, 4000);
        let req_app: i64 = conn
            .query_row(
                "SELECT require_approval FROM capabilities WHERE cap_id = 'c1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(req_app, 0);
        let cov: Option<i64> = conn
            .query_row(
                "SELECT summary_covers_until_seq FROM vcm_pages WHERE page_id = 'p1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cov, None);
    }

    const AGENT_INSERT: &str = "INSERT INTO agents (agent_id, name, role, state, priority, token_budget_total, token_budget_used, max_context_tokens, current_turn, created_at_ms, updated_at_ms)
         VALUES ('a1', 'ele', 'Elephant', 'Ready', 100, 1000, 7, 4096, 2, 10, 20)";

    fn assert_v5_lossless(conn: &Connection) {
        assert_eq!(read_user_version(conn).unwrap(), 5);
        verify_quick_check(conn, "state.db").unwrap();
        let (name, used, upd, model): (String, i64, i64, Option<String>) = conn
            .query_row(
                "SELECT name, token_budget_used, updated_at_ms, model FROM agents WHERE agent_id='a1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!((name.as_str(), used, upd, model), ("ele", 7, 20, None));
        let mcpm: Option<i64> = conn
            .query_row(
                "SELECT max_calls_per_minute FROM capabilities WHERE cap_id='c1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mcpm, None);
        let n: i64 = conn
            .query_row("SELECT count(*) FROM secrets", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        // CHECK constraints are live.
        assert!(conn
            .execute(
                "UPDATE capabilities SET max_calls_per_minute = 0 WHERE cap_id='c1'",
                []
            )
            .is_err());
        assert!(conn
            .execute("INSERT INTO secrets VALUES ('s', 'v', 'f', 7, 1, 1)", [])
            .is_err());
        conn.execute(
            "UPDATE capabilities SET max_calls_per_minute = 5 WHERE cap_id='c1'",
            [],
        )
        .unwrap();
    }

    #[test]
    fn migrates_v0_with_data_to_v5_has_new_columns() {
        let dir = TempDir::new().unwrap();
        let conn = Connection::open(dir.path().join("state.db")).unwrap();
        conn.execute_batch(STATE_SCHEMA).unwrap();
        conn.execute(AGENT_INSERT, []).unwrap();
        conn.execute(
            "INSERT INTO capabilities (cap_id, owner_agent_id, scope_json, expires_at_ms, revoked, created_at_ms)
             VALUES ('c1', 'a1', '{}', 99999, 0, 10)",
            [],
        )
        .unwrap();
        migrate_state_db(&conn).unwrap();
        assert_v5_lossless(&conn);
    }

    fn create_v3(conn: &Connection) {
        conn.execute_batch(STATE_SCHEMA).unwrap();
        conn.execute_batch(STATE_SCHEMA_V2).unwrap();
        conn.execute_batch(
            "ALTER TABLE agents ADD COLUMN chars_per_token_milli INTEGER NOT NULL DEFAULT 4000 CHECK(chars_per_token_milli BETWEEN 1000 AND 8000);
             ALTER TABLE capabilities ADD COLUMN require_approval INTEGER NOT NULL DEFAULT 0 CHECK(require_approval IN (0, 1));
             ALTER TABLE vcm_pages ADD COLUMN summary_covers_until_seq INTEGER;",
        )
        .unwrap();
        conn.execute_batch(STATE_SCHEMA_V3).unwrap();
    }

    #[test]
    fn migrates_v3_state_to_v5_losslessly() {
        let dir = TempDir::new().unwrap();
        let conn = Connection::open(dir.path().join("state.db")).unwrap();
        create_v3(&conn);
        conn.execute(AGENT_INSERT, []).unwrap();
        conn.execute(
            "INSERT INTO capabilities (cap_id, owner_agent_id, scope_json, expires_at_ms, revoked, created_at_ms, require_approval)
             VALUES ('c1', 'a1', '{}', 99999, 0, 10, 1)",
            [],
        )
        .unwrap();
        conn.execute_batch("PRAGMA user_version = 3;").unwrap();
        migrate_state_db(&conn).unwrap();
        assert_v5_lossless(&conn);
        let ra: i64 = conn
            .query_row(
                "SELECT require_approval FROM capabilities WHERE cap_id='c1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ra, 1);
    }

    #[test]
    fn migrates_v4_state_to_v5_losslessly() {
        let dir = TempDir::new().unwrap();
        let conn = Connection::open(dir.path().join("state.db")).unwrap();
        create_v3(&conn);
        conn.execute_batch(
            "ALTER TABLE agents ADD COLUMN model TEXT;
             ALTER TABLE capabilities ADD COLUMN max_calls_per_minute INTEGER CHECK(max_calls_per_minute IS NULL OR max_calls_per_minute >= 1);",
        )
        .unwrap();
        conn.execute_batch(STATE_SCHEMA_V4).unwrap();
        conn.execute(AGENT_INSERT, []).unwrap();
        conn.execute_batch(
            "UPDATE agents SET model = 'sonnet', chars_per_token_milli = 3500;
             INSERT INTO secrets VALUES ('key', 'hunter2hunter2', 'f', 14, 1, 1);
             PRAGMA user_version = 4;",
        )
        .unwrap();
        let agent = |columns: &str| -> Vec<rusqlite::types::Value> {
            conn.query_row(&format!("SELECT {columns} FROM agents"), [], |row| {
                (0..row.as_ref().column_count())
                    .map(|i| row.get(i))
                    .collect()
            })
            .unwrap()
        };
        let before = agent("*");

        migrate_state_db(&conn).unwrap();
        assert_eq!(read_user_version(&conn).unwrap(), 5);
        verify_quick_check(&conn, "state.db").unwrap();
        // The new column comes last and is empty. All others are as they were.
        let mut after = agent("*");
        assert_eq!(after.pop(), Some(rusqlite::types::Value::Null));
        assert_eq!(after, before);
        assert_eq!(agent("effort"), [rusqlite::types::Value::Null]);
        let secrets: i64 = conn
            .query_row("SELECT count(*) FROM secrets", [], |r| r.get(0))
            .unwrap();
        assert_eq!(secrets, 1);
    }

    #[test]
    fn migration_is_idempotent_and_tolerates_preexisting_columns() {
        let dir = TempDir::new().unwrap();
        let conn = Connection::open(dir.path().join("state.db")).unwrap();
        conn.execute_batch(STATE_SCHEMA).unwrap();
        conn.execute_batch(
            "ALTER TABLE agents ADD COLUMN model TEXT; ALTER TABLE agents ADD COLUMN effort TEXT;",
        )
        .unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        migrate_state_db(&conn).unwrap();
        migrate_state_db(&conn).unwrap();
        assert_eq!(read_user_version(&conn).unwrap(), 5);
        verify_quick_check(&conn, "state.db").unwrap();
    }

    #[test]
    fn migrate_state_db_rejects_future_version_and_leaves_bytes_unchanged() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("state.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch("CREATE TABLE sentinel (x INT); PRAGMA user_version = 99;")
                .unwrap();
        }
        let before = std::fs::read(&db).unwrap();
        let conn = Connection::open(&db).unwrap();
        let err = migrate_state_db(&conn).expect_err("v99 must be rejected");
        assert!(matches!(
            err,
            MigrationError::UnsupportedVersion {
                found: 99,
                max_supported: 5,
                ..
            }
        ));
        drop(conn);
        assert_eq!(std::fs::read(&db).unwrap(), before);
        // v6 is also rejected by the read-only pre-check.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch("PRAGMA user_version = 6;").unwrap();
        }
        assert!(matches!(
            check_existing_user_version_ro(&db, "state.db", STATE_SCHEMA_VERSION),
            Err(MigrationError::UnsupportedVersion { found: 6, .. })
        ));
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch("PRAGMA user_version = 5;").unwrap();
        }
        check_existing_user_version_ro(&db, "state.db", STATE_SCHEMA_VERSION).unwrap();
    }

    #[test]
    fn v3_schema_constant_is_frozen() {
        assert!(!STATE_SCHEMA_V3.contains("secrets"));
        assert!(!STATE_SCHEMA.contains("max_calls_per_minute"));
        assert!(STATE_SCHEMA_V4.contains("CHECK(byte_len >= 8)"));
    }
}
