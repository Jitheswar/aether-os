use std::path::Path;

use rusqlite::{Connection, OpenFlags};

pub const STATE_SCHEMA_VERSION: i32 = 2;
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

/// Checks `PRAGMA user_version` strictly read-only on an existing database file
/// BEFORE opening it in read-write WAL mode, ensuring incompatible DBs are never mutated.
pub fn check_existing_user_version_ro(
    path: &Path,
    db_name: &'static str,
    max_version: i32,
) -> Result<(), MigrationError> {
    if !path.exists() {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| MigrationError::IntegrityFailed {
        db_name,
        detail: format!("stat failed: {e}"),
    })?;
    if meta.len() == 0 {
        return Ok(());
    }
    let conn = Connection::open_with_flags(
        path,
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

/// Migrates `state.db` losslessly (`0 -> 1 -> 2` or `1 -> 2`) inside `BEGIN IMMEDIATE ... COMMIT`.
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
            if version <= 1 {
                conn.execute_batch(STATE_SCHEMA_V2)?;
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
        conn.execute_batch(AUDIT_SCHEMA)?;
        set_user_version(conn, AUDIT_SCHEMA_VERSION)?;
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
        conn.execute_batch(SEMFS_SCHEMA)?;
        set_user_version(conn, SEMFS_SCHEMA_VERSION)?;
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
        conn.execute_batch("CREATE TABLE agents (agent_id TEXT PRIMARY KEY, name TEXT NOT NULL);")
            .unwrap();
        conn.execute("INSERT INTO agents VALUES ('a1', 'ele')", [])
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
    fn migrates_v1_state_to_v2_cleanly() {
        let dir = TempDir::new().unwrap();
        let state_db = dir.path().join("state.db");
        let conn = Connection::open(&state_db).unwrap();
        conn.execute_batch(STATE_SCHEMA).unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        migrate_state_db(&conn).unwrap();
        assert_eq!(read_user_version(&conn).unwrap(), STATE_SCHEMA_VERSION);
        verify_quick_check(&conn, "state.db").unwrap();
        let count: i64 = conn
            .query_row("SELECT count(*) FROM swarms", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
}
