//! SQLite metadata: connection settings and numbered migrations.
//!
//! `serve` migrates at startup; `admin` migrates only a database that does not
//! exist yet (or is at schema version 0), so the documented `admin user create`
//! then `serve` sequence works on an empty data directory. On an existing
//! database `admin` refuses a version mismatch, and `serve` refuses a schema
//! newer than its own.
//!
//! Rules for a change here (the general ones are in CONTRIBUTING.md, "Forge database"):
//! - A migration that shipped never changes. Append a new one.
//! - A whole upgrade is one transaction: it happens completely or not at all.
//! - Foreign keys are on and cannot be switched off inside that transaction. Dropping a table that
//!   others reference, as a table rebuild does, would delete their rows.

use rusqlite::{Connection, TransactionBehavior};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Schema version this binary reads and writes.
pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

const MIGRATIONS: &[&str] = &[
    // 1: users and organizations (one table), org owners, access tokens.
    "CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        login TEXT NOT NULL,
        lower_login TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL CHECK (kind IN ('user', 'org')),
        login_name TEXT NOT NULL DEFAULT '',
        full_name TEXT NOT NULL DEFAULT '',
        email TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        website TEXT NOT NULL DEFAULT '',
        location TEXT NOT NULL DEFAULT '',
        password_hash TEXT NOT NULL DEFAULT '',
        must_change_password INTEGER NOT NULL DEFAULT 0,
        is_admin INTEGER NOT NULL DEFAULT 0,
        visibility TEXT NOT NULL DEFAULT 'public'
            CHECK (visibility IN ('public', 'limited', 'private')),
        created_unix INTEGER NOT NULL
    );
    CREATE TABLE org_members (
        org_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        PRIMARY KEY (org_id, user_id)
    );
    CREATE TABLE tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        hash TEXT NOT NULL UNIQUE,
        last_eight TEXT NOT NULL,
        scopes TEXT NOT NULL,
        created_unix INTEGER NOT NULL,
        expires_unix INTEGER,
        UNIQUE (user_id, name)
    );",
    // 2: repositories (named by immutable id on disk) and collaborators. `private` is not
    // stored: every repository is private.
    "CREATE TABLE repos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER NOT NULL REFERENCES users(id),
        name TEXT NOT NULL,
        lower_name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        website TEXT NOT NULL DEFAULT '',
        default_branch TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('creating', 'live', 'deleting')),
        created_unix INTEGER NOT NULL,
        updated_unix INTEGER NOT NULL,
        UNIQUE (owner_id, lower_name)
    );
    CREATE TABLE collaborators (
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mode TEXT NOT NULL CHECK (mode IN ('read', 'write', 'admin')),
        PRIMARY KEY (repo_id, user_id)
    );",
    // 3: branch protection rules (exact branch names; `lower_branch` is the Unicode-lowercased
    // name the case-insensitive uniqueness and matching use; `status_check_contexts` is a JSON
    // array, NULL when the request gave none) and commit statuses (latest per context is the
    // highest id).
    "CREATE TABLE branch_protections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        branch TEXT NOT NULL,
        lower_branch TEXT NOT NULL,
        enable_push INTEGER NOT NULL DEFAULT 0,
        enable_status_check INTEGER NOT NULL DEFAULT 0,
        status_check_contexts TEXT,
        created_unix INTEGER NOT NULL,
        updated_unix INTEGER NOT NULL,
        UNIQUE (repo_id, lower_branch)
    );
    CREATE TABLE commit_statuses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        sha TEXT NOT NULL,
        context TEXT NOT NULL,
        state TEXT NOT NULL
            CHECK (state IN ('pending', 'success', 'error', 'failure', 'warning', 'skipped')),
        description TEXT NOT NULL DEFAULT '',
        target_url TEXT NOT NULL DEFAULT '',
        creator_id INTEGER NOT NULL REFERENCES users(id),
        created_unix INTEGER NOT NULL,
        updated_unix INTEGER NOT NULL
    );
    CREATE INDEX commit_statuses_by_sha ON commit_statuses (repo_id, sha, context, id);",
    // 4: pull requests (one number sequence per repository, one open PR per head/base pair),
    // the mergeability cache keyed by the two immutable object ids, reviews, and issue comments
    // (the number of an issue comment is the PR number). `state` merged is set by F4c.
    "CREATE TABLE pulls (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        number INTEGER NOT NULL,
        head_ref TEXT NOT NULL,
        base_ref TEXT NOT NULL,
        base_sha TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL CHECK (state IN ('open', 'closed', 'merged')),
        creator_id INTEGER NOT NULL REFERENCES users(id),
        created_unix INTEGER NOT NULL,
        updated_unix INTEGER NOT NULL,
        closed_unix INTEGER,
        final_head_sha TEXT,
        merge_commit_sha TEXT,
        merged_unix INTEGER,
        merged_by INTEGER REFERENCES users(id),
        merge_base TEXT,
        changed_files INTEGER,
        additions INTEGER,
        deletions INTEGER,
        head_gone INTEGER NOT NULL DEFAULT 0,
        UNIQUE (repo_id, number)
    );
    CREATE UNIQUE INDEX pulls_one_open ON pulls (repo_id, head_ref, base_ref) WHERE state = 'open';
    CREATE TABLE mergeability_cache (
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        base_sha TEXT NOT NULL,
        head_sha TEXT NOT NULL,
        mergeable INTEGER NOT NULL,
        merge_base TEXT NOT NULL DEFAULT '',
        changed_files INTEGER NOT NULL,
        additions INTEGER NOT NULL,
        deletions INTEGER NOT NULL,
        PRIMARY KEY (repo_id, base_sha, head_sha)
    );
    CREATE TABLE reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        pull_number INTEGER NOT NULL,
        reviewer_id INTEGER NOT NULL REFERENCES users(id),
        state TEXT NOT NULL CHECK (state IN ('APPROVED', 'REQUEST_CHANGES', 'COMMENT', 'PENDING')),
        body TEXT NOT NULL,
        commit_id TEXT NOT NULL,
        official INTEGER NOT NULL,
        created_unix INTEGER NOT NULL
    );
    CREATE INDEX reviews_by_pull ON reviews (repo_id, pull_number, id);
    CREATE TABLE issue_comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        number INTEGER NOT NULL,
        author_id INTEGER NOT NULL REFERENCES users(id),
        body TEXT NOT NULL,
        created_unix INTEGER NOT NULL,
        updated_unix INTEGER NOT NULL
    );
    CREATE INDEX issue_comments_by_issue ON issue_comments (repo_id, number, id);",
    // 5: the merge journal. A row is written before the base branch moves; `refs/forge/merge/<id>/landed`
    // is written right after, and a crash is resolved from the marker or, failing that, from the merge
    // commit being part of the base's history (see `merges.rs`). `recovered` marks a row finished by
    // recovery rather than by the request that started it.
    // The first statement drops cached PR statistics computed before unrelated histories were
    // compared against the base tip (they are derived data and are recomputed on demand).
    "DELETE FROM mergeability_cache;
    CREATE TABLE merge_intents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        pull_number INTEGER NOT NULL,
        base_ref TEXT NOT NULL,
        head_ref TEXT NOT NULL,
        base_oid TEXT NOT NULL,
        head_oid TEXT NOT NULL,
        merge_oid TEXT NOT NULL,
        merge_base TEXT NOT NULL DEFAULT '',
        changed_files INTEGER NOT NULL,
        additions INTEGER NOT NULL,
        deletions INTEGER NOT NULL,
        merger_id INTEGER NOT NULL REFERENCES users(id),
        merged_unix INTEGER NOT NULL,
        recovered INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL CHECK (state IN ('pending', 'done', 'aborted')),
        created_unix INTEGER NOT NULL
    );
    CREATE UNIQUE INDEX merge_intents_one_pending ON merge_intents (repo_id, pull_number) WHERE state = 'pending';",
    // 6: a repository migrated from another forge keeps its old pull request numbers retired: new
    // ones start above `pull_floor` (set by `sc-forge admin repo set-pull-floor`).
    "ALTER TABLE repos ADD COLUMN pull_floor INTEGER NOT NULL DEFAULT 0;",
    include_str!("events.sql"),
    // 8: a merge can require a head that already contains the base branch.
    "ALTER TABLE branch_protections ADD COLUMN block_on_outdated_branch INTEGER NOT NULL DEFAULT 0;",
    // 9: signed check results. A rule pins them (a JSON array, NULL for none). One row is the latest
    // result of one signer for one head, base and policy.
    "ALTER TABLE branch_protections ADD COLUMN signed_checks TEXT;
    CREATE TABLE signed_checks (
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        head TEXT NOT NULL,
        base TEXT NOT NULL,
        context TEXT NOT NULL,
        signer TEXT NOT NULL,
        tree TEXT NOT NULL,
        policy TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('success', 'failure')),
        issued INTEGER NOT NULL,
        signature TEXT NOT NULL,
        PRIMARY KEY (repo_id, head, base, context, signer, policy)
    ) WITHOUT ROWID;",
    // 10: approvals signed by people (ADR-0081). A rule names them (a JSON object, NULL for none), a
    // decision is what they approve besides the code, and one approval row is the newest verdict of one key
    // on one pull request. `pushed_commits` says who brought each commit. Its `user_id` has no foreign
    // key on purpose: ids are never reused, and deleting an account must not erase what it pushed.
    // The index answers "is a merge unfinished" without reading every merge there ever was.
    "ALTER TABLE branch_protections ADD COLUMN approvals TEXT;
    CREATE TABLE decisions (
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        pull_number INTEGER NOT NULL,
        decision TEXT NOT NULL,
        criteria TEXT NOT NULL,
        PRIMARY KEY (repo_id, pull_number)
    ) WITHOUT ROWID;
    CREATE TABLE approvals (
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        pull_number INTEGER NOT NULL,
        login TEXT NOT NULL,
        key TEXT NOT NULL,
        target TEXT NOT NULL,
        head TEXT NOT NULL,
        base TEXT NOT NULL,
        tree TEXT NOT NULL,
        decision TEXT NOT NULL,
        verdict TEXT NOT NULL CHECK (verdict IN ('approve', 'reject')),
        issued INTEGER NOT NULL,
        counter INTEGER NOT NULL,
        authenticator_data BLOB NOT NULL,
        client_data BLOB NOT NULL,
        signature BLOB NOT NULL,
        PRIMARY KEY (repo_id, pull_number, key)
    ) WITHOUT ROWID;
    CREATE TABLE pushed_commits (
        repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        oid TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        PRIMARY KEY (repo_id, oid, user_id)
    ) WITHOUT ROWID;
    CREATE INDEX merge_intents_by_repo ON merge_intents (repo_id, state);",
];

/// Every table the current schema creates; `/healthz` probes each, so a missing or unreadable one
/// (whatever the recorded version says) reads as not ready.
pub const TABLES: &[&str] = &[
    "users",
    "org_members",
    "tokens",
    "repos",
    "collaborators",
    "branch_protections",
    "commit_statuses",
    "pulls",
    "mergeability_cache",
    "reviews",
    "issue_comments",
    "merge_intents",
    "repo_events",
    "signed_checks",
    "decisions",
    "approvals",
    "pushed_commits",
];

/// Database failures a caller reports to the operator.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Schema(String),
}

/// Path of the metadata database inside the data directory.
pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("forge.db")
}

/// Open a connection with the durability and integrity settings every
/// connection needs (WAL, `synchronous=FULL`, foreign keys, a busy timeout).
pub fn connect(data_dir: &Path) -> Result<Connection, DbError> {
    let path = db_path(data_dir);
    let fresh = !path.exists();
    let conn = Connection::open(&path)?;
    if fresh {
        // Owner-only before WAL creates its siblings, which copy this mode.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    // SQLite's built-in lower() folds ASCII only; searches need Unicode-aware case folding.
    conn.create_scalar_function(
        "ulower",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| Ok(ctx.get::<String>(0)?.to_lowercase()),
    )?;
    Ok(conn)
}

fn version(conn: &Connection) -> Result<i64, DbError> {
    Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

/// Bring the database to this binary's schema, or refuse one it does not know. The version is read
/// with the write lock held, because another process may be upgrading the same database.
fn migrate(conn: &mut Connection) -> Result<(), DbError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let have = version(&tx)?;
    let Some(missing) = usize::try_from(have).ok().and_then(|v| MIGRATIONS.get(v..)) else {
        return Err(DbError::Schema(format!(
            "database schema {have} is newer than this binary's {SCHEMA_VERSION} or damaged; upgrade sc-forge"
        )));
    };
    for sql in missing {
        tx.execute_batch(sql)?;
    }
    if have < SCHEMA_VERSION {
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    Ok(tx.commit()?)
}

/// Create the data directory and make it owner-only: the database holds
/// password and token hashes, so a pre-existing directory is tightened too.
fn ensure_dir(data_dir: &Path) -> Result<(), DbError> {
    std::fs::create_dir_all(data_dir)?;
    let mode = std::fs::metadata(data_dir)?.permissions().mode() & 0o777;
    if mode != 0o700 {
        crate::log::warning!(
            "tightening {} from {mode:o} to 700: it holds password and token hashes",
            data_dir.display()
        );
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Open the existing database read-only, for the `pre-receive` hook: never creates the file, never
/// migrates, never takes the data-directory lock, and refuses unless the schema is exactly this
/// binary's (a binary replaced in place without a restart fails closed).
pub fn open_readonly(data_dir: &Path) -> Result<Connection, DbError> {
    let conn = Connection::open_with_flags(
        db_path(data_dir),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.pragma_update(None, "query_only", "ON")?;
    let have = version(&conn)?;
    if have != SCHEMA_VERSION {
        return Err(DbError::Schema(format!(
            "database schema {have} differs from this binary's {SCHEMA_VERSION}"
        )));
    }
    Ok(conn)
}

/// Open for writing from the `pre-receive` hook, with [`open_readonly`]'s refusals.
pub fn open_for_hook(data_dir: &Path) -> Result<Connection, DbError> {
    drop(open_readonly(data_dir)?);
    connect(data_dir)
}

/// Open for `serve`: migrate forward, refuse a newer schema.
pub fn open_for_serve(data_dir: &Path) -> Result<(), DbError> {
    ensure_dir(data_dir)?;
    migrate(&mut connect(data_dir)?)
}

/// Open for `admin`: migrate only a new (version 0) database, refuse a mismatch.
pub fn open_for_admin(data_dir: &Path) -> Result<Connection, DbError> {
    ensure_dir(data_dir)?;
    let mut conn = connect(data_dir)?;
    let have = version(&conn)?;
    if have == 0 {
        migrate(&mut conn)?;
    } else if have != SCHEMA_VERSION {
        return Err(DbError::Schema(format!(
            "database schema {have} differs from this binary's {SCHEMA_VERSION}; run `sc-forge serve` once with the matching binary"
        )));
    }
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("scl-forge-db-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn upgrading_six_preserves_statuses_and_streams_only_new_writes() {
        let mut db = Connection::open_in_memory().unwrap();
        for sql in &MIGRATIONS[..6] {
            db.execute_batch(sql).unwrap();
        }
        db.pragma_update(None, "user_version", 6).unwrap();
        db.execute_batch("INSERT INTO users(login,lower_login,kind,created_unix) VALUES('a','a','user',0);
            INSERT INTO repos(owner_id,name,lower_name,default_branch,state,created_unix,updated_unix)
            VALUES(1,'r','r','main','live',0,0);").unwrap();
        let post = "INSERT INTO commit_statuses(repo_id,sha,context,state,creator_id,created_unix,updated_unix)
            VALUES(1,'abcd','ci','pending',1,0,0)";
        db.execute(post, []).unwrap();
        migrate(&mut db).unwrap();
        db.execute(post, []).unwrap();
        let counts: (i64,i64) = db.query_row("SELECT (SELECT count(*) FROM commit_statuses), count(*) FROM repo_events WHERE context='ci'", [], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(counts, (2, 1));
    }

    /// A database as the release with schema `version` left it, with a row in every table.
    fn older(dir: &Path, version: usize) -> Connection {
        std::fs::create_dir_all(dir).unwrap();
        let conn = connect(dir).unwrap();
        for (i, sql) in MIGRATIONS[..version].iter().enumerate() {
            conn.execute_batch(sql).unwrap();
            conn.execute_batch(ROWS[i]).unwrap();
        }
        conn.pragma_update(None, "user_version", version as i64)
            .unwrap();
        conn
    }

    /// Rows for the tables each migration creates. Parents come first.
    const ROWS: [&str; MIGRATIONS.len()] = [
        "INSERT INTO users (id, login, lower_login, kind, created_unix)
            VALUES (1, 'Ada', 'ada', 'user', 1), (2, 'Org', 'org', 'org', 2);
        INSERT INTO org_members VALUES (2, 1);
        INSERT INTO tokens (user_id, name, hash, last_eight, scopes, created_unix)
            VALUES (1, 'ci', 'h', '12345678', 'all', 3);",
        "INSERT INTO repos (id, owner_id, name, lower_name, default_branch, state, created_unix, updated_unix)
            VALUES (1, 2, 'App', 'app', 'main', 'live', 4, 4);
        INSERT INTO collaborators VALUES (1, 1, 'write');",
        "INSERT INTO branch_protections (repo_id, branch, lower_branch, enable_status_check,
            status_check_contexts, created_unix, updated_unix) VALUES (1, 'main', 'main', 1, '[\"ci\"]', 5, 5);
        INSERT INTO commit_statuses (repo_id, sha, context, state, creator_id, created_unix, updated_unix)
            VALUES (1, 'aa', 'ci', 'success', 1, 6, 6);",
        "INSERT INTO pulls (repo_id, number, head_ref, base_ref, base_sha, head_sha, title, state,
            creator_id, created_unix, updated_unix) VALUES (1, 1, 'f', 'main', 'bb', 'aa', 't', 'open', 1, 7, 7);
        INSERT INTO mergeability_cache VALUES (1, 'bb', 'aa', 1, 'bb', 1, 1, 0);
        INSERT INTO reviews (repo_id, pull_number, reviewer_id, state, body, commit_id, official, created_unix)
            VALUES (1, 1, 1, 'COMMENT', 'b', 'aa', 0, 8);
        INSERT INTO issue_comments (repo_id, number, author_id, body, created_unix, updated_unix)
            VALUES (1, 1, 1, 'c', 9, 9);",
        "INSERT INTO merge_intents (repo_id, pull_number, base_ref, head_ref, base_oid, head_oid, merge_oid,
            changed_files, additions, deletions, merger_id, merged_unix, state, created_unix)
            VALUES (1, 1, 'main', 'f', 'bb', 'aa', 'cc', 1, 1, 0, 1, 10, 'pending', 10);",
        "UPDATE repos SET pull_floor = 41;",
        "INSERT INTO repo_events VALUES (1, 1, 'status', NULL, 'aa', 'success', 1, 'ci');",
        "UPDATE branch_protections SET block_on_outdated_branch = 1;",
        "INSERT INTO signed_checks VALUES (1, 'aa', 'bb', 'ci', 'k', 'dd', 'p', 'success', 11, 's');",
        "INSERT INTO decisions VALUES (1, 1, 'd', '[\"c\"]');
        INSERT INTO approvals VALUES (1, 1, 'ada', 'k', 'main', 'aa', 'bb', 'dd', 'd', 'approve', 12, 1, x'00', x'01', x'02');
        INSERT INTO pushed_commits VALUES (1, 'aa', 1);",
    ];

    /// Every row of every table, read through the columns the tables have now. The mergeability
    /// cache is left out: it is derived data that a migration may drop.
    fn contents(conn: &Connection) -> Vec<(String, Vec<String>)> {
        let mut out = Vec::new();
        for table in list(
            conn,
            "SELECT name FROM sqlite_schema WHERE type = 'table' \
             AND name NOT LIKE 'sqlite_%' AND name <> 'mergeability_cache'",
        ) {
            let columns = list(
                conn,
                &format!("SELECT name FROM pragma_table_info('{table}')"),
            );
            let row = columns.join(") || ',' || quote(");
            let sql = format!("SELECT quote({row}) FROM {table} ORDER BY 1");
            let rows = list(conn, &sql);
            assert!(!rows.is_empty(), "give {table} a row in ROWS");
            out.push((sql, rows));
        }
        out
    }

    fn list(conn: &Connection, sql: &str) -> Vec<String> {
        let mut st = conn.prepare(sql).unwrap();
        let rows = st.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    }

    #[test]
    fn an_upgrade_from_every_older_version_keeps_every_row() {
        for from in 1..MIGRATIONS.len() {
            let d = tmp(&format!("from-{from}"));
            let mut conn = older(&d, from);
            let before = contents(&conn);
            migrate(&mut conn).unwrap();
            assert_eq!(version(&conn).unwrap(), SCHEMA_VERSION);
            for (sql, rows) in before {
                assert_eq!(list(&conn, &sql), rows, "from schema {from}: {sql}");
            }
            let broken = list(&conn, "SELECT \"table\" FROM pragma_foreign_key_check");
            assert!(broken.is_empty(), "from schema {from}: {broken:?}");
            drop(conn);
            std::fs::remove_dir_all(&d).unwrap();
            assert!(!d.exists());
        }
    }

    /// The disk fills up at every point of an upgrade in turn. An upgrade that stopped halfway
    /// would leave a directory that the old binary refuses, and no way back without a backup.
    #[test]
    fn an_upgrade_that_fails_leaves_the_old_version_usable() {
        let d = tmp("full");
        let mut conn = older(&d, 1);
        let before = contents(&conn);
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        let mut failed = 0;
        loop {
            conn.pragma_update(None, "max_page_count", pages + failed)
                .unwrap();
            let Err(e) = migrate(&mut conn) else { break };
            assert!(e.to_string().contains("full"), "{e}");
            assert_eq!(version(&conn).unwrap(), 1, "after {failed} more pages");
            assert_eq!(contents(&conn), before);
            failed += 1;
        }
        assert!(
            failed > 10,
            "the upgrade must run out of space in many places"
        );
        assert_eq!(version(&conn).unwrap(), SCHEMA_VERSION);
        drop(conn);
        std::fs::remove_dir_all(&d).unwrap();
        assert!(!d.exists());
    }

    /// `admin` sets up a new directory without the data-directory lock, so `serve` can start at
    /// the same moment. The second one waits, and must then see that the work is done.
    #[test]
    fn a_second_process_that_waited_does_not_repeat_the_upgrade() {
        thread_local! {
            static FIRST: std::cell::RefCell<Option<Connection>> = const { std::cell::RefCell::new(None) };
        }
        let d = tmp("two");
        std::fs::create_dir_all(&d).unwrap();
        let first = connect(&d).unwrap();
        first.execute_batch("BEGIN IMMEDIATE").unwrap();
        for sql in MIGRATIONS {
            first.execute_batch(sql).unwrap();
        }
        first
            .pragma_update(None, "user_version", SCHEMA_VERSION)
            .unwrap();
        FIRST.set(Some(first));
        let mut second = connect(&d).unwrap();
        // SQLite calls this when the second one meets the lock: the first one finishes right then.
        second
            .busy_handler(Some(|_| {
                FIRST
                    .take()
                    .is_some_and(|c| c.execute_batch("COMMIT").is_ok())
            }))
            .unwrap();
        migrate(&mut second).unwrap();
        assert!(FIRST.take().is_none(), "the second one never waited");
        assert_eq!(version(&second).unwrap(), SCHEMA_VERSION);
        drop(second);
        std::fs::remove_dir_all(&d).unwrap();
        assert!(!d.exists());
    }

    /// Databases out there were built by these exact statements. Changing one that shipped gives
    /// new directories another schema than upgraded ones: add a migration, and its digest here.
    #[test]
    fn shipped_migrations_never_change() {
        let digests: Vec<String> = MIGRATIONS
            .iter()
            .map(|sql| hex::encode(&scl_core::ObjectId::of(sql.as_bytes()).as_bytes()[..8]))
            .collect();
        assert_eq!(
            digests,
            [
                "8dad131ef9fedfa3",
                "e7c99bc7ff690bf3",
                "b9226b95cabaabc1",
                "5839a612ec74f15e",
                "712daa802d98c76f",
                "4000034cf28d8211",
                "c416830d6d77d7fb",
                "86e25f27e6f947ec",
                "5f198178f7c61fb0",
                "569a7e16ba2bdccb"
            ]
        );
    }

    #[test]
    fn admin_bootstraps_an_empty_dir_and_serve_accepts_it() {
        let d = tmp("boot");
        let conn = open_for_admin(&d).unwrap();
        assert_eq!(version(&conn).unwrap(), SCHEMA_VERSION);
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "data dir holds password hashes");
        let dbmode = std::fs::metadata(db_path(&d)).unwrap().permissions().mode() & 0o777;
        assert_eq!(dbmode, 0o600);
        open_for_serve(&d).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert!(!d.exists());
    }

    #[test]
    fn the_readonly_opener_never_creates_migrates_or_writes() {
        let d = tmp("readonly");
        assert!(
            open_readonly(&d).is_err(),
            "no database: nothing is created"
        );
        assert!(!db_path(&d).exists());
        drop(open_for_admin(&d).unwrap());
        let ro = open_readonly(&d).unwrap();
        assert!(ro.execute("INSERT INTO users (login, lower_login, kind, created_unix) VALUES ('x','x','user',1)", []).is_err(), "writes are refused");
        drop(ro);
        let c = connect(&d).unwrap();
        c.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        drop(c);
        assert!(
            matches!(open_readonly(&d), Err(DbError::Schema(_))),
            "a schema that is not this binary's fails closed"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn connection_settings_are_durable() {
        let d = tmp("pragmas");
        let conn = open_for_admin(&d).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        let fk: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!((mode.as_str(), sync, fk), ("wal", 2, 1)); // 2 = FULL
        drop(conn);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn admin_refuses_a_mismatched_schema_and_serve_a_newer_one() {
        let d = tmp("mismatch");
        drop(open_for_admin(&d).unwrap());
        let conn = connect(&d).unwrap();
        for unknown in [SCHEMA_VERSION + 1, -1] {
            conn.pragma_update(None, "user_version", unknown).unwrap();
            assert!(matches!(open_for_admin(&d), Err(DbError::Schema(_))));
            assert!(matches!(open_for_serve(&d), Err(DbError::Schema(_))));
            assert_eq!(version(&conn).unwrap(), unknown);
        }
        drop(conn);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod perm_tests {
    use super::*;

    #[test]
    fn an_existing_world_readable_dir_is_tightened() {
        let d = std::env::temp_dir().join(format!("scl-forge-db-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        drop(open_for_admin(&d).unwrap());
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
