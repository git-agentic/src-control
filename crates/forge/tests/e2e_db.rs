//! What the forge does when SQLite refuses, fails or is busy. Nothing here waits for a clock:
//! triggers refuse chosen writes, and a busy handler decides when the other writer finishes.
#![cfg(unix)]

mod common;
use common::*;
use rusqlite::Connection;
use scl_forge::{db, pulls, reviews, statuses};
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::process::Command;

struct W {
    s: Srv,
    auth: String,
    id: i64,
    conn: Connection,
}

/// A repository with one open pull request, `f` into `main`.
fn world() -> W {
    let s = Srv::start();
    let auth = token(&s.admin);
    let repo = json!({"name": "w", "default_branch": "main", "auto_init": true});
    let r = s.post("/api/v1/user/repos", &auth, repo);
    assert_eq!(r.status, 201, "{}", r.msg());
    let id = r.json()["id"].as_i64().unwrap();
    let conn = db::connect(&s.dir).unwrap();
    let w = W { s, auth, id, conn };
    w.s.commit_on(id, "f", Some(&w.tip("main")));
    let r = w.send(
        "POST",
        "/pulls",
        json!({"head": "f", "base": "main", "title": "t"}),
    );
    assert_eq!(r.status, 201, "{}", r.msg());
    w
}

impl W {
    fn send(&self, method: &str, path: &str, body: serde_json::Value) -> Resp {
        let path = format!("/api/v1/repos/siteadmin/w{path}");
        self.s.send(method, &path, Some(&self.auth), Some(&body))
    }
    fn merge(&self) -> Resp {
        self.send("POST", "/pulls/1/merge", json!({"Do": "merge"}))
    }
    fn tip(&self, branch: &str) -> String {
        let r = format!("refs/heads/{branch}");
        self.s.git(self.id, &["rev-parse", &r], None)
    }
    fn text(&self, sql: &str) -> String {
        self.conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }
    fn pull(&self) -> String {
        self.text("SELECT state FROM pulls")
    }
}

#[test]
fn a_merge_that_cannot_be_journaled_does_not_move_the_base() {
    let w = world();
    let base = w.tip("main");
    w.conn
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON merge_intents
             BEGIN SELECT RAISE(ABORT, 'planted'); END",
        )
        .unwrap();
    assert_eq!(w.merge().status, 500);
    assert_eq!((w.tip("main"), w.pull()), (base, "open".into()));
    w.conn.execute_batch("DROP TRIGGER refuse").unwrap();
    assert_eq!(w.merge().status, 200);
}

/// The base has moved and the database refuses one of the two closing writes. Neither may stay
/// without the other, nothing else may touch the pull request, and it is merged exactly once.
#[test]
fn a_landed_merge_the_database_refuses_is_finished_later() {
    for refused in [
        "UPDATE ON pulls WHEN NEW.state = 'merged'",
        "UPDATE ON merge_intents WHEN NEW.state = 'done'",
    ] {
        let w = world();
        w.conn
            .execute_batch(&format!(
                "CREATE TRIGGER refuse BEFORE {refused} BEGIN SELECT RAISE(ABORT, 'planted'); END"
            ))
            .unwrap();
        assert_eq!(w.merge().status, 500, "{refused}");
        let landed = w.tip("main");
        let states = || (w.pull(), w.text("SELECT state FROM merge_intents"));
        assert_eq!(states(), ("open".into(), "pending".into()), "{refused}");
        let close = w.send("PATCH", "/pulls/1", json!({"state": "closed"}));
        assert_eq!((close.status, w.pull()), (500, "open".into()), "{refused}");

        w.conn.execute_batch("DROP TRIGGER refuse").unwrap();
        let again = w.merge();
        assert_eq!(
            (again.status, again.msg().as_str()),
            (405, "The PR is already merged")
        );
        assert_eq!(states(), ("merged".into(), "done".into()), "{refused}");
        assert_eq!(w.text("SELECT merge_commit_sha FROM pulls"), landed);
        assert_eq!(w.tip("main"), landed);
        let told = "SELECT CAST(count(*) AS TEXT) FROM repo_events WHERE state = 'merged'";
        assert_eq!(w.text(told), "1", "{refused}");
    }
}

/// A journal that cannot be read is not an empty journal: the pull request of an unsettled merge
/// must not be closed under it.
#[test]
fn an_unreadable_journal_stops_the_pull_request_sync() {
    let w = world();
    let (base, head) = (w.tip("main"), w.tip("f"));
    w.conn
        .execute(
            "INSERT INTO merge_intents (repo_id, pull_number, base_ref, head_ref, base_oid, head_oid,
             merge_oid, changed_files, additions, deletions, merger_id, merged_unix, state, created_unix)
             VALUES (?1, 1, 'main', 'f', ?2, ?3, ?3, 0, 0, 0, 1, 1, 'pending', 1)",
            (w.id, base, head),
        )
        .unwrap();
    // A writer holds the base, so the merge cannot be settled. Then the head branch goes.
    let dir = w.s.dir.join("repos").join(format!("{}.git", w.id));
    std::fs::write(dir.join("refs/heads/main.lock"), "").unwrap();
    w.s.git(w.id, &["update-ref", "-d", "refs/heads/f"], None);
    // The first read of the journal works and the next one fails.
    thread_local!(static READS: Cell<u32> = const { Cell::new(0) });
    w.conn
        .create_scalar_function(
            "once",
            0,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            |_| {
                READS.set(READS.get() + 1);
                let e = || rusqlite::Error::UserFunctionError("planted".into());
                (READS.get() == 1).then_some(true).ok_or_else(e)
            },
        )
        .unwrap();
    w.conn
        .execute_batch(
            "CREATE TEMP VIEW merge_intents AS SELECT * FROM main.merge_intents WHERE once()",
        )
        .unwrap();
    let sync = pulls::sync_locked(&w.conn, &w.s.runner, &dir, w.id, 1);
    assert_eq!((READS.get(), w.pull()), (2, "open".into()));
    assert!(sync.is_err());
}

thread_local!(static WRITER: RefCell<Option<Connection>> = const { RefCell::new(None) });

/// Let another writer do `sql` and hold the database until `w.conn` has to wait for it. A request
/// that read before it waited has read too early.
fn behind_a_writer(w: &mut W, sql: &str) {
    let other = db::connect(&w.s.dir).unwrap();
    other
        .execute_batch(&format!("BEGIN IMMEDIATE; {sql}"))
        .unwrap();
    WRITER.set(Some(other));
    w.conn
        .busy_handler(Some(|_| {
            WRITER
                .take()
                .is_some_and(|c| c.execute_batch("COMMIT").is_ok())
        }))
        .unwrap();
}

#[test]
fn a_write_that_had_to_wait_decides_on_what_it_waited_for() {
    let mut w = world();
    behind_a_writer(
        &mut w,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n LIMIT 1000)
         INSERT INTO commit_statuses (repo_id, sha, context, state, creator_id, created_unix, updated_unix)
         SELECT 1, 'aa', 'c' || i, 'success', 1, 1, 1 FROM n",
    );
    let late = statuses::insert(&w.conn, w.id, "aa", "late", "success", "", "", 1, 1).unwrap();
    assert!(matches!(late, statuses::Inserted::TooManyContexts));

    behind_a_writer(&mut w, "UPDATE repos SET pull_floor = 41");
    let p = pulls::insert(&w.conn, w.id, "g", "main", "b", "h", "t", "", 1, 1).unwrap();
    assert_eq!(p.number, 42);

    behind_a_writer(
        &mut w,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n LIMIT 5000)
         INSERT INTO issue_comments (repo_id, number, author_id, body, created_unix, updated_unix)
         SELECT 1, 1, 1, 'c', 1, 1 FROM n",
    );
    let late = reviews::insert_comment(&w.conn, w.id, 1, 1, "late", 1).unwrap();
    assert_eq!(late, None);
}

/// A new release can need a newer Git. Found out after the upgrade, that would leave a directory
/// the old release refuses. Neither an empty directory nor an older one may be touched.
#[test]
fn a_server_that_cannot_run_git_leaves_the_database_alone() {
    let d = std::env::temp_dir().join(format!("scl-forge-nogit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let serve = || {
        let out = Command::new(env!("CARGO_BIN_EXE_sc-forge"))
            .args(["serve", "--listen", "127.0.0.1:0"])
            .args(["--public-url", "http://127.0.0.1", "--data-dir"])
            .arg(&d)
            .env("SC_FORGE_GIT", "/bin/echo") // does not print a Git version
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(
            !out.status.success() && said.contains("git version"),
            "{said}"
        );
    };
    serve();
    assert!(!db::db_path(&d).exists());

    let pw = scl_crypto::generate_token();
    scl_forge::admin::user_create(&d, "ada", &pw, "ada@example.invalid", true, false).unwrap();
    // Take back what schema 9 added: this is a schema 8 directory.
    db::connect(&d)
        .unwrap()
        .execute_batch(
            "DROP TABLE signed_checks; ALTER TABLE branch_protections DROP COLUMN signed_checks;
             PRAGMA user_version = 8;",
        )
        .unwrap();
    let state = || -> (i64, String, i64) {
        let sql = "SELECT user_version, (SELECT group_concat(login || password_hash) FROM users),
             (SELECT count(*) FROM sqlite_schema) FROM pragma_user_version";
        let row = |r: &rusqlite::Row| Ok((r.get(0)?, r.get(1)?, r.get(2)?));
        db::connect(&d).unwrap().query_row(sql, [], row).unwrap()
    };
    let before = state();
    assert_eq!(before.0, 8);
    serve();
    assert_eq!(state(), before);
    std::fs::remove_dir_all(&d).unwrap();
    assert!(!d.exists());
}
