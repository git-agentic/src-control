//! F4c: merging a pull request, its refusals, concurrency and the crash-recovery journal.
#![cfg(unix)]

mod common;
use common::*;
use serde_json::{json, Value};

struct W {
    s: Srv,
    auth: String,
    id: i64,
}

fn world() -> W {
    with_server(Srv::start())
}

fn with_server(s: Srv) -> W {
    let auth = token(&s.admin);
    let r = s.post(
        "/api/v1/user/repos",
        &auth,
        json!({"name": "w", "default_branch": "main", "auto_init": true}),
    );
    assert_eq!(r.status, 201, "{}", r.msg());
    let id = r.json()["id"].as_i64().unwrap();
    W { s, auth, id }
}

impl W {
    fn api(&self, method: &str, path: &str, body: Option<Value>) -> Resp {
        self.as_(&self.auth, method, path, body)
    }
    fn as_(&self, auth: &str, method: &str, path: &str, body: Option<Value>) -> Resp {
        self.s.send(
            method,
            &format!("/api/v1/repos/siteadmin/w{path}"),
            Some(auth),
            body.as_ref(),
        )
    }
    fn git(&self, args: &[&str]) -> String {
        self.s.git(self.id, args, None)
    }
    fn git_try(&self, args: &[&str]) -> Option<String> {
        self.s.git_try(self.id, args)
    }
    fn tip(&self, branch: &str) -> String {
        self.git(&["rev-parse", &format!("refs/heads/{branch}")])
    }
    /// A commit adding `file` with `text` on `branch` (created from `from` when given).
    fn commit(&self, branch: &str, file: &str, text: &str, from: Option<&str>) -> String {
        let mut body = json!({"content": b64(text), "message": format!("add {file}"), "branch": from.unwrap_or(branch)});
        if from.is_some() {
            body["new_branch"] = json!(branch);
        }
        let r = self.api("POST", &format!("/contents/{file}"), Some(body));
        assert_eq!(r.status, 201, "{}", r.msg());
        self.tip(branch)
    }
    fn open(&self, head: &str, base: &str) -> i64 {
        let r = self.api(
            "POST",
            "/pulls",
            Some(json!({"title": format!("PR {head}"), "head": head, "base": base})),
        );
        assert_eq!(r.status, 201, "{}", r.msg());
        r.json()["number"].as_i64().unwrap()
    }
    fn merge(&self, n: i64, body: Value) -> Resp {
        self.api("POST", &format!("/pulls/{n}/merge"), Some(body))
    }
    fn no_leftovers(&self) {
        let conn = scl_forge::db::connect(&self.s.dir).unwrap();
        assert!(
            !scl_forge::merges::has_pending(&conn, self.id),
            "a pending intent is left"
        );
        assert_eq!(
            self.git(&["for-each-ref", "refs/forge/merge"]),
            "",
            "a receipt is left"
        );
    }
}

#[test]
fn owner_storage_refusal_leaves_merge_retryable() {
    let w = with_server(Srv::start_transport(scl_forge::cgi::Cfg {
        owner_bytes: 12 << 20,
        ..Default::default()
    }));
    w.commit("topic", "a", "a", Some("main"));
    let base = w.tip("main");
    let n = w.open("topic", "main");
    let path = w.s.app.life.repo_dir(w.id).join("padding");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(6 << 20)
        .unwrap();
    assert_eq!(w.merge(n, json!({"Do":"merge"})).status, 507);
    assert_eq!(w.tip("main"), base);
    w.no_leftovers();
    std::fs::remove_file(path).unwrap();
    assert_eq!(w.merge(n, json!({"Do":"merge"})).status, 200);
}

#[test]
fn a_clean_merge_makes_a_two_parent_commit_and_a_merged_pull() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let base = w.tip("main");
    let n = w.open("f", "main");
    assert_eq!(w.api("GET", &format!("/pulls/{n}/merge"), None).status, 404);
    let r = w.merge(n, json!({"Do": "merge", "head_commit_id": head}));
    assert_eq!(
        (r.status, r.raw.len()),
        (200, 0),
        "{}",
        String::from_utf8_lossy(&r.raw)
    );
    let m = w.tip("main");
    assert_ne!(m, base);
    let parents = w.git(&["rev-list", "--parents", "-n", "1", &m]);
    assert_eq!(
        parents,
        format!("{m} {base} {head}"),
        "first parent is the base, second the head"
    );
    assert_eq!(
        w.git(&["log", "-1", "--format=%s", &m]),
        "Merge pull request 'PR f' (#1) from f into main"
    );
    assert_eq!(w.git(&["log", "-1", "--format=%an", &m]), "siteadmin");
    assert_eq!(w.git(&["show", &format!("{m}:f.txt")]), "f");
    let pr = w.api("GET", &format!("/pulls/{n}"), None).json();
    assert_eq!(
        (pr["merged"].clone(), pr["state"].clone()),
        (json!(true), json!("closed"))
    );
    assert_eq!(pr["merge_commit_sha"], m.as_str());
    assert_eq!(pr["merged_by"]["login"], "siteadmin");
    assert_eq!(pr["head"]["sha"], head.as_str());
    assert_eq!(pr["mergeable"], false);
    assert!(pr["merged_at"].is_string() && pr["closed_at"].is_string());
    assert_eq!(w.api("GET", &format!("/pulls/{n}/merge"), None).status, 204);
    assert_eq!(
        w.git(&["rev-parse", "refs/forge/pull/1/head"]),
        head,
        "the head stays retained"
    );
    w.no_leftovers();
    // the branch keeps moving; the merged PR does not follow
    w.commit("f", "g.txt", "g\n", None);
    assert_eq!(
        w.api("GET", &format!("/pulls/{n}"), None).json()["head"]["sha"],
        head.as_str()
    );
    let again = w.merge(n, json!({"Do": "merge"}));
    assert_eq!(
        (again.status, again.msg().as_str()),
        (405, "The PR is already merged")
    );
}

#[test]
fn refusals_are_the_recorded_ones() {
    let w = world();
    w.commit("a", "a.txt", "a\n", Some("main"));
    let n = w.open("a", "main");
    let msg = |r: Resp| (r.status, r.msg());
    assert_eq!(
        msg(w.merge(n, json!({"Do": "bogus"}))),
        (422, "[Do]: In".into())
    );
    assert_eq!(msg(w.merge(n, json!({}))), (422, "[Do]: Required".into()));
    for style in ["squash", "rebase", "rebase-merge", "fast-forward-only"] {
        let r = w.merge(n, json!({"Do": style}));
        assert!(
            r.status == 422 && r.msg().contains("merge"),
            "{style}: {}",
            r.msg()
        );
    }
    assert_eq!(
        msg(w.merge(n, json!({"Do": "merge", "head_commit_id": "0".repeat(40)}))),
        (409, "head out of date".into())
    );
    assert_eq!(w.merge(99, json!({"Do": "merge"})).status, 404);
    // a read-only collaborator may not merge
    let pw = w.s.mk_user("reader");
    let t = token(&w.s.mk_token("reader", &pw, "t", &["all"]));
    w.api(
        "PUT",
        "/collaborators/reader",
        Some(json!({"permission": "read"})),
    );
    assert_eq!(
        w.as_(
            &t,
            "POST",
            &format!("/pulls/{n}/merge"),
            Some(json!({"Do": "merge"}))
        )
        .status,
        403
    );
    // a conflict names the paths
    w.commit("c1", "x.txt", "one\n", Some("main"));
    w.commit("c2", "x.txt", "two\n", Some("main"));
    let c1 = w.open("c1", "main");
    let c2 = w.open("c2", "main");
    assert_eq!(w.merge(c1, json!({"Do": "merge"})).status, 200);
    let r = w.merge(c2, json!({"Do": "merge"}));
    assert_eq!((r.status, r.msg()), (409, "Merge conflict: x.txt".into()));
    // a head already contained in the base: nothing to merge
    let tip = w.tip("main");
    w.git(&["update-ref", "refs/heads/inside", &tip]);
    w.commit("tmp", "t.txt", "t\n", Some("main"));
    let r = w.api(
        "POST",
        "/pulls",
        Some(json!({"title": "t", "head": "inside", "base": "main"})),
    );
    assert_eq!(r.status, 201, "a contained head may be opened: {}", r.msg());
    let inside = r.json()["number"].as_i64().unwrap();
    let r = w.merge(inside, json!({"Do": "merge"}));
    assert_eq!(
        (r.status, r.msg().as_str()),
        (405, "Please try again later")
    );
    // unrelated histories
    let tree = w.git(&["mktree"]);
    let root = {
        let out = w.s.git(w.id, &["commit-tree", &tree], Some(b"orphan\n"));
        w.git(&["update-ref", "refs/heads/orph", &out]);
        out
    };
    let _ = root;
    let o = w.api(
        "POST",
        "/pulls",
        Some(json!({"title": "o", "head": "orph", "base": "main"})),
    );
    assert_eq!(o.status, 201, "{}", o.msg());
    let r = w.merge(o.json()["number"].as_i64().unwrap(), json!({"Do": "merge"}));
    assert_eq!(
        (r.status, r.msg()),
        (409, "Merge conflict: unrelated histories".into())
    );
    // closed and head-deleted pulls are not found
    w.commit("d", "d.txt", "d\n", Some("main"));
    let d = w.open("d", "main");
    w.api(
        "PATCH",
        &format!("/pulls/{d}"),
        Some(json!({"state": "closed"})),
    );
    assert_eq!(w.merge(d, json!({"Do": "merge"})).status, 404);
    w.commit("e", "e.txt", "e\n", Some("main"));
    let e = w.open("e", "main");
    w.api("DELETE", "/branches/e", None);
    assert_eq!(w.merge(e, json!({"Do": "merge"})).status, 404);
    w.no_leftovers();
}

#[test]
fn required_checks_are_read_at_merge_time_and_a_merge_ignores_enable_push() {
    let w = world();
    let head = w.commit("r", "r.txt", "r\n", Some("main"));
    let n = w.open("r", "main");
    // the rule appears after the PR exists: the merge sees it
    let rule = w.api("POST", "/branch_protections", Some(json!({"branch_name": "main", "enable_push": false, "enable_status_check": true, "status_check_contexts": ["ci/test"]})));
    assert_eq!(rule.status, 201);
    let refused = |w: &W| {
        let r = w.merge(n, json!({"Do": "merge"}));
        assert_eq!(r.status, 405, "{}", r.msg());
        assert!(
            r.msg()
                .contains("Not all required status checks successful"),
            "{}",
            r.msg()
        );
    };
    refused(&w);
    for (state, ctx, sha) in [
        ("success", "ci/other", head.clone()),
        ("failure", "ci/test", head.clone()),
        ("pending", "ci/test", head.clone()),
        ("warning", "ci/test", head.clone()),
        ("error", "ci/test", head.clone()),
        ("success", "ci/test", w.tip("main")),
    ] {
        let r = w.api(
            "POST",
            &format!("/statuses/{sha}"),
            Some(json!({"state": state, "context": ctx})),
        );
        assert_eq!(r.status, 201);
        refused(&w);
    }
    w.api(
        "POST",
        &format!("/statuses/{head}"),
        Some(json!({"state": "skipped", "context": "ci/test"})),
    );
    // One green check does not stand in for another the rule names.
    let require = |contexts: Value| {
        let body = json!({ "status_check_contexts": contexts });
        let r = w.api("PATCH", "/branch_protections/main", Some(body));
        assert_eq!(r.status, 200, "{}", r.msg());
    };
    for both in [["ci/lint", "ci/test"], ["ci/test", "ci/lint"]] {
        require(json!(both));
        refused(&w);
    }
    let lint = json!({"state": "success", "context": "ci/lint"});
    let r = w.api("POST", &format!("/statuses/{head}"), Some(lint));
    assert_eq!(r.status, 201);
    let r = w.merge(n, json!({"Do": "merge"}));
    assert_eq!(
        r.status,
        200,
        "skipped satisfies the check, and enable_push=false does not block a merge: {}",
        r.msg()
    );
    // the protected branch still refuses a direct contents write
    let denied = w.api(
        "POST",
        "/contents/z.txt",
        Some(json!({"content": b64("z"), "message": "m", "branch": "main"})),
    );
    assert_eq!(denied.status, 403);
    w.no_leftovers();
}

/// Two pull requests with a passing status each, which git merges without a conflict into a tree
/// neither status covers.
#[test]
fn an_outdated_head_cannot_land_a_tree_that_was_never_checked() {
    let w = world();
    let pass = |sha: &str| {
        let body = json!({"state": "success", "context": "ci/test"});
        let r = w.api("POST", &format!("/statuses/{sha}"), Some(body));
        assert_eq!(r.status, 201, "{}", r.msg());
    };
    let rule = json!({"branch_name": "main", "enable_push": false, "enable_status_check": true,
        "status_check_contexts": ["ci/test"], "block_on_outdated_branch": true});
    let r = w.api("POST", "/branch_protections", Some(rule));
    assert_eq!(r.status, 201, "{}", r.msg());
    assert_eq!(r.json()["block_on_outdated_branch"], true);

    let a = w.commit("a", "limit-a", "10\n", Some("main"));
    let b = w.commit("b", "one-limit-only", "check\n", Some("main"));
    let (pa, pb) = (w.open("a", "main"), w.open("b", "main"));
    pass(&a);
    pass(&b);
    assert_eq!(w.merge(pa, json!({"Do": "merge"})).status, 200);
    let base = w.tip("main");
    let tree = |rev: &str| w.git(&["rev-parse", &format!("{rev}^{{tree}}")]);
    assert_eq!(tree(&base), tree(&a), "what landed is what was checked");

    // b passed, but not together with a.
    let r = w.merge(pb, json!({"Do": "merge", "head_commit_id": b}));
    assert_eq!(r.status, 405, "{}", r.msg());
    assert!(
        r.msg()
            .contains("The head branch is behind the base branch"),
        "{}",
        r.msg()
    );
    assert_eq!(w.tip("main"), base);

    // Brought up to date it is a new commit, which needs its own check and then lands unchanged.
    let combined = w.git(&["merge-tree", "--write-tree", &base, &b]);
    let ident = ["-c", "user.name=T", "-c", "user.email=t@example.invalid"];
    let mut args = ident.to_vec();
    args.extend([
        "commit-tree",
        &combined,
        "-p",
        &b,
        "-p",
        &base,
        "-m",
        "update",
    ]);
    let updated = w.git(&args);
    w.git(&["update-ref", "refs/heads/b", &updated, &b]);
    let r = w.merge(pb, json!({"Do": "merge"}));
    assert_eq!(r.status, 405);
    assert!(
        r.msg().contains("Not all required status checks"),
        "{}",
        r.msg()
    );
    pass(&updated);
    let r = w.merge(pb, json!({"Do": "merge"}));
    assert_eq!(r.status, 200, "{}", r.msg());
    assert_eq!(tree("refs/heads/main"), tree(&updated));

    // Off by PATCH, the recorded Gitea default: an outdated head may land again.
    let off = json!({"block_on_outdated_branch": false});
    let r = w.api("PATCH", "/branch_protections/main", Some(off));
    assert_eq!(
        (r.status, &r.json()["block_on_outdated_branch"]),
        (200, &json!(false))
    );
    let c = w.commit("c", "from-an-old-base", "c\n", Some("a"));
    let pc = w.open("c", "main");
    pass(&c);
    let r = w.merge(pc, json!({"Do": "merge"}));
    assert_eq!(r.status, 200, "{}", r.msg());
    assert_ne!(tree("refs/heads/main"), tree(&c));
    w.no_leftovers();
}

#[test]
fn concurrent_merges_into_one_base_all_land_and_nothing_is_left_over() {
    let w = world();
    let n = 6;
    for i in 0..n {
        w.commit(&format!("m{i}"), &format!("m{i}.txt"), "x\n", Some("main"));
        w.open(&format!("m{i}"), "main");
    }
    let results: Vec<(u16, String)> = std::thread::scope(|sc| {
        let hs: Vec<_> = (1..=n)
            .map(|i| {
                let w = &w;
                sc.spawn(move || {
                    let r = w.merge(i, json!({"Do": "merge"}));
                    (r.status, String::from_utf8_lossy(&r.raw).to_string())
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (status, body) in &results {
        assert!(matches!(*status, 200 | 503), "unexpected {status}: {body}");
    }
    // anything the gate timed out on merges afterwards
    for i in 1..=n {
        let p = w.api("GET", &format!("/pulls/{i}"), None).json();
        if p["merged"] != json!(true) {
            assert_eq!(w.merge(i, json!({"Do": "merge"})).status, 200);
        }
    }
    for i in 0..n {
        assert!(
            w.git_try(&["cat-file", "-e", &format!("refs/heads/main:m{i}.txt")])
                .is_some(),
            "m{i}.txt is on main"
        );
    }
    assert_eq!(
        w.git(&["rev-list", "--merges", "--count", "main"]),
        n.to_string()
    );
    w.no_leftovers();
}

#[test]
fn a_writer_moving_the_base_during_merges_loses_nothing() {
    let w = world();
    let n = 4;
    for i in 0..n {
        w.commit(&format!("m{i}"), &format!("m{i}.txt"), "x\n", Some("main"));
        w.open(&format!("m{i}"), "main");
    }
    let landed = std::sync::Mutex::new(Vec::<String>::new());
    std::thread::scope(|sc| {
        // an independent writer advances main with plumbing, compare-and-swap, like a push would
        sc.spawn(|| {
            // twelve moves, spaced so that a merge round (a handful of git processes) can win between two
            for i in 1..=12 {
                let old = w.tip("main");
                let tree = w.git(&["rev-parse", &format!("{old}^{{tree}}")]);
                let c = w.s.git(
                    w.id,
                    &["commit-tree", &tree, "-p", &old],
                    Some(format!("w{i}\n").as_bytes()),
                );
                if w.git_try(&["update-ref", "refs/heads/main", &c, &old])
                    .is_some()
                {
                    landed.lock().unwrap().push(c);
                }
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
        });
        for i in 1..=n {
            let mut ok = false;
            for _ in 0..40 {
                let r = w.merge(i, json!({"Do": "merge"}));
                if r.status == 200 {
                    ok = true;
                    break;
                }
                assert!(matches!(r.status, 405 | 503), "{}: {}", r.status, r.msg());
            }
            assert!(ok, "merge {i} never landed");
        }
    });
    let main = w.tip("main");
    for c in landed.lock().unwrap().iter() {
        assert!(
            w.git_try(&["merge-base", "--is-ancestor", c, &main])
                .is_some(),
            "writer commit {c} was lost"
        );
    }
    for i in 0..n {
        assert!(w
            .git_try(&["cat-file", "-e", &format!("{main}:m{i}.txt")])
            .is_some());
    }
    w.no_leftovers();
}

// ---- crash recovery: the journal decides, not guesswork ----

/// How far a hand-built merge got before the "crash".
#[derive(Clone, Copy, PartialEq)]
enum Crash {
    /// The intent row exists; the base never moved.
    NotPublished,
    /// The base moved; the `landed` marker was not written.
    PublishedOnly,
    /// The base moved and the marker exists.
    PublishedMarked,
}

/// Do by hand what the handler does, up to the crash point.
fn crashed_merge(w: &W, n: i64, head: &str, how: Crash) -> (i64, String, String) {
    let base = w.tip("main");
    let tree = w.git(&["merge-tree", "--write-tree", &base, head]);
    let tree = tree.lines().next().unwrap().to_string();
    let merge = w.s.git(
        w.id,
        &["commit-tree", &tree, "-p", &base, "-p", head],
        Some(b"Merge by hand\n"),
    );
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    let uid: i64 = conn
        .query_row("SELECT id FROM users WHERE login = 'siteadmin'", [], |r| {
            r.get(0)
        })
        .unwrap();
    conn.execute(
        "INSERT INTO merge_intents (repo_id, pull_number, base_ref, head_ref, base_oid, head_oid, merge_oid, merge_base, changed_files, additions, deletions, merger_id, merged_unix, state, created_unix) \
         VALUES (?1, ?2, 'main', 'f', ?3, ?4, ?5, ?6, 1, 1, 0, ?7, 12345, 'pending', 12345)",
        rusqlite::params![w.id, n, base, head, merge, base, uid],
    )
    .unwrap();
    let id = conn.last_insert_rowid();
    if how != Crash::NotPublished {
        let script = format!(
            "start\nverify refs/heads/f {head}\nupdate refs/heads/main {merge} {base}\nprepare\ncommit\n"
        );
        w.s.git(w.id, &["update-ref", "--stdin"], Some(script.as_bytes()));
    }
    if how == Crash::PublishedMarked {
        let zero = "0".repeat(40);
        w.git(&[
            "update-ref",
            &format!("refs/forge/merge/{id}/landed"),
            &merge,
            &zero,
        ]);
    }
    (id, base, merge)
}

fn recover(w: &W) {
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    let dir = w.s.dir.join("repos").join(format!("{}.git", w.id));
    scl_forge::merges::recover_locked(&conn, &w.s.runner, &dir, w.id).unwrap();
    scl_forge::merges::drop_stale_receipts(&conn, &w.s.runner, &dir, w.id).unwrap();
}

fn pull_state(w: &W, n: i64) -> String {
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    conn.query_row("SELECT state FROM pulls WHERE number = ?1", [n], |r| {
        r.get(0)
    })
    .unwrap()
}

fn intent_state(w: &W, id: i64) -> String {
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    conn.query_row("SELECT state FROM merge_intents WHERE id = ?1", [id], |r| {
        r.get(0)
    })
    .unwrap()
}

#[test]
fn a_merge_that_landed_before_the_crash_is_finalized_with_every_field() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let n = w.open("f", "main");
    let (_, _, merge) = crashed_merge(&w, n, &head, Crash::PublishedMarked);
    assert_eq!(pull_state(&w, n), "open", "the database does not know yet");
    recover(&w);
    let pr = w.api("GET", &format!("/pulls/{n}"), None).json();
    assert_eq!(pr["merged"], true);
    assert_eq!(pr["merge_commit_sha"], merge.as_str());
    assert_eq!(pr["merged_by"]["login"], "siteadmin");
    assert_eq!(pr["head"]["sha"], head.as_str());
    assert_eq!(pr["changed_files"], 1);
    w.no_leftovers();
    assert_eq!(
        w.merge(n, json!({"Do": "merge"})).status,
        405,
        "and a retry sees the original outcome"
    );
}

#[test]
fn a_crash_between_the_base_moving_and_its_marker_is_recognized_by_the_base_history() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let n = w.open("f", "main");
    let (id, _, merge) = crashed_merge(&w, n, &head, Crash::PublishedOnly);
    assert_eq!(w.git(&["for-each-ref", "refs/forge/merge"]), "");
    recover(&w);
    assert_eq!(intent_state(&w, id), "done");
    let pr = w.api("GET", &format!("/pulls/{n}"), None).json();
    assert_eq!(
        (pr["merged"].clone(), pr["merge_commit_sha"].clone()),
        (json!(true), json!(merge))
    );
    w.no_leftovers();
}

#[test]
fn a_landed_merge_with_its_marker_is_still_merged_after_the_base_was_force_pushed_away() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let n = w.open("f", "main");
    let (_, base, merge) = crashed_merge(&w, n, &head, Crash::PublishedMarked);
    // an unprotected base may be rewritten before recovery runs: the marker, not ancestry, decides
    w.git(&["update-ref", "refs/heads/main", &base]);
    assert!(w
        .git_try(&["merge-base", "--is-ancestor", &merge, "main"])
        .is_none());
    recover(&w);
    let pr = w.api("GET", &format!("/pulls/{n}"), None).json();
    assert_eq!(pr["merged"], true);
    assert_eq!(pr["merge_commit_sha"], merge.as_str());
    w.no_leftovers();
}

#[test]
fn an_intent_that_never_published_is_aborted_and_the_pull_can_merge_again() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let n = w.open("f", "main");
    let (id, base, _) = crashed_merge(&w, n, &head, Crash::NotPublished);
    assert_eq!(w.tip("main"), base, "nothing was published");
    recover(&w);
    assert_eq!(intent_state(&w, id), "aborted");
    assert_eq!(pull_state(&w, n), "open");
    assert_eq!(w.merge(n, json!({"Do": "merge"})).status, 200);
    w.no_leftovers();
}

#[test]
fn a_git_writer_still_holding_the_base_keeps_the_intent_pending() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let n = w.open("f", "main");
    let (id, _, _) = crashed_merge(&w, n, &head, Crash::NotPublished);
    // an orphan `update-ref` from before a crash would hold this lock while it finishes
    let lock =
        w.s.dir
            .join("repos")
            .join(format!("{}.git", w.id))
            .join("refs/heads/main.lock");
    std::fs::write(&lock, b"").unwrap();
    recover(&w);
    assert_eq!(
        intent_state(&w, id),
        "pending",
        "not judged while the base is held"
    );
    // and nothing may change the pull request meanwhile
    let r = w.api(
        "PATCH",
        &format!("/pulls/{n}"),
        Some(json!({"state": "closed"})),
    );
    assert_eq!(r.status, 503, "{}", r.msg());
    assert_eq!(pull_state(&w, n), "open");
    std::fs::remove_file(&lock).unwrap();
    recover(&w);
    assert_eq!(intent_state(&w, id), "aborted");
}

#[test]
fn a_close_cannot_overtake_a_landed_merge() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let n = w.open("f", "main");
    crashed_merge(&w, n, &head, Crash::PublishedMarked);
    // the pull request is still open in the database; the PATCH settles the merge first
    let r = w.api(
        "PATCH",
        &format!("/pulls/{n}"),
        Some(json!({"state": "closed"})),
    );
    assert_eq!(r.status, 422, "{}", r.msg());
    assert_eq!(pull_state(&w, n), "merged");
    w.no_leftovers();
}

#[test]
fn a_read_settles_an_unfinished_merge() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let n = w.open("f", "main");
    let (_, _, merge) = crashed_merge(&w, n, &head, Crash::PublishedOnly);
    // the next read of the pull settles it (the gate is free)
    let pr = w.api("GET", &format!("/pulls/{n}"), None).json();
    assert_eq!(pr["merged"], true, "{pr}");
    assert_eq!(pr["merge_commit_sha"], merge.as_str());
    w.no_leftovers();
}

#[test]
fn stray_markers_are_removed_by_the_startup_repair() {
    let w = world();
    let tip = w.tip("main");
    w.git(&["update-ref", "refs/forge/merge/77/landed", &tip]);
    recover(&w);
    assert_eq!(w.git(&["for-each-ref", "refs/forge/merge"]), "");
}

#[test]
fn a_hostile_title_cannot_add_lines_to_the_merge_commit() {
    let w = world();
    w.commit("t", "t.txt", "t\n", Some("main"));
    let r = w.api(
        "POST",
        "/pulls",
        Some(json!({"title": "x\n\nSigned-off-by: Eve <eve@example.invalid>\u{1}", "head": "t", "base": "main"})),
    );
    assert_eq!(r.status, 201, "{}", r.msg());
    assert_eq!(w.merge(1, json!({"Do": "merge"})).status, 200);
    let m = w.tip("main");
    let body = w.git(&["log", "-1", "--format=%B", &m]);
    assert_eq!(body.lines().count(), 1, "{body:?}");
    assert!(!body.contains("\n"), "{body:?}");
}

#[test]
fn the_merge_status_probe_settles_an_unfinished_merge() {
    let w = world();
    let head = w.commit("f", "f.txt", "f\n", Some("main"));
    let n = w.open("f", "main");
    crashed_merge(&w, n, &head, Crash::PublishedMarked);
    assert_eq!(w.api("GET", &format!("/pulls/{n}/merge"), None).status, 204);
    w.no_leftovers();
}

/// Signs like a separate check host would: it holds a key and never needs an account of its own.
struct Signer(scl_crypto::signing::SigningKey);

impl Signer {
    fn new() -> Signer {
        Signer(
            scl_crypto::signing::generate_identity_v2()
                .1
                .signing
                .unwrap(),
        )
    }
    fn key(&self) -> String {
        self.0.public().to_key_string()
    }
    /// The body of `POST /sc/checks` for `result` (its JSON fields), signed for `repo`.
    fn sign(&self, repo: &str, result: &Value) -> Value {
        let t = |k: &str| result[k].as_str().unwrap();
        let digest = scl_forge::signed_checks::Statement {
            repo,
            head: t("head"),
            base: t("base"),
            tree: t("tree"),
            context: t("context"),
            policy: t("policy"),
            state: t("state"),
            issued: result["issued"].as_i64().unwrap(),
        }
        .digest();
        let mut body = result.clone();
        body["signer"] = json!(self.key());
        body["signature"] = json!(hex::encode(scl_crypto::signing::sign_check(
            &self.0, &digest
        )));
        body
    }
}

const REPO: &str = "siteadmin/w";

fn with(result: &Value, changes: Value) -> Value {
    let mut out = result.clone();
    for (k, v) in changes.as_object().unwrap() {
        out[k] = v.clone();
    }
    out
}

/// A repository whose `main` needs the signed check `ci`, its signer, and a write collaborator's
/// authorization. `block_on_outdated_branch` stays off, so only the signature binds the base.
fn signed_world(w: W, policy: &str) -> (W, Signer, String) {
    let signer = Signer::new();
    let pw = w.s.mk_user("dev");
    let dev = token(&w.s.mk_token("dev", &pw, "t", &["all"]));
    let r = w.api(
        "PUT",
        "/collaborators/dev",
        Some(json!({"permission": "write"})),
    );
    assert_eq!(r.status, 204, "{}", r.msg());
    let rule = json!({"branch_name": "main", "sc_signed_checks":
        [{"context": "ci", "signer": signer.key(), "policy": policy}]});
    let r = w.api("POST", "/branch_protections", Some(rule));
    assert_eq!(r.status, 201, "{}", r.msg());
    assert_eq!(r.json()["sc_signed_checks"][0]["signer"], signer.key());
    (w, signer, dev)
}

impl W {
    fn refused(&self, n: i64, why: &str) {
        let before = self.tip("main");
        let r = self.merge(n, json!({"Do": "merge"}));
        assert_eq!(r.status, 405, "{}", r.msg());
        assert!(r.msg().contains(why), "wanted {why:?}, got {}", r.msg());
        assert_eq!(self.tip("main"), before);
    }
    fn result(&self, head: &str, policy: &str, issued: i64) -> Value {
        let base = self.tip("main");
        let tree = self.git(&["merge-tree", "--write-tree", &base, head]);
        json!({"head": head, "base": base, "tree": tree, "context": "ci", "policy": policy,
            "state": "success", "issued": issued})
    }
}

#[test]
fn only_the_pinned_signer_can_vouch_for_a_merge() {
    let policy = "1".repeat(64);
    let (w, signer, dev) = signed_world(world(), &policy);
    let head = w.commit("a", "a.txt", "a\n", Some("main"));
    // The change's author can write to the repository but holds no pinned key.
    let r = w.as_(
        &dev,
        "POST",
        "/pulls",
        Some(json!({"title": "A", "head": "a", "base": "main"})),
    );
    assert_eq!(r.status, 201, "{}", r.msg());
    let n = r.json()["number"].as_i64().unwrap();
    let good = w.result(&head, &policy, 100);
    let missing = "has no result from its signer for this head, base and policy";
    let post = |auth: &str, body: Value| {
        let r = w.as_(auth, "POST", "/sc/checks", Some(body));
        (r.status, r.msg())
    };

    // An unsigned status is not evidence, whoever posts it.
    for auth in [&dev, &w.auth] {
        let status = json!({"state": "success", "context": "ci"});
        let r = w.as_(auth, "POST", &format!("/statuses/{head}"), Some(status));
        assert_eq!(r.status, 201, "{}", r.msg());
    }
    w.refused(n, missing);

    // The author's own key: honestly named, then passed off as the pinned one.
    let own = Signer::new();
    let honest = own.sign(REPO, &good);
    let (status, why) = post(&dev, honest.clone());
    assert_eq!(status, 422);
    assert!(why.contains("no branch rule names this signer"), "{why}");
    let forged = with(&honest, json!({"signer": signer.key()}));
    let not_covered = "the signature does not cover this result";
    let (status, why) = post(&dev, forged);
    assert_eq!(status, 422);
    assert!(why.contains(not_covered), "{why}");

    // A real signature, with one signed field changed on the way.
    let signed = signer.sign(REPO, &good);
    for change in [
        json!({"head": good["base"]}),
        json!({"base": good["head"]}),
        json!({"tree": good["head"]}),
        json!({"policy": "2".repeat(64)}),
        json!({"state": "failure"}),
        json!({"issued": 101}),
    ] {
        let (status, why) = post(&dev, with(&signed, change.clone()));
        assert_eq!(status, 422, "{change}");
        assert!(why.contains(not_covered), "{change}: {why}");
    }
    for (elsewhere, context) in [("siteadmin/other", "ci"), (REPO, "lint")] {
        let mut b = signer.sign(elsewhere, &with(&good, json!({ "context": context })));
        b["context"] = json!("ci");
        let (status, why) = post(&dev, b);
        assert_eq!(status, 422, "{elsewhere} {context}");
        assert!(why.contains(not_covered), "{why}");
    }
    w.refused(n, missing);

    // A reader cannot deliver a result, and a writer cannot change whose results count.
    let pw = w.s.mk_user("reader");
    let reader = token(&w.s.mk_token("reader", &pw, "t", &["all"]));
    let r = w.api(
        "PUT",
        "/collaborators/reader",
        Some(json!({"permission": "read"})),
    );
    assert_eq!(r.status, 204, "{}", r.msg());
    assert_eq!(post(&reader, signed.clone()).0, 403);
    let recorded = format!(
        "/sc/checks?head={head}&base={}",
        good["base"].as_str().unwrap()
    );
    assert_eq!(w.as_(&reader, "GET", &recorded, None).json(), json!([]));
    for change in [
        json!({"sc_signed_checks": []}),
        json!({"sc_signed_checks":
        [{"context": "ci", "signer": own.key(), "policy": policy}]}),
    ] {
        let r = w.as_(&dev, "PATCH", "/branch_protections/main", Some(change));
        assert_eq!(r.status, 403, "{}", r.msg());
    }

    // The control: the same result, untouched and delivered by the author, lands that tree.
    assert_eq!(post(&dev, signed.clone()).0, 201);
    // Anyone who can read the repository gets the result back as it was signed, for this merge only.
    assert_eq!(
        w.as_(&reader, "GET", &recorded, None).json(),
        json!([signed])
    );
    for (query, status) in [
        (format!("?head={head}&base={head}"), 200),
        (format!("?head={head}"), 422),
        (format!("?head={head}&base=main"), 422),
    ] {
        let r = w.as_(&reader, "GET", &format!("/sc/checks{query}"), None);
        assert_eq!(r.status, status, "{query}");
        assert!(status != 200 || r.json() == json!([]), "{query}");
    }
    let r = w.as_(
        &dev,
        "POST",
        &format!("/pulls/{n}/merge"),
        Some(json!({"Do": "merge"})),
    );
    assert_eq!(r.status, 200, "{}", r.msg());
    assert_eq!(w.git(&["rev-parse", "main^{tree}"]), good["tree"]);
    w.no_leftovers();
}

#[test]
fn a_signed_result_lands_only_its_own_tree_policy_and_base() {
    let policy = "1".repeat(64);
    let (w, signer, dev) = signed_world(world(), &policy);
    let post = |r: &Value| {
        w.as_(&dev, "POST", "/sc/checks", Some(signer.sign(REPO, r)))
            .status
    };
    let a = w.commit("a", "a.txt", "a\n", Some("main"));
    let b = w.commit("b", "b.txt", "b\n", Some("main"));
    let (pa, pb) = (w.open("a", "main"), w.open("b", "main"));
    let (ra, rb) = (w.result(&a, &policy, 100), w.result(&b, &policy, 100));

    // Opened against an unprotected branch and then moved to `main`: the rule applies.
    w.commit("side", "s.txt", "s\n", Some("main"));
    let moved = w.open("a", "side");
    assert_eq!(
        w.api(
            "PATCH",
            &format!("/pulls/{pa}"),
            Some(json!({"state": "closed"}))
        )
        .status,
        201
    );
    let r = w.api(
        "PATCH",
        &format!("/pulls/{moved}"),
        Some(json!({"base": "main"})),
    );
    assert_eq!(r.status, 201, "{}", r.msg());
    let pa = moved;
    let missing = "has no result from its signer for this head, base and policy";
    w.refused(pa, missing);

    // A result under another policy does not count, and one from the far future is not taken.
    let other = "2".repeat(64);
    assert_eq!(post(&with(&ra, json!({"policy": other}))), 201);
    w.refused(pa, missing);
    let ahead = scl_forge::timefmt::now() + 3600;
    assert_eq!(post(&with(&ra, json!({"issued": ahead}))), 422);

    // Properly signed, but about something else.
    assert_eq!(post(&with(&ra, json!({"tree": rb["tree"]}))), 201);
    w.refused(pa, "was signed for another tree");

    // A failure replaces a pass. Neither the old pass nor a plain status brings it back.
    let pass = with(&ra, json!({"issued": 102}));
    assert_eq!(post(&pass), 201);
    let fail = with(&ra, json!({"issued": 103, "state": "failure"}));
    assert_eq!(post(&fail), 201);
    assert_eq!(post(&pass), 409);
    assert_eq!(post(&with(&pass, json!({"issued": 103}))), 409);
    // The signer can see which time it has to pass.
    let query = format!("/sc/checks?head={a}&base={}", ra["base"].as_str().unwrap());
    let rows = w.as_(&dev, "GET", &query, None).json();
    let mine = rows.as_array().unwrap().iter();
    let mine: Vec<_> = mine.filter(|r| r["policy"] == json!(policy)).collect();
    assert_eq!(mine, [&signer.sign(REPO, &fail)]);
    let status = json!({"state": "success", "context": "ci"});
    let r = w.api("POST", &format!("/statuses/{a}"), Some(status));
    assert_eq!(r.status, 201);
    w.refused(pa, "did not succeed");

    // The stored row is not trusted either: its signature is checked again at the merge.
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    conn.execute("UPDATE signed_checks SET state = 'success'", [])
        .unwrap();
    w.refused(pa, "has an invalid signature");

    // A key replaced on the rule stops counting at once.
    assert_eq!(post(&with(&ra, json!({"issued": 104}))), 201);
    let rule = |key: String| {
        json!({"sc_signed_checks":
        [{"context": "ci", "signer": key, "policy": policy}]})
    };
    let patch = |body| {
        w.api("PATCH", "/branch_protections/main", Some(body))
            .status
    };
    assert_eq!(patch(rule(Signer::new().key())), 200);
    w.refused(pa, missing);
    assert_eq!(patch(rule(signer.key())), 200);

    // b passed on the old base. Landing a makes that result stale.
    assert_eq!(post(&rb), 201);
    let r = w.merge(pa, json!({"Do": "merge"}));
    assert_eq!(r.status, 200, "{}", r.msg());
    w.refused(pb, missing);
    // Checked again as the merge with the new base, it lands exactly that tree.
    let again = w.result(&b, &policy, 101);
    assert_ne!(again["tree"], rb["tree"]);
    assert_eq!(post(&again), 201);
    let r = w.merge(pb, json!({"Do": "merge"}));
    assert_eq!(r.status, 200, "{}", r.msg());
    assert_eq!(w.git(&["rev-parse", "main^{tree}"]), again["tree"]);

    // An unreadable setting refuses instead of reading as "nothing required".
    let c = w.commit("c", "c.txt", "c\n", Some("a"));
    let pc = w.open("c", "main");
    assert_eq!(post(&w.result(&c, &policy, 100)), 201);
    conn.execute("UPDATE branch_protections SET signed_checks = '['", [])
        .unwrap();
    let before = w.tip("main");
    assert_eq!(w.merge(pc, json!({"Do": "merge"})).status, 500);
    assert_eq!(w.tip("main"), before);
    w.no_leftovers();
}

/// The git a server runs, which can move a branch at the one moment that matters: the gate has
/// passed and the merge's ref transaction is about to start. Each armed move happens once. It can
/// also fail every question about ancestry, or stop answering at all from one step of a merge on,
/// until `racer.dead` is removed.
struct Racer(std::path::PathBuf);

impl Racer {
    fn new() -> Racer {
        use std::os::unix::fs::symlink;
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "scl-forge-racer-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        symlink(scl_forge::gitproc::find_git().unwrap(), dir.join("git")).unwrap();
        let script = r#"#!/bin/sh
if [ -e "$0.dead" ]; then
    exit 128
fi
if [ "$2 $3" = "update-ref --stdin" ]; then
    if [ -e "$0.hold" ]; then
        mv "$0.hold" "$0.held"
        while [ -e "$0.held" ]; do sleep 0.01; done
    fi
    moved=
    for move in "$0.1" "$0.2" "$0.3"; do
        if [ -s "$move" ]; then
            read -r branch new old < "$move"
            "${0%/*}/git" "$1" update-ref "refs/heads/$branch" "$new" "$old" < /dev/null || exit 99
            : > "$move"
            moved=1
            break
        fi
    done
    if [ -z "$moved" ] && [ -e "$0.before-base" ]; then
        mv "$0.before-base" "$0.dead"
        exit 128
    fi
    if [ -z "$moved" ] && [ -e "$0.after-base" ]; then
        "${0%/*}/git" "$@"
        mv "$0.after-base" "$0.dead"
        exit 128
    fi
fi
case "$2 $3" in "update-ref refs/forge/merge/"*)
    if [ -e "$0.after-marker" ]; then
        "${0%/*}/git" "$@"
        mv "$0.after-marker" "$0.dead"
        exit 128
    fi ;;
esac
if [ "$2 $3" = "merge-base --is-ancestor" ] && [ -e "$0.no-ancestry" ]; then
    exit 128
fi
exec "${0%/*}/git" "$@"
"#;
        // Written by a child: a test forking here while this process had the file open for writing
        // would make running it fail with ETXTBSY.
        let wrote = std::process::Command::new("/bin/sh")
            .args(["-c", r#"printf %s "$1" > "$0" && chmod 700 "$0""#])
            .arg(dir.join("racer"))
            .arg(script)
            .status()
            .unwrap();
        assert!(wrote.success());
        Racer(dir)
    }
    fn server(&self) -> Srv {
        let extra = Extra {
            git_bin: Some(self.0.join("racer")),
            ..Default::default()
        };
        Srv::start_full(Default::default(), None, None, None, extra)
    }
    /// Merge `n` while `branch` makes `moves` (new, old), one per attempt to publish.
    fn merge(&self, w: &W, n: i64, branch: &str, moves: &[(&str, &str)]) -> Resp {
        let moves: Vec<_> = moves
            .iter()
            .map(|(new, old)| (branch, *new, *old))
            .collect();
        self.merge_with(w, n, &moves)
    }
    /// Like [`Racer::merge`], for moves (branch, new, old) of several branches.
    fn merge_with(&self, w: &W, n: i64, moves: &[(&str, &str, &str)]) -> Resp {
        let file = |i: usize| self.0.join(format!("racer.{}", i + 1));
        for (i, (branch, new, old)) in moves.iter().enumerate() {
            std::fs::write(file(i), format!("{branch} {new} {old}\n")).unwrap();
        }
        let r = w.merge(n, json!({"Do": "merge"}));
        for i in 0..moves.len() {
            let left = std::fs::read_to_string(file(i)).unwrap();
            assert_eq!(left, "", "move {i} did not happen, status {}", r.status);
        }
        r
    }
}

impl Drop for Racer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_base_that_moves_during_a_signed_merge_cannot_land_an_unsigned_tree() {
    let policy = "1".repeat(64);
    let racer = Racer::new();
    let (w, signer, dev) = signed_world(with_server(racer.server()), &policy);
    let post = |r: &Value, changes: Value| {
        let body = signer.sign(REPO, &with(r, changes));
        w.as_(&dev, "POST", "/sc/checks", Some(body)).status
    };
    let head = w.commit("a", "a.txt", "a\n", Some("main"));
    let n = w.open("a", "main");
    let old = w.tip("main");
    let new = w.commit("next", "next.txt", "next\n", Some("main"));
    let on_old = w.result(&head, &policy, 100);
    let tree = w.git(&["merge-tree", "--write-tree", &new, &head]);
    let on_new = with(&on_old, json!({"base": new, "tree": tree}));
    assert_ne!(on_old["tree"], on_new["tree"]);
    let roll_back = || w.git(&["update-ref", "refs/heads/main", &old, &new]);
    // The gate accepts the pass for the old base, then the base moves. The merge must neither land
    // the old tree over the new commit nor take the pass for the tree it builds next.
    let refused = |why: &str| {
        assert_eq!(w.tip("main"), old);
        let r = racer.merge(&w, n, "main", &[(&new, &old)]);
        assert_ne!(r.status, 200, "merged, but wanted {why:?}");
        assert_eq!(r.status, 405, "{}", r.msg());
        assert!(r.msg().contains(why), "wanted {why:?}, got {}", r.msg());
        assert_eq!(w.tip("main"), new, "only the other writer moved main");
        w.no_leftovers();
        roll_back();
    };
    assert_eq!(post(&on_old, json!({})), 201);
    refused("has no result from its signer for this head, base and policy");
    assert_eq!(post(&on_new, json!({"tree": on_old["tree"]})), 201);
    refused("was signed for another tree");
    assert_eq!(post(&on_new, json!({"issued": 101})), 201);
    let failure = json!({"issued": 102, "state": "failure"});
    assert_eq!(post(&on_new, failure.clone()), 201);
    assert_eq!(post(&on_new, json!({"issued": 101})), 409);
    refused("did not succeed");

    // With both gates on, a signed pass for the new merge does not excuse an outdated head.
    assert_eq!(post(&on_new, json!({"issued": 103})), 201);
    let outdated = |on: bool| {
        let body = json!({ "block_on_outdated_branch": on });
        let r = w.api("PATCH", "/branch_protections/main", Some(body));
        assert_eq!(
            (r.status, &r.json()["block_on_outdated_branch"]),
            (200, &json!(on))
        );
        assert_eq!(r.json()["sc_signed_checks"][0]["signer"], signer.key());
    };
    outdated(true);
    refused("The head branch is behind the base branch");
    outdated(false);

    // Rolling the base back does not bring back a pass that a failure replaced.
    assert_eq!(post(&on_old, failure), 201);
    assert_eq!(post(&on_old, json!({})), 409);
    w.refused(n, "did not succeed");
    assert_eq!(post(&on_old, json!({"issued": 103})), 201);

    let landed = |base: &str, result: &Value| {
        assert_eq!(w.git(&["rev-parse", "main^{tree}"]), result["tree"]);
        let parents = w.git(&["log", "-1", "--format=%P", "main"]);
        assert_eq!(parents, format!("{base} {head}"));
        w.no_leftovers();
    };
    // Forward and back within one merge: what lands is the tree signed for the base it lands on.
    let r = racer.merge(&w, n, "main", &[(&new, &old), (&old, &new)]);
    assert_eq!(r.status, 200, "{}", r.msg());
    landed(&old, &on_old);

    // The control: the base moves and stays, and the pass signed for the new merge lands it.
    let merged = w.tip("main");
    w.git(&["update-ref", "refs/heads/main", &old, &merged]);
    let n = w.open("a", "main");
    let r = racer.merge(&w, n, "main", &[(&new, &old)]);
    assert_eq!(r.status, 200, "{}", r.msg());
    landed(&new, &on_new);
}

#[test]
fn a_head_that_moves_during_a_merge_does_not_land_its_old_commit() {
    let racer = Racer::new();
    let w = with_server(racer.server());
    let old = w.commit("a", "a.txt", "a\n", Some("main"));
    let n = w.open("a", "main");
    let new = w.commit("later", "later.txt", "later\n", Some("a"));
    let before = w.tip("main");
    let r = racer.merge(&w, n, "a", &[(&new, &old)]);
    assert_ne!(r.status, 200, "merged a commit the branch had left");
    assert_eq!((r.status, r.msg().as_str()), (409, "head out of date"));
    assert_eq!(w.tip("main"), before);
    w.no_leftovers();
    let r = w.merge(n, json!({"Do": "merge"}));
    assert_eq!(r.status, 200, "{}", r.msg());
    let parents = w.git(&["log", "-1", "--format=%P", "main"]);
    assert_eq!(parents, format!("{before} {new}"));
}

#[test]
fn the_outdated_branch_rule_refuses_when_git_cannot_answer() {
    let racer = Racer::new();
    let w = with_server(racer.server());
    w.commit("a", "a.txt", "a\n", Some("main"));
    let n = w.open("a", "main");
    let rule = json!({"branch_name": "main", "block_on_outdated_branch": true});
    let r = w.api("POST", "/branch_protections", Some(rule));
    assert_eq!(r.status, 201, "{}", r.msg());
    let broken = racer.0.join("racer.no-ancestry");
    std::fs::write(&broken, "").unwrap();
    w.refused(n, "The head branch is behind the base branch");
    std::fs::remove_file(&broken).unwrap();
    let r = w.merge(n, json!({"Do": "merge"}));
    assert_eq!(r.status, 200, "{}", r.msg());
}

#[path = "common/approver.rs"]
mod approver;
#[path = "common/merge_model.rs"]
mod merge_model;
#[path = "common/merge_sequences.rs"]
mod merge_sequences;

#[test]
fn generated_sequences_keep_the_merge_rules() {
    merge_sequences::generated();
}

#[test]
fn sequences_that_once_failed_stay_fixed() {
    merge_sequences::replay_counterexamples();
}

#[test]
fn no_order_of_events_breaks_the_merge_rules() {
    std::thread::scope(|scope| {
        for (outdated, approval) in [(false, false), (true, false), (false, true)] {
            let rules = merge_model::Rules { outdated, approval };
            scope.spawn(move || {
                let seen = merge_model::explore(rules, None)
                    .unwrap_or_else(|(rule, path)| panic!("{rule}: {path:#?}"));
                eprintln!("{} states, {:?}", seen.states, seen.names);
                assert!(seen.merged > 0 && (seen.recovered > 0 || approval));
            });
        }
    });
}

#[test]
fn the_model_notices_every_broken_rule() {
    std::thread::scope(|scope| {
        for (bug, rules, rule) in merge_model::BUGS {
            scope.spawn(move || match merge_model::explore(rules, Some(bug)) {
                Err((found, path)) => assert_eq!(found, rule, "{bug:?}: {path:#?}"),
                Ok(seen) => panic!("{bug:?} went unnoticed in {} states", seen.states),
            });
        }
    });
}

/// The merge commit the database records for a merged pull request.
fn recorded_merge(w: &W, n: i64) -> Option<String> {
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    let sql = "SELECT merge_commit_sha FROM pulls WHERE number = ?1 AND state = 'merged'";
    let mut rows = conn.prepare(sql).unwrap();
    let mut found = rows.query_map([n], |r| r.get(0)).unwrap();
    found.next().map(|r| r.unwrap())
}

/// Every schedule of up to three moves, with every kind of result for both bases, gives the answer
/// and the base branch the model predicts.
#[test]
fn real_forge_agrees() {
    use merge_model::{run, Answer, Commit, Forge, Move, Signed};
    let policy = "1".repeat(64);
    let racer = Racer::new();
    let (w, signer, dev) = signed_world(with_server(racer.server()), &policy);
    let old = w.tip("main");
    let new = w.commit("next", "next.txt", "next\n", Some("main"));
    let results = [
        None,
        Some((true, true)),
        Some((true, false)),
        Some((false, true)),
    ];
    use Move::*;
    let schedules: [&[Move]; 7] = [
        &[],
        &[Head],
        &[Forward],
        &[Forward, Head],
        &[Forward, Back],
        &[Forward, Back, Head],
        &[Forward, Back, Forward],
    ];
    let mut cases = 0;
    let mut answers = std::collections::HashMap::new();
    for outdated in [false, true] {
        let body = json!({ "block_on_outdated_branch": outdated });
        let r = w.api("PATCH", "/branch_protections/main", Some(body));
        assert_eq!(r.status, 200, "{}", r.msg());
        for on_old in results {
            for on_new in results {
                for moves in schedules {
                    // The second base is never seen unless the base moves.
                    if on_new.is_some() && !moves.contains(&Forward) {
                        continue;
                    }
                    let mut model = Forge::new(merge_model::Rules {
                        outdated,
                        approval: false,
                    });
                    let start = model.base.clone();
                    let mut ahead = start.clone();
                    ahead.push(Commit::Other(1));
                    let facts = [(&old, start, on_old), (&new, ahead, on_new)];
                    for (_, base, result) in &facts {
                        if let Some((right_tree, pass)) = *result {
                            let (head, base) = (model.head.clone(), base.clone());
                            let signed = Signed {
                                head,
                                base,
                                right_tree,
                                pass,
                                issued: 1,
                            };
                            model.deliver(&signed, None);
                        }
                    }
                    let Some(answer) = run(&mut model, moves) else {
                        continue;
                    };
                    cases += 1;
                    *answers.entry(answer).or_insert(0) += 1;

                    let branch = format!("c{cases}");
                    let head = w.commit(&branch, &format!("{branch}.txt"), "c\n", Some("main"));
                    let later = format!("later{cases}");
                    let later = w.commit(&later, &format!("{later}.txt"), "l\n", Some(&branch));
                    let n = w.open(&branch, "main");
                    let tree = |base: &str| w.git(&["merge-tree", "--write-tree", base, &head]);
                    for (base, _, result) in &facts {
                        if let Some((right_tree, pass)) = *result {
                            let tree = if right_tree {
                                tree(base)
                            } else {
                                "0".repeat(40)
                            };
                            let state = if pass { "success" } else { "failure" };
                            let body = json!({"head": head, "base": base, "tree": tree,
                                "context": "ci", "policy": policy, "state": state, "issued": 1});
                            let r =
                                w.as_(&dev, "POST", "/sc/checks", Some(signer.sign(REPO, &body)));
                            assert_eq!(r.status, 201, "{}", r.msg());
                        }
                    }
                    let real: Vec<(&str, &str, &str)> = moves
                        .iter()
                        .map(|m| match m {
                            Forward => ("main", new.as_str(), old.as_str()),
                            Back => ("main", old.as_str(), new.as_str()),
                            Head => (branch.as_str(), later.as_str(), head.as_str()),
                        })
                        .collect();
                    let r = racer.merge_with(&w, n, &real);
                    let case = format!("{outdated} {on_old:?} {on_new:?} {moves:?}: {}", r.status);
                    let status = match answer {
                        Answer::Merged => 200,
                        Answer::Refused => 405,
                        Answer::HeadChanged => 409,
                    };
                    assert_eq!(r.status, status, "{case}");
                    let id = |c: &Commit| if *c == Commit::Start { &old } else { &new };
                    let tip = w.tip("main");
                    match model.base.split_last().unwrap() {
                        (Commit::Merge(..), before) => {
                            let base = id(before.last().unwrap());
                            let parents = w.git(&["log", "-1", "--format=%P", "main"]);
                            assert_eq!(parents, format!("{base} {head}"), "{case}");
                            assert_eq!(w.git(&["rev-parse", "main^{tree}"]), tree(base), "{case}");
                        }
                        (last, _) => assert_eq!(&tip, id(last), "{case}"),
                    }
                    // Before anything reads the pull request, which could tidy up after a merge.
                    w.no_leftovers();
                    let merged = answer == Answer::Merged;
                    assert_eq!(recorded_merge(&w, n), merged.then(|| tip.clone()), "{case}");
                    w.git(&["update-ref", "refs/heads/main", &old, &tip]);
                    if merged {
                        // Also with its merge gone from the base, it does not merge again.
                        assert_eq!(w.merge(n, json!({"Do": "merge"})).status, 405, "{case}");
                        assert_eq!(w.tip("main"), old, "{case}");
                    }
                }
            }
        }
    }
    eprintln!("{cases} cases: {answers:?}");
    assert_eq!(answers.len(), 3, "every kind of answer was compared");
}

/// ADR-0080: a result counts from the next gate.
#[test]
fn a_failure_that_arrives_after_the_gate_does_not_stop_that_merge() {
    let policy = "1".repeat(64);
    let racer = Racer::new();
    let (w, signer, dev) = signed_world(with_server(racer.server()), &policy);
    let post = |r: &Value| {
        let r = w.as_(&dev, "POST", "/sc/checks", Some(signer.sign(REPO, r)));
        assert_eq!(r.status, 201, "{}", r.msg());
    };
    let head = w.commit("a", "a.txt", "a\n", Some("main"));
    let n = w.open("a", "main");
    let pass = w.result(&head, &policy, 100);
    post(&pass);
    let (hold, held) = (racer.0.join("racer.hold"), racer.0.join("racer.held"));
    std::fs::write(&hold, "").unwrap();
    let r = std::thread::scope(|scope| {
        let merge = scope.spawn(|| w.merge(n, json!({"Do": "merge"})));
        while !held.exists() && !merge.is_finished() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(held.exists(), "the merge never got past its gate");
        post(&with(&pass, json!({"issued": 101, "state": "failure"})));
        std::fs::remove_file(&held).unwrap();
        merge.join().unwrap()
    });
    assert_eq!(r.status, 200, "{}", r.msg());
    assert_eq!(w.git(&["rev-parse", "main^{tree}"]), pass["tree"]);
    w.no_leftovers();
}
