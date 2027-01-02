//! Approvals signed by people (ADR-0081), with real pushes over HTTP: the forge learns who pushed a
//! commit from its own hook, so a test that moved branches directly would prove nothing.
#![cfg(unix)]

mod common;
use common::*;
#[path = "common/approver.rs"]
mod approver;

use approver::{approval, Act, TOUCH_AND_PIN};
use scl_crypto::webauthn::SoftKey;
use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::HashMap;
use std::path::PathBuf;

const POLICY: &str = "1111111111111111111111111111111111111111111111111111111111111111";

struct Key {
    login: &'static str,
    key: SoftKey,
}

impl Key {
    fn new(login: &'static str) -> Key {
        let key = SoftKey::generate();
        Key { login, key }
    }
    fn pin(&self) -> Value {
        json!({"login": self.login, "key": self.key.public().to_key_string(), "credential": "c0de"})
    }
}

/// A repository whose `main` needs the signed check and one approval. Everybody can write to it.
struct World {
    s: Srv,
    id: i64,
    work: PathBuf,
    tokens: HashMap<&'static str, String>,
    signer: scl_crypto::SigningKey,
    bob: Key,
    carol: Key,
    clock: Cell<i64>,
    counter: Cell<u32>,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

impl World {
    fn new() -> World {
        let s = Srv::start();
        let admin = token(&s.admin);
        let r = s.post(
            "/api/v1/user/repos",
            &admin,
            json!({"name": "w", "default_branch": "main", "auto_init": true}),
        );
        assert_eq!(r.status, 201, "{}", r.msg());
        let id = r.json()["id"].as_i64().unwrap();
        let work = std::env::temp_dir()
            .join(format!("scl-forge-approvals-{}", s.dir.display()).replace('/', "_"));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir(&work).unwrap();
        let mut w = World {
            tokens: HashMap::from([("siteadmin", admin)]),
            signer: scl_crypto::generate_identity_v2().1.signing.unwrap(),
            bob: Key::new("bob"),
            carol: Key::new("carol"),
            clock: Cell::new(scl_forge::timefmt::now() - 1000),
            counter: Cell::new(0),
            s,
            id,
            work,
        };
        for (user, mode) in [
            ("alice", "write"),
            ("bob", "write"),
            ("carol", "write"),
            ("reader", "read"),
        ] {
            let pw = w.s.mk_user(user);
            let t = token(&w.s.mk_token(user, &pw, "t", &["all"]));
            w.tokens.insert(user, t);
            let path = format!("/collaborators/{user}");
            let r = w.api("siteadmin", "PUT", &path, Some(json!({"permission": mode})));
            assert_eq!(r.status, 204, "{}", r.msg());
        }
        w.local(&["init", "-q", "-b", "main"]);
        let mut rule = w.people(1, &[&w.bob, &w.carol]);
        rule["branch_name"] = json!("main");
        rule["sc_signed_checks"] = json!([w.check_pin()]);
        let r = w.api(
            "siteadmin",
            "POST",
            "/branch_protections",
            Some(rule.clone()),
        );
        assert_eq!(r.status, 201, "{}", r.msg());
        assert_eq!(r.json()["sc_approvals"], rule["sc_approvals"]);
        w
    }

    fn check_pin(&self) -> Value {
        json!({"context": "ci", "signer": self.signer.public().to_key_string(), "policy": POLICY})
    }
    fn people(&self, required: u64, keys: &[&Key]) -> Value {
        let approvers: Vec<Value> = keys.iter().map(|k| k.pin()).collect();
        json!({"sc_approvals": {"required": required, "approvers": approvers}})
    }
    fn api(&self, who: &str, method: &str, path: &str, body: Option<Value>) -> Resp {
        let path = format!("/api/v1/repos/siteadmin/w{path}");
        self.s
            .send(method, &path, Some(&self.tokens[who]), body.as_ref())
    }
    fn rule(&self, body: Value) {
        let r = self.api("siteadmin", "PATCH", "/branch_protections/main", Some(body));
        assert_eq!(r.status, 200, "{}", r.msg());
    }

    // ---- git, as a person with a clone ----

    fn try_local(&self, args: &[&str]) -> std::process::Output {
        std::process::Command::new("git")
            .current_dir(&self.work)
            .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap()
    }
    fn local(&self, args: &[&str]) -> String {
        let out = self.try_local(args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }
    fn remote(&self, who: &str, args: &[&str]) -> std::process::Output {
        let header = format!("http.extraHeader=Authorization: {}", self.tokens[who]);
        let url = format!("remote.origin.url={}/siteadmin/w.git", self.s.base);
        let fetch = "remote.origin.fetch=+refs/heads/*:refs/remotes/origin/*";
        self.try_local(&[&["-c", &header, "-c", &url, "-c", fetch], args].concat())
    }
    fn push(&self, who: &str, refspec: &str) {
        let out = self.remote(who, &["push", "-q", "origin", refspec]);
        assert!(out.status.success(), "{out:?}");
    }
    fn fetch(&self) {
        assert!(self
            .remote("alice", &["fetch", "-q", "origin"])
            .status
            .success());
    }
    /// A local commit with a new file on top of `from`.
    fn commit(&self, from: &str) -> String {
        self.local(&["checkout", "-q", "--detach", from]);
        let name = format!("f{}", self.tick());
        std::fs::write(self.work.join(&name), &name).unwrap();
        self.local(&["add", "-A"]);
        self.local(&["commit", "-q", "-m", &name]);
        self.local(&["rev-parse", "HEAD"])
    }
    fn tip(&self, branch: &str) -> String {
        self.s.git(
            self.id,
            &["rev-parse", &format!("refs/heads/{branch}")],
            None,
        )
    }
    fn tick(&self) -> i64 {
        self.clock.set(self.clock.get() + 1);
        self.clock.get()
    }

    // ---- a pull request and what it needs ----

    fn open(&self, who: &str, branch: &str, base: &str) -> i64 {
        let body = json!({"title": branch, "head": branch, "base": base});
        let r = self.api(who, "POST", "/pulls", Some(body));
        assert_eq!(r.status, 201, "{}", r.msg());
        let n = r.json()["number"].as_i64().unwrap();
        self.decide(n, "Do it");
        n
    }
    fn decide(&self, n: i64, text: &str) {
        let body = json!({"decision": text, "criteria": ["It works", "Nothing else changed"]});
        let r = self.api(
            "alice",
            "PUT",
            &format!("/pulls/{n}/sc/decision"),
            Some(body),
        );
        assert_eq!(r.status, 200, "{}", r.msg());
    }
    /// Alice pushes one commit and opens a pull request for it. The signed check has passed.
    fn change(&self, branch: &str) -> i64 {
        self.fetch();
        self.commit("origin/main");
        self.push("alice", &format!("HEAD:refs/heads/{branch}"));
        let n = self.open("alice", branch, "main");
        self.check(n, "success");
        n
    }
    fn view(&self, n: i64) -> Value {
        let r = self.api("reader", "GET", &format!("/sc/approvals?pull={n}"), None);
        assert_eq!(r.status, 200, "{}", r.msg());
        r.json()
    }
    fn check(&self, n: i64, state: &str) {
        let v = self.view(n);
        let t = |k: &str| v[k].as_str().unwrap();
        let issued = self.tick();
        let digest = scl_forge::signed_checks::Statement {
            repo: "siteadmin/w",
            head: t("head"),
            base: t("base"),
            tree: t("tree"),
            context: "ci",
            policy: POLICY,
            state,
            issued,
        }
        .digest();
        let signature = scl_crypto::signing::sign_check(&self.signer, &digest);
        let body = json!({"head": t("head"), "base": t("base"), "tree": t("tree"), "context": "ci",
            "policy": POLICY, "state": state, "issued": issued,
            "signer": self.signer.public().to_key_string(), "signature": hex::encode(signature)});
        let r = self.api("alice", "POST", "/sc/checks", Some(body));
        assert_eq!(r.status, 201, "{}", r.msg());
    }
    /// What `key` signs about `candidate` now.
    fn sign(&self, key: &Key, candidate: &Value, verdict: &str) -> Value {
        self.sign_as(
            &key.key,
            candidate,
            key.login,
            verdict,
            self.tick(),
            TOUCH_AND_PIN,
        )
    }
    fn sign_as(
        &self,
        key: &SoftKey,
        candidate: &Value,
        login: &str,
        verdict: &str,
        issued: i64,
        flags: u8,
    ) -> Value {
        self.counter.set(self.counter.get() + 1);
        let counter = self.counter.get();
        let act = Act {
            login,
            verdict,
            issued,
            counter,
            flags,
        };
        approval(key, candidate, &self.s.base, "127.0.0.1", &act)
    }
    /// Deliver as somebody who can only read: the account does not matter.
    fn send(&self, body: &Value) -> (u16, String) {
        let r = self.api("reader", "POST", "/sc/approvals", Some(body.clone()));
        (r.status, r.msg())
    }
    fn approve(&self, key: &Key, n: i64) {
        let got = self.send(&self.sign(key, &self.view(n), "approve"));
        assert_eq!(got.0, 201, "{}", got.1);
    }
    fn refused(&self, n: i64, why: &str) {
        let before = self.tip("main");
        let r = self.api(
            "alice",
            "POST",
            &format!("/pulls/{n}/merge"),
            Some(json!({"Do": "merge"})),
        );
        assert_eq!(r.status, 405, "{}", r.msg());
        assert!(r.msg().contains(why), "wanted {why:?}, got {}", r.msg());
        assert_eq!(self.tip("main"), before);
        if !why.contains("Signed check") {
            let missing = self.view(n)["missing"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            assert!(
                missing.contains(why),
                "the view says {missing:?}, not {why:?}"
            );
        }
    }
    fn lands(&self, n: i64) {
        let v = self.view(n);
        assert_eq!(v["missing"], Value::Null);
        let r = self.api(
            "alice",
            "POST",
            &format!("/pulls/{n}/merge"),
            Some(json!({"Do": "merge"})),
        );
        assert_eq!(r.status, 200, "{}", r.msg());
        assert_eq!(
            self.s.git(self.id, &["rev-parse", "main^{tree}"], None),
            v["tree"]
        );
    }
}

const NEEDS: &str = "Needs the approval of 1 of its approvers";
const PUSHED: &str = "bob opened the pull request or pushed to it";
const OTHER: &str = "bob decided on another version";

/// ADR-0080's acceptance tests 1, 2, 5, 9, 10 and 11.
#[test]
fn a_merge_needs_the_signed_approval_of_someone_else() {
    let w = World::new();
    let n = w.change("a");
    w.refused(n, NEEDS);

    // 1: an ordinary review is not an approval, whoever gives it.
    for who in ["bob", "carol", "siteadmin"] {
        let r = w.api(
            who,
            "POST",
            &format!("/pulls/{n}/reviews"),
            Some(json!({"event": "APPROVED"})),
        );
        assert_eq!(r.status, 200, "{}", r.msg());
    }
    w.refused(n, NEEDS);

    // 2: bob's own pull request.
    w.fetch();
    w.commit("origin/main");
    w.push("alice", "HEAD:refs/heads/own");
    let own = w.open("bob", "own", "main");
    w.check(own, "success");
    w.approve(&w.bob, own);
    w.refused(own, PUSHED);

    // 5: a check's signature is no approval, and an approval is no check.
    let v = w.view(n);
    let mut mixed = w.sign(&w.bob, &v, "approve");
    mixed["key"] = json!(w.signer.public().to_key_string());
    assert_eq!(w.send(&mixed).0, 422);
    let check = scl_crypto::signing::sign_check(&w.signer, &[0; 32]);
    let mut mixed = w.sign(&w.bob, &v, "approve");
    mixed["signature"] = json!(hex::encode(check));
    assert!(w.send(&mixed).1.contains("invalid signature"));
    let good = w.sign(&w.bob, &v, "approve");
    let as_check = json!({"head": v["head"], "base": v["base"], "tree": v["tree"], "context": "ci",
        "policy": POLICY, "state": "success", "issued": w.tick(),
        "signer": good["key"], "signature": good["signature"]});
    assert_eq!(
        w.api("alice", "POST", "/sc/checks", Some(as_check)).status,
        422
    );
    w.refused(n, NEEDS);

    // 9: the approval does not replace the check.
    assert_eq!(w.send(&good).0, 201);
    w.check(n, "failure");
    w.refused(n, "Signed check ci did not succeed");
    w.check(n, "success");

    // 10: somebody who is no longer listed does not count, and the others still do.
    w.rule(w.people(1, &[&w.carol]));
    w.refused(n, NEEDS);
    w.rule(w.people(1, &[&w.bob, &w.carol]));

    // 11: everything is there.
    w.lands(n);
    assert_eq!(w.view_closed(n), 422, "nothing is left to approve");
}

impl World {
    fn view_closed(&self, n: i64) -> u16 {
        self.api("bob", "GET", &format!("/sc/approvals?pull={n}"), None)
            .status
    }
}

/// Acceptance test 3, for every way a commit can get onto the head branch.
#[test]
fn nobody_approves_what_they_pushed() {
    let w = World::new();
    let blocked = |n: i64| {
        w.check(n, "success");
        w.approve(&w.bob, n);
        w.refused(n, PUSHED);
        // The same pull request, approved by someone who did not touch it.
        w.approve(&w.carol, n);
        assert_eq!(w.view(n)["missing"], Value::Null);
    };

    // A push of two commits to the pull request, with a later one by its author on top.
    let n = w.change("pushed");
    w.commit("HEAD");
    let bobs = w.commit("HEAD");
    w.push("bob", "HEAD:refs/heads/pushed");
    w.commit(&bobs);
    w.push("alice", "HEAD:refs/heads/pushed");
    blocked(n);

    // A commit bob pushed anywhere else, which alice then takes in: below a commit of her own, or as it
    // is, so that hers is the only name on the branch.
    for to in [
        "refs/heads/elsewhere",
        "refs/tags/elsewhere",
        "refs/sc/elsewhere",
    ] {
        for on_top in [true, false] {
            let branch = format!("taken-{}", w.tick());
            w.fetch();
            let bobs = w.commit("origin/main");
            w.push("bob", &format!("+HEAD:{to}"));
            if on_top {
                w.commit(&bobs);
            }
            w.push("alice", &format!("HEAD:refs/heads/{branch}"));
            blocked(w.open("alice", &branch, "main"));
        }
    }

    // The contents API.
    let n = w.change("contents");
    let body = json!({"content": b64("x"), "message": "m", "branch": "contents"});
    let r = w.api("bob", "POST", "/contents/by-bob", Some(body));
    assert_eq!(r.status, 201, "{}", r.msg());
    blocked(n);

    // The merge button, on a pull request into the head branch.
    let n = w.change("merged");
    w.commit("HEAD");
    w.push("alice", "HEAD:refs/heads/inner");
    let inner = w.open("alice", "inner", "merged");
    let r = w.api(
        "bob",
        "POST",
        &format!("/pulls/{inner}/merge"),
        Some(json!({"Do": "merge"})),
    );
    assert_eq!(r.status, 200, "{}", r.msg());
    blocked(n);

    // Moving the head back to an older commit of the author's brings nothing new, but chooses it.
    let n = w.change("reset");
    let first = w.local(&["rev-parse", "HEAD"]);
    w.commit("HEAD");
    w.push("alice", "HEAD:refs/heads/reset");
    w.push("bob", &format!("+{first}:refs/heads/reset"));
    blocked(n);
}

/// A commit whose pusher the forge does not know stops approvals, and only approvals.
#[test]
fn a_commit_of_unknown_origin_cannot_be_approved() {
    let w = World::new();
    let unknown = "It cannot be approved: nobody is recorded as the pusher of";
    // From before the forge kept records.
    let n = w.change("old");
    w.approve(&w.carol, n);
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    conn.execute("DELETE FROM pushed_commits", []).unwrap();
    w.refused(n, unknown);

    // Moving a branch to it says who moved the branch, not where the commit is from.
    w.push("alice", "HEAD:refs/heads/again");
    let again = w.open("alice", "again", "main");
    w.check(again, "success");
    w.approve(&w.carol, again);
    w.refused(again, unknown);
    w.commit("HEAD");
    w.push("alice", "HEAD:refs/heads/again");
    w.check(again, "success");
    w.approve(&w.carol, again);
    w.refused(again, unknown);

    // Without the setting nobody asks, and a merge with a signed check works as it always did.
    w.rule(json!({"sc_approvals": {}}));
    w.lands(n);
}

/// A push that cannot be recorded does not happen.
#[test]
fn a_push_that_cannot_be_recorded_is_refused() {
    let w = World::new();
    w.fetch();
    w.commit("origin/main");
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER no BEFORE INSERT ON pushed_commits BEGIN SELECT RAISE(ABORT, 'no'); END",
    )
    .unwrap();
    let out = w.remote("alice", &["push", "-q", "origin", "HEAD:refs/heads/a"]);
    let text = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        !out.status.success() && text.contains("cannot record who pushes"),
        "{text}"
    );
    let body = json!({"content": b64("x"), "message": "m", "branch": "main", "new_branch": "b"});
    assert_eq!(
        w.api("alice", "POST", "/contents/x", Some(body)).status,
        500
    );
    assert!(w
        .s
        .git_try(w.id, &["rev-parse", "--verify", "refs/heads/a"])
        .is_none());
    assert!(w
        .s
        .git_try(w.id, &["rev-parse", "--verify", "refs/heads/b"])
        .is_none());
    conn.execute_batch("DROP TRIGGER no").unwrap();
    w.push("alice", "HEAD:refs/heads/a");
    // The merge button too: nothing lands.
    let n = w.change("m");
    w.approve(&w.bob, n);
    conn.execute_batch(
        "CREATE TRIGGER no BEFORE INSERT ON pushed_commits BEGIN SELECT RAISE(ABORT, 'no'); END",
    )
    .unwrap();
    let before = w.tip("main");
    let r = w.api(
        "alice",
        "POST",
        &format!("/pulls/{n}/merge"),
        Some(json!({"Do": "merge"})),
    );
    assert_eq!((r.status, w.tip("main")), (500, before));
}

/// Acceptance test 4, and who may change the keys.
#[test]
fn only_listed_keys_count_and_only_administrators_list_them() {
    let w = World::new();
    let n = w.change("a");
    let v = w.view(n);
    // A key nobody listed, a listed key under another login, and a listed login with another key.
    let stranger = SoftKey::generate();
    for (key, login) in [
        (&stranger, "bob"),
        (&w.bob.key, "carol"),
        (&w.carol.key, "bob"),
    ] {
        let body = w.sign_as(key, &v, login, "approve", w.tick(), TOUCH_AND_PIN);
        let (status, why) = w.send(&body);
        assert_eq!(
            (status, why.as_str()),
            (422, "no branch rule lists this key for this login")
        );
    }
    // Signed by one key, sent in the name of another.
    let mut forged = w.sign_as(&stranger, &v, "bob", "approve", w.tick(), TOUCH_AND_PIN);
    forged["key"] = w.bob.pin()["key"].clone();
    assert!(w.send(&forged).1.contains("invalid signature"));

    // People who can write, the approver included, cannot list, replace or remove a key.
    let mine = Key {
        login: "alice",
        key: stranger,
    };
    for who in ["alice", "bob", "reader"] {
        for body in [w.people(1, &[&mine]), json!({"sc_approvals": {}})] {
            let r = w.api(who, "PATCH", "/branch_protections/main", Some(body));
            assert_eq!(r.status, 403, "{who}: {}", r.msg());
        }
        assert_eq!(
            w.api(who, "DELETE", "/branch_protections/main", None)
                .status,
            403
        );
    }
    // Approvals cannot be had without the machine's check, in either order.
    for body in [
        json!({"sc_signed_checks": []}),
        json!({"enable_push": true}),
    ] {
        let r = w.api("siteadmin", "PATCH", "/branch_protections/main", Some(body));
        assert_eq!(r.status, 422, "{}", r.msg());
    }
    let mut alone = w.people(1, &[&w.bob]);
    alone["branch_name"] = json!("other");
    let r = w.api("siteadmin", "POST", "/branch_protections", Some(alone));
    assert_eq!(
        (r.status, r.msg().as_str()),
        (422, "sc_approvals needs sc_signed_checks")
    );
    w.refused(n, NEEDS);

    // A listed key whose account is gone is nobody's.
    let gone = Key::new("nobody1");
    w.rule(w.people(1, &[&gone]));
    w.approve(&gone, n);
    w.refused(n, "nobody1 has no account");
}

/// Acceptance test 6, each differing from the approved merge in one thing.
#[test]
fn an_approval_covers_one_exact_merge_and_decision() {
    let w = World::new();
    let n = w.change("a");
    let v = w.view(n);
    // Signed for something else, and a signed field changed on the way.
    let other = "0".repeat(40);
    for (field, value) in [
        ("head", json!(other)),
        ("base", json!(other)),
        ("tree", json!(other)),
        ("target", json!("release")),
        ("pull", json!(n + 1)),
        ("decision", json!("0".repeat(64))),
        ("verdict", json!("reject")),
        ("issued", json!(w.tick())),
        ("login", json!("carol")),
        ("key", w.carol.pin()["key"].clone()),
    ] {
        let mut changed = w.sign(&w.bob, &v, "approve");
        changed[field] = value.clone();
        let (status, why) = w.send(&changed);
        assert!(matches!(status, 404 | 422), "{field}: {status} {why}");
        if matches!(field, "head" | "base" | "tree" | "target") {
            let mut about = v.clone();
            about[field] = value;
            assert_eq!(w.send(&w.sign(&w.bob, &about, "approve")).0, 201);
            w.refused(n, OTHER);
        }
    }
    for (field, value) in [
        ("repo", json!("siteadmin/other")),
        ("repo_id", json!(w.id + 1)),
    ] {
        let mut elsewhere = v.clone();
        elsewhere[field] = value;
        let (status, why) = w.send(&w.sign(&w.bob, &elsewhere, "approve"));
        assert!(
            status == 422 && why == "the approval does not cover this",
            "{field}: {why}"
        );
    }

    // The decision changes, and changes back.
    w.approve(&w.bob, n);
    w.decide(n, "Do something else");
    w.refused(n, OTHER);
    w.decide(n, "Do it");
    assert_eq!(w.view(n)["missing"], Value::Null);

    // The head moves.
    w.commit("HEAD");
    w.push("alice", "HEAD:refs/heads/a");
    w.check(n, "success");
    w.refused(n, OTHER);

    // The base moves.
    w.approve(&w.bob, n);
    let b = w.change("b");
    w.approve(&w.bob, b);
    w.lands(b);
    w.check(n, "success");
    w.refused(n, OTHER);

    // The pull request is pointed at another branch with the same tip.
    w.approve(&w.bob, n);
    w.push("alice", "refs/remotes/origin/main:refs/heads/scratch");
    w.fetch();
    w.push("alice", "+refs/remotes/origin/main:refs/heads/twin");
    let mut rule = w.people(1, &[&w.bob]);
    rule["branch_name"] = json!("twin");
    rule["sc_signed_checks"] = json!([w.check_pin()]);
    assert_eq!(
        w.api("siteadmin", "POST", "/branch_protections", Some(rule))
            .status,
        201
    );
    let to = |base: &str| {
        let r = w.api(
            "alice",
            "PATCH",
            &format!("/pulls/{n}"),
            Some(json!({"base": base})),
        );
        assert_eq!(r.status, 201, "{}", r.msg());
    };
    to("twin");
    assert_eq!(w.view(n)["base"], json!(w.tip("main")), "the same merge");
    w.refused(n, OTHER);
    to("main");
    w.lands(n);

    // No decision at all.
    w.fetch();
    w.commit("origin/main");
    w.push("alice", "HEAD:refs/heads/undecided");
    let body = json!({"title": "t", "head": "undecided", "base": "main"});
    let r = w.api("alice", "POST", "/pulls", Some(body));
    let n = r.json()["number"].as_i64().unwrap();
    w.check(n, "success");
    w.refused(n, "No decision is recorded for this pull request");
}

/// Acceptance test 7.
#[test]
fn two_approvals_take_two_people() {
    let w = World::new();
    let spare = Key::new("bob");
    w.rule(w.people(2, &[&w.bob, &spare, &w.carol]));
    let n = w.change("a");
    w.approve(&w.bob, n);
    w.approve(&w.bob, n);
    w.approve(&spare, n);
    w.refused(n, "Needs the approval of 2 of its approvers");
    w.approve(&w.carol, n);
    w.lands(n);
}

/// Acceptance test 8.
#[test]
fn a_rejection_stands_until_the_same_person_approves_again() {
    let w = World::new();
    let spare = Key::new("bob");
    w.rule(w.people(1, &[&w.bob, &spare, &w.carol]));
    let n = w.change("a");
    let v = w.view(n);
    let first = w.sign(&w.bob, &v, "approve");
    let held = w.sign(&w.bob, &v, "approve");
    // Dated ahead, as a device with a fast clock would, and kept back by whoever carried it.
    let now = scl_forge::timefmt::now();
    let ahead = w.sign_as(&w.bob.key, &v, "bob", "approve", now + 200, TOUCH_AND_PIN);
    let too_far = w.sign_as(&w.bob.key, &v, "bob", "approve", now + 3600, TOUCH_AND_PIN);
    assert_eq!(w.send(&too_far).0, 422);
    assert_eq!(w.send(&first).0, 201);
    w.approve(&w.carol, n);
    assert_eq!(w.view(n)["missing"], Value::Null);

    // One person's rejection outweighs the approval of another.
    assert_eq!(w.send(&w.sign(&w.bob, &v, "reject")).0, 201);
    w.refused(n, "bob rejected this change");
    for old in [&first, &held, &ahead] {
        assert_eq!(w.send(old).0, 409, "{old}");
    }
    w.refused(n, "bob rejected this change");

    // With the spare key it is still the same person, in both directions.
    w.approve(&spare, n);
    assert_eq!(w.view(n)["missing"], Value::Null);
    assert_eq!(w.send(&w.sign(&spare, &v, "reject")).0, 201);
    w.refused(n, "bob rejected this change");

    // Between two keys the time decides, so an older verdict of the other key does not come back.
    let late = w.sign_as(
        &w.bob.key,
        &v,
        "bob",
        "approve",
        w.clock.get() - 1,
        TOUCH_AND_PIN,
    );
    assert_eq!(w.send(&late).0, 409);
    // Nor does it when the newer key is taken off the rule.
    w.rule(w.people(1, &[&w.bob]));
    w.refused(n, "bob used a key that is not listed now");
    w.rule(w.people(1, &[&w.bob, &spare, &w.carol]));
    w.approve(&w.bob, n);
    assert_eq!(w.view(n)["missing"], Value::Null);

    // An approval dated ahead arrived first. The rejection after it has an earlier time and still counts.
    let ahead = w.sign_as(&w.bob.key, &v, "bob", "approve", now + 200, TOUCH_AND_PIN);
    assert_eq!(w.send(&ahead).0, 201);
    assert_eq!(w.send(&w.sign(&w.bob, &v, "reject")).0, 201);
    w.refused(n, "bob rejected this change");
    assert_eq!(w.send(&ahead).0, 409);
    w.approve(&w.bob, n);
    w.lands(n);
}

#[test]
fn an_approval_is_a_touch_with_a_pin_on_this_forges_page() {
    let w = World::new();
    let n = w.change("a");
    let v = w.view(n);
    let act = |flags| {
        w.counter.set(w.counter.get() + 1);
        Act {
            login: "bob",
            verdict: "approve",
            issued: w.tick(),
            counter: w.counter.get(),
            flags,
        }
    };
    let on = |origin: &str, site: &str, flags| {
        w.send(&approval(&w.bob.key, &v, origin, site, &act(flags)))
    };
    let base = w.s.base.as_str();
    for (origin, site, flags, why) in [
        (base, "127.0.0.1", 0x01, "without a touch and a PIN"),
        (base, "127.0.0.1", 0x04, "without a touch and a PIN"),
        (base, "127.0.0.1", 0x1d, "can be copied"),
        (base, "evil.example", 0x05, "made for another site"),
        (
            "https://evil.example",
            "127.0.0.1",
            0x05,
            "does not cover this",
        ),
    ] {
        let (status, got) = on(origin, site, flags);
        assert!(
            status == 422 && got.contains(why),
            "wanted {why:?}, got {status} {got}"
        );
    }
    w.refused(n, NEEDS);
    w.approve(&w.bob, n);

    // What is stored is not trusted: the merge checks it again.
    let conn = scl_forge::db::connect(&w.s.dir).unwrap();
    let spoil = |sql: &str| assert_eq!(conn.execute(sql, []).unwrap(), 1, "{sql}");
    w.approve(&w.bob, n);
    let reject = w.sign(&w.bob, &v, "reject");
    assert_eq!(w.send(&reject).0, 201);
    spoil("UPDATE approvals SET verdict = 'approve'");
    w.refused(n, "the approval of bob does not cover this");
    spoil("UPDATE approvals SET verdict = 'reject', signature = x'00'");
    w.refused(n, "the approval of bob has an invalid signature");

    // An unreadable setting stops the merge instead of reading as "nobody has to approve".
    w.approve(&w.carol, n);
    spoil("UPDATE branch_protections SET approvals = '{'");
    let before = w.tip("main");
    let r = w.api(
        "alice",
        "POST",
        &format!("/pulls/{n}/merge"),
        Some(json!({"Do": "merge"})),
    );
    assert_eq!((r.status, w.tip("main")), (500, before));
}

#[test]
fn a_decision_is_plain_text_that_its_reader_can_see() {
    let w = World::new();
    let n = w.change("a");
    let put = |who: &str, decision: Value, criteria: Value| {
        let body = json!({"decision": decision, "criteria": criteria});
        w.api(who, "PUT", &format!("/pulls/{n}/sc/decision"), Some(body))
            .status
    };
    assert_eq!(put("alice", json!("Zeile\n\tzwei 🕒"), json!(["ja"])), 200);
    let digest = w.view(n)["decision"]["digest"].clone();
    assert_eq!(put("reader", json!("d"), json!(["c"])), 403);
    for (decision, criteria) in [
        (json!(""), json!(["c"])),
        (json!(" \n"), json!(["c"])),
        (json!("d"), json!([])),
        (json!("d"), json!(["c", ""])),
        (json!("d"), json!("c")),
        (json!("d"), json!([1])),
        (json!(null), json!(["c"])),
        (json!("safe \u{202e}evil"), json!(["c"])),
        (json!("d"), json!(["zero\u{200b}width"])),
        (json!("d\u{1b}[8m"), json!(["c"])),
        (json!("d".repeat(64 << 10)), json!(["c"])),
        (json!("d"), json!(vec!["c"; 65])),
    ] {
        assert_eq!(
            put("alice", decision.clone(), criteria.clone()),
            422,
            "{criteria}"
        );
    }
    assert_eq!(w.view(n)["decision"]["digest"], digest);
    // What was approved stays as it was once the pull request is done.
    w.approve(&w.bob, n);
    w.lands(n);
    assert_eq!(put("alice", json!("d"), json!(["c"])), 422);
}

/// A large import is recorded commit by commit, so nobody can pass a part of it off as a colleague's work.
#[test]
fn every_commit_of_a_large_push_keeps_its_pusher() {
    let w = World::new();
    w.fetch();
    let start = w.local(&["rev-parse", "origin/main"]);
    let mut stream = String::new();
    for i in 0..10_001 {
        stream += "commit refs/heads/import\ncommitter T <t@example.invalid> 1700000000 +0000\ndata 1\n.\n";
        if i == 0 {
            stream += &format!("from {start}\n");
        }
    }
    let file = w.work.join(".git/stream");
    std::fs::write(&file, stream).unwrap();
    let done = std::process::Command::new("git")
        .current_dir(&w.work)
        .args(["fast-import", "--quiet"])
        .stdin(std::fs::File::open(&file).unwrap())
        .status()
        .unwrap();
    assert!(done.success());
    w.push("bob", "refs/heads/import");
    let recorded = |oid: &str| -> i64 {
        let conn = scl_forge::db::connect(&w.s.dir).unwrap();
        let sql = "SELECT count(*) FROM pushed_commits WHERE oid = ?1";
        conn.query_row(sql, [oid], |r| r.get(0)).unwrap()
    };
    let parent = w.local(&["rev-parse", "import~1"]);
    assert_eq!((recorded(&w.tip("import")), recorded(&parent)), (1, 1));
    let n = w.open("alice", "import", "main");
    w.check(n, "success");
    w.approve(&w.carol, n);
    w.refused(n, "It cannot be approved: it has more than 10000 commits");

    // Bob takes his branch away again. Alice puts one of its commits on hers, where it is new.
    let r = w.api(
        "alice",
        "PATCH",
        &format!("/pulls/{n}"),
        Some(json!({"state": "closed"})),
    );
    assert_eq!(r.status, 201, "{}", r.msg());
    w.push("bob", ":refs/heads/import");
    let first = w.local(&["rev-parse", "import~10000"]);
    w.s.git(
        w.id,
        &["update-ref", "-d", &format!("refs/forge/pull/{n}/head")],
        None,
    );
    w.push("alice", &format!("{first}:refs/heads/part"));
    let n = w.open("alice", "part", "main");
    w.check(n, "success");
    w.approve(&w.bob, n);
    w.refused(n, PUSHED);
}
