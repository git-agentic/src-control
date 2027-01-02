//! Approval by a named person, and the decision it is about (ADR-0081).
//!
//! A branch rule names people by login and by the public half of their security key. A merge then needs
//! their signature over the exact merge and over the recorded decision with its acceptance criteria.
//! The account that delivers an approval has no say: only the key counts, and only a
//! repository administrator can change which keys those are. An ordinary review never counts.

use crate::http::{error, Resp};
use crate::pulls::{ComputeError, Pull};
use crate::pulls_api::{find, gated, missing, number};
use crate::repos::Access;
use crate::routes::Ctx;
use crate::timefmt::now;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use scl_core::sanitize_display;
use scl_crypto::webauthn::{sha256, ApproverKey};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

const MAX_KEYS: usize = 32;
/// Longest credential id WebAuthn allows.
const MAX_CREDENTIAL: usize = 1023;
const MAX_CRITERIA: usize = 64;
const MAX_DECISION: usize = 64 << 10;
/// Authenticator data, client data and signature, each.
const MAX_PROOF: usize = 4 << 10;
/// How far the approving device's clock may run ahead, as for signed checks.
const MAX_AHEAD: i64 = 300;

/// One security key of one person. A person may have several, such as a spare.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approver {
    pub login: String,
    pub key: String,
    /// What a browser must pass to the key so that it finds the credential. Not secret, not checked.
    pub credential: String,
}

/// The rule setting `sc_approvals`: how many of these people must approve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Required {
    pub people: usize,
    pub approvers: Vec<Approver>,
}

fn same_person(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Parse the rule setting (`null` or `{}`: none).
pub fn parse(v: &Value) -> Result<Option<Required>, String> {
    let bad = |why: &str| format!("[sc_approvals]: {why}");
    let fields = match v {
        Value::Null => return Ok(None),
        Value::Object(o) if o.is_empty() => return Ok(None),
        Value::Object(o) if o.len() == 2 => o,
        _ => return Err(bad("has exactly required and approvers")),
    };
    let items = fields
        .get("approvers")
        .and_then(Value::as_array)
        .filter(|items| items.len() <= MAX_KEYS)
        .ok_or_else(|| bad(&format!("approvers is a list of at most {MAX_KEYS} keys")))?;
    let mut approvers: Vec<Approver> = Vec::new();
    for item in items {
        let fields = item.as_object().filter(|o| o.len() == 3);
        let text = |k: &str| fields.and_then(|o| o.get(k)).and_then(Value::as_str);
        let (Some(login), Some(key), Some(credential)) =
            (text("login"), text("key"), text("credential"))
        else {
            return Err(bad(
                "an approver has exactly a login, a key and a credential",
            ));
        };
        if crate::names::check(login).is_err() {
            return Err(bad("a login is an account name"));
        }
        ApproverKey::from_key_string(key)
            .map_err(|_| bad("a key is an scl-webauthn- public key"))?;
        if !hex::decode(credential).is_ok_and(|c| (1..=MAX_CREDENTIAL).contains(&c.len())) {
            return Err(bad("a credential is its id in hex"));
        }
        if approvers.iter().any(|a| a.key == key) {
            return Err(bad("a key belongs to one person and is listed once"));
        }
        approvers.push(Approver {
            login: login.into(),
            key: key.into(),
            credential: credential.into(),
        });
    }
    let people: BTreeSet<String> = approvers.iter().map(|a| a.login.to_lowercase()).collect();
    let required = fields.get("required").and_then(Value::as_u64).unwrap_or(0);
    match usize::try_from(required) {
        Ok(n) if (1..=people.len()).contains(&n) => Ok(Some(Required {
            people: n,
            approvers,
        })),
        _ => Err(bad(
            "required is at least 1 and at most the number of people",
        )),
    }
}

/// The stored and reported form of the setting.
pub fn to_json(r: &Required) -> Value {
    let approvers: Value = r
        .approvers
        .iter()
        .map(|a| json!({"login": a.login, "key": a.key, "credential": a.credential}))
        .collect();
    json!({"required": r.people, "approvers": approvers})
}

/// What a person reviews before the code: what was decided, and what must hold for it to be done.
#[derive(Clone, Debug)]
struct Decision {
    text: String,
    criteria: Vec<String>,
}

impl Decision {
    /// The bytes an approval refers to are this compact JSON array. A browser's
    /// `JSON.stringify` makes the same ones.
    fn digest(&self) -> String {
        let fields = json!(["sc-forge-decision-v1", self.text, self.criteria]);
        hex::encode(sha256(fields.to_string().as_bytes()))
    }

    fn load(conn: &Connection, repo_id: i64, pull: i64) -> rusqlite::Result<Option<Decision>> {
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT decision, criteria FROM decisions WHERE repo_id = ?1 AND pull_number = ?2",
                [repo_id, pull],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(text, criteria)| {
            let criteria = serde_json::from_str(&criteria).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, e.into())
            })?;
            Ok(Decision { text, criteria })
        })
        .transpose()
    }

    fn json(&self) -> Value {
        json!({"digest": self.digest(), "decision": self.text, "criteria": self.criteria})
    }
}

/// `PUT /repos/{o}/{r}/pulls/{n}/sc/decision`: record what the pull request is meant to do. Any change
/// makes the approvals given so far stale, because they name the old text.
pub fn put_decision(ctx: &mut Ctx) -> Resp {
    let a = match crate::repo_api::acc(ctx) {
        Ok(a) => a.clone(),
        Err(r) => return r,
    };
    let Some(n) = number(ctx.param("n")) else {
        return missing(ctx);
    };
    let b = match crate::api::body(ctx) {
        Ok(b) => b,
        Err(r) => return r,
    };
    // A person reads this on a small screen: nothing in it may be hidden or reorder the rest.
    let readable = |s: &str| !s.trim().is_empty() && sanitize_display(s) == s;
    let text = b["decision"].as_str().unwrap_or_default();
    let criteria: Option<Vec<String>> = b["criteria"]
        .as_array()
        .filter(|c| (1..=MAX_CRITERIA).contains(&c.len()))
        .and_then(|c| c.iter().map(|v| v.as_str().map(String::from)).collect());
    let Some(criteria) = criteria.filter(|c| {
        readable(text)
            && c.iter().all(|s| readable(s))
            && text.len() + c.iter().map(String::len).sum::<usize>() <= MAX_DECISION
    }) else {
        return error(
            &ctx.app.base,
            422,
            "expected a decision and 1 to 64 criteria, up to 64 KiB of text without hidden characters",
        );
    };
    let decision = Decision {
        text: text.into(),
        criteria,
    };
    gated(ctx, &a, || {
        match find(ctx, &a, n) {
            Ok(p) if p.state == "open" => {}
            Ok(_) => return error(&ctx.app.base, 422, "the pull request is not open"),
            Err(r) => return r,
        }
        let saved = ctx.conn.execute(
            "INSERT INTO decisions (repo_id, pull_number, decision, criteria) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (repo_id, pull_number) DO UPDATE SET decision = excluded.decision, \
             criteria = excluded.criteria",
            params![a.repo.id, n, decision.text, json!(decision.criteria).to_string()],
        );
        match saved {
            Ok(_) => Resp::json(200, &decision.json()),
            Err(e) => ctx.app.internal(&e),
        }
    })
}

/// The merge an approval is about.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Candidate {
    /// The branch it lands on. Two branches can have the same tip.
    target: String,
    head: String,
    base: String,
    tree: String,
    decision: String,
}

/// One verdict of one key, as it was delivered.
#[derive(Clone, Debug)]
struct Verdict {
    pull: i64,
    login: String,
    key: String,
    about: Candidate,
    /// `approve` or `reject`.
    verdict: String,
    /// Unix seconds. A later verdict replaces an earlier one, never the reverse.
    issued: i64,
    authenticator_data: Vec<u8>,
    client_data: Vec<u8>,
    signature: Vec<u8>,
}

/// The challenge a browser passes to the key: SHA-256 of a compact JSON array, so that the page can
/// compute it from what it shows. `repo` is the id and the name: a repository created again
/// under the same name has another id.
fn challenge(repo: (i64, &str), v: &Verdict) -> [u8; 32] {
    let c = &v.about;
    let fields = json!([
        "sc-forge-approval-v1",
        repo.0,
        repo.1,
        v.pull,
        c.target,
        v.login,
        c.head,
        c.base,
        c.tree,
        c.decision,
        v.verdict,
        v.issued
    ]);
    sha256(fields.to_string().as_bytes())
}

/// Did a browser on the forge's own page (`origin`) ask for a signature over `challenge`? Browsers
/// differ in the fields they add, and Safari leaves `crossOrigin` out, so this reads the JSON.
fn asked_here(client_data: &[u8], origin: &str, challenge: &[u8; 32]) -> bool {
    let Ok(Value::Object(c)) = serde_json::from_slice(client_data) else {
        return false;
    };
    let text = |k: &str| c.get(k).and_then(Value::as_str);
    let expected = crate::b64::encode(challenge)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    text("type") == Some("webauthn.get")
        && text("challenge") == Some(&expected)
        && text("origin") == Some(origin)
        && matches!(c.get("crossOrigin"), None | Some(Value::Bool(false)))
        && !c.contains_key("topOrigin")
}

impl Verdict {
    /// Check the whole verdict against the forge's public address. Returns the key's counter.
    fn check(&self, public_url: &str, repo: (i64, &str)) -> Result<u32, &'static str> {
        let url = url::Url::parse(public_url).map_err(|_| "has no site to be made for")?;
        let site = url.host_str().ok_or("has no site to be made for")?;
        let origin = url.origin().ascii_serialization();
        if !asked_here(&self.client_data, &origin, &challenge(repo, self)) {
            return Err("does not cover this");
        }
        ApproverKey::from_key_string(&self.key)
            .map_err(|_| "has an unreadable key")?
            .check(
                site,
                &self.authenticator_data,
                &self.client_data,
                &self.signature,
            )
    }

    fn json(&self) -> Value {
        let c = &self.about;
        json!({
            "pull": self.pull, "login": self.login, "key": self.key, "target": c.target,
            "head": c.head, "base": c.base, "tree": c.tree, "decision": c.decision,
            "verdict": self.verdict, "issued": self.issued,
            "authenticator_data": hex::encode(&self.authenticator_data),
            "client_data": hex::encode(&self.client_data),
            "signature": hex::encode(&self.signature),
        })
    }

    /// Every stored verdict on the pull request, the newest of each key.
    fn load(conn: &Connection, repo_id: i64, pull: i64) -> rusqlite::Result<Vec<Verdict>> {
        let mut st = conn.prepare(
            "SELECT login, key, target, head, base, tree, decision, verdict, issued, \
             authenticator_data, client_data, signature FROM approvals \
             WHERE repo_id = ?1 AND pull_number = ?2 ORDER BY issued, login, key",
        )?;
        let rows = st.query_map([repo_id, pull], |r| {
            Ok(Verdict {
                pull,
                login: r.get(0)?,
                key: r.get(1)?,
                about: Candidate {
                    target: r.get(2)?,
                    head: r.get(3)?,
                    base: r.get(4)?,
                    tree: r.get(5)?,
                    decision: r.get(6)?,
                },
                verdict: r.get(7)?,
                issued: r.get(8)?,
                authenticator_data: r.get(9)?,
                client_data: r.get(10)?,
                signature: r.get(11)?,
            })
        })?;
        rows.collect()
    }
}

fn repo_name(a: &Access) -> String {
    format!("{}/{}", a.repo.owner, a.repo.name)
}

/// `POST /repos/{o}/{r}/sc/approvals`: record a verdict signed by a key that some rule of the
/// repository lists for that login. The caller only delivers it.
pub fn post(ctx: &mut Ctx) -> Resp {
    let a = match crate::repo_api::acc(ctx) {
        Ok(a) => a.clone(),
        Err(r) => return r,
    };
    let b = match crate::api::body(ctx) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let refuse = |why: &str| error(&ctx.app.base, 422, why);
    let text = |k: &str| b[k].as_str().unwrap_or_default().to_string();
    let bytes = |k: &str| {
        hex::decode(text(k))
            .ok()
            .filter(|v| (1..=MAX_PROOF).contains(&v.len()))
    };
    let (Some(authenticator_data), Some(client_data), Some(signature)) = (
        bytes("authenticator_data"),
        bytes("client_data"),
        bytes("signature"),
    ) else {
        return refuse("expected authenticator_data, client_data and signature in hex");
    };
    let v = Verdict {
        pull: b["pull"].as_i64().unwrap_or(0),
        login: text("login"),
        key: text("key"),
        about: Candidate {
            target: text("target"),
            head: text("head"),
            base: text("base"),
            tree: text("tree"),
            decision: text("decision"),
        },
        verdict: text("verdict"),
        issued: b["issued"].as_i64().unwrap_or(0),
        authenticator_data,
        client_data,
        signature,
    };
    if !matches!(v.verdict.as_str(), "approve" | "reject")
        || !(1..=now() + MAX_AHEAD).contains(&v.issued)
    {
        return refuse("expected the verdict approve or reject, and issued");
    }
    if let Err(r) = find(ctx, &a, v.pull) {
        return r;
    }
    let rules = match crate::protection::load(ctx.conn, a.repo.id) {
        Ok(r) => r,
        Err(e) => return ctx.app.internal(&e),
    };
    if !rules
        .0
        .iter()
        .filter_map(|r| r.approvals.as_ref())
        .flat_map(|r| &r.approvers)
        .any(|p| p.login == v.login && p.key == v.key)
    {
        return refuse("no branch rule lists this key for this login");
    }
    let counter = match v.check(&ctx.app.base, (a.repo.id, &repo_name(&a))) {
        Ok(c) => c,
        Err(why) => return refuse(&format!("the approval {why}")),
    };
    match store(ctx.conn, a.repo.id, &v, counter) {
        Ok(true) => Resp::json(201, &json!({"login": v.login, "verdict": v.verdict})),
        Ok(false) => error(
            &ctx.app.base,
            409,
            "a verdict made at the same time or later is already recorded",
        ),
        Err(e) => ctx.app.internal(&e),
    }
}

/// Keep `v` if it is newer than everything this person said about the pull request. A security key counts
/// its signatures, so between two verdicts of one key its count decides: a clock can be wrong, and
/// someone could hold back an approval dated ahead and deliver it after a rejection. Between two keys
/// of one person only the time is left.
fn store(conn: &Connection, repo_id: i64, v: &Verdict, counter: u32) -> rusqlite::Result<bool> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let mut newer = true;
    {
        let mut st = tx.prepare(
            "SELECT login, key, issued, counter FROM approvals WHERE repo_id = ?1 AND pull_number = ?2",
        )?;
        let mut rows = st.query([repo_id, v.pull])?;
        while let Some(r) = rows.next()? {
            let (login, key): (String, String) = (r.get(0)?, r.get(1)?);
            let (issued, old): (i64, u32) = (r.get(2)?, r.get(3)?);
            newer &= if key == v.key && (old, counter) != (0, 0) {
                counter > old
            } else {
                !same_person(&login, &v.login) || v.issued > issued
            };
        }
    }
    if newer {
        let c = &v.about;
        tx.execute(
            "INSERT INTO approvals (repo_id, pull_number, login, key, target, head, base, tree, \
             decision, verdict, issued, counter, authenticator_data, client_data, signature) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
             ON CONFLICT (repo_id, pull_number, key) DO UPDATE SET login = excluded.login, \
             target = excluded.target, head = excluded.head, base = excluded.base, \
             tree = excluded.tree, decision = excluded.decision, verdict = excluded.verdict, \
             issued = excluded.issued, counter = excluded.counter, \
             authenticator_data = excluded.authenticator_data, client_data = excluded.client_data, \
             signature = excluded.signature",
            params![
                repo_id,
                v.pull,
                v.login,
                v.key,
                c.target,
                c.head,
                c.base,
                c.tree,
                c.decision,
                v.verdict,
                v.issued,
                counter,
                v.authenticator_data,
                v.client_data,
                v.signature
            ],
        )?;
    }
    tx.commit()?;
    Ok(newer)
}

/// Why the rule's people do not allow landing `tree` as the merge of `head` into `base`, or `None` when
/// they do. Everything is checked again here, under the keys the rule lists now.
#[allow(clippy::too_many_arguments)]
pub fn refusal(
    ctx: &Ctx,
    a: &Access,
    dir: &Path,
    rule: &Required,
    p: &Pull,
    head: &str,
    base: &str,
    tree: &str,
) -> Result<Option<String>, ComputeError> {
    let conn: &Connection = ctx.conn;
    let git = &ctx.app.life.git;
    let Some(decision) = Decision::load(conn, a.repo.id, p.number)? else {
        return Ok(Some("No decision is recorded for this pull request".into()));
    };
    let wanted = Candidate {
        target: p.base_ref.clone(),
        head: head.into(),
        base: base.into(),
        tree: tree.into(),
        decision: decision.digest(),
    };
    let verdicts = Verdict::load(conn, a.repo.id, p.number)?;
    let repo = repo_name(a);
    let mut approved = Vec::new();
    let mut notes = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for Approver { login, .. } in &rule.approvers {
        if seen.iter().any(|l| same_person(l, login)) {
            continue;
        }
        seen.push(login);
        // The newest word of the person. If its key is no longer listed, an older one does not come back.
        let Some(v) = verdicts.iter().rfind(|v| same_person(&v.login, login)) else {
            continue;
        };
        if !rule
            .approvers
            .iter()
            .any(|k| k.key == v.key && k.login == v.login)
        {
            notes.push(format!("{login} used a key that is not listed now"));
        } else if v.about != wanted {
            notes.push(format!("{login} decided on another version"));
        } else if let Err(why) = v.check(&ctx.app.base, (a.repo.id, &repo)) {
            notes.push(format!("the approval of {login} {why}"));
        } else if v.verdict != "approve" {
            return Ok(Some(format!("{login} rejected this change")));
        } else {
            approved.push(login);
        }
    }
    if !approved.is_empty() {
        let mut involved = match crate::pushed::pushers(conn, git, dir, a.repo.id, base, head)? {
            Ok(ids) => ids,
            Err(why) => return Ok(Some(format!("It cannot be approved: {why}"))),
        };
        involved.insert(p.creator_id);
        let mut independent = Vec::new();
        for login in approved {
            match crate::store::find_by_login(conn, login)? {
                None => notes.push(format!("{login} has no account")),
                Some(u) if involved.contains(&u.id) => {
                    notes.push(format!("{login} opened the pull request or pushed to it"));
                }
                Some(_) => independent.push(login),
            }
        }
        if independent.len() >= rule.people {
            return Ok(None);
        }
    }
    let mut why = format!("Needs the approval of {} of its approvers", rule.people);
    if !notes.is_empty() {
        why = format!("{why}: {}", notes.join(", "));
    }
    Ok(Some(why))
}

/// `GET /repos/{o}/{r}/sc/approvals?pull=N`: what an approver would sign now, who has, and what is
/// still missing. The page or program that asks a key for a signature starts from this.
pub fn get(ctx: &mut Ctx) -> Resp {
    let a = match crate::repo_api::acc(ctx) {
        Ok(a) => a.clone(),
        Err(r) => return r,
    };
    let Some(n) = ctx.req.param("pull").and_then(number) else {
        return missing(ctx);
    };
    crate::repo_api::read_locked(ctx, &a, |ctx| {
        let p = match find(ctx, &a, n) {
            Ok(p) if p.state == "open" => p,
            Ok(_) => return error(&ctx.app.base, 422, "the pull request is not open"),
            Err(r) => return r,
        };
        let tips = |b: &str| crate::pulls_api::tip(ctx, &a, b);
        let (base, head) = match (tips(&p.base_ref), tips(&p.head_ref)) {
            (Ok(Some(b)), Ok(Some(h))) => (b, h),
            (Ok(_), Ok(_)) => return missing(ctx),
            (Err(r), _) | (_, Err(r)) => return r,
        };
        let dir = ctx.app.life.repo_dir(a.repo.id);
        let found = (|| -> Result<Value, ComputeError> {
            let tree = crate::merges::clean_tree(&ctx.app.life.git, &dir, &base, &head)?;
            let rules = crate::protection::load(ctx.conn, a.repo.id)?;
            let rule = rules
                .for_branch(&p.base_ref)
                .and_then(|r| r.approvals.as_ref());
            let missing = match (rule, &tree) {
                (Some(rule), Some(tree)) => refusal(ctx, &a, &dir, rule, &p, &head, &base, tree)?,
                _ => None,
            };
            let recorded: Value = Verdict::load(ctx.conn, a.repo.id, n)?
                .iter()
                .map(Verdict::json)
                .collect();
            Ok(json!({
                "repo_id": a.repo.id, "repo": repo_name(&a), "pull": n, "target": p.base_ref, "head": head, "base": base,
                // Null when the branches conflict.
                "tree": tree,
                "decision": Decision::load(ctx.conn, a.repo.id, n)?.map(|d| d.json()),
                "rule": rule.map(to_json), "recorded": recorded, "missing": missing,
            }))
        })();
        match found {
            Ok(v) => Resp::json(200, &v).with("cache-control", "no-store".into()),
            Err(ComputeError::Db(e)) => ctx.app.internal(&e),
            Err(ComputeError::Git(e)) => crate::content_api::read_err(ctx, &a, e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict() -> Verdict {
        Verdict {
            pull: 7,
            login: "ada".into(),
            key: String::new(),
            about: Candidate {
                target: "main".into(),
                head: "a".repeat(40),
                base: "b".repeat(40),
                tree: "c".repeat(40),
                decision: "d".repeat(64),
            },
            verdict: "approve".into(),
            issued: 1798672970,
            authenticator_data: Vec::new(),
            client_data: Vec::new(),
            signature: Vec::new(),
        }
    }

    /// The vectors ADR-0081 gives to pages that compute these in a browser.
    #[test]
    fn the_signed_encodings_are_fixed() {
        let decision = Decision {
            text: "Use \"Zürich\" time\nfor reports\u{1f552}".into(),
            criteria: vec!["a < b".into(), "tab\there".into()],
        };
        assert_eq!(
            decision.digest(),
            "e3fe757867029ce29d03f70d0d50cc803215b6dc35c0a9de1f1ac3f9c45b3b80"
        );
        assert_eq!(
            hex::encode(challenge((3, "team/app"), &verdict())),
            "df18916cd3d1cd0797b8e113b40057d5e0347611e21a6ecea82a7219243b20cb"
        );
    }

    #[test]
    fn client_data_must_come_from_the_forges_own_page() {
        let challenge = [0xfb; 32];
        let good = json!({"type": "webauthn.get", "origin": "https://forge.example",
            "challenge": "-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s"});
        let ok = |v: &Value| {
            asked_here(
                v.to_string().as_bytes(),
                "https://forge.example",
                &challenge,
            )
        };
        assert!(ok(&good), "as Safari writes it");
        let with = |k: &str, v: Value| {
            let mut c = good.clone();
            c[k] = v;
            c
        };
        assert!(ok(&with("crossOrigin", json!(false))));
        assert!(ok(&with("extraData", json!("browsers may add fields"))));
        for bad in [
            with("type", json!("webauthn.create")),
            with("challenge", json!("-_v7")),
            with(
                "challenge",
                json!("-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s="),
            ),
            with("origin", json!("https://forge.example.evil")),
            with("origin", json!("http://forge.example")),
            with("crossOrigin", json!(true)),
            with("crossOrigin", json!("false")),
            with("topOrigin", json!("https://forge.example")),
            json!([good]),
        ] {
            assert!(!ok(&bad), "{bad}");
        }
        assert!(!asked_here(b"{", "https://forge.example", &challenge));
    }

    #[test]
    fn a_setting_names_people_with_real_keys() {
        use scl_crypto::webauthn::SoftKey;
        let key = || SoftKey::generate().public().to_key_string();
        let one = |login: &str, key: &str| json!({"login": login, "key": key, "credential": "ab"});
        let (k, spare) = (key(), key());
        let set = |n: u64, approvers: &[Value]| json!({"required": n, "approvers": approvers});
        let good = set(1, &[one("ada", &k), one("Ada", &spare)]);
        let parsed = parse(&good).unwrap().unwrap();
        assert_eq!(to_json(&parsed), good);
        for off in [Value::Null, json!({})] {
            assert_eq!(parse(&off).unwrap(), None);
        }
        let mut extra = good.clone();
        extra["more"] = json!(1);
        let mut credential = one("ada", &k);
        credential["credential"] = json!("xyz");
        for bad in [
            json!([]),
            json!({"required": 1}),
            extra,
            set(0, &[one("ada", &k)]),
            // A spare key is not a second person.
            set(2, &[one("ada", &k), one("Ada", &spare)]),
            set(1, &[one("ada", &k), one("bob", &k)]),
            set(1, &[one("a b", &k)]),
            set(1, &[one("ada", "scl-sig-00")]),
            set(1, &[credential]),
            set(1, &[json!({"login": "ada", "key": k})]),
            set(1, &[]),
            json!({"required": "1", "approvers": [one("ada", &k)]}),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}
