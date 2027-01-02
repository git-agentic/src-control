//! Signed check results: `/sc/checks` and the merge gate that reads them.
//!
//! A commit status says what any repository writer chose to post. A signed result is a statement by
//! one key that a repository administrator pinned on the branch rule: this check, under this
//! policy, gave this state for the tree that merging `head` into `base` produces. The merge gate
//! compares it with the tree it is about to land, so neither a writer nor a moved base can make an
//! unchecked tree pass. Plain statuses never count here. See ADR-0080.

use crate::gitobj::is_hex;
use crate::http::{error, Resp};
use crate::repos::Access;
use crate::routes::Ctx;
use crate::timefmt::now;
use rusqlite::{params, Connection, OptionalExtension};
use scl_core::ObjectId;
use scl_crypto::{signing, SigPublicKey};
use serde_json::{json, Value};

const MAX_PINS: usize = 16;
const MAX_CONTEXT: usize = 255;
/// How far a signer's clock may run ahead. A result dated later would block its own successors.
const MAX_AHEAD: i64 = 300;

/// One check a branch rule requires: its name, the only key that may report it, and the digest of
/// the policy (image, command, limits) it must have run under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub context: String,
    pub signer: String,
    pub policy: String,
}

/// What a signature covers. Every field is part of the digest.
#[derive(Clone, Copy, Debug)]
pub struct Statement<'a> {
    /// `owner/name`, so a result cannot be carried to another repository.
    pub repo: &'a str,
    pub head: &'a str,
    pub base: &'a str,
    /// The tree the check ran on: what merging `head` into `base` gives.
    pub tree: &'a str,
    pub context: &'a str,
    pub policy: &'a str,
    /// `success` or `failure`.
    pub state: &'a str,
    /// Unix seconds. A later result replaces an earlier one, never the reverse.
    pub issued: i64,
}

impl Statement<'_> {
    /// The digest a signer passes to [`signing::sign_check`].
    pub fn digest(&self) -> [u8; 32] {
        let fields = json!([
            self.repo,
            self.head,
            self.base,
            self.tree,
            self.context,
            self.policy,
            self.state,
            self.issued
        ]);
        *ObjectId::of(fields.to_string().as_bytes()).as_bytes()
    }

    fn signed_by(&self, signer: &str, signature: &str) -> bool {
        let mut sig = [0; 64];
        hex::decode_to_slice(signature, &mut sig).is_ok()
            && SigPublicKey::from_key_string(signer)
                .is_ok_and(|key| signing::verify_check(&key, &self.digest(), &sig))
    }
}

/// Lowercase hex of one of the given lengths, so equal ids are equal strings.
fn id(s: &str, lengths: &[usize]) -> bool {
    lengths.contains(&s.len()) && is_hex(s) && !s.bytes().any(|b| b.is_ascii_uppercase())
}

/// Parse the rule setting `sc_signed_checks` (`null` or an empty list: none).
pub fn pins(v: &Value) -> Result<Vec<Pin>, String> {
    let bad = |why: &str| format!("[sc_signed_checks]: {why}");
    let items = match v {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) if items.len() <= MAX_PINS => items,
        _ => return Err(bad(&format!("must be a list of at most {MAX_PINS} checks"))),
    };
    let mut out: Vec<Pin> = Vec::new();
    for item in items {
        let fields = item.as_object().filter(|o| o.len() == 3);
        let text = |k: &str| fields.and_then(|o| o.get(k)).and_then(Value::as_str);
        let (Some(context), Some(signer), Some(policy)) =
            (text("context"), text("signer"), text("policy"))
        else {
            return Err(bad("a check has exactly a context, a signer and a policy"));
        };
        if context.is_empty()
            || context.len() > MAX_CONTEXT
            || context.chars().any(char::is_control)
            || out.iter().any(|p| p.context == context)
        {
            return Err(bad("contexts are distinct, short and plain text"));
        }
        let key = SigPublicKey::from_key_string(signer)
            .map_err(|_| bad("a signer is an scl-sig- public key"))?;
        if !id(policy, &[64]) {
            return Err(bad("a policy is 64 lowercase hex digits"));
        }
        out.push(Pin {
            context: context.into(),
            signer: key.to_key_string(),
            policy: policy.into(),
        });
    }
    Ok(out)
}

/// The stored and reported form of the setting.
pub fn pins_json(pins: &[Pin]) -> Value {
    pins.iter()
        .map(|p| json!({"context": p.context, "signer": p.signer, "policy": p.policy}))
        .collect()
}

fn repo_name(a: &Access) -> String {
    format!("{}/{}", a.repo.owner, a.repo.name)
}

/// Why `pin` does not allow landing `tree` as the merge of `head` into `base`, or `None` when it does.
/// The signature is checked again here, under the key the rule names now.
pub fn refusal(
    conn: &Connection,
    a: &Access,
    pin: &Pin,
    head: &str,
    base: &str,
    tree: &str,
) -> rusqlite::Result<Option<String>> {
    let row = conn
        .query_row(
            "SELECT tree, state, issued, signature FROM signed_checks WHERE repo_id = ?1 AND head = ?2 \
             AND base = ?3 AND context = ?4 AND signer = ?5 AND policy = ?6",
            params![a.repo.id, head, base, pin.context, pin.signer, pin.policy],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?;
    let why = match &row {
        None => "has no result from its signer for this head, base and policy",
        Some((t, ..)) if t != tree => "was signed for another tree",
        Some((_, state, ..)) if state != "success" => "did not succeed",
        Some((_, state, issued, signature)) => {
            let statement = Statement {
                repo: &repo_name(a),
                head,
                base,
                tree,
                context: &pin.context,
                policy: &pin.policy,
                state,
                issued: *issued,
            };
            if statement.signed_by(&pin.signer, signature) {
                return Ok(None);
            }
            "has an invalid signature"
        }
    };
    Ok(Some(format!("Signed check {} {why}", pin.context)))
}

/// `POST /repos/{o}/{r}/sc/checks`: record a result signed by a key some rule of the repository
/// pins for that context. The caller only delivers it; the signature carries the authority.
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
    let text = |k: &str| b[k].as_str().unwrap_or_default();
    let repo = repo_name(&a);
    let s = Statement {
        repo: &repo,
        head: text("head"),
        base: text("base"),
        tree: text("tree"),
        context: text("context"),
        policy: text("policy"),
        state: text("state"),
        issued: b["issued"].as_i64().unwrap_or(0),
    };
    let when = now();
    if ![s.head, s.base, s.tree].iter().all(|o| id(o, &[40, 64]))
        || !id(s.policy, &[64])
        || !matches!(s.state, "success" | "failure")
        || !(1..=when + MAX_AHEAD).contains(&s.issued)
    {
        return refuse("expected head, base, tree, context, policy, state and issued");
    }
    let (signer, signature) = (text("signer"), text("signature"));
    // Only pinned keys may add rows, so a writer cannot fill the table or crowd out a result.
    let rules = match crate::protection::load(ctx.conn, a.repo.id) {
        Ok(r) => r,
        Err(e) => return ctx.app.internal(&e),
    };
    if !rules
        .0
        .iter()
        .flat_map(|r| &r.signed_checks)
        .any(|p| p.context == s.context && p.signer == signer)
    {
        return refuse("no branch rule names this signer for this check");
    }
    if !s.signed_by(signer, signature) {
        return refuse("the signature does not cover this result");
    }
    // shortcut: rows live as long as the repository, prune them once a pinned signer posts enough to matter.
    match ctx.conn.execute(
        "INSERT INTO signed_checks (repo_id, head, base, context, signer, tree, policy, state, \
         issued, signature) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
         ON CONFLICT (repo_id, head, base, context, signer, policy) DO UPDATE SET tree = excluded.tree, \
         state = excluded.state, issued = excluded.issued, \
         signature = excluded.signature WHERE excluded.issued > signed_checks.issued",
        params![
            a.repo.id, s.head, s.base, s.context, signer, s.tree, s.policy, s.state, s.issued,
            signature
        ],
    ) {
        // An old pass must not come back after a later failure.
        Ok(0) => error(
            &ctx.app.base,
            409,
            "a result issued at the same time or later is already recorded",
        ),
        Ok(_) => Resp::json(201, &json!({"context": s.context, "state": s.state})),
        Err(e) => ctx.app.internal(&e),
    }
}

/// `GET /repos/{o}/{r}/sc/checks?head=…&base=…`: the recorded results for one merge, each as it was
/// posted. A signer needs the stored `issued`, because only a later one replaces it.
pub fn list(ctx: &mut Ctx) -> Resp {
    let repo = match crate::repo_api::acc(ctx) {
        Ok(a) => a.repo.id,
        Err(r) => return r,
    };
    let of = |k: &str| ctx.req.param(k).filter(|v| id(v, &[40, 64]));
    let (Some(head), Some(base)) = (of("head"), of("base")) else {
        return error(&ctx.app.base, 422, "expected head and base commit ids");
    };
    let rows = (|| -> rusqlite::Result<Vec<Value>> {
        let mut st = ctx.conn.prepare(
            "SELECT tree, context, policy, state, issued, signer, signature FROM signed_checks \
             WHERE repo_id = ?1 AND head = ?2 AND base = ?3 ORDER BY context, signer, policy",
        )?;
        let rows = st.query_map(params![repo, head, base], |r| {
            Ok(json!({
                "head": head, "base": base, "tree": r.get::<_, String>(0)?,
                "context": r.get::<_, String>(1)?, "policy": r.get::<_, String>(2)?,
                "state": r.get::<_, String>(3)?, "issued": r.get::<_, i64>(4)?,
                "signer": r.get::<_, String>(5)?, "signature": r.get::<_, String>(6)?,
            }))
        })?;
        rows.collect()
    })();
    match rows {
        Ok(rows) => Resp::json(200, &Value::Array(rows)).with("cache-control", "no-store".into()),
        Err(e) => ctx.app.internal(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vector ADR-0080 gives to signers written elsewhere.
    #[test]
    fn the_signed_encoding_is_fixed() {
        let (head, base, tree) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
        let policy = "d".repeat(64);
        let s = Statement {
            repo: "team/app",
            head: &head,
            base: &base,
            tree: &tree,
            context: "ci",
            policy: &policy,
            state: "success",
            issued: 1798672970,
        };
        assert_eq!(
            hex::encode(s.digest()),
            "8b9eb3fa10b67837367e192017f83c5fc27089082ff4e939d172011a41cca1ff"
        );
    }

    #[test]
    fn a_setting_names_distinct_checks_with_real_keys_and_digests() {
        let (_, who) = signing::generate_identity_v2();
        let key = who.signing.unwrap().public().to_key_string();
        let good = json!({"context": "ci", "signer": key, "policy": "a".repeat(64)});
        let parsed = pins(&json!([good])).unwrap();
        assert_eq!(pins(&pins_json(&parsed)).unwrap(), parsed);
        assert!(pins(&Value::Null).unwrap().is_empty());
        let with = |k: &str, v: Value| {
            let mut one = good.clone();
            one[k] = v;
            json!([one])
        };
        for bad in [
            json!("ci"),
            json!([good, good]),
            json!([{"context": "ci"}]),
            with("context", json!("")),
            with("signer", json!("scl-sig-00")),
            with("policy", json!("A".repeat(64))),
            with("extra", json!(1)),
            Value::Array(vec![good.clone(); MAX_PINS + 1]),
        ] {
            assert!(pins(&bad).is_err(), "{bad}");
        }
    }
}
