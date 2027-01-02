//! `sc forge-signer`: run a check on exactly what a pull request would merge and sign the result.
//!
//! This is the deterministic side of ADR-0080. The caller names a pull request and nothing else.
//! The check comes from a file on this host, the merge is computed here, and the state is the exit
//! status the sandbox confirmed. Anything unclear ends without a signed result.
use super::{forge::request, sandbox};
use anyhow::{ensure, Context, Result};
use scl_core::ObjectId;
use scl_crypto::signing::{sign_check, verify_check, SigningKey};
use serde_json::{json, Value};
use std::num::NonZeroU64;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

/// How often a failure is offered to the forge, because an earlier pass counts until one arrives.
const FAILURE_TRIES: usize = 3;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    context: String,
    image: String,
    command: Vec<String>,
    seconds: u32,
    #[serde(default)]
    profile: sandbox::Profile,
}

/// Owner-only space for the fetched repository and its files, removed on every return.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("sc-signer-{}", scl_crypto::random_hex(16)));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The signed fields in the order of ADR-0080. `issued` is added per attempt.
struct Statement<'a> {
    repo: &'a str,
    head: &'a str,
    base: &'a str,
    tree: &'a str,
    context: &'a str,
    policy: &'a str,
    state: &'a str,
}

impl Statement<'_> {
    fn digest(&self, issued: i64) -> ObjectId {
        let fields = json!([
            self.repo,
            self.head,
            self.base,
            self.tree,
            self.context,
            self.policy,
            self.state,
            issued
        ]);
        ObjectId::of(fields.to_string().as_bytes())
    }

    /// The body of `POST /sc/checks`.
    fn sign(&self, key: &SigningKey, issued: i64) -> Value {
        json!({
            "head": self.head, "base": self.base, "tree": self.tree, "context": self.context,
            "policy": self.policy, "state": self.state, "issued": issued,
            "signer": key.public().to_key_string(),
            "signature": hex::encode(sign_check(key, self.digest(issued).as_bytes())),
        })
    }

    /// The results the forge reports for this merge.
    fn recorded(&self) -> Result<Value> {
        request(
            &format!("sc/checks?head={}&base={}", self.head, self.base),
            None,
        )
    }

    /// The first `issued` that replaces what `key` already signed for this merge, check and policy.
    /// The answer is not trusted: a made-up time would date a pass ahead, to be replayed over a later
    /// failure. So a row in this key's name that the key did not sign stops the run.
    fn next_issued(&self, rows: &Value, key: &SigningKey) -> Result<i64> {
        let signer = key.public().to_key_string();
        let mut next = 1;
        for r in rows.as_array().context("expected recorded results")? {
            if r["context"] != self.context || r["signer"] != signer || r["policy"] != self.policy {
                continue;
            }
            let text = |field: &str| r[field].as_str().unwrap_or_default();
            let issued = r["issued"].as_i64().unwrap_or_default();
            let signed = Statement {
                tree: text("tree"),
                state: text("state"),
                ..*self
            };
            let mut signature = [0; 64];
            ensure!(
                hex::decode_to_slice(text("signature"), &mut signature).is_ok()
                    && verify_check(&key.public(), signed.digest(issued).as_bytes(), &signature),
                "the forge reports a result in this signer's name that it did not sign"
            );
            next = next.max(issued.checked_add(1).context("unusable recorded time")?);
        }
        Ok(next)
    }
}

/// Is `repo` (`owner/name`) the one `url` names? The forge ignores case in both parts.
fn names_repo(url: &str, repo: &str) -> bool {
    url.splitn(4, '/')
        .nth(3)
        .is_some_and(|chosen| chosen.eq_ignore_ascii_case(repo))
}

fn now() -> Result<i64> {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(since.as_secs().try_into()?)
}

pub fn run(policy: &Path, identity: Option<PathBuf>, pull: Option<NonZeroU64>) -> Result<()> {
    let policy: Policy = serde_json::from_slice(
        &std::fs::read(policy).with_context(|| format!("reading {}", policy.display()))?,
    )
    .context("the policy needs context, image, command and seconds")?;
    ensure!(
        !policy.context.is_empty()
            && !policy.command.is_empty()
            && (1..=600).contains(&policy.seconds),
        "the policy needs a context, a command and 1 to 600 seconds"
    );
    sandbox::validate_image(&policy.image)?;
    let digest = sandbox::policy_digest(
        &policy.image,
        &policy.command,
        policy.seconds,
        policy.profile,
    )?
    .to_hex();
    let identity = super::load_identity_full(identity)?;
    let key = identity
        .signing
        .as_ref()
        .context("the signer needs a v2 identity")?;
    let signer = key.public().to_key_string();
    let Some(pull) = pull else {
        let pin = json!({"context": policy.context, "signer": signer, "policy": digest});
        super::print_line(&pin.to_string());
        return Ok(());
    };

    let info = request(&format!("pulls/{pull}"), None)?;
    ensure!(info["state"] == "open", "the pull request is not open");
    let text = |side: &str, field: &str| {
        info[side][field]
            .as_str()
            .context("unexpected pull request answer")
    };
    // The signature covers the name as the forge spells it, for the repository chosen here only.
    let repo = info["base"]["repo"]["full_name"]
        .as_str()
        .context("unexpected pull request answer")?;
    let url = std::env::var("SC_FORGE_REPO")?;
    ensure!(
        names_repo(&url, repo),
        "the forge answered for another repository"
    );
    let started = now()?;
    let scratch = Scratch::new()?;
    let git = scratch.0.join("git");
    std::fs::create_dir(&git)?;
    let merge = scl_gitio::bridge::fetch_candidate(
        &git,
        &format!("{url}.git"),
        &std::env::var("SC_FORGE_TOKEN")?,
        text("base", "ref")?,
        text("head", "ref")?,
    )?;
    let mut statement = Statement {
        repo,
        head: &merge.head,
        base: &merge.base,
        tree: &merge.tree,
        context: &policy.context,
        policy: &digest,
        state: "failure",
    };
    // A pass is dated from before the check ran, so it cannot replace a failure recorded meanwhile.
    let pass_issued = started.max(statement.next_issued(&statement.recorded()?, key)?);
    let files = scratch.0.join("tree");
    scl_gitio::write_tree(&git, &merge.tree, &files, sandbox::MAX_ARCHIVE_BYTES)?;
    let archive = sandbox::archive(&files, true)?;
    drop(scratch);
    let receipt = sandbox::execute(
        &archive,
        &[],
        key,
        &policy.image,
        policy.seconds,
        policy.profile,
        &policy.command,
        &[],
        None,
        true,
    )?;
    let deliver = |body: Value| request("sc/checks", Some(body.clone())).map(|_| body);
    let check = if receipt.execution().exit == 0 {
        // Dated ahead, it could be held back and replayed over a failure this host signs later.
        ensure!(
            pass_issued <= now()?,
            "an earlier result is dated ahead of this clock, so this pass was not signed"
        );
        statement.state = "success";
        deliver(statement.sign(key, pass_issued)).context("the forge did not confirm the pass")?
    } else {
        let mut tries = 1;
        loop {
            let sent = statement
                .recorded()
                .and_then(|rows| statement.next_issued(&rows, key))
                .and_then(|next| deliver(statement.sign(key, next.max(now()?))));
            match sent {
                Ok(body) => break body,
                Err(e) if tries == FAILURE_TRIES => {
                    return Err(e.context(
                        "the check FAILED but the forge did not confirm it, so an earlier pass may still count",
                    ))
                }
                Err(_) => tries += 1,
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    };
    let report = json!({"pull": pull, "check": check, "receipt": receipt});
    super::print_line(&report.to_string());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The forge computes the same digest in `signed_checks.rs`. Both are held to ADR-0080's vector.
    #[test]
    fn the_statement_matches_the_published_vector() {
        let (head, base, tree) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
        let statement = Statement {
            repo: "team/app",
            head: &head,
            base: &base,
            tree: &tree,
            context: "ci",
            policy: &"d".repeat(64),
            state: "success",
        };
        assert_eq!(
            statement.digest(1798672970).to_hex(),
            "8b9eb3fa10b67837367e192017f83c5fc27089082ff4e939d172011a41cca1ff"
        );
    }

    #[test]
    fn only_results_this_key_signed_set_the_time() {
        let new_key = || scl_crypto::generate_identity_v2().1.signing.unwrap();
        let (key, other) = (new_key(), new_key());
        let (head, base, tree) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
        let statement = Statement {
            repo: "team/app",
            head: &head,
            base: &base,
            tree: &tree,
            context: "ci",
            policy: &"d".repeat(64),
            state: "success",
        };
        let next = |rows: Value| statement.next_issued(&rows, &key);
        assert_eq!(next(json!([])).unwrap(), 1);
        let failure = Statement {
            tree: &head,
            state: "failure",
            ..statement
        };
        let (mine, later) = (statement.sign(&key, 100), failure.sign(&key, 200));
        assert_eq!(next(json!([mine])).unwrap(), 101);
        assert_eq!(next(json!([later, mine])).unwrap(), 201);
        // Other keys and checks have their own times.
        let foreign = statement.sign(&other, 300);
        let lint = Statement {
            context: "lint",
            ..statement
        };
        let rows = json!([foreign, lint.sign(&key, 400), mine]);
        assert_eq!(next(rows).unwrap(), 101);
        let elsewhere = Statement {
            repo: "team/other",
            ..statement
        };
        let mut forged = vec![elsewhere.sign(&key, 100)];
        for (field, value) in [
            ("issued", json!(300)),
            ("issued", json!("100")),
            ("state", json!("failure")),
            ("tree", json!(head)),
            ("signature", other.public().to_key_string().into()),
            ("signature", Value::Null),
            ("signature", foreign["signature"].clone()),
        ] {
            let mut row = mine.clone();
            row[field] = value;
            forged.push(row);
        }
        for row in forged {
            let error = next(json!([mine, row])).unwrap_err().to_string();
            assert!(error.contains("did not sign"), "{row}: {error}");
        }
        assert!(next(json!([statement.sign(&key, i64::MAX)])).is_err());
        assert!(next(json!({})).is_err());
    }

    #[test]
    fn the_repository_is_compared_whole() {
        let url = "https://git.example.com/team/app";
        assert!(names_repo(url, "team/app") && names_repo(url, "Team/App"));
        for other in [
            "app",
            "am/app",
            "team/ap",
            "team/app2",
            "git.example.com/team/app",
            "",
        ] {
            assert!(!names_repo(url, other), "{other}");
        }
    }

    #[test]
    fn a_policy_digest_covers_everything_the_check_runs_under() {
        use sandbox::{policy_digest, Profile};
        let image = format!("example.invalid/ci@sha256:{}", "a".repeat(64));
        let command = ["sh".to_string(), "check.sh".into()];
        let digest = policy_digest(&image, &command, 60, Profile::Standard).unwrap();
        let encoded =
            format!(r#"["sc-forge-policy-v1","{image}",["sh","check.sh"],60,"standard",1]"#);
        assert_eq!(digest, ObjectId::of(encoded.as_bytes()));
        for other in [
            policy_digest(&image.replace('a', "b"), &command, 60, Profile::Standard),
            policy_digest(&image, &command[..1], 60, Profile::Standard),
            policy_digest(&image, &command, 61, Profile::Standard),
            policy_digest(&image, &command, 60, Profile::Large),
        ] {
            assert_ne!(other.unwrap(), digest);
        }
    }
}
