//! `sc forge-signer`: run a check on exactly what a pull request would merge and sign the result.
//!
//! This is the deterministic side of ADR-0080. The caller names a pull request and nothing else.
//! The check comes from a file on this host, the merge is computed here, and the state is the exit
//! status the sandbox confirmed. Anything unclear ends without a signed result.
use super::{forge::request, sandbox};
use anyhow::{ensure, Context, Result};
use scl_core::ObjectId;
use scl_crypto::signing::{sign_check, SigningKey};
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

    /// The first `issued` the forge still accepts for this merge, check, key and policy.
    fn next_issued(&self, signer: &str) -> Result<i64> {
        let path = format!("sc/checks?head={}&base={}", self.head, self.base);
        let rows = request(&path, None)?;
        let rows = rows.as_array().context("expected recorded results")?;
        let mine = rows.iter().find(|r| {
            r["context"] == self.context && r["signer"] == signer && r["policy"] == self.policy
        });
        match mine {
            None => Ok(1),
            Some(r) => r["issued"]
                .as_i64()
                .and_then(|i| i.checked_add(1))
                .context("the recorded result has no usable time"),
        }
    }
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
        url.to_lowercase()
            .ends_with(&format!("/{}", repo.to_lowercase())),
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
    let pass_issued = started.max(statement.next_issued(&signer)?);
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
        statement.state = "success";
        deliver(statement.sign(key, pass_issued)).context("the forge did not confirm the pass")?
    } else {
        let mut tries = 1;
        loop {
            let sent = statement
                .next_issued(&signer)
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
