use super::{load, Batch, Job, Plan, Private};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(clap::Args)]
pub(super) struct Setup {
    /// Independently verified reviewer encryption key (scl-pk-…).
    #[arg(long)]
    reviewer: String,
    #[arg(long)]
    image: String,
    /// Existing export path shared by all jobs. Repeat for more.
    #[arg(long)]
    write: Vec<String>,
    #[arg(long, required = true)]
    job: Vec<String>,
    #[arg(long, default_value_t = 60)]
    seconds: u32,
}

pub(super) fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let batch = load(bytes)?;
    let proposal = batch.plan.private.as_ref().map(|p| &p.proposal);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let home = std::env::home_dir().and_then(|p| p.canonicalize().ok());
    for dir in parent.ancestors() {
        let sc = dir.join(".sc");
        // The default key lives in ~/.sc/identity even outside repositories.
        let identity_only = home.as_deref() == Some(dir)
            && sc.join("identity").is_file()
            && sc.read_dir()?.count() == 1;
        ensure!(
            (identity_only || !sc.try_exists()?) && !dir.join(".git").try_exists()?,
            "keep the plan outside Git and src-control repositories"
        );
    }
    let mut file = scl_core::owner_only::create_new_owner_only(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    super::super::print_line(&json!({"proposal":proposal,"batch":batch.id}).to_string());
    Ok(())
}

impl Setup {
    pub(super) fn save(self, path: &Path) -> Result<()> {
        super::sandbox::validate_image(&self.image)?;
        let identity = super::super::load_identity_full(None)?;
        let repo = super::super::open_repo()?;
        let (_, base, _) = repo.head_private()?.context("expected private branch")?;
        let private = Private {
            proposal: scl_crypto::random_hex(16),
            reviewer: self.reviewer,
            require_approval: true,
        };
        repo.check_proposal_reviewer(&private.proposal, &private.reviewer(&repo, &identity.enc)?)?;
        let grant = identity.enc.public().recipient_id().to_string();
        ensure!(
            self.job.len() <= 8 && self.job.iter().all(|s| !s.trim().is_empty()),
            "expected 1-8 nonempty jobs"
        );
        let checkout =
            repo.private_agent_checkout(base, &identity.enc, &vec![grant.clone(); self.job.len()])?;
        for path in &self.write {
            checkout.check_export(path)?;
        }
        let agents = self
            .job
            .into_iter()
            .map(|script| Job {
                command: vec!["/bin/sh".into(), "-ec".into(), script],
                seconds: self.seconds,
                secrets: vec![],
                write: self.write.clone(),
                private_recipient: Some(grant.clone()),
            })
            .collect();
        let plan = Plan {
            require_approval: false,
            run: private.proposal.clone(),
            base: base.to_hex(),
            signer: identity
                .signing
                .context("requires v2 identity")?
                .public()
                .to_key_string(),
            image: self.image,
            agents,
            private: Some(private),
        };
        save(path, &serde_json::to_vec_pretty(&plan)?)
    }
}

impl Batch {
    fn shared(&self) -> Result<&Private> {
        self.plan
            .private
            .as_ref()
            .filter(|p| p.require_approval)
            .context("use a private plan with require_approval enabled")
    }

    pub(super) fn share(&self, bytes: Vec<u8>) -> Result<Value> {
        let private = self.shared()?;
        let repo = super::super::open_repo()?;
        let identity = super::super::load_identity_full(None)?;
        let base = self.plan.base.parse()?;
        let branch = format!("plan-{}", private.proposal);
        let reviewer = private.reviewer(&repo, &identity.enc)?;
        let pin = repo.layout().dot_sc.join(format!("shared-{}", self.id));
        let mid = if pin.try_exists()? {
            let existing = repo
                .open_proposal(base, &branch, &identity.enc)?
                .context("missing sealed plan")?;
            ensure!(existing == bytes, "sealed plan changed");
            fs::read_to_string(&pin)?.parse()?
        } else {
            let mid = repo.seal_proposal(base, &branch, &identity.enc, reviewer, bytes)?;
            scl_core::fsutil::atomic_write_durable_owner_only(&pin, mid.to_hex().as_bytes())?;
            mid
        };
        repo.push_proposal(&branch, mid)?;
        Ok(json!({"proposal":private.proposal,"batch":self.id,"manifest":mid.to_hex()}))
    }
}

pub(super) fn receive(path: &Path, proposal: &str, digest: &str) -> Result<()> {
    let repo = super::super::open_repo()?;
    let identity = super::super::load_identity_full(None)?;
    let (_, base, _) = repo.head_private()?.context("expected private branch")?;
    let bytes = repo
        .open_proposal(base, &format!("plan-{proposal}"), &identity.enc)?
        .context("fetch the plan from origin first")?;
    ensure!(
        scl_core::ObjectId::of(&bytes).to_hex() == digest,
        "plan digest mismatch"
    );
    let batch = load(&bytes)?;
    ensure!(
        batch.shared()?.proposal == proposal && batch.plan.base == base.to_hex(),
        "plan digest, proposal or base mismatch"
    );
    save(path, &bytes)
}

fn directory() -> Result<PathBuf> {
    let root = scl_repo::layout::Layout::discover(std::env::current_dir()?)?
        .dot_sc
        .canonicalize()?;
    let id = scl_core::ObjectId::of(root.as_os_str().as_encoded_bytes());
    Ok(std::env::home_dir()
        .context("set a home directory or pass an explicit plan path")?
        .join(".local/state/src-control/plans")
        .join(id.to_hex()))
}

pub(super) fn guided(path: Option<PathBuf>) -> Result<()> {
    fn ask(prompt: &str) -> Result<String> {
        eprint!("{prompt}: ");
        std::io::stderr().flush()?;
        let mut line = String::new();
        ensure!(std::io::stdin().read_line(&mut line)? > 0, "plan cancelled");
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }
    eprintln!(
        "Prepare a private plan. Jobs see the full committed snapshot. No secrets are granted."
    );
    let reviewer = ask("Verified reviewer public key")?;
    let image = ask("Local Docker image (name@sha256:digest)")?;
    let mut write = vec![];
    loop {
        let path = ask("Existing export path (blank to finish)")?;
        if path.is_empty() {
            break;
        }
        write.push(path);
    }
    let mut job = vec![];
    while job.len() < 8 {
        let script = ask("Shell job emitting a JSON object of replacements (blank to finish)")?;
        if script.is_empty() {
            break;
        }
        job.push(script);
    }
    ensure!(!job.is_empty(), "enter at least one job");
    let path = match path {
        Some(path) => path,
        None => {
            let dir = directory()?;
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.recursive(true).create(&dir)?;
            dir.join(format!("{}.json", scl_crypto::random_hex(16)))
        }
    };
    Setup {
        reviewer,
        image,
        write,
        job,
        seconds: 60,
    }
    .save(&path)?;
    eprintln!("Saved {path:?}. Inspect it before using sc agent --plan <path> run --approve-plan <batch>.");
    Ok(())
}

pub(super) fn list(dir: Option<&Path>) -> Result<()> {
    let mut rows = vec![];
    let dir = match dir {
        Some(dir) => dir.to_path_buf(),
        None => {
            let default = directory()?;
            if !default.try_exists()? {
                super::super::print_line("[]");
                return Ok(());
            }
            default
        }
    };
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let mut row = json!({"plan":path.to_string_lossy()});
        // A directory can also contain unrelated, arbitrarily large files.
        const LIMIT: u64 = 16 * 1024 * 1024;
        // A plan can disappear between enumeration and inspection.
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file() || metadata.len() > LIMIT {
            continue;
        }
        let mut bytes = Vec::new();
        let batch = fs::File::open(&path)
            .and_then(|file| file.take(LIMIT + 1).read_to_end(&mut bytes))
            .map_err(anyhow::Error::from)
            .and_then(|n| {
                ensure!(n <= LIMIT as usize, "plan grew during discovery");
                load(&bytes)
            });
        if let Ok(batch) = batch {
            row["batch"] = json!(batch.id);
            match batch.inspect(false) {
                Ok(status) => {
                    let agents = &status["agents"];
                    let idle = agents
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|a| a["state"] == "not started");
                    row["awaiting_execution_approval"] = json!(batch.needs_approval() && idle);
                    row["agents"] = agents.clone();
                }
                Err(_) => row["error"] = json!("cannot inspect this plan here"),
            }
        } else if path.extension().is_some_and(|ext| ext == "json") {
            row["error"] = json!("unreadable or invalid plan");
        } else {
            continue;
        }
        rows.push(row);
    }
    rows.sort_by(|a, b| a["plan"].as_str().cmp(&b["plan"].as_str()));
    super::super::print_line(&serde_json::to_string(&rows)?);
    Ok(())
}
