use super::{load, Batch, Job, Plan, Private};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{fs, io::Write, path::Path};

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

fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let batch = load(bytes)?;
    let private = batch.shared()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    for dir in parent.ancestors() {
        ensure!(
            !dir.join(".sc").try_exists()? && !dir.join(".git").try_exists()?,
            "keep the plan outside Git and src-control repositories"
        );
    }
    let mut file = scl_core::owner_only::create_new_owner_only(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    super::super::print_line(&json!({"proposal":private.proposal,"batch":batch.id}).to_string());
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
