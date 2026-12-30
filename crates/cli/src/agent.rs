//! Operator-pinned sandbox proposals. Only a reviewed receipt can create a branch.
use crate::sandbox::{self, Receipt};
use anyhow::{ensure, Context, Result};
use scl_core::ObjectId;
use serde::{Deserialize, Serialize};
mod plans;
mod retry;
mod review;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Trusted operator JSON, kept outside the repository.
    #[arg(long)]
    plan: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Walk through a private plan without executing it.
    Start,
    /// Prepare a fresh plan for one failed agent (one-based).
    Retry {
        agent: usize,
        #[arg(long)]
        out: PathBuf,
    },
    /// Create a private plan. Repeat --job for parallel shell scripts.
    Setup(plans::Setup),
    /// Seal and push this plan to the opted-in origin without executing it.
    Share,
    /// Save a fetched plan after checking its independently obtained batch digest.
    Receive {
        proposal: String,
        #[arg(long)]
        digest: String,
    },
    /// Execute once. Change the plan's run identifier for a new attempt.
    Run {
        /// Full batch digest required for shared plans.
        #[arg(long)]
        approve_plan: Option<String>,
    },
    /// Send this locally generated sealed proposal to the opted-in sc+git or sc+forge origin.
    Push,
    /// Check completion and signatures without showing proposed content.
    Status {
        /// Discover plans in this private directory instead of the default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Show replacements, differing edits to shared paths and approval digests.
    Review {
        /// Include original text for a local desktop comparison.
        #[arg(long, conflicts_with = "interactive")]
        compare: bool,
        /// Inspect one proposal at a time without accepting it.
        #[arg(long)]
        interactive: bool,
    },
    /// Harvest one reviewed receipt by its full approval digest.
    Accept { digest: String },
    /// Serve only this plan. No execution or acceptance by default.
    Mcp {
        #[arg(long)]
        allow_run: bool,
        #[arg(long, requires = "allow_run")]
        approve_plan: Option<String>,
        /// Allow pushing this private proposal to origin.
        #[arg(long)]
        allow_push: bool,
        /// Allow only this previously reviewed receipt to be accepted.
        #[arg(long)]
        approve: Option<String>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    require_approval: bool,
    run: String,
    base: String,
    signer: String,
    image: String,
    agents: Vec<Job>,
    private: Option<Private>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Private {
    proposal: String,
    reviewer: String,
    #[serde(default)]
    require_approval: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Job {
    command: Vec<String>,
    seconds: u32,
    #[serde(default)]
    secrets: Vec<String>,
    write: Vec<String>,
    private_recipient: Option<String>,
}

struct Batch {
    plan: Plan,
    id: String,
    dir: PathBuf,
}

type Files = BTreeMap<String, String>;

impl Private {
    fn reviewer(
        &self,
        repo: &scl_repo::Repo,
        runner: &scl_crypto::SecretKey,
    ) -> Result<scl_crypto::PublicKey> {
        let reviewer = scl_crypto::PublicKey::from_key_string(&self.reviewer)?;
        let recipients = [runner.public().recipient_id(), reviewer.recipient_id()];
        ensure!(
            super::load_escrows(&repo.layout().dot_sc.join("recipients.toml"))?
                .iter()
                .all(|key| recipients.contains(&key.recipient_id())),
            "private agent output would exclude an escrow key"
        );
        Ok(reviewer)
    }
}

impl Batch {
    fn needs_approval(&self) -> bool {
        self.plan.require_approval
            || self
                .plan
                .private
                .as_ref()
                .is_some_and(|p| p.require_approval)
    }

    fn start(&self, approval: Option<&str>, token: Option<&Value>) -> Result<Value> {
        if self.needs_approval() || approval.is_some() {
            ensure!(
                approval == Some(self.id.as_str()),
                "inspect the plan and pass --approve-plan with its exact batch digest"
            );
        }
        let p = &self.plan;
        sandbox::validate_image(&p.image)?;
        let identity = super::load_identity_full(None)?;
        let key = identity.signing.as_ref().context("requires v2 identity")?;
        ensure!(
            key.public().to_key_string() == p.signer,
            "wrong plan signer"
        );
        let (archive, grants) = {
            let repo = super::open_repo()?;
            let checkout = if let Some(private) = &p.private {
                let grants = p
                    .agents
                    .iter()
                    .filter_map(|j| j.private_recipient.clone())
                    .collect::<Vec<_>>();
                ensure!(
                    grants.len() == p.agents.len(),
                    "private grant required for each agent"
                );
                repo.check_proposal_reviewer(
                    &private.proposal,
                    &private.reviewer(&repo, &identity.enc)?,
                )?;
                repo.private_agent_checkout(p.base.parse()?, &identity.enc, &grants)?
            } else {
                repo.agent_checkout(p.base.parse()?)?
            };
            for job in &p.agents {
                for path in &job.write {
                    checkout.check_export(path)?;
                }
            }
            let archive = sandbox::archive(checkout.path(), true)?;
            let grants = checkout.agent_grants(
                &identity.enc,
                p.agents.iter().map(|j| j.secrets.clone()).collect(),
            )?;
            (archive, grants)
        };
        fs::create_dir(&self.dir)
            .context("cannot claim batch directory, use a fresh run identifier")?;
        let completed = std::sync::Mutex::new(0usize);
        let results = std::thread::scope(|scope| -> Result<Vec<_>> {
            let archive = &archive;
            let completed = &completed;
            let workers = p
                .agents
                .iter()
                .zip(grants)
                .enumerate()
                .map(|(i, (job, grant))| {
                    scope.spawn(move || -> Result<_> {
                        let result = sandbox::execute(
                            archive,
                            &grant,
                            key,
                            &p.image,
                            job.seconds,
                            sandbox::Profile::Standard,
                            &job.command,
                            &job.secrets,
                            Some((self.id.clone(), i + 1)),
                            false,
                        );
                        let bytes = match result {
                            Ok(receipt) => serde_json::to_vec(&receipt)?,
                            Err(err) => {
                                eprintln!("agent {}: {err}", i + 1);
                                Vec::new()
                            }
                        };
                        if p.private.is_none() {
                            scl_core::fsutil::atomic_write_durable_owner_only(
                                &self.dir.join((i + 1).to_string()),
                                &bytes,
                            )?;
                        } else {
                            let marker = self.dir.join(format!("done-{}", i + 1));
                            scl_core::fsutil::atomic_write_durable_owner_only(&marker, b"")?;
                        }
                        if let Some(token) = token {
                            let mut count = completed.lock().unwrap();
                            *count += 1;
                            let event = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {"progressToken": token, "progress": *count, "total": p.agents.len()}
                            });
                            // A disconnected observer must not interrupt sealing.
                            use std::io::Write;
                            let _ = writeln!(std::io::stdout().lock(), "{event}");
                        }
                        Ok(if p.private.is_some() {
                            String::from_utf8(bytes)?
                        } else {
                            String::new()
                        })
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("agent thread panicked"))
                .collect()
        })?;
        if let Some(private) = &p.private {
            let repo = super::open_repo()?;
            let mid = repo.seal_proposal(
                p.base.parse()?,
                &private.proposal,
                &identity.enc,
                private.reviewer(&repo, &identity.enc)?,
                serde_json::to_vec(&results)?,
            )?;
            scl_core::fsutil::atomic_write_durable_owner_only(
                &self.dir.join("manifest"),
                mid.to_hex().as_bytes(),
            )?;
        }
        self.inspect(false)
    }

    fn push(&self) -> Result<Value> {
        let private = self
            .plan
            .private
            .as_ref()
            .context("requires a private plan")?;
        let mid = fs::read_to_string(self.dir.join("manifest"))?.parse()?;
        let repo = super::open_repo()?;
        let identity = super::load_identity_full(None)?;
        repo.open_proposal(self.plan.base.parse()?, &private.proposal, &identity.enc)?
            .context("missing proposal")?;
        Ok(json!({"manifest":repo.push_proposal(&private.proposal,mid)?.to_hex()}))
    }

    fn bundle(&self) -> Result<Option<Vec<String>>> {
        let Some(private) = &self.plan.private else {
            return Ok(None);
        };
        let repo = super::open_repo()?;
        let identity = super::load_identity_full(None)?;
        let Some(bytes) =
            repo.open_proposal(self.plan.base.parse()?, &private.proposal, &identity.enc)?
        else {
            return Ok(None);
        };
        let rows: Vec<String> = serde_json::from_slice(&bytes)?;
        ensure!(rows.len() == self.plan.agents.len(), "wrong batch size");
        Ok(Some(rows))
    }

    fn receipt(&self, index: usize, bundle: Option<&[String]>) -> Result<Option<Receipt>> {
        let unverified = if self.plan.private.is_some() {
            let Some(rows) = bundle else { return Ok(None) };
            let bytes = rows[index - 1].as_bytes();
            ensure!(!bytes.is_empty(), "execution failed");
            sandbox::parse_receipt(bytes)?
        } else {
            let path = self.dir.join(index.to_string());
            if !path.try_exists()? {
                return Ok(None);
            }
            ensure!(path.metadata()?.len() != 0, "execution failed");
            sandbox::read_receipt(&path)?
        };
        let receipt = unverified.verify(&self.plan.signer)?;
        ensure!(
            receipt.execution().batch == Some((self.id.clone(), index)),
            "wrong batch or agent"
        );
        Ok(Some(receipt))
    }

    fn proposal(&self, index: usize, receipt: &Receipt) -> Result<Files> {
        let e = receipt.execution();
        ensure!(e.exit == 0, "command failed");
        let files: Files = serde_json::from_slice(&hex::decode(&e.output_hex)?)
            .context("expected JSON file replacements")?;
        ensure!(
            files
                .keys()
                .all(|k| self.plan.agents[index - 1].write.contains(k)),
            "undeclared export"
        );
        Ok(files)
    }

    fn inspect(&self, review: bool) -> Result<Value> {
        let mut rows = Vec::new();
        let missing = if self.dir.try_exists()? {
            "pending or interrupted"
        } else {
            "not started"
        };
        let mut edits: BTreeMap<String, Vec<(usize, ObjectId)>> = BTreeMap::new();
        let bundle = self.bundle()?;
        for index in 1..=self.plan.agents.len() {
            let mut row = json!({"agent":index});
            match self.receipt(index, bundle.as_deref()) {
                Ok(None) => {
                    row["state"] = json!(if self.plan.private.is_some()
                        && self.dir.join(format!("done-{index}")).try_exists()?
                    {
                        "awaiting seal"
                    } else {
                        missing
                    })
                }
                Err(err) => row["error"] = json!(err.to_string()),
                Ok(Some(r)) => {
                    row["exit"] = json!(r.execution().exit);
                    row["archive"] = json!(r.execution().archive);
                    match self.proposal(index, &r) {
                        Err(err) => row["error"] = json!(err.to_string()),
                        Ok(files) => {
                            row["state"] = json!("verified");
                            if review {
                                for (path, text) in &files {
                                    edits
                                        .entry(path.clone())
                                        .or_default()
                                        .push((index, ObjectId::of(text.as_bytes())));
                                }
                                row["files"] = json!(files);
                                row["digest"] =
                                    json!(ObjectId::of(&serde_json::to_vec(&r)?).to_hex());
                            }
                        }
                    }
                }
            }
            rows.push(row);
        }
        let mut result = json!({"batch":self.id,"agents":rows});
        if review {
            let conflicts: BTreeMap<_, _> = edits
                .into_iter()
                .filter(|(_, v)| v.iter().any(|a| a.1 != v[0].1))
                .map(|(path, v)| (path, v.into_iter().map(|a| a.0).collect::<Vec<_>>()))
                .collect();
            result["conflicts"] = json!(conflicts);
        }
        Ok(result)
    }

    fn accept(&self, digest: &str) -> Result<Value> {
        let bundle = self.bundle()?;
        for index in 1..=self.plan.agents.len() {
            let Ok(Some(r)) = self.receipt(index, bundle.as_deref()) else {
                continue;
            };
            if ObjectId::of(&serde_json::to_vec(&r)?).to_hex() != digest {
                continue;
            }
            let files = self.proposal(index, &r)?;
            let repo = super::open_repo()?;
            let identity;
            let checkout = if self.plan.private.is_some() {
                identity = super::load_identity_full(None)?;
                let grant = [identity.enc.public().recipient_id().as_str().to_owned()];
                super::check_agent_escrow(&repo, &grant)?;
                repo.private_agent_checkout(self.plan.base.parse()?, &identity.enc, &grant)?
            } else {
                repo.agent_checkout(self.plan.base.parse()?)?
            };
            ensure!(
                ObjectId::of(&sandbox::archive(checkout.path(), true)?).to_hex()
                    == r.execution().archive,
                "input changed"
            );
            let branch = match &self.plan.private {
                Some(private) => format!("{}-{index}", private.proposal),
                None => format!("agent-{digest}"),
            };
            return match checkout.accept(&files, &branch, &super::resolve_author(None))? {
                scl_repo::HarvestResult::Committed(id) => {
                    Ok(json!({"branch":branch,"snapshot":id.to_hex()}))
                }
                scl_repo::HarvestResult::Unchanged => anyhow::bail!("no changes"),
                scl_repo::HarvestResult::Rejected(_) => {
                    anyhow::bail!("secret scanner rejected proposal")
                }
            };
        }
        anyhow::bail!("no matching verified receipt")
    }
}

fn load(bytes: &[u8]) -> Result<Batch> {
    let plan: Plan = serde_json::from_slice(bytes)?;
    ensure!(
        !plan.run.is_empty()
            && (1..=8).contains(&plan.agents.len())
            && plan
                .agents
                .iter()
                .all(|j| !j.command.is_empty() && (1..=600).contains(&j.seconds)),
        "expected run id and 1-8 commands with 1-600 second deadlines"
    );
    if let Some(private) = &plan.private {
        ensure!(
            private.proposal.len() == 32 && private.proposal.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected 32 hex characters for proposal"
        );
        scl_crypto::PublicKey::from_key_string(&private.reviewer)?;
    } else {
        ensure!(
            plan.agents.iter().all(|j| j.private_recipient.is_none()),
            "private grants require private plan"
        );
    }
    let id = ObjectId::of(bytes).to_hex();
    let dir = scl_repo::layout::Layout::discover(std::env::current_dir()?)?
        .dot_sc
        .join(format!("agent-{id}"));
    Ok(Batch { plan, id, dir })
}

pub(crate) fn watch(path: PathBuf, once: bool) -> Result<()> {
    let batch = load(&fs::read(path)?)?;
    let mut previous = Value::Null;
    loop {
        // A watch must never contend with the writer's repository lock at seal time.
        let mut finished = vec![];
        for slot in 1..=batch.plan.agents.len() {
            let name = if batch.plan.private.is_some() {
                format!("done-{slot}")
            } else {
                slot.to_string()
            };
            if batch.dir.join(name).try_exists()? {
                finished.push(slot);
            }
        }
        let total = batch.plan.agents.len();
        let status = json!({"batch":batch.id,"finished":finished,"total":total,"started":batch.dir.try_exists()?});
        if status != previous {
            super::print_line(&status.to_string());
            previous = status;
        }
        if once || finished.len() == total {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

pub(crate) fn run(args: Args) -> Result<()> {
    if let Action::Status { dir } = &args.action {
        ensure!(
            dir.is_none() || args.plan.is_none(),
            "choose --plan or --dir"
        );
        if args.plan.is_none() {
            return plans::list(dir.as_deref());
        }
    }
    if matches!(args.action, Action::Start) {
        return plans::guided(args.plan);
    }
    let path = args
        .plan
        .context("provide --plan before the agent command")?;
    let action = match args.action {
        Action::Setup(setup) => return setup.save(&path),
        Action::Receive { proposal, digest } => return plans::receive(&path, &proposal, &digest),
        other => other,
    };
    let bytes = fs::read(path)?;
    let batch = load(&bytes)?;
    let value =
        match action {
            Action::Start | Action::Setup(_) | Action::Receive { .. } => unreachable!(),
            Action::Retry { agent, out } => return batch.retry(agent, &out),
            Action::Share => batch.share(bytes)?,
            Action::Run { approve_plan } => batch.start(approve_plan.as_deref(), None)?,
            Action::Push => batch.push()?,
            Action::Status { .. } => batch.inspect(false)?,
            Action::Review {
                interactive: true, ..
            } => return review::interactive(&batch.compare()?),
            Action::Review { compare: true, .. } => batch.compare()?,
            Action::Review { .. } => batch.inspect(true)?,
            Action::Accept { digest } => batch.accept(&digest)?,
            Action::Mcp {
                allow_run,
                approve_plan,
                allow_push,
                approve,
            } => {
                let mut names = vec!["agent_status", "agent_review"];
                if allow_run {
                    names.push("agent_run")
                }
                if allow_push && batch.plan.private.is_some() {
                    names.push("agent_push")
                }
                if approve.is_some() {
                    names.push("agent_accept")
                }
                let tools = names.iter().map(|name| json!({
                "name":name,
                "inputSchema":{"type":"object","properties":{},"additionalProperties":false}
            })).collect::<Vec<_>>();
                return super::forge::serve(&tools, &|name, args, token| {
                    ensure!(args == &json!({}), "no arguments allowed");
                    match name {
                        "agent_push" if allow_push => batch.push(),
                        "agent_status" => batch.inspect(false),
                        "agent_review" => batch.inspect(true),
                        "agent_run" if allow_run => batch.start(approve_plan.as_deref(), token),
                        "agent_accept" if approve.is_some() => {
                            batch.accept(approve.as_deref().unwrap())
                        }
                        _ => anyhow::bail!("unavailable agent tool"),
                    }
                });
            }
        };
    super::print_line(&value.to_string());
    Ok(())
}
