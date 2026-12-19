//! Operator-pinned sandbox proposals. Only a reviewed receipt can create a branch.
use crate::sandbox::{self, Receipt};
use anyhow::{ensure, Context, Result};
use scl_core::ObjectId;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Trusted operator JSON, kept outside the repository.
    #[arg(long)]
    plan: PathBuf,
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Execute once. Change the plan's run identifier for a new attempt.
    Run,
    /// Check completion and signatures without showing proposed content.
    Status,
    /// Show replacements, differing edits to shared paths and approval digests.
    Review,
    /// Harvest one reviewed receipt by its full approval digest.
    Accept { digest: String },
    /// Serve only this plan. No execution or acceptance by default.
    Mcp {
        #[arg(long)]
        allow_run: bool,
        /// Allow only this previously reviewed receipt to be accepted.
        #[arg(long)]
        approve: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    run: String,
    base: String,
    signer: String,
    image: String,
    agents: Vec<Job>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    command: Vec<String>,
    seconds: u32,
    #[serde(default)]
    secrets: Vec<String>,
    write: Vec<String>,
}

struct Batch {
    plan: Plan,
    id: String,
    dir: PathBuf,
}

type Files = BTreeMap<String, String>;

impl Batch {
    fn start(&self) -> Result<Value> {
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
            let checkout = repo.agent_checkout(p.base.parse()?)?;
            for job in &p.agents {
                for path in &job.write {
                    checkout.check_export(path)?;
                }
            }
            let archive = sandbox::archive(checkout.path(), true)?;
            let grants = repo.agent_grants(
                &identity.enc,
                p.agents.iter().map(|j| j.secrets.clone()).collect(),
            )?;
            (archive, grants)
        };
        fs::create_dir(&self.dir)
            .context("cannot claim batch directory, use a fresh run identifier")?;
        std::thread::scope(|scope| -> Result<()> {
            let archive = &archive;
            let workers = p
                .agents
                .iter()
                .zip(grants)
                .enumerate()
                .map(|(i, (job, grant))| {
                    scope.spawn(move || -> Result<()> {
                        let result = sandbox::execute(
                            archive,
                            &grant,
                            key,
                            &p.image,
                            job.seconds,
                            &job.command,
                            &job.secrets,
                            Some((self.id.clone(), i + 1)),
                        );
                        let bytes = match result {
                            Ok(receipt) => serde_json::to_vec(&receipt)?,
                            Err(err) => {
                                eprintln!("agent {}: {err}", i + 1);
                                Vec::new()
                            }
                        };
                        scl_core::fsutil::atomic_write_durable_owner_only(
                            &self.dir.join((i + 1).to_string()),
                            &bytes,
                        )?;
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            for worker in workers {
                worker.join().expect("agent thread panicked")?;
            }
            Ok(())
        })?;
        self.inspect(false)
    }

    fn receipt(&self, index: usize) -> Result<Option<Receipt>> {
        let path = self.dir.join(index.to_string());
        if !path.try_exists()? {
            return Ok(None);
        }
        let bytes = fs::read(path)?;
        ensure!(!bytes.is_empty(), "execution failed");
        let receipt: Receipt = serde_json::from_slice(&bytes)?;
        receipt.check(&self.plan.signer)?;
        ensure!(
            receipt.execution.batch == Some((self.id.clone(), index)),
            "wrong batch or agent"
        );
        Ok(Some(receipt))
    }

    fn proposal(&self, index: usize, receipt: &Receipt) -> Result<Files> {
        let e = &receipt.execution;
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
        for index in 1..=self.plan.agents.len() {
            let mut row = json!({"agent":index});
            match self.receipt(index) {
                Ok(None) => row["state"] = json!(missing),
                Err(err) => row["error"] = json!(err.to_string()),
                Ok(Some(r)) => {
                    row["exit"] = json!(r.execution.exit);
                    row["archive"] = json!(r.execution.archive);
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
        for index in 1..=self.plan.agents.len() {
            let Ok(Some(r)) = self.receipt(index) else {
                continue;
            };
            if ObjectId::of(&serde_json::to_vec(&r)?).to_hex() != digest {
                continue;
            }
            let files = self.proposal(index, &r)?;
            let repo = super::open_repo()?;
            let checkout = repo.agent_checkout(self.plan.base.parse()?)?;
            ensure!(
                ObjectId::of(&sandbox::archive(checkout.path(), true)?).to_hex()
                    == r.execution.archive,
                "input changed"
            );
            let branch = format!("agent-{digest}");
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

pub(crate) fn run(args: Args) -> Result<()> {
    let bytes = fs::read(args.plan)?;
    let plan: Plan = serde_json::from_slice(&bytes)?;
    ensure!(
        !plan.run.is_empty()
            && (1..=8).contains(&plan.agents.len())
            && plan
                .agents
                .iter()
                .all(|j| !j.command.is_empty() && (1..=600).contains(&j.seconds)),
        "expected run id and 1-8 commands with 1-600 second deadlines"
    );
    let id = ObjectId::of(&bytes).to_hex();
    let dir = scl_repo::layout::Layout::discover(std::env::current_dir()?)?
        .dot_sc
        .join(format!("agent-{id}"));
    let batch = Batch { plan, id, dir };
    let value =
        match args.action {
            Action::Run => batch.start()?,
            Action::Status => batch.inspect(false)?,
            Action::Review => batch.inspect(true)?,
            Action::Accept { digest } => batch.accept(&digest)?,
            Action::Mcp { allow_run, approve } => {
                let mut names = vec!["agent_status", "agent_review"];
                if allow_run {
                    names.push("agent_run")
                }
                if approve.is_some() {
                    names.push("agent_accept")
                }
                let tools = names.iter().map(|name| json!({
                "name":name,
                "inputSchema":{"type":"object","properties":{},"additionalProperties":false}
            })).collect::<Vec<_>>();
                return super::forge::serve(&tools, &|name, args| {
                    ensure!(args == &json!({}), "no arguments allowed");
                    match name {
                        "agent_status" => batch.inspect(false),
                        "agent_review" => batch.inspect(true),
                        "agent_run" if allow_run => batch.start(),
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
