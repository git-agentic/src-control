use super::Batch;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{fs, io};

impl Batch {
    pub(super) fn compare(&self) -> Result<Value> {
        let mut report = self.inspect(true)?;
        let repo = super::super::open_repo()?;
        let identity;
        let base = self.plan.base.parse()?;
        let checkout = if self.plan.private.is_some() {
            identity = super::super::load_identity_full(None)?;
            repo.private_agent_checkout(
                base,
                &identity.enc,
                &[identity.enc.public().recipient_id().to_string()],
            )?
        } else {
            repo.agent_checkout(base)?
        };
        let archive =
            scl_core::ObjectId::of(&super::sandbox::archive(checkout.path(), true)?).to_hex();
        let mut originals = json!({});
        for row in report["agents"].as_array().unwrap() {
            if let Some(files) = row["files"].as_object() {
                ensure!(row["archive"] == archive, "input changed");
                for path in files.keys() {
                    if originals.get(path).is_none() {
                        checkout.check_export(path)?;
                        let text = fs::read_to_string(checkout.path().join(path))
                            .context("comparison requires UTF-8 input")?;
                        originals[path] = json!(text);
                    }
                }
            }
        }
        ensure!(
            originals.as_object().unwrap().len() <= 4096,
            "comparison exceeds 4096 paths"
        );
        report["originals"] = originals;
        ensure!(
            serde_json::to_vec(&report)?.len() < 16 << 20,
            "comparison exceeds 16 MiB"
        );
        Ok(report)
    }
}

pub(super) fn interactive(report: &Value) -> Result<()> {
    let rows = report["agents"].as_array().unwrap();
    loop {
        for row in rows {
            println!(
                "Agent {}  {}",
                row["agent"],
                row["state"].as_str().unwrap_or("failed")
            );
        }
        println!("Select agent number or q to quit");
        let mut input = String::new();
        if io::stdin().read_line(&mut input)? == 0 || input.trim() == "q" {
            return Ok(());
        }
        let Ok(index) = input.trim().parse::<usize>() else {
            continue;
        };
        let Some(row) = rows.iter().find(|r| r["agent"] == index) else {
            continue;
        };
        let Some(files) = row["files"].as_object() else {
            continue;
        };
        for (path, value) in files {
            println!(
                "File {}  Conflicting agents {}",
                path.escape_default(),
                report["conflicts"][path]
            );
            println!("{:<44} | Proposed", "Original");
            let old = report["originals"][path].as_str().unwrap();
            let comparison = scl_repo::textdiff::side_by_side(old, value.as_str().unwrap());
            if comparison.positional {
                println!(
                    "Large change. The changed region is paired by position and may be misaligned."
                );
            }
            for (a, b) in comparison.rows {
                let mark = if a == b { ' ' } else { '*' };
                let a = a.escape_default().to_string();
                let b = b.escape_default().to_string();
                for offset in (0..a.len().max(b.len())).step_by(42) {
                    let chunk = |s: &str| {
                        s.get(offset..(offset + 42).min(s.len()))
                            .unwrap_or("")
                            .to_owned()
                    };
                    println!("{mark} {:<42} | {}", chunk(&a), chunk(&b));
                }
            }
        }
        println!("Receipt {}", row["digest"].as_str().unwrap());
    }
}
