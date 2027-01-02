//! Who brought which commit (ADR-0081). Git records an author that anyone can write into a commit, so
//! the forge keeps its own account: every path that puts commits on a branch writes here, before the
//! branch moves. A row without a move is harmless. A move without a row would let somebody approve
//! their own work, so a write that cannot be recorded does not happen.
//!
//! A commit can have several accounts: whoever brought it, and whoever moved a branch to it. Only
//! bringing it makes its origin known. A pull request with a commit of unknown origin cannot be approved.

use crate::gitproc::{Git, GitError, Spec};
use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

/// New commits one push records, and commits one pull request may have to be approved. A larger push is
/// an import: its branches still move, and the origin of its commits stays unknown.
const MAX_COMMITS: usize = 10_000;

/// Record that `user_id` brought the commits `new` and moved branches to the commits `moved`. Moving a
/// branch to a commit of unknown origin leaves it unknown, or somebody could launder a commit
/// through a colleague who only moves a branch.
// shortcut: rows live as long as the repository, prune those merged long ago if the table ever gets too large.
pub fn record<'a>(
    conn: &Connection,
    repo_id: i64,
    user_id: i64,
    new: impl IntoIterator<Item = &'a str>,
    moved: &[&str],
) -> rusqlite::Result<()> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    {
        let mut brought = tx.prepare(
            "INSERT INTO pushed_commits (repo_id, oid, user_id) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
        )?;
        for oid in new {
            brought.execute(params![repo_id, oid, user_id])?;
        }
        let mut chosen = tx.prepare(
            "INSERT INTO pushed_commits (repo_id, oid, user_id) SELECT ?1, ?2, ?3 WHERE EXISTS \
             (SELECT 1 FROM pushed_commits WHERE repo_id = ?1 AND oid = ?2) ON CONFLICT DO NOTHING",
        )?;
        for oid in moved {
            chosen.execute(params![repo_id, oid, user_id])?;
        }
    }
    tx.commit()
}

fn listed(
    git: &Git,
    dir: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> Result<Option<Vec<String>>, GitError> {
    let limit = format!("--max-count={}", MAX_COMMITS + 1);
    let out = git.run(&Spec {
        repo: Some(dir),
        args: &[&["rev-list", &limit], args].concat(),
        extra_env: env,
        timeout: Some(Duration::from_secs(120)),
        ..Default::default()
    })?;
    if !out.ok() {
        let why = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(GitError::Failed(why));
    }
    let commits: Vec<String> = out.text().lines().map(String::from).collect();
    Ok((commits.len() <= MAX_COMMITS).then_some(commits))
}

/// The commits that `tips` bring and no ref of the repository reaches yet. `None`: too many.
/// `env` names the directories a push keeps its objects in until it is accepted.
pub fn introduced(
    git: &Git,
    dir: &Path,
    tips: &[&str],
    env: &[(&str, &str)],
) -> Result<Option<Vec<String>>, GitError> {
    if tips.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if tips.len() > MAX_COMMITS {
        return Ok(None);
    }
    listed(git, dir, &[tips, &["--not", "--all"]].concat(), env)
}

/// Everyone who brought or chose a commit that merging `head` into `base` would add, or why that is not
/// known.
pub fn pushers(
    conn: &Connection,
    git: &Git,
    dir: &Path,
    repo_id: i64,
    base: &str,
    head: &str,
) -> Result<Result<BTreeSet<i64>, String>, crate::pulls::ComputeError> {
    let Some(commits) = listed(git, dir, &[head, "--not", base], &[])? else {
        return Ok(Err(format!("it has more than {MAX_COMMITS} commits")));
    };
    let mut all = BTreeSet::new();
    let mut st =
        conn.prepare("SELECT user_id FROM pushed_commits WHERE repo_id = ?1 AND oid = ?2")?;
    for oid in &commits {
        let found: Vec<i64> = st
            .query_map(params![repo_id, oid], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        if found.is_empty() {
            return Ok(Err(format!("nobody is recorded as the pusher of {oid}")));
        }
        all.extend(found);
    }
    Ok(Ok(all))
}
