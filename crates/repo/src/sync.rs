//! Remote-sync operations on [`Repo`]: remote config, `clone_to`, `fetch`,
//! `push`, and the shared object-transfer helpers. Split from `repo.rs` for
//! cohesion — same `impl Repo` extension pattern as `secrets.rs`.

use std::path::Path;

use scl_core::{ObjectId, Store};

use crate::error::{Error, Result};
use crate::layout::Layout;
use crate::reachable;
use crate::refs;
use crate::remote::RemoteConfig;
use crate::repo::validate_branch_name;
use crate::repo::Repo;
use crate::stdio_transport::open_transport;
use crate::transport::Transport;
use crate::worktree;

/// What a clone destination is, as [`claim_clone_dir`] found or made it: the
/// directories this invocation created (missing parents first, then the
/// destination itself) and whether it created `.sc/`, so a failed clone can
/// remove exactly those and nothing else.
#[derive(Debug)]
pub struct CloneClaim {
    dst: std::path::PathBuf,
    made: Vec<std::path::PathBuf>,
    /// `.sc/` was created by this invocation's exclusive `create_dir`.
    sc_made: bool,
}

/// The empty-directory rule for an existing clone destination (as `git clone`
/// requires). A non-empty one is refused, which also keeps a symlink or
/// junction already inside it from redirecting the checkout's writes.
fn ensure_empty_dir(dst: &Path) -> Result<()> {
    if std::fs::metadata(dst).is_ok_and(|m| m.is_dir()) && std::fs::read_dir(dst)?.next().is_none()
    {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "destination path '{}' already exists and is not an empty directory",
        dst.display()
    )))
}

/// Claim the clone destination. An existing destination must be an empty
/// directory ([`ensure_empty_dir`]). Missing parents are created one
/// `create_dir` at a time, and the destination itself always goes through
/// `create_dir` too: `Ok` means this call made it and each such directory is
/// recorded; `AlreadyExists` (it was there, or appeared since we looked) gets
/// the empty-directory check instead of being trusted. Ownership never comes
/// from `exists()`, which a race or a metadata error can get wrong.
pub fn claim_clone_dir(dst: &Path) -> Result<CloneClaim> {
    let mut claim = CloneClaim {
        dst: dst.to_path_buf(),
        made: Vec::new(),
        sc_made: false,
    };
    // Missing ancestors of the destination, outermost first.
    let mut parents: Vec<&Path> = dst
        .ancestors()
        .skip(1)
        .take_while(|p| {
            !p.as_os_str().is_empty()
                && matches!(p.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
        .collect();
    parents.reverse();
    let result = (|| -> Result<()> {
        for dir in parents {
            match std::fs::create_dir(dir) {
                Ok(()) => claim.made.push(dir.to_path_buf()),
                // Made by someone else since we looked: theirs, not ours. A
                // non-directory there fails the destination's `create_dir`.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        match std::fs::create_dir(dst) {
            Ok(()) => claim.made.push(dst.to_path_buf()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => ensure_empty_dir(dst)?,
            Err(e) => return Err(e.into()),
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(claim),
        Err(e) => {
            discard_failed_clone(&claim);
            Err(e)
        }
    }
}

impl CloneClaim {
    /// Create the repository in the claimed destination, owning `.sc/` by
    /// creating it exclusively (`create_dir`; `AlreadyExists` means another
    /// process's, reported as `RepoExists`, and it is never removed by
    /// [`discard_failed_clone`]). Two initializers can both pass an
    /// existence check, so cleanup of `.sc/` is allowed only for the one whose
    /// `create_dir` succeeded.
    pub fn init_repo(&mut self) -> Result<Repo> {
        let dot_sc = self.dst.join(".sc");
        match std::fs::create_dir(&dot_sc) {
            Ok(()) => self.sc_made = true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Error::RepoExists(dot_sc.display().to_string()));
            }
            Err(e) => return Err(e.into()),
        }
        Repo::init_in_claimed_dot_sc(&self.dst)
    }
}

/// Take a failed clone back out of the claimed destination, removing only what
/// this invocation made: its own `.sc/` (only if [`CloneClaim::init_repo`]
/// created it), then the destination and any parents the claim created,
/// deepest first, each only while empty (`remove_dir`, never `remove_dir_all`).
/// A directory that is not empty is left in place and named on stderr. Best
/// effort; the caller reports the clone's own error, not this one, and should
/// call it while still holding the clone's repo lock (a concurrent open cannot
/// then take the lock in a gap and have its repo deleted).
pub fn discard_failed_clone(claim: &CloneClaim) {
    if claim.sc_made {
        let _ = std::fs::remove_dir_all(claim.dst.join(".sc"));
    }
    for dir in claim.made.iter().rev() {
        if let Err(e) = std::fs::remove_dir(dir) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "sc: clone failed; left {} in place (not empty)",
                    dir.display()
                );
                // A parent of a directory we could not remove cannot be empty.
                break;
            }
        }
    }
}

impl Repo {
    /// Add a named remote to `.sc/config`. The name becomes a path component
    /// under `refs/remotes/`, so it is validated like a branch name to keep a
    /// hostile name (e.g. `../heads`) from escaping into `refs/heads/`.
    pub fn remote_add(&self, name: &str, url: &str) -> Result<()> {
        self.remote_add_opts(name, url, false)
    }

    /// [`Repo::remote_add`] that also records the private-branch opt-in for an
    /// `sc+git::` or `sc+forge::` remote (see [`check_private_push_allowed`]) in the same
    /// config write.
    pub fn remote_add_opts(
        &self,
        name: &str,
        url: &str,
        allow_private_branches: bool,
    ) -> Result<()> {
        validate_branch_name(name)?;
        let mut cfg = RemoteConfig::load(&self.layout)?;
        cfg.add(name, url)?;
        cfg.set_allow_private_branches(name, allow_private_branches)?;
        cfg.save(&self.layout)
    }

    /// Record the private-branch opt-in on an existing remote (`sc clone
    /// --allow-private-branches` sets it on the new `origin`).
    pub fn remote_allow_private_branches(&self, name: &str) -> Result<()> {
        self.remote_set_allow_private_branches(name, true)
    }

    /// Set or clear the private-branch opt-in on an existing remote (`sc
    /// remote set <name> --allow-private-branches` / `--no-allow-private-branches`).
    pub fn remote_set_allow_private_branches(&self, name: &str, allow: bool) -> Result<()> {
        let mut cfg = RemoteConfig::load(&self.layout)?;
        cfg.set_allow_private_branches(name, allow)?;
        cfg.save(&self.layout)
    }

    /// Add a named Git-backed remote to `.sc/config`.
    pub fn remote_add_git(&self, name: &str, url: &str) -> Result<()> {
        validate_branch_name(name)?;
        let mut cfg = RemoteConfig::load(&self.layout)?;
        cfg.add_kind(name, url, crate::remote::RemoteKind::Git)?;
        cfg.save(&self.layout)
    }

    /// List configured remotes as `(name, url)`.
    pub fn remotes(&self) -> Result<Vec<(String, String)>> {
        let cfg = RemoteConfig::load(&self.layout)?;
        Ok(cfg.remote.into_iter().map(|(n, r)| (n, r.url)).collect())
    }

    /// Clone the repo at local path `src` into a fresh repo at `dst`.
    /// Path-flavored convenience over [`Repo::clone_url`].
    pub fn clone_to(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<Repo> {
        Self::clone_url(&src.as_ref().display().to_string(), dst)
    }

    /// Clone the repo at `src_url` (local path or `ssh://…`) into a fresh repo
    /// at `dst`. Full (unfiltered) clone — thin wrapper over
    /// [`Repo::clone_url_filtered`] with `filter = None`, so every existing
    /// caller/behavior is unchanged (no `.sc/promisor`, no `.sc/sparse`).
    pub fn clone_url(src_url: &str, dst: impl AsRef<Path>) -> Result<Repo> {
        Self::clone_url_filtered(src_url, dst, None)
    }

    /// Clone the repo at `src_url` (local path or `ssh://…`) into a fresh repo
    /// at `dst`. Transfers objects reachable from src's branches, copies
    /// refs + HEAD, seeds `origin/*` remote-tracking refs, records
    /// `origin = src_url`, and materializes HEAD into the dst working tree.
    ///
    /// `filter`: `None` is a full clone (unchanged behavior). `Some(prefixes)`
    /// is a partial clone (P27): the transfer only pulls objects matching
    /// `prefixes` (Task 3's prefix-scoped `get_pack`), and — before the final
    /// materialize — this writes `.sc/promisor` (the durable fetch-filter
    /// marker: `origin = src_url` + `prefixes`, so `Repo::backfill` later
    /// knows where and what to widen from) AND `.sc/sparse` (the same
    /// prefixes), so the initial checkout only lays out in-filter paths.
    /// Writing `.sc/sparse` first is load-bearing, not cosmetic: the final
    /// `worktree::materialize` call below would otherwise try to read the
    /// gapped (never-transferred) out-of-filter blobs and fail with
    /// `NotFound` — the sparse spec is what tells `materialize` to skip them.
    ///
    /// An existing destination must be an empty directory. On `Err` the clone
    /// is taken back out ([`discard_failed_clone`]): its `.sc/`, and the
    /// destination and parents this call created while they are empty.
    pub fn clone_url_filtered(
        src_url: &str,
        dst: impl AsRef<Path>,
        filter: Option<&[String]>,
    ) -> Result<Repo> {
        Self::clone_url_opts(src_url, dst, filter, false)
    }

    /// [`Repo::clone_url_filtered`] with the `--no-transcripts` switch
    /// (ADR-0038 addendum, #211). With `no_transcripts`, transcript objects
    /// (and signatures over them) in the received pack are hash-checked but
    /// not written, so this clone holds no transcript object and no index
    /// entry. Git remotes never carry transcripts, so the flag does
    /// nothing there.
    /// Snapshots, trees and blobs transfer unchanged. Per command, not
    /// persisted: a later plain `fetch` brings the transcripts in.
    pub fn clone_url_opts(
        src_url: &str,
        dst: impl AsRef<Path>,
        filter: Option<&[String]>,
        no_transcripts: bool,
    ) -> Result<Repo> {
        Self::clone_url_limited(src_url, dst, filter.unwrap_or(&[]), None, no_transcripts)
    }

    /// [`Repo::clone_url_opts`] with the blob-size limit (ADR-0055): the
    /// clone is partial when `prefixes` is non-empty or `blob_limit` is set.
    /// With a limit and no prefix every path is in scope (`Scope::AllPaths`)
    /// and the sparse view stays full. The server leaves out blobs of at least
    /// `blob_limit` bytes that no ref tip's root tree reaches, so the initial
    /// checkout is always complete.
    pub fn clone_url_limited(
        src_url: &str,
        dst: impl AsRef<Path>,
        prefixes: &[String],
        blob_limit: Option<u64>,
        no_transcripts: bool,
    ) -> Result<Repo> {
        // Before the network or the destination directory: a blank prefix
        // would be persisted as a sparse line that reloads as a full view.
        crate::sparse::validate_prefixes(prefixes)?;
        let pack_filter = crate::promisor::PackFilter::new(prefixes, blob_limit);
        let filter = pack_filter.as_ref();
        let transport = open_transport(src_url)?;
        let remote_refs = transport.list_refs()?;
        let head_branch = transport.head_branch()?;

        let mut claim = claim_clone_dir(dst.as_ref())?;
        let dst_repo = match claim.init_repo() {
            Ok(r) => r,
            Err(e) => {
                // Removes `.sc/` only if `init_repo` created it exclusively.
                discard_failed_clone(&claim);
                return Err(e);
            }
        };
        // Anything that fails from here leaves a half-built clone: take it
        // back out, as `git clone` does, while still holding the repo lock.
        let result = (|| -> Result<()> {
            // Transfer every (in-filter, when filtered) object reachable from
            // the remote's branch tips.
            let tips: Vec<ObjectId> = remote_refs.iter().map(|(_, id)| *id).collect();
            {
                let store_arc = dst_repo.vfs.store();
                let mut store = store_arc.lock().unwrap();
                // Fresh clone dst has no local refs yet → no haves → full transfer
                // (of whatever `filter` scopes it to).
                transfer_objects_opts(
                    &dst_repo.layout,
                    transport.as_ref(),
                    &mut store,
                    &tips,
                    &[],
                    filter,
                    no_transcripts,
                )?;
                // Clone-specific belt-and-suspenders (P22 Task 3): the transfer
                // above already indexes every signature object it wrote via
                // `index_incoming`, but a fresh clone is a wholesale copy of the
                // whole (in-filter) reachable set — cheap and simplest to instead
                // trust a full post-copy scan of what actually landed on disk,
                // rather than depending on the transfer call site's exact
                // bookkeeping. Idempotent: `reindex` rewrites the index from
                // scratch, so running it after `index_incoming` already populated
                // entries is a no-op on top of a no-op, not a double-count.
                crate::signatures::reindex(&dst_repo.layout, &mut store)?;
                // Clone-specific belt-and-suspenders (P30 Task 4): same
                // full-store-scan reindex, for the transcript index.
                crate::transcripts::reindex(&dst_repo.layout, &mut store)?;
            }

            // Copy branches + HEAD, and seed origin/* remote-tracking refs so
            // `merge origin/<branch>` resolves immediately and `fetch` has a baseline.
            // Filtered clones exclude private branches entirely (ADR-0044): the
            // server dropped manifest wants from the pack, so a private ref's
            // target never landed — skip the ref rather than minting a dangling
            // one. Full clones carry private refs (ciphertext + manifest) intact.
            for (branch, tip) in &remote_refs {
                if filter.is_some() && !dst_repo.vfs.store().lock().unwrap().contains(tip) {
                    continue;
                }
                refs::write_branch_tip(&dst_repo.layout, branch, tip)?;
                refs::write_remote_tip(&dst_repo.layout, "origin", branch, tip)?;
            }
            // The remote's HEAD branch may itself have been excluded (private):
            // fall back to any branch that survived.
            let head_branch = if dst_repo.layout.ref_path(&head_branch).exists() {
                head_branch
            } else {
                dst_repo
                    .branches()?
                    .first()
                    .map(|(n, _)| n.clone())
                    .unwrap_or(head_branch)
            };
            refs::write_head(&dst_repo.layout, &head_branch)?;

            // Record origin.
            dst_repo.remote_add("origin", src_url)?;

            // Partial clone: persist the durable fetch-filter marker + a matching
            // sparse spec BEFORE the final materialize (see doc comment above for
            // why the ordering matters). A full clone keeps the pre-P27 behavior
            // exactly: no `.sc/promisor`, and `Sparse::default()` (full
            // materialization) rather than `dst_repo.sparse_spec()` — clone still
            // doesn't transfer a pre-existing `.sc/sparse` from the source (out
            // of P24 scope, sparse config is local like `.scignore`).
            let sparse_spec = match filter {
                Some(_) => {
                    let promisor = match blob_limit {
                        Some(limit) => crate::promisor::Promisor::with_blob_limit(
                            src_url,
                            prefixes.to_vec(),
                            limit,
                        ),
                        None => crate::promisor::Promisor::new(src_url, prefixes.to_vec()),
                    };
                    crate::promisor::store(&dst_repo.layout, &promisor)?;
                    // A size-only clone has no prefixes: the view stays full.
                    let sparse = crate::sparse::Sparse::new(prefixes.to_vec());
                    crate::sparse::store(&dst_repo.layout, &sparse)?;
                    sparse
                }
                None => crate::sparse::Sparse::default(),
            };

            // Materialize HEAD into the working tree. No identity is available at
            // clone time, so PROTECTED files are skipped (ciphertext stays in objects
            // but plaintext is not written to disk — correct for unauthorized clones).
            // A private HEAD branch (manifest tip, ADR-0044) is not materialized at
            // all: checkout needs a recipient identity — `sc switch <branch>
            // --identity <key>` after the clone.
            if let Some(head_tip) = dst_repo.head_tip()? {
                if dst_repo.manifest_at(&head_tip)?.is_some() {
                    return Ok(());
                }
                let store_arc = dst_repo.vfs.store();
                let mut store = store_arc.lock().unwrap();
                let head_snap = store.get_snapshot(&head_tip)?;
                let head_root = head_snap.root;
                let head_protection = head_snap.protection;
                // ensure-view-exempt: clone: the lazy marker is set after the clone, and the materialize preflight covers it
                worktree::materialize(
                    &dst_repo.layout,
                    &mut store,
                    head_root,
                    None,
                    &head_protection,
                    None,
                    &sparse_spec,
                    None,
                )?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(dst_repo),
            Err(e) => {
                // Remove `.sc/` while `dst_repo` still holds the repo lock, so
                // a concurrent `Repo::open` cannot take it in a gap and have
                // its repo deleted; the lock file goes with the directory.
                discard_failed_clone(&claim);
                drop(dst_repo);
                Err(e)
            }
        }
    }

    /// Backfill: widen a partial clone by fetching every object matching
    /// `prefixes` that the current `.sc/promisor` filter excluded, from the
    /// promisor's recorded origin. Errors if this repo is not a partial
    /// clone (`.sc/promisor` absent — nothing to backfill).
    ///
    /// `haves` is deliberately empty, not "every locally-present object id"
    /// (an earlier read of this task assumed the latter — see the P27 Task 4
    /// report for the full reasoning). `Transport::get_pack`'s `haves`
    /// contract (`build_pack_tempfile`) treats each have as a *tip*: it
    /// computes that tip's FULL unfiltered reachable set on the origin and
    /// subtracts it from the want set. A partial clone's local branch tip
    /// does NOT have a complete closure (that is the entire premise of a
    /// promisor filter), so passing it as a have would make the origin
    /// subtract objects we don't actually hold — silently returning an empty
    /// (or incomplete) pack. Passing non-snapshot ids as haves fails outright
    /// (`get_pack`'s tip walk expects `Object::Snapshot`). So this fetch
    /// conservatively re-sends the small already-present snapshot/tree
    /// metadata that the filtered want-walk touches along the way to the
    /// genuinely-new blobs — wasteful, not incorrect: `ingest_pack_file`'s
    /// underlying `put` is idempotent on content-addressed ids.
    ///
    /// `tips` (the `wants`) must be snapshot ids the ORIGIN can resolve
    /// (I2, P27 Task 4 review): `get_pack`'s tip walk runs against the
    /// origin's own object graph, so a want it has never seen is a hard
    /// error there, not an empty result. Local branch heads are the wrong
    /// source once ANY commit has been made locally after the clone (or
    /// after the last `fetch`) without being pushed — the origin has never
    /// seen that snapshot id. The out-of-filter subtree ids being backfilled
    /// are unchanged since clone time regardless (this clone never touched
    /// them), so any tip the origin is known to have already reaches them;
    /// `refs/remotes/origin/*` is exactly that — written by
    /// `clone_url_filtered` at clone time and kept current by `fetch` — so
    /// backfill uses those remote-tracking tips instead of local heads.
    pub fn backfill(&self, prefixes: &[String]) -> Result<()> {
        if prefixes.is_empty() {
            return Err(Error::InvalidArgument(
                "backfill requires at least one prefix".into(),
            ));
        }
        let mut promisor = crate::promisor::load(&self.layout)?.ok_or_else(|| {
            Error::InvalidArgument(
                "not a partial clone (.sc/promisor absent); nothing to backfill".into(),
            )
        })?;
        let transport = open_transport(&promisor.origin)?;

        let tips: Vec<ObjectId> = refs::list_remote_tips(&self.layout)?
            .into_iter()
            .filter(|(remote, _, _)| remote == "origin")
            .map(|(_, _, id)| id)
            .collect();
        if tips.is_empty() {
            return Err(Error::InvalidArgument(
                "no refs/remotes/origin/* tracking refs recorded; run `sc fetch origin` first"
                    .into(),
            ));
        }

        {
            let store_arc = self.vfs.store();
            let mut store = store_arc.lock().unwrap();
            transfer_objects(
                &self.layout,
                transport.as_ref(),
                &mut store,
                &tips,
                &[],
                // Backfill never applies the clone's blob limit: it fetches
                // every version of the named paths (ADR-0055).
                crate::promisor::PackFilter::new(prefixes, None).as_ref(),
            )?;
        }

        promisor.widen(prefixes);
        crate::promisor::store(&self.layout, &promisor)?;
        Ok(())
    }

    /// Fully convert a partial clone into a genuine full clone (P27 final
    /// review I2). `sc backfill <prefix>...` can only ever WIDEN the
    /// filter — nothing ever removes `.sc/promisor`, so even a caller who
    /// has manually backfilled every prefix in the repo is stuck with
    /// merge/pick/rebase/`ws harvest`/`sc work`/export/sparse-disable
    /// refusing forever (those guards' error text used to say "backfill to
    /// a full clone first", which named a remedy that did not exist). This
    /// is that remedy: fetch EVERY remaining object with `filter = None`
    /// (no prefix restriction — the whole tree, unlike `backfill`'s
    /// prefix-scoped transfer), verify the object closure is genuinely
    /// complete (an unfiltered reachability walk over every local ref tip
    /// resolves with no `NotFound`), and ONLY THEN remove `.sc/promisor`.
    /// Ordering is load-bearing: removing the marker before verifying
    /// closure would leave a partial clone that no longer knows it's
    /// partial — silent corruption with no promisor left to explain a
    /// later `NotFound`. `haves` stays empty for the same reason
    /// [`Repo::backfill`] documents (a partial clone's local tip has no
    /// complete closure to compute a correct "have" set from); `tips`
    /// (the `wants`) are `refs/remotes/origin/*`, which the origin can
    /// always resolve (mirrors `backfill`'s I2 fix).
    pub fn backfill_all(&self) -> Result<()> {
        let promisor = crate::promisor::load(&self.layout)?.ok_or_else(|| {
            Error::InvalidArgument(
                "not a partial clone (.sc/promisor absent); nothing to backfill".into(),
            )
        })?;
        let transport = open_transport(&promisor.origin)?;

        let tips: Vec<ObjectId> = refs::list_remote_tips(&self.layout)?
            .into_iter()
            .filter(|(remote, _, _)| remote == "origin")
            .map(|(_, _, id)| id)
            .collect();
        if tips.is_empty() {
            return Err(Error::InvalidArgument(
                "no refs/remotes/origin/* tracking refs recorded; run `sc fetch origin` first"
                    .into(),
            ));
        }

        {
            let store_arc = self.vfs.store();
            let mut store = store_arc.lock().unwrap();
            // filter = None: fetch every remaining object, not just a
            // named prefix — this is the whole point of `--all`.
            transfer_objects(
                &self.layout,
                transport.as_ref(),
                &mut store,
                &tips,
                &[],
                None,
            )?;

            // Verify closure completeness before ever touching the marker.
            // Walk from every local ref tip too (not just origin's), so a
            // local unpushed commit made while still partial is also
            // covered — mirrors `backfill`'s own I2 rationale for why
            // local tips can't be used as the FETCH want-set, but they are
            // exactly the right set to verify closure against once the
            // fetch itself is done.
            let mut verify_tips = tips.clone();
            for (_, id) in refs::list_heads(&self.layout)? {
                verify_tips.push(id);
            }
            reachable::reachable_objects(&mut *store, &verify_tips)?;
        }

        // Closure verified complete: this is now a genuine full clone.
        crate::promisor::remove(&self.layout)?;
        Ok(())
    }

    /// Fetch objects + branch tips from `remote` into remote-tracking refs
    /// (`refs/remotes/<remote>/<branch>`). Local branches are left untouched.
    pub fn fetch(&self, remote: &str) -> Result<Vec<(String, ObjectId)>> {
        self.fetch_opts(remote, false)
    }

    /// [`Repo::fetch`] with the `--no-transcripts` switch (ADR-0038
    /// addendum, #211): received transcript objects, and signatures over
    /// them, are hash-checked and then not written by this fetch. The
    /// sender re-sends every indexed transcript each time (they are never
    /// subtracted via the have-set), so a transcript you already hold is
    /// re-sent and its new signature, if any, is dropped too; the next plain
    /// fetch brings both in. No wire flag exists, so this saves disk and
    /// exposure, not bandwidth.
    pub fn fetch_opts(
        &self,
        remote: &str,
        no_transcripts: bool,
    ) -> Result<Vec<(String, ObjectId)>> {
        self.fetch_limited(remote, no_transcripts, false)
    }

    /// [`Repo::fetch_opts`] with the blob-limit switch (ADR-0055 addendum,
    /// #217). A clone made with `blob:limit=N` records the limit, and a fetch
    /// from its promisor origin sends it again: blobs of at least `N` bytes
    /// that no fetched ref tip's root tree reaches arrive as gaps, so later
    /// growth stays as bounded as the clone was and every tip stays complete.
    /// Only the limit rides along, never the clone's path prefixes (a fetch
    /// stays path-unfiltered, ADR-0048). `no_blob_limit` sends no limit for
    /// this one fetch, so history arrives in full; the recorded limit stays.
    /// It changes nothing for a clone without a limit. "Every tip complete"
    /// does not cover a blob the clone already gapped: the sender subtracts
    /// the closure of the local tips, so a tip that names such a blob (a
    /// revert) arrives without it (`GapInView`, ADR-0055 decision 4).
    pub fn fetch_limited(
        &self,
        remote: &str,
        no_transcripts: bool,
        no_blob_limit: bool,
    ) -> Result<Vec<(String, ObjectId)>> {
        let cfg = RemoteConfig::load(&self.layout)?;
        let url = cfg
            .url(remote)
            .ok_or_else(|| Error::NoSuchRemote(remote.to_string()))?;
        // A partial clone fetches from its promisor origin only (ADR-0048).
        // Its promise is that every object a present tree names but the store
        // lacks is held by the origin. Another remote subtracts the closure
        // of a have it holds, and the origin may not hold that object, so a
        // fetch from it could leave a gap nobody can fill.
        let promisor = self.promisor()?;
        if let Some(p) = &promisor {
            if !same_remote_url(url, &p.origin) {
                return Err(Error::InvalidArgument(format!(
                    "refusing to fetch from {remote}: this is a partial clone and only its \
                     promisor origin ({}) can fill the gaps a fetch leaves. Fetch from the \
                     origin, or run `sc backfill --all` to convert to a full clone first",
                    p.origin
                )));
            }
        }
        // The origin check above is the only way a limit reaches the wire, so
        // a non-promisor remote never sees one.
        let blob_limit = match &promisor {
            Some(p) if !no_blob_limit => p.blob_limit(),
            _ => None,
        };
        let pack_filter = crate::promisor::PackFilter::new(&[], blob_limit);
        let filter = pack_filter.as_ref();
        let transport = open_transport(url)?;
        let remote_refs = transport.list_refs()?;

        let tips: Vec<ObjectId> = remote_refs.iter().map(|(_, id)| *id).collect();
        {
            let store_arc = self.vfs.store();
            let mut store = store_arc.lock().unwrap();
            // Derive haves from local refs before the mutable borrow for transfer.
            let haves = local_have_tips(&self.layout, &store)?;
            transfer_objects_opts(
                &self.layout,
                transport.as_ref(),
                &mut store,
                &tips,
                &haves,
                filter,
                no_transcripts,
            )?;
        }
        let mut landed = Vec::with_capacity(remote_refs.len());
        for (branch, tip) in remote_refs {
            // A filtered transfer drops private-branch manifests (ADR-0044,
            // ADR-0055): skip the ref rather than record a dangling one, as
            // clone does.
            if filter.is_some() && !self.vfs.store().lock().unwrap().contains(&tip) {
                continue;
            }
            refs::write_remote_tip(&self.layout, remote, &branch, &tip)?;
            landed.push((branch, tip));
        }
        Ok(landed)
    }

    /// Push the current branch to `remote`, fast-forward-only. Creates the remote
    /// branch if absent. Errors `NonFastForward` if the remote has commits not
    /// reachable from the local tip.
    pub fn push(&self, remote: &str) -> Result<ObjectId> {
        self.push_opts(remote, false)
    }

    /// [`Repo::push`] with the `--no-transcripts` switch (ADR-0038 addendum,
    /// #211): indexed transcripts, and signatures over them, are left out of
    /// the pack, so the remote receives no transcript object or index entry
    /// from this push. This is the one command that saves bandwidth.
    pub fn push_opts(&self, remote: &str, no_transcripts: bool) -> Result<ObjectId> {
        // Read the branch and its tip once: the gate below judges, and the push
        // below sends, exactly this tip (a concurrent switch cannot swap a
        // private branch in between).
        let branch = refs::current_branch(&self.layout)?;
        self.push_named(remote, branch, no_transcripts, None)
    }

    pub(crate) fn push_named(
        &self,
        remote: &str,
        branch: String,
        no_transcripts: bool,
        expected: Option<ObjectId>,
    ) -> Result<ObjectId> {
        let cfg = RemoteConfig::load(&self.layout)?;
        let url = cfg
            .url(remote)
            .ok_or_else(|| Error::NoSuchRemote(remote.to_string()))?;
        let tip = refs::read_branch_tip(&self.layout, &branch)?;
        if expected.is_some()
            && (tip != expected || !crate::bucket_transport::is_hosted_bucket_url(url))
        {
            return Err(Error::InvalidArgument(
                "expected pinned proposal and sc+git or sc+forge remote".into(),
            ));
        }
        // Before any bucket I/O: a private branch only goes to a hosted
        // store when the remote opted in (ADR-0060).
        if crate::bucket_transport::is_hosted_bucket_url(url) {
            if let Some(t) = &tip {
                if self.manifest_at(t)?.is_some() {
                    crate::bucket_transport::check_private_push_allowed(
                        url,
                        cfg.allow_private_branches(remote),
                        &branch,
                    )?;
                }
            }
        }
        let mut transport = open_transport(url)?;
        let local_tip = tip.ok_or(Error::Unborn)?;
        self.push_to(&mut *transport, &branch, local_tip, no_transcripts)
    }

    pub(crate) fn push_to(
        &self,
        transport: &mut dyn Transport,
        branch: &str,
        local_tip: ObjectId,
        no_transcripts: bool,
    ) -> Result<ObjectId> {
        // Fast-forward check against the remote's current tip for this branch.
        // The tip we checked against is remembered and passed to `update_ref`,
        // which revalidates it under the remote's lock (compare-and-swap) — so
        // a push racing us fails there instead of being silently clobbered.
        let (expected_old, has_object) = transport.push_inventory(branch)?;
        if let Some(remote_tip) = expected_old {
            if remote_tip == local_tip {
                // Already up to date: skip all remote I/O (no transfer, no ref write).
                return Ok(local_tip);
            }
            let store_arc = self.vfs.store();
            let mut store = store_arc.lock().unwrap();
            if !crate::merge::is_ancestor(&mut store, remote_tip, local_tip)? {
                return Err(Error::NonFastForward);
            }
        }

        // Build one pack of the objects the remote lacks, send it in bulk, then
        // advance the remote ref.
        //
        // Bounded client push (P25 final-review fix): this used to collect
        // every missing object's encoded bytes into `send: Vec<(ObjectId,
        // Vec<u8>)>` and call `build_pack`, holding roughly two full pack
        // images in RAM (the `send` Vec plus `build_pack`'s output) — the
        // same unbounded-RAM shape the fetch side had. Now only the id list
        // is collected (32 bytes each); the pack itself is built one object
        // at a time into a guarded temp file via
        // `transport::write_ids_to_temp_pack` (the same PackWriter-based
        // helper `LocalTransport::build_pack_tempfile` uses — one
        // ids-to-temp-pack-file implementation shared by both), and an
        // opened `File` reader of that temp file is handed to
        // `transport.put_pack` — peak RAM is one object.
        {
            let store_arc = self.vfs.store();
            let mut store = store_arc.lock().unwrap();
            // Partial-clone push (ADR-0048): walk what the store holds. An
            // unfiltered walk would descend into a never-fetched subtree and
            // `NotFound`, and a filtered one would trust the filter to say
            // what is present, which an ordinary fetch can falsify. Absent
            // children of present trees come back as gaps instead. The
            // destination already holds every untouched out-of-filter object
            // (a carry-by-id commit never wrote to it), so gaps are not sent,
            // but each must exist there: a gap that is a lost local object or
            // that this destination never had would leave a pushed tree
            // naming something it cannot serve. Check before any byte moves.
            let partial = self.promisor()?.is_some();
            let reachable = if partial {
                let r = reachable::reachable_objects_partial(&mut store, &[local_tip])?;
                for (gap, referrer) in &r.gaps {
                    if !has_object(gap)? {
                        return Err(Error::PushGap {
                            id: *gap,
                            referrer: *referrer,
                        });
                    }
                }
                r.present
            } else {
                reachable::reachable_objects(&mut *store, &[local_tip])?
            };
            // Sender seam (P22 Task 3): unlike `fetch`/`clone`, `push` builds
            // its outgoing set directly from a local reachability walk
            // rather than calling `Transport::get_pack` — so the
            // `get_pack`-side signature extension in `LocalTransport` never
            // runs for a push. Extend the reachable set here the same way:
            // every indexed signature covering a snapshot already in it.
            let snaps: Vec<ObjectId> = reachable.iter().copied().collect();
            // Sender seam (P30 Task 4): same push-side extension, for
            // indexed transcripts covering a snapshot already reachable.
            // Computed BEFORE the signature lookup below for the same
            // reason as the `get_pack` side in `transport.rs`: a
            // transcript's own signature is keyed by the transcript's id,
            // not the snapshot's, so it only surfaces if the transcript
            // ids are folded into the signature query too (review-caught
            // alongside the `get_pack` fix — same omission, same shape).
            let transcript_ids = if no_transcripts {
                Vec::new()
            } else {
                crate::transcripts::indexed_transcript_ids_for(&self.layout, &snaps, &mut store)?
            };
            let sig_targets: Vec<ObjectId> =
                snaps.iter().chain(transcript_ids.iter()).copied().collect();
            let sig_ids = crate::signatures::indexed_signature_ids_for(&self.layout, &sig_targets)?;
            let mut send_ids: Vec<ObjectId> = Vec::new();
            for id in reachable.into_iter().chain(sig_ids).chain(transcript_ids) {
                if !has_object(&id)? {
                    send_ids.push(id);
                }
            }
            drop(has_object);
            if !send_ids.is_empty() {
                let guard =
                    crate::transport::write_ids_to_temp_pack(&self.layout, &mut store, &send_ids)?;
                let mut f = std::fs::File::open(guard.path())?;
                transport.put_pack(&mut f)?;
            }
        }
        transport.update_ref(branch, &local_tip, expected_old.as_ref())?;
        Ok(local_tip)
    }
}

/// Whether two configured remote URLs name the same place: equal after
/// trimming trailing slashes, which the stored promisor origin and a
/// `[remote]` entry can differ by.
fn same_remote_url(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// The tips we already hold locally: every local branch and remote-tracking ref
/// target that is present in the store. Passed as `haves` so a fetch pulls only
/// the delta the remote has beyond what we already have. Safe to advertise
/// because refs advance only after a fully-successful transfer, so every ref
/// target's closure is complete in the store.
pub(crate) fn local_have_tips(layout: &Layout, store: &Store) -> Result<Vec<ObjectId>> {
    let mut out = Vec::new();
    for (_, id) in refs::list_heads(layout)? {
        if store.contains(&id) {
            out.push(id);
        }
    }
    for (_, _, id) in refs::list_remote_tips(layout)? {
        if store.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Pull every object reachable from `tips` out of `transport` and into `store`.
/// `haves` tells the remote which objects the local store already has so it can
/// omit them from the pack. Callers hold the store lock across this call, so it
/// must not acquire any other lock. Shared by `clone_to` and `fetch`.
///
/// Receiver seam (P22 Task 3): this is the client-side ingestion path for
/// BOTH `fetch` and `clone_url` (over local paths and ssh:// alike — this
/// function is transport-agnostic) — unlike a push, which lands via
/// `Transport::put_pack` on the remote, a pull writes straight into `store`
/// here, so `index_incoming` on exactly the ids this call just wrote is the
/// matching seam. `clone_url` additionally runs a full `signatures::reindex`
/// once its transfer is complete (see there for why the belt-and-suspenders).
///
/// Bounded client fetch (P25 final-review fix): `transport.get_pack` used to
/// destream the whole pack into a `Vec<u8>` here before a non-streaming
/// `parse_pack` — for a large clone/fetch, the receiving end is typically
/// this client, so that `Vec` was exactly the unbounded-RAM cap-lift the P25
/// spec explicitly chose *not* to ship. Instead, spill `get_pack`'s output
/// into a guarded temp file under `.sc/tmp/` (removed on drop, success or
/// error alike) and hand the path to [`crate::transport::ingest_pack_file`],
/// the same two-pass atomic-after-verify bounded ingest the server and the
/// ssh wire already use — peak RAM here is one object, not the whole pack.
/// `ingest_pack_file` already calls `index_incoming` on exactly the ids it
/// wrote, so this function must not call it a second time.
fn transfer_objects(
    layout: &Layout,
    transport: &dyn Transport,
    store: &mut Store,
    tips: &[ObjectId],
    haves: &[ObjectId],
    filter: Option<&crate::promisor::PackFilter>,
) -> Result<()> {
    transfer_objects_opts(layout, transport, store, tips, haves, filter, false)
}

/// [`transfer_objects`] with `no_transcripts`: ingest through
/// [`crate::transport::ingest_pack_file_without_transcripts`], which verifies
/// but does not store transcripts.
pub(crate) fn transfer_objects_opts(
    layout: &Layout,
    transport: &dyn Transport,
    store: &mut Store,
    tips: &[ObjectId],
    haves: &[ObjectId],
    filter: Option<&crate::promisor::PackFilter>,
    no_transcripts: bool,
) -> Result<()> {
    let guard = crate::transport::TempPackGuard::new(layout)?;
    {
        let mut f = std::fs::File::create(guard.path())?;
        transport.get_pack(tips, haves, filter, &mut f)?;
    }
    if no_transcripts {
        crate::transport::ingest_pack_file_without_transcripts(layout, store, guard.path())?;
    } else {
        crate::transport::ingest_pack_file(layout, store, guard.path())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::repo::Repo;
    use crate::signatures::SigStatus;
    use crate::sync::{transfer_objects, transfer_objects_opts};
    use scl_core::ObjectId;

    #[test]
    fn signatures_ride_fetch_push_and_clone_local() {
        // A: the "server" repo — one signed commit to start.
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-sigxfer-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-sigxfer-b-{pid}"));
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();

        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        let snap1 = a.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        a.sign_snapshot(snap1, &identity).unwrap();
        let signer = identity.signing.as_ref().unwrap().public().to_bytes();
        let mut trust = std::collections::HashMap::new();
        trust.insert(signer, "alice".to_string());

        // clone: B pulls A wholesale. The signature must exist AND be
        // indexed at B (not just present as a dangling CAS object) — that
        // is what makes sig_status resolve to Trusted rather than Unsigned.
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        assert_eq!(
            b.sig_status(&snap1, &trust).unwrap(),
            SigStatus::Trusted("alice".to_string())
        );

        // fetch: A gets a second signed commit; B fetches and must pick up
        // the new signature via `transfer_objects`'s `index_incoming` call
        // (not the clone-only `reindex` path, which only runs on clone_url).
        std::fs::write(a_root.join("f2"), b"two").unwrap();
        let snap2 = a.commit("t", "c2").unwrap();
        a.sign_snapshot(snap2, &identity).unwrap();
        // `push` below opens its OWN `LocalTransport` onto A's `.sc/`, which
        // takes A's repo lock for `update_ref` — drop this handle first so
        // it isn't held twice from the same process (RepoLock isn't
        // reentrant); reopened after the push to check A's final state.
        drop(a);
        b.fetch("origin").unwrap();
        assert_eq!(
            b.sig_status(&snap2, &trust).unwrap(),
            SigStatus::Trusted("alice".to_string())
        );

        // push: bring B's local branch up to snap2 (fetch only advanced the
        // remote-tracking ref, not the local branch — fast-forward merge),
        // then add and sign a third commit on top and push it back to A.
        b.merge("origin/main", "t").unwrap();
        std::fs::write(b_root.join("f3"), b"three").unwrap();
        let snap3 = b.commit("t", "c3").unwrap();
        b.sign_snapshot(snap3, &identity).unwrap();
        b.push("origin").unwrap();
        // A's receiver seam is `LocalTransport::put_pack` — verify A's index
        // picked up the pushed signature via `index_incoming` there.
        let a = Repo::open(&a_root).unwrap();
        assert_eq!(
            a.sig_status(&snap3, &trust).unwrap(),
            SigStatus::Trusted("alice".to_string())
        );

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
    }

    #[test]
    fn retroactive_signature_propagates_on_refetch() {
        // The Task 3 review scenario: a signature added to a snapshot AFTER
        // the receiver's last sync must still show up on the receiver's next
        // fetch. The original `get_pack` sender-side extension folded
        // `indexed_signature_ids_for` into `have_set` by snapshot
        // reachability alone, wrongly assuming "have the snapshot" implies
        // "have every signature ever indexed for it" — that silently
        // defeated ADR-0032's promised retroactive signing on the most
        // common sync path (repeat fetch). This proves the fix.
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-retrosig-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-retrosig-b-{pid}"));
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();

        // A commits, unsigned.
        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();

        // B clones — the commit is unsigned at clone time.
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let signer = identity.signing.as_ref().unwrap().public().to_bytes();
        let mut trust = std::collections::HashMap::new();
        trust.insert(signer, "alice".to_string());
        assert_eq!(b.sig_status(&snap, &trust).unwrap(), SigStatus::Unsigned);

        // A signs the OLD commit retroactively. B already has `snap` (same
        // object id, already reachable from its cloned branch tip) — this is
        // exactly the case the buggy have-side extension mishandled.
        a.sign_snapshot(snap, &identity).unwrap();
        drop(a);

        // B fetches again: the retroactive signature must propagate even
        // though B already had the snapshot itself.
        b.fetch("origin").unwrap();
        assert_eq!(
            b.sig_status(&snap, &trust).unwrap(),
            SigStatus::Trusted("alice".to_string()),
            "retroactive signature must propagate on refetch even though the receiver already \
             had the signed snapshot"
        );
        assert_eq!(
            b.signatures_for(&snap).unwrap().len(),
            1,
            "B's index must list the retroactively-fetched signature"
        );

        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
    }

    #[test]
    fn transcript_rides_the_pack_and_keyless_clone_gets_ciphertext_only() {
        // P30 Task 4 pin, modeled on `signatures_ride_fetch_push_and_clone_local`:
        // origin commits and attaches a transcript sealed to `identity`'s
        // public key; clone origin -> dst over the in-process wire harness
        // (here, the local-path transport `clone_to` uses). The transcript
        // object and its index entry must ride the pack; the ciphertext must
        // be present in dst's store even though dst never had the identity —
        // proving plaintext never crossed and a DIFFERENT identity cannot
        // decrypt, but the ORIGINAL identity can, in dst.
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-transxfer-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-transxfer-b-{pid}"));
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();

        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let body = b"USER: do the thing\nAGENT: done";
        let tid = a
            .attach_transcript(snap, "claude-code", "s1", body, &[identity.enc.public()])
            .unwrap();

        let b = Repo::clone_to(&a_root, &b_root).unwrap();

        // The transcript object itself made it across.
        let arc = b.store_arc();
        let mut store = arc.lock().unwrap();
        let obj = store.get(&tid).unwrap();
        match &obj {
            scl_core::Object::Transcript(t) => {
                assert_eq!(t.snapshot, snap);
                assert_ne!(
                    t.ciphertext.as_slice(),
                    body,
                    "plaintext must never ride the pack"
                );
            }
            _ => panic!("expected a transcript object at dst"),
        }
        drop(store);

        // The index picked it up (belt-and-suspenders reindex on clone).
        let idx = crate::transcripts::load(b.layout()).unwrap();
        assert!(idx.iter().any(|(s, t)| *s == snap && *t == tid));
        assert!(b
            .transcripts_for(&snap)
            .unwrap()
            .iter()
            .any(|(t, _)| *t == tid));

        // A different identity cannot open it in dst.
        let (_s2, identity2) = scl_crypto::generate_identity_v2();
        assert!(b.open_transcript(&tid, &identity2.enc).is_err());

        // The original identity CAN open it in dst — ciphertext rode intact.
        let opened = b.open_transcript(&tid, &identity.enc).unwrap();
        assert_eq!(opened.as_slice(), body);

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
    }

    #[test]
    fn signed_transcript_signature_rides_the_pack() {
        // Review-caught Critical (P30 final review): the sender's over-send
        // queried `indexed_signature_ids_for` over snapshot ids alone, so a
        // signature keyed by a TRANSCRIPT's own id (not its snapshot's) was
        // never pulled into the transfer set — a `sc transcript attach
        // --sign` rode the pack as an object but landed `Unsigned` on the
        // far side, silently dropping provenance. Pins the fix: a signed
        // transcript's signature must survive clone, matching
        // `retroactive_signature_propagates_on_refetch`'s discipline for
        // plain snapshot signatures.
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-transsig-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-transsig-b-{pid}"));
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();

        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let body = b"USER: do the thing\nAGENT: done";
        let tid = a
            .attach_transcript(snap, "claude-code", "s1", body, &[identity.enc.public()])
            .unwrap();
        a.sign_transcript(tid, &identity).unwrap();

        let trust: std::collections::HashMap<[u8; 32], String> = std::collections::HashMap::new();
        assert_ne!(
            a.transcript_sig_status(&tid, &trust).unwrap(),
            SigStatus::Unsigned,
            "sanity: the transcript must be signed in the origin before cloning"
        );

        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        assert_ne!(
            b.transcript_sig_status(&tid, &trust).unwrap(),
            SigStatus::Unsigned,
            "a signed transcript's signature must ride the pack, not just the transcript object"
        );

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
    }

    #[test]
    fn retroactive_transcript_propagates_on_refetch() {
        // The P22-refetch-fix scenario, mirrored for transcripts: a
        // transcript attached to a snapshot the receiver already has (from
        // an earlier clone) must still arrive on a LATER fetch — proving the
        // over-send doesn't wrongly assume "have the snapshot" implies "have
        // every transcript ever indexed for it".
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-retrotrans-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-retrotrans-b-{pid}"));
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();

        // A commits, no transcript yet.
        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();

        // B clones — no transcript attached yet.
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        assert!(b.transcripts_for(&snap).unwrap().is_empty());

        // A attaches a transcript to the OLD (already-cloned) commit.
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let body = b"retroactive transcript body";
        let tid = a
            .attach_transcript(snap, "claude-code", "s2", body, &[identity.enc.public()])
            .unwrap();
        drop(a);

        // B fetches again: the retroactive transcript must propagate even
        // though B already had the snapshot itself.
        b.fetch("origin").unwrap();
        let got = b.transcripts_for(&snap).unwrap();
        assert!(
            got.iter().any(|(t, _)| *t == tid),
            "B's index must list the retroactively-fetched transcript"
        );
        let opened = b.open_transcript(&tid, &identity.enc).unwrap();
        assert_eq!(opened.as_slice(), body);

        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
    }

    /// `--no-transcripts` fixture (#211): an origin with a signed snapshot
    /// carrying a signed transcript. Returns the repo, snapshot, transcript
    /// id and the identity that sealed and signed both.
    fn origin_with_signed_transcript(
        root: &std::path::Path,
    ) -> (Repo, ObjectId, ObjectId, scl_crypto::Identity) {
        let _ = std::fs::remove_dir_all(root);
        std::fs::create_dir_all(root).unwrap();
        let a = Repo::init(root).unwrap();
        std::fs::write(root.join("f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        a.sign_snapshot(snap, &identity).unwrap();
        let tid = a
            .attach_transcript(snap, "claude-code", "s1", b"body", &[identity.enc.public()])
            .unwrap();
        a.sign_transcript(tid, &identity).unwrap();
        (a, snap, tid, identity)
    }

    /// Assert `r` holds no trace of transcript `tid` (object, index entry,
    /// signature) while snapshot `snap` is fully present: its whole closure
    /// resolves and its own signature arrived.
    fn assert_no_transcript_but_snapshot_intact(r: &Repo, snap: ObjectId, tid: ObjectId) {
        {
            let arc = r.store_arc();
            let mut store = arc.lock().unwrap();
            assert!(
                !store.contains(&tid),
                "transcript object must not be stored"
            );
            crate::reachable::reachable_objects(&mut *store, &[snap])
                .expect("snapshot closure transfers and verifies");
        }
        assert!(crate::transcripts::load(r.layout()).unwrap().is_empty());
        assert!(r.transcripts_for(&snap).unwrap().is_empty());
        assert!(
            r.signatures_for(&tid).unwrap().is_empty(),
            "no signature index entry may point at the dropped transcript"
        );
        assert_eq!(
            r.signatures_for(&snap).unwrap().len(),
            1,
            "the snapshot's own signature still arrives"
        );
    }

    #[test]
    fn clone_no_transcripts_drops_transcript_keeps_snapshot() {
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-notrans-clone-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-notrans-clone-b-{pid}"));
        let _ = std::fs::remove_dir_all(&b_root);
        let (a, snap, tid, identity) = origin_with_signed_transcript(&a_root);

        let b = Repo::clone_url_opts(&a_root.display().to_string(), &b_root, None, true).unwrap();
        assert_no_transcript_but_snapshot_intact(&b, snap, tid);

        // Per command, not persisted: a later plain fetch brings it in,
        // sealed and signed.
        b.fetch("origin").unwrap();
        let got = b.transcripts_for(&snap).unwrap();
        assert!(got.iter().any(|(t, _)| *t == tid));
        assert_eq!(
            b.open_transcript(&tid, &identity.enc).unwrap().as_slice(),
            b"body"
        );
        assert_eq!(b.signatures_for(&tid).unwrap().len(), 1);

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        assert!(!a_root.exists());
        std::fs::remove_dir_all(&b_root).unwrap();
        assert!(!b_root.exists());
    }

    #[test]
    fn fetch_no_transcripts_drops_transcript_keeps_snapshot() {
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-notrans-fetch-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-notrans-fetch-b-{pid}"));
        let _ = std::fs::remove_dir_all(&b_root);
        let (a, snap, tid, _identity) = origin_with_signed_transcript(&a_root);
        // Clone opted out, then fetch opted out.
        let b = Repo::clone_url_opts(&a_root.display().to_string(), &b_root, None, true).unwrap();
        std::fs::write(a_root.join("f2"), b"two").unwrap();
        let snap2 = a.commit("t", "c2").unwrap();
        let tid2 = a
            .attach_transcript(
                snap2,
                "claude-code",
                "s2",
                b"body2",
                &[scl_crypto::generate_identity_v2().1.enc.public()],
            )
            .unwrap();

        b.fetch_opts("origin", true).unwrap();
        assert_no_transcript_but_snapshot_intact(&b, snap, tid);
        {
            let arc = b.store_arc();
            let mut store = arc.lock().unwrap();
            assert!(!store.contains(&tid2));
            // The new snapshot arrived and its closure verifies.
            crate::reachable::reachable_objects(&mut *store, &[snap2]).unwrap();
        }
        assert!(crate::transcripts::load(b.layout()).unwrap().is_empty());

        // A plain fetch now brings both transcripts in.
        b.fetch("origin").unwrap();
        let idx = crate::transcripts::load(b.layout()).unwrap();
        assert!(idx.contains(&(snap, tid)) && idx.contains(&(snap2, tid2)));

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        assert!(!a_root.exists());
        std::fs::remove_dir_all(&b_root).unwrap();
        assert!(!b_root.exists());
    }

    #[test]
    fn push_no_transcripts_sends_snapshot_not_transcript() {
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-notrans-push-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-notrans-push-b-{pid}"));
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();
        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        a.commit("t", "c1").unwrap();
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        // A pushed-into repo must not be held open by its owner (single-writer lock).
        drop(a);

        // B commits, signs and attaches a signed transcript, then pushes
        // without transcripts.
        std::fs::write(b_root.join("f2"), b"two").unwrap();
        let snap = b.commit("t", "c2").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        b.sign_snapshot(snap, &identity).unwrap();
        let tid = b
            .attach_transcript(snap, "claude-code", "s1", b"body", &[identity.enc.public()])
            .unwrap();
        b.sign_transcript(tid, &identity).unwrap();
        b.push_opts("origin", true).unwrap();
        let a = Repo::open(&a_root).unwrap();
        assert_no_transcript_but_snapshot_intact(&a, snap, tid);
        drop(a);

        // The next plain push that moves the branch carries it.
        std::fs::write(b_root.join("f3"), b"three").unwrap();
        b.commit("t", "c3").unwrap();
        b.push("origin").unwrap();
        let a = Repo::open(&a_root).unwrap();
        assert!(a
            .transcripts_for(&snap)
            .unwrap()
            .iter()
            .any(|(t, _)| *t == tid));
        assert_eq!(a.signatures_for(&tid).unwrap().len(), 1);

        drop(a);
        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        assert!(!a_root.exists());
        std::fs::remove_dir_all(&b_root).unwrap();
        assert!(!b_root.exists());
    }

    #[test]
    fn no_transcripts_fetch_over_the_wire_drops_what_the_server_over_sends() {
        // The wire server always over-sends indexed transcripts (no flag);
        // the receiver must verify and discard them. Mirrors
        // `signatures_ride_ssh_transport`.
        use crate::stdio_transport::WireClient;
        use crate::wire;

        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-notrans-wire-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-notrans-wire-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&dst_root);
        let (src, snap, tid, _identity) = origin_with_signed_transcript(&src_root);

        let (client_read, mut server_write) = std::io::pipe().unwrap();
        let (mut server_read, client_write) = std::io::pipe().unwrap();
        let server_root = src_root.clone();
        let server = std::thread::spawn(move || {
            wire::serve(&server_root, &mut server_read, &mut server_write)
        });
        let client = WireClient::handshake(client_read, client_write).unwrap();

        let dst = Repo::init(&dst_root).unwrap();
        {
            let store_arc = dst.vfs().store();
            let mut store = store_arc.lock().unwrap();
            transfer_objects_opts(&dst.layout, &client, &mut store, &[snap], &[], None, true)
                .unwrap();
        }
        client.bye().unwrap();
        drop(client);
        server.join().unwrap().unwrap();

        assert_no_transcript_but_snapshot_intact(&dst, snap, tid);

        drop(src);
        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        assert!(!src_root.exists());
        std::fs::remove_dir_all(&dst_root).unwrap();
        assert!(!dst_root.exists());
    }

    #[test]
    fn dropped_transcript_is_not_resurrected_by_fetch_and_the_drop_propagates() {
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-transdrop-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-transdrop-b-{pid}"));
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();

        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let tid = a
            .attach_transcript(snap, "claude-code", "s1", b"body", &[identity.enc.public()])
            .unwrap();
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        assert_eq!(b.transcripts_for(&snap).unwrap().len(), 1);
        drop(a);

        // B drops it; origin A still carries it. Fetching must not restore it.
        crate::transcripts::tests::trust_signer(&b, &identity);
        b.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        b.fetch("origin").unwrap();
        assert!(b.transcripts_for(&snap).unwrap().is_empty());
        drop(b);

        // A fetching from B learns the drop and hides its own copy.
        let a = Repo::open(&a_root).unwrap();
        assert_eq!(a.transcripts_for(&snap).unwrap().len(), 1);
        // The origin only honors tombstones from a signer it trusts.
        a.remote_add("b", b_root.to_str().unwrap()).unwrap();
        a.fetch("b").unwrap();
        assert_eq!(
            a.transcripts_for(&snap).unwrap().len(),
            1,
            "an untrusted signer's tombstone is ignored"
        );
        crate::transcripts::tests::trust_signer(&a, &identity);
        a.fetch("b").unwrap();
        assert!(a.transcripts_for(&snap).unwrap().is_empty());
        drop(a);

        // A fresh clone of A never receives the dropped body at all.
        let c_root = std::env::temp_dir().join(format!("scl-transdrop-c-{pid}"));
        let _ = std::fs::remove_dir_all(&c_root);
        let c = Repo::clone_to(&a_root, &c_root).unwrap();
        assert!(c.transcripts_for(&snap).unwrap().is_empty());

        drop(c);
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
        std::fs::remove_dir_all(&c_root).unwrap();
    }

    #[test]
    fn no_transcripts_fetch_drops_a_drop_tombstone_like_any_transcript() {
        // #226 x #211 (ADR-0038 addendum): a drop tombstone is a `Transcript`
        // object, so a `--no-transcripts` receive does not write it (nor its
        // signature). A receiver that still holds the transcript keeps
        // showing it until a plain fetch brings the tombstone in.
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-notrans-tomb-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-notrans-tomb-b-{pid}"));
        let c_root = std::env::temp_dir().join(format!("scl-notrans-tomb-c-{pid}"));
        let _ = std::fs::remove_dir_all(&b_root);
        let _ = std::fs::remove_dir_all(&c_root);
        let (a, snap, tid, identity) = origin_with_signed_transcript(&a_root);
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        assert_eq!(b.transcripts_for(&snap).unwrap().len(), 1);
        crate::transcripts::tests::trust_signer(&b, &identity);
        a.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        drop(a);

        b.fetch_opts("origin", true).unwrap();
        assert_eq!(
            b.transcripts_for(&snap).unwrap().len(),
            1,
            "the tombstone was dropped with the transcripts, so the held one stays visible"
        );
        b.fetch("origin").unwrap();
        assert!(b.transcripts_for(&snap).unwrap().is_empty());

        // A clone made with the flag holds neither the transcript nor a drop.
        let c = Repo::clone_url_opts(&a_root.display().to_string(), &c_root, None, true).unwrap();
        assert!(c.transcripts_for(&snap).unwrap().is_empty());
        assert!(crate::transcripts::load(c.layout()).unwrap().is_empty());

        drop(b);
        drop(c);
        for root in [&a_root, &b_root, &c_root] {
            std::fs::remove_dir_all(root).unwrap();
            assert!(!root.exists());
        }
    }

    #[test]
    fn signed_drop_propagates_over_push() {
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-transdrop-pa-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-transdrop-pb-{pid}"));
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();

        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        let snap = a.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let tid = a
            .attach_transcript(snap, "claude-code", "s1", b"body", &[identity.enc.public()])
            .unwrap();
        crate::transcripts::tests::trust_signer(&a, &identity);
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        drop(a); // push takes the origin's repo lock

        b.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        std::fs::write(b_root.join("f2"), b"two").unwrap();
        b.commit("t", "c2").unwrap();
        b.push("origin").unwrap();

        let a = Repo::open(&a_root).unwrap();
        assert!(
            a.transcripts_for(&snap).unwrap().is_empty(),
            "a push carries the signed tombstone"
        );
        drop(a);
        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();
    }

    fn tombstone_id(snap: ObjectId, tid: ObjectId) -> ObjectId {
        ObjectId::of(
            &scl_core::Object::Transcript(scl_core::Transcript::drop_tombstone(snap, &tid))
                .encode(),
        )
    }

    #[test]
    fn stale_peer_learns_a_drop_after_the_droppers_gc_collected_the_snapshot() {
        // #230 gap 1: the tombstone outlives its snapshot on the dropper, so
        // the snapshot is in no transfer set, yet a peer that still holds the
        // body and the snapshot must be told.
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-tomb-gc-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-tomb-gc-b-{pid}"));
        let _ = std::fs::remove_dir_all(&a_root);
        let _ = std::fs::remove_dir_all(&b_root);
        std::fs::create_dir_all(&a_root).unwrap();
        let a = Repo::init(&a_root).unwrap();
        std::fs::write(a_root.join("f0"), b"zero").unwrap();
        let c0 = a.commit("t", "c0").unwrap();
        std::fs::write(a_root.join("f1"), b"one").unwrap();
        let c1 = a.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        let tid = a
            .attach_transcript(c1, "claude-code", "s1", b"body", &[identity.enc.public()])
            .unwrap();
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        assert_eq!(b.transcripts_for(&c1).unwrap().len(), 1);
        crate::transcripts::tests::trust_signer(&b, &identity);

        a.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        // Rewind past c1 and forget the oplog roots, so gc collects it.
        crate::refs::write_branch_tip(a.layout(), "main", &c0).unwrap();
        std::fs::remove_file(a.layout().oplog_path()).unwrap();
        std::fs::write(a_root.join("f2"), b"two").unwrap();
        a.commit("t", "c2").unwrap();
        a.gc(std::time::Duration::from_secs(0)).unwrap();
        assert!(
            !a.store_arc().lock().unwrap().contains(&c1),
            "gc collected the dropped transcript's snapshot"
        );
        assert!(a
            .store_arc()
            .lock()
            .unwrap()
            .contains(&tombstone_id(c1, tid)));
        drop(a);

        b.fetch("origin").unwrap();
        assert!(b.transcripts_for(&c1).unwrap().is_empty());

        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        assert!(!a_root.exists());
        std::fs::remove_dir_all(&b_root).unwrap();
        assert!(!b_root.exists());
    }

    #[test]
    fn push_only_remote_honors_a_held_tombstone_once_the_signer_is_trusted() {
        // #230 gap 2: the remote got the tombstone by push while it did not
        // trust the signer. Trusting later must be enough: push never
        // re-sends an object the remote holds.
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-tomb-late-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-tomb-late-b-{pid}"));
        let _ = std::fs::remove_dir_all(&b_root);
        let (a, snap, tid, identity) = origin_with_signed_transcript(&a_root);
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        drop(a); // push takes the origin's repo lock

        b.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        std::fs::write(b_root.join("f2"), b"two").unwrap();
        b.commit("t", "c2").unwrap();
        b.push("origin").unwrap();

        let a = Repo::open(&a_root).unwrap();
        assert_eq!(
            a.transcripts_for(&snap).unwrap().len(),
            1,
            "untrusted signer: the tombstone is held but inert"
        );
        assert!(a.layout().transcript_pending_path().exists());
        crate::transcripts::tests::trust_signer(&a, &identity);
        drop(a);

        // No re-push, no operator workaround: the next open re-evaluates.
        let a = Repo::open(&a_root).unwrap();
        assert!(a.transcripts_for(&snap).unwrap().is_empty());
        assert!(!a.layout().transcript_pending_path().exists());
        drop(a);

        // A push that sends other objects re-evaluates too (long-lived server).
        let c_root = std::env::temp_dir().join(format!("scl-tomb-late-c-{pid}"));
        let _ = std::fs::remove_dir_all(&c_root);
        let (c, snap_c, tid_c, id_c) = origin_with_signed_transcript(&c_root);
        let d_root = std::env::temp_dir().join(format!("scl-tomb-late-d-{pid}"));
        let _ = std::fs::remove_dir_all(&d_root);
        let d = Repo::clone_to(&c_root, &d_root).unwrap();
        drop(c);
        d.drop_transcript(&tid_c.to_hex(), Some(&id_c)).unwrap();
        std::fs::write(d_root.join("f2"), b"two").unwrap();
        d.commit("t", "c2").unwrap();
        d.push("origin").unwrap();
        let c = Repo::open(&c_root).unwrap();
        crate::transcripts::tests::trust_signer(&c, &id_c);
        drop(c);
        std::fs::write(d_root.join("f3"), b"three").unwrap();
        d.commit("t", "c3").unwrap();
        d.push("origin").unwrap();
        let c = Repo::open(&c_root).unwrap();
        assert!(c.transcripts_for(&snap_c).unwrap().is_empty());

        drop((b, c, d));
        for root in [&a_root, &b_root, &c_root, &d_root] {
            std::fs::remove_dir_all(root).unwrap();
            assert!(!root.exists());
        }
    }

    #[test]
    fn served_remote_honors_a_held_tombstone_when_a_transport_opens_it() {
        // A `sc serve` or local-path remote never goes through `Repo::open`.
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-tomb-serve-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-tomb-serve-b-{pid}"));
        let _ = std::fs::remove_dir_all(&b_root);
        let (a, snap, tid, identity) = origin_with_signed_transcript(&a_root);
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        drop(a);
        b.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        std::fs::write(b_root.join("f2"), b"two").unwrap();
        b.commit("t", "c2").unwrap();
        b.push("origin").unwrap();

        let a = Repo::open(&a_root).unwrap();
        crate::transcripts::tests::trust_signer(&a, &identity);
        drop(a);
        let _served = crate::transport::LocalTransport::open(&a_root).unwrap();
        assert!(!crate::layout::Layout::at(&a_root)
            .transcript_pending_path()
            .exists());
        drop(_served);
        let a = Repo::open(&a_root).unwrap();
        assert!(a.transcripts_for(&snap).unwrap().is_empty());

        drop((a, b));
        for root in [&a_root, &b_root] {
            std::fs::remove_dir_all(root).unwrap();
            assert!(!root.exists());
        }
    }

    #[test]
    fn a_peer_that_never_trusts_the_signer_never_honors_the_tombstone() {
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-tomb-never-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-tomb-never-b-{pid}"));
        let _ = std::fs::remove_dir_all(&b_root);
        let (a, snap, tid, identity) = origin_with_signed_transcript(&a_root);
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        a.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        let (_s, other) = scl_crypto::generate_identity_v2();
        crate::transcripts::tests::trust_signer(&b, &other);
        drop(a);

        for _ in 0..2 {
            b.fetch("origin").unwrap();
        }
        drop(b);
        let b = Repo::open(&b_root).unwrap();
        assert_eq!(b.transcripts_for(&snap).unwrap().len(), 1);
        assert!(crate::transcripts::tests::pending_count(&b) <= 1);

        drop(b);
        std::fs::remove_dir_all(&a_root).unwrap();
        assert!(!a_root.exists());
        std::fs::remove_dir_all(&b_root).unwrap();
        assert!(!b_root.exists());
    }

    #[test]
    fn no_transcripts_transfers_neither_hold_nor_remember_a_tombstone() {
        let pid = std::process::id();
        let a_root = std::env::temp_dir().join(format!("scl-tomb-nt-a-{pid}"));
        let b_root = std::env::temp_dir().join(format!("scl-tomb-nt-b-{pid}"));
        let _ = std::fs::remove_dir_all(&b_root);
        let (a, snap, tid, identity) = origin_with_signed_transcript(&a_root);
        let b = Repo::clone_to(&a_root, &b_root).unwrap();
        let tomb = tombstone_id(snap, tid);

        // Fetch side: the dropper's tombstone is not stored or remembered.
        a.drop_transcript(&tid.to_hex(), Some(&identity)).unwrap();
        drop(a);
        b.fetch_opts("origin", true).unwrap();
        assert!(!b.store_arc().lock().unwrap().contains(&tomb));
        assert!(!b.layout().transcript_pending_path().exists());
        b.fetch("origin").unwrap();
        assert!(b.layout().transcript_pending_path().exists());
        assert_eq!(b.transcripts_for(&snap).unwrap().len(), 1);

        // Push side: `--no-transcripts` leaves the tombstone at home.
        let c_root = std::env::temp_dir().join(format!("scl-tomb-nt-c-{pid}"));
        let _ = std::fs::remove_dir_all(&c_root);
        let (c, snap_c, tid_c, id_c) = origin_with_signed_transcript(&c_root);
        let d_root = std::env::temp_dir().join(format!("scl-tomb-nt-d-{pid}"));
        let _ = std::fs::remove_dir_all(&d_root);
        let d = Repo::clone_to(&c_root, &d_root).unwrap();
        drop(c);
        d.drop_transcript(&tid_c.to_hex(), Some(&id_c)).unwrap();
        std::fs::write(d_root.join("f2"), b"two").unwrap();
        d.commit("t", "c2").unwrap();
        d.push_opts("origin", true).unwrap();
        let c = Repo::open(&c_root).unwrap();
        assert!(!c
            .store_arc()
            .lock()
            .unwrap()
            .contains(&tombstone_id(snap_c, tid_c)));
        assert!(!c.layout().transcript_pending_path().exists());

        drop((b, c, d));
        for root in [&a_root, &b_root, &c_root, &d_root] {
            std::fs::remove_dir_all(root).unwrap();
            assert!(!root.exists());
        }
    }

    #[test]
    fn signatures_ride_ssh_transport() {
        // The wire-protocol pipe harness `WireClient` <-> `wire::serve` IS
        // the ssh code path minus the ssh process spawn (StdioTransport
        // shells out to `ssh … sc serve --stdio`, which just runs
        // `wire::serve` on the far end) — mirrors
        // `stdio_transport::tests::wire_client_satisfies_the_transport_contract`.
        // Driving `transfer_objects` (the exact fn `fetch`/`clone_url` call)
        // against that client proves the put_pack/get_pack seams cover the
        // wire, not just `LocalTransport`.
        use crate::stdio_transport::WireClient;
        use crate::wire;

        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-sigssh-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-sigssh-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);
        std::fs::create_dir_all(&src_root).unwrap();

        let src = Repo::init(&src_root).unwrap();
        std::fs::write(src_root.join("a.txt"), b"one").unwrap();
        let tip = src.commit("t", "c1").unwrap();
        let (_s, identity) = scl_crypto::generate_identity_v2();
        src.sign_snapshot(tip, &identity).unwrap();
        let signer = identity.signing.as_ref().unwrap().public().to_bytes();
        let mut trust = std::collections::HashMap::new();
        trust.insert(signer, "alice".to_string());

        let (client_read, mut server_write) = std::io::pipe().unwrap();
        let (mut server_read, client_write) = std::io::pipe().unwrap();
        let server_root = src_root.clone();
        let server = std::thread::spawn(move || {
            wire::serve(&server_root, &mut server_read, &mut server_write)
        });
        let client = WireClient::handshake(client_read, client_write).unwrap();

        let dst = Repo::init(&dst_root).unwrap();
        {
            let store_arc = dst.vfs().store();
            let mut store = store_arc.lock().unwrap();
            transfer_objects(&dst.layout, &client, &mut store, &[tip], &[], None).unwrap();
        }
        client.bye().unwrap();
        drop(client);
        server.join().unwrap().unwrap();

        assert_eq!(
            dst.sig_status(&tip, &trust).unwrap(),
            SigStatus::Trusted("alice".to_string())
        );

        drop(src);
        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    fn tmp_dir_is_empty(layout: &crate::layout::Layout) -> bool {
        match std::fs::read_dir(layout.tmp_dir()) {
            Ok(mut entries) => entries.next().is_none(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => panic!("unexpected error reading .sc/tmp: {e}"),
        }
    }

    /// P25 final-review fix: `transfer_objects` (the client-side fetch/clone
    /// ingestion path) used to destream the whole pack into a `Vec<u8>`
    /// before a non-streaming `parse_pack` — unbounded client RAM on the
    /// dominant large-clone scenario. It now spills through a guarded temp
    /// file and `ingest_pack_file`, the same bounded two-pass machinery the
    /// server and the ssh wire already use. Driven over the real chunked
    /// wire (`WireClient`/`wire::serve`, mirroring
    /// `signatures_ride_ssh_transport`) so this exercises the actual client
    /// code path a real `ssh://` clone/fetch takes, not just `LocalTransport`.
    /// Asserts: every object lands with the right id, AND the client's
    /// `.sc/tmp` is empty afterward (peak-RAM boundedness isn't directly
    /// observable from a test, but zero residue is the same "spilled and
    /// cleaned up, not buffered in a `Vec`" signature the sibling
    /// zero-residue tests use).
    #[test]
    fn fetch_client_ingests_via_tempfile_zero_residue() {
        use crate::stdio_transport::WireClient;
        use crate::wire;

        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-fetchtmp-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-fetchtmp-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);
        std::fs::create_dir_all(&src_root).unwrap();

        let src = Repo::init(&src_root).unwrap();
        std::fs::write(src_root.join("a.txt"), b"one").unwrap();
        let c1 = src.commit("t", "c1").unwrap();
        std::fs::write(src_root.join("a.txt"), b"two").unwrap();
        let c2 = src.commit("t", "c2").unwrap();

        let (client_read, mut server_write) = std::io::pipe().unwrap();
        let (mut server_read, client_write) = std::io::pipe().unwrap();
        let server_root = src_root.clone();
        let server = std::thread::spawn(move || {
            wire::serve(&server_root, &mut server_read, &mut server_write)
        });
        let client = WireClient::handshake(client_read, client_write).unwrap();

        let dst = Repo::init(&dst_root).unwrap();
        {
            let store_arc = dst.vfs().store();
            let mut store = store_arc.lock().unwrap();
            transfer_objects(dst.layout(), &client, &mut store, &[c2], &[], None).unwrap();
            assert!(
                store.contains(&c1),
                "c1 must have landed (ancestor of the want)"
            );
            assert!(store.contains(&c2), "c2 (the want) must have landed");
        }
        client.bye().unwrap();
        drop(client);
        server.join().unwrap().unwrap();

        assert!(
            tmp_dir_is_empty(dst.layout()),
            "client's .sc/tmp must be empty after a successful fetch — spilled temp pack file \
             must be cleaned up, not left as residue"
        );

        drop(src);
        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    /// P25 final-review fix, push side: `Repo::push` used to collect every
    /// missing object's encoded bytes into a `Vec<(ObjectId, Vec<u8>)>` and
    /// call `build_pack` fully in RAM — roughly two full pack images resident
    /// (the `send` Vec plus `build_pack`'s output). It now collects only ids
    /// and streams the pack to a guarded temp file one object at a time via
    /// `transport::write_ids_to_temp_pack`, then hands an opened `File`
    /// reader to `transport.put_pack`. A plain local-path remote already
    /// dispatches through the real `Transport` trait (`LocalTransport`, the
    /// same seam an `ssh://` remote's `StdioTransport` implements) so this
    /// exercises the actual `Repo::push` client code, not a bypass.
    #[test]
    fn push_client_builds_via_tempfile_zero_residue() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-pushtmp-src-{pid}"));
        let remote_root = std::env::temp_dir().join(format!("scl-pushtmp-remote-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&remote_root);
        std::fs::create_dir_all(&src_root).unwrap();

        // The "remote" is itself a full repo (push needs a repo with a valid
        // .sc/ to fast-forward-update refs into) that the pusher pushes to
        // over a plain local path — exercising `Repo::push`'s real client code.
        let remote = Repo::init(&remote_root).unwrap();
        std::fs::write(remote_root.join("seed.txt"), b"seed").unwrap();
        let seed = remote.commit("t", "seed").unwrap();
        drop(remote);

        let pusher = Repo::clone_to(&remote_root, &src_root).unwrap();
        std::fs::write(src_root.join("a.txt"), b"one").unwrap();
        let c1 = pusher.commit("t", "c1").unwrap();

        let pushed_tip = pusher.push("origin").unwrap();
        assert_eq!(pushed_tip, c1);

        // Every object the pusher sent must be present on the remote.
        let remote_reopened = Repo::open(&remote_root).unwrap();
        {
            let store_arc = remote_reopened.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                store.contains(&seed),
                "pre-existing remote object must still be present"
            );
            assert!(
                store.contains(&c1),
                "pushed commit must have landed on the remote"
            );
        }
        assert_eq!(remote_reopened.head_tip().unwrap(), Some(c1));

        assert!(
            tmp_dir_is_empty(pusher.layout()),
            "pusher's own .sc/tmp must be empty after a successful push — the guarded temp pack \
             file built via write_ids_to_temp_pack must be cleaned up, not left as residue"
        );

        drop(pusher);
        drop(remote_reopened);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&remote_root).unwrap();
    }

    #[test]
    fn clone_url_with_plain_path_matches_clone_to() {
        let pid = std::process::id();
        let src = std::env::temp_dir().join(format!("scl-cloneurl-src-{pid}"));
        let dst = std::env::temp_dir().join(format!("scl-cloneurl-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
        std::fs::create_dir_all(&src).unwrap();

        let repo = Repo::init(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"one").unwrap();
        let tip = repo.commit("t", "c1").unwrap();

        let cloned = Repo::clone_url(src.to_str().unwrap(), &dst).unwrap();
        assert_eq!(cloned.head_tip().unwrap(), Some(tip));
        assert_eq!(std::fs::read(dst.join("a.txt")).unwrap(), b"one");
        // origin records the URL string verbatim.
        assert_eq!(
            cloned.remotes().unwrap(),
            vec![("origin".to_string(), src.to_str().unwrap().to_string())]
        );

        std::fs::remove_dir_all(&src).unwrap();
        std::fs::remove_dir_all(&dst).unwrap();
    }

    // ── P27 Task 4: `sc clone --filter` + `.sc/promisor` + `sc backfill` +
    // partial-clone push round-trip. ──

    /// Build a repo at `root` with `src/a.txt` and `docs/b.txt`, each in
    /// their own subtree, and one commit. Returns (repo, tip, docs blob id,
    /// docs subTREE id — the root's `docs` entry id, comparable without
    /// ever loading the tree itself, which is what a partial-clone
    /// verification needs since that tree may be gapped on the dst side).
    fn tmp_repo_with_src_and_docs(root: &std::path::Path) -> (Repo, ObjectId, ObjectId, ObjectId) {
        std::fs::create_dir_all(root).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("docs")).unwrap();
        let repo = Repo::init(root).unwrap();
        std::fs::write(root.join("src/a.txt"), b"src-one").unwrap();
        std::fs::write(root.join("docs/b.txt"), b"docs-one").unwrap();
        let tip = repo.commit("t", "c1").unwrap();

        let store_arc = repo.vfs().store();
        let mut store = store_arc.lock().unwrap();
        let snap = store.get_snapshot(&tip).unwrap();
        let root_tree = store.get_tree(&snap.root).unwrap();
        let docs_tree_id = root_tree.get("docs").unwrap().id;
        let docs_tree = store.get_tree(&docs_tree_id).unwrap();
        let docs_blob_id = docs_tree.get("b.txt").unwrap().id;
        drop(store);
        (repo, tip, docs_blob_id, docs_tree_id)
    }

    #[test]
    fn partial_clone_omits_out_of_filter_objects() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-pclone-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-pclone-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);

        let (src, tip, docs_blob_id, _docs_tree_id) = tmp_repo_with_src_and_docs(&src_root);
        let src_blob_id = {
            let store_arc = src.vfs().store();
            let mut store = store_arc.lock().unwrap();
            let snap = store.get_snapshot(&tip).unwrap();
            let root_tree = store.get_tree(&snap.root).unwrap();
            let src_tree_id = root_tree.get("src").unwrap().id;
            let src_tree = store.get_tree(&src_tree_id).unwrap();
            src_tree.get("a.txt").unwrap().id
        };

        let dst = Repo::clone_url_filtered(
            src_root.to_str().unwrap(),
            &dst_root,
            Some(&["src/".to_string()]),
        )
        .unwrap();

        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                store.contains(&src_blob_id),
                "in-filter src/ blob must be present"
            );
            assert!(
                !store.contains(&docs_blob_id),
                "out-of-filter docs/ blob must NOT be present"
            );
        }

        let promisor = dst
            .promisor()
            .unwrap()
            .expect(".sc/promisor must exist after a filtered clone");
        assert_eq!(promisor.origin, src_root.to_str().unwrap());
        assert_eq!(promisor.prefixes(), &["src/".to_string()]);

        let sparse = dst.sparse_spec().unwrap();
        assert_eq!(sparse.prefixes(), &["src/".to_string()]);

        // The working tree only materialized the in-filter subtree.
        assert!(dst_root.join("src/a.txt").exists());
        assert!(!dst_root.join("docs/b.txt").exists());

        drop(src);
        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    #[test]
    fn partial_clone_commit_and_push_round_trips() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-pcpush-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-pcpush-dst-{pid}"));
        let full_root = std::env::temp_dir().join(format!("scl-pcpush-full-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);
        let _ = std::fs::remove_dir_all(&full_root);

        let (src, _tip, _docs_blob_id, docs_tree_id) = tmp_repo_with_src_and_docs(&src_root);
        drop(src);

        let dst = Repo::clone_url_filtered(
            src_root.to_str().unwrap(),
            &dst_root,
            Some(&["src/".to_string()]),
        )
        .unwrap();

        // Edit the in-filter file and commit. The docs/ subtree is carried
        // forward by id (P27 Task 4's `graft_out_of_sparse`, built on P24/P15
        // carry-by-id discipline) without ever reading the gapped docs/
        // object — this repo's store never held (and still doesn't hold) the
        // docs/ tree or blob object at all.
        std::fs::write(dst_root.join("src/a.txt"), b"src-two").unwrap();
        let new_tip = dst.commit("t", "c2").unwrap();

        // The new snapshot's root tree must still reference the ORIGINAL
        // docs/ subtree id byte-identically — the commit never touched the
        // gap. Compared at the root-entry level only (never loading the docs
        // tree itself, which stays gapped on this partial clone).
        {
            let store_arc = dst.vfs().store();
            let mut store = store_arc.lock().unwrap();
            let new_snap = store.get_snapshot(&new_tip).unwrap();
            let new_root_tree = store.get_tree(&new_snap.root).unwrap();
            let new_docs_entry_id = new_root_tree.get("docs").unwrap().id;
            assert_eq!(
                new_docs_entry_id, docs_tree_id,
                "the grafted docs/ entry must reference the original subtree id byte-identically"
            );
            assert!(
                !store.contains(&docs_tree_id),
                "the docs/ subtree must still be a gap after commit — carry-by-id must never \
                 have read (and thus never re-put) it"
            );
        }

        // Push back to origin — this must not NotFound on the gapped docs/
        // subtree (the P27 Task 4 push fix: a filtered reachability walk
        // when this repo is a partial clone).
        dst.push("origin").unwrap();

        // A full clone of the origin sees the src/ edit AND the intact docs/.
        let full = Repo::clone_url(src_root.to_str().unwrap(), &full_root).unwrap();
        assert_eq!(full.head_tip().unwrap(), Some(new_tip));
        assert_eq!(
            std::fs::read(full_root.join("src/a.txt")).unwrap(),
            b"src-two"
        );
        assert_eq!(
            std::fs::read(full_root.join("docs/b.txt")).unwrap(),
            b"docs-one"
        );

        drop(dst);
        drop(full);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
        std::fs::remove_dir_all(&full_root).unwrap();
    }

    #[test]
    fn partial_commit_preserves_out_of_filter_protected_wraps() {
        // C1 (P27 Task 4 review, Critical): a commit on a partial clone that
        // only touches in-filter paths must not strip the wrapped DEKs of
        // out-of-filter PROTECTED files — the graft carries the docs/
        // subtree forward by id, so its ciphertext blob never went through
        // the encrypt-or-carry loop that feeds `fresh_wrapped`, and the old
        // (pre-fix) `reuse_prior_wraps` rebuild silently dropped its wraps.
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-pcwrap-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-pcwrap-dst-{pid}"));
        let full_root = std::env::temp_dir().join(format!("scl-pcwrap-full-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);
        let _ = std::fs::remove_dir_all(&full_root);

        std::fs::create_dir_all(src_root.join("src")).unwrap();
        std::fs::create_dir_all(src_root.join("docs")).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let src = Repo::init(&src_root).unwrap();
        std::fs::write(src_root.join("src/a.txt"), b"src-one").unwrap();
        src.protect("docs/", std::slice::from_ref(&alice_pk), None)
            .unwrap();
        std::fs::write(src_root.join("docs/secret.txt"), b"docs-secret").unwrap();
        src.commit("t", "c1").unwrap();

        let docs_blob_id = {
            let store_arc = src.vfs().store();
            let mut store = store_arc.lock().unwrap();
            let tip = src.head_tip().unwrap().unwrap();
            let snap = store.get_snapshot(&tip).unwrap();
            let root_tree = store.get_tree(&snap.root).unwrap();
            let docs_tree_id = root_tree.get("docs").unwrap().id;
            let docs_tree = store.get_tree(&docs_tree_id).unwrap();
            let id = docs_tree.get("secret.txt").unwrap().id;
            assert!(
                snap.protection.wrapped.contains_key(&id),
                "docs/secret.txt must be wrapped at the src tip"
            );
            id
        };
        drop(src);

        let dst = Repo::clone_url_filtered(
            src_root.to_str().unwrap(),
            &dst_root,
            Some(&["src/".to_string()]),
        )
        .unwrap();

        std::fs::write(dst_root.join("src/a.txt"), b"src-two").unwrap();
        let new_tip = dst.commit("t", "c2").unwrap();

        {
            let store_arc = dst.vfs().store();
            let mut store = store_arc.lock().unwrap();
            let new_snap = store.get_snapshot(&new_tip).unwrap();
            assert!(
                new_snap.protection.wrapped.contains_key(&docs_blob_id),
                "C1: new snapshot must still carry the out-of-filter docs/ ciphertext's wrapped DEK"
            );
            assert!(
                crate::protect::matching_prefix(&new_snap.protection, "docs/secret.txt").is_some(),
                "C1: the docs/ protection rule must survive a partial commit"
            );
        }

        dst.push("origin").unwrap();

        let full = Repo::clone_url(src_root.to_str().unwrap(), &full_root).unwrap();
        assert_eq!(full.head_tip().unwrap(), Some(new_tip));
        let branch = crate::refs::current_branch(full.layout()).unwrap();
        let skipped = full.switch_with_identity(&branch, Some(&alice_sk)).unwrap();
        assert!(
            skipped.is_empty(),
            "alice's identity must decrypt docs/secret.txt after push + full clone, skipped: {skipped:?}"
        );
        assert_eq!(
            std::fs::read(full_root.join("docs/secret.txt")).unwrap(),
            b"docs-secret",
            "C1: a full clone must still be able to decrypt docs/secret.txt under alice's identity"
        );

        drop(dst);
        drop(full);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
        std::fs::remove_dir_all(&full_root).unwrap();
    }

    #[test]
    fn partial_commit_refuses_content_under_gapped_path() {
        // I1 (P27 Task 4 review, Important): `read_worktree` scans the whole
        // disk tree with no regard for the sparse/filter spec, so a file
        // written under a gapped (never-fetched) subtree is picked up into
        // the built tree — the id-only graft must not silently discard it
        // by overwriting that subtree wholesale with the parent's untouched
        // id. It must refuse loudly instead.
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-gapwrite-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-gapwrite-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);

        let (src, _tip, _docs_blob_id, _docs_tree_id) = tmp_repo_with_src_and_docs(&src_root);
        drop(src);

        let dst = Repo::clone_url_filtered(
            src_root.to_str().unwrap(),
            &dst_root,
            Some(&["src/".to_string()]),
        )
        .unwrap();

        // docs/ was never materialized on this partial clone (it's gapped),
        // but nothing stops a caller from writing there directly.
        std::fs::create_dir_all(dst_root.join("docs")).unwrap();
        std::fs::write(dst_root.join("docs/b.txt"), b"clobbered-by-mistake").unwrap();

        let err = dst.commit("t", "oops").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("docs") && msg.contains("backfill"),
            "I1: committing content under a gapped path must refuse clearly and point at \
             `sc backfill`, got: {msg}"
        );

        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    #[test]
    fn backfill_makes_out_of_filter_present() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-backfill-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-backfill-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);

        let (src, _tip, docs_blob_id, _docs_tree_id) = tmp_repo_with_src_and_docs(&src_root);
        drop(src);

        let dst = Repo::clone_url_filtered(
            src_root.to_str().unwrap(),
            &dst_root,
            Some(&["src/".to_string()]),
        )
        .unwrap();
        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                !store.contains(&docs_blob_id),
                "docs/ must be gapped before backfill"
            );
        }

        dst.backfill(&["docs/".to_string()]).unwrap();

        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                store.contains(&docs_blob_id),
                "docs/ blob must be present after backfill"
            );
        }

        let promisor = dst.promisor().unwrap().unwrap();
        assert_eq!(
            promisor.prefixes(),
            &["src/".to_string(), "docs/".to_string()]
        );

        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    #[test]
    fn backfill_after_local_commit_works() {
        // I2 (P27 Task 4 review, Important): backfill's `wants` must be
        // tips the ORIGIN can resolve. A local commit made after the clone
        // (never pushed) produces a snapshot id the origin has never seen —
        // using local branch heads as `wants` (the pre-fix behavior) makes
        // `get_pack`'s tip walk fail on the origin. The out-of-filter
        // subtree being backfilled is unchanged since clone time, so any
        // tip the origin is known to have (recorded in
        // `refs/remotes/origin/*`) already reaches it.
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-backfilllocal-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-backfilllocal-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);

        let (src, _tip, docs_blob_id, _docs_tree_id) = tmp_repo_with_src_and_docs(&src_root);
        drop(src);

        let dst = Repo::clone_url_filtered(
            src_root.to_str().unwrap(),
            &dst_root,
            Some(&["src/".to_string()]),
        )
        .unwrap();

        // Edit + commit locally — do NOT push. The origin has never seen
        // this new snapshot id.
        std::fs::write(dst_root.join("src/a.txt"), b"src-local-edit").unwrap();
        dst.commit("t", "local-only").unwrap();

        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                !store.contains(&docs_blob_id),
                "docs/ must be gapped before backfill"
            );
        }

        dst.backfill(&["docs/".to_string()]).unwrap();

        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                store.contains(&docs_blob_id),
                "I2: docs/ blob must be present after backfill, even after a local unpushed commit"
            );
        }

        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    #[test]
    fn backfill_requires_at_least_one_prefix() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-backfillarity-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-backfillarity-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);

        let (src, _tip, _docs_blob_id, _docs_tree_id) = tmp_repo_with_src_and_docs(&src_root);
        drop(src);

        let dst = Repo::clone_url_filtered(
            src_root.to_str().unwrap(),
            &dst_root,
            Some(&["src/".to_string()]),
        )
        .unwrap();

        let err = dst.backfill(&[]).unwrap_err();
        assert!(
            err.to_string().contains("at least one prefix"),
            "backfill with zero prefixes must error, got: {err}"
        );

        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    #[test]
    fn backfill_on_full_clone_errors() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-backfillfull-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-backfillfull-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);
        std::fs::create_dir_all(&src_root).unwrap();

        let repo = Repo::init(&src_root).unwrap();
        std::fs::write(src_root.join("a.txt"), b"one").unwrap();
        repo.commit("t", "c1").unwrap();
        drop(repo);

        let dst = Repo::clone_url(src_root.to_str().unwrap(), &dst_root).unwrap();
        assert!(
            dst.promisor().unwrap().is_none(),
            "a full clone must have no .sc/promisor"
        );

        let err = dst.backfill(&["docs/".to_string()]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("not a partial clone"),
            "backfill on a full clone must error clearly, got: {msg}"
        );

        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    /// P27 final review I2: `sc backfill --all` is the escape hatch a plain
    /// prefix-scoped `sc backfill` cannot be — even backfilling EVERY
    /// prefix in the repo never removed `.sc/promisor`, so merge stayed
    /// refused forever. `backfill_all` must fetch the whole remaining
    /// closure, remove the marker, and leave the repo able to merge a
    /// local branch that touches the formerly out-of-filter subtree.
    #[test]
    fn backfill_all_removes_promisor_and_unblocks_merge() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-backfillall-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-backfillall-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);

        let (src, _tip, docs_blob_id, _docs_tree_id) = tmp_repo_with_src_and_docs(&src_root);
        drop(src);

        let dst = Repo::clone_url_filtered(
            src_root.to_str().unwrap(),
            &dst_root,
            Some(&["src/".to_string()]),
        )
        .unwrap();
        assert!(
            dst.promisor().unwrap().is_some(),
            "must start as a partial clone"
        );
        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                !store.contains(&docs_blob_id),
                "docs/ must be gapped before backfill --all"
            );
        }

        dst.backfill_all().unwrap();

        assert!(
            dst.promisor().unwrap().is_none(),
            ".sc/promisor must be gone after backfill --all: this is now a full clone"
        );
        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                store.contains(&docs_blob_id),
                "docs/ blob must be present after backfill --all"
            );
        }

        // `.sc/promisor` is gone, but `.sc/sparse` (a separate, P24
        // mechanism) still narrows the working tree to `src/` — widen it
        // now that the object closure is genuinely complete, so `docs/`
        // materializes on disk.
        dst.disable_sparse(None).unwrap();
        assert!(
            dst_root.join("docs/b.txt").exists(),
            "docs/ must materialize once sparse is disabled"
        );

        // The escape hatch's whole point: a real merge that touches the
        // formerly out-of-filter `docs/` subtree now works, where it was
        // refused as `PartialCloneUnsupported` before.
        dst.branch("feature").unwrap();
        dst.switch("feature").unwrap();
        std::fs::write(dst_root.join("docs/b.txt"), b"docs-edited-on-feature").unwrap();
        dst.commit("t", "feature edit").unwrap();
        dst.switch("main").unwrap();
        std::fs::write(dst_root.join("src/a.txt"), b"src-edited-on-main").unwrap();
        dst.commit("t", "main edit").unwrap();
        dst.merge("feature", "t").unwrap();

        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    #[test]
    fn backfill_all_on_full_clone_errors() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-backfillallfull-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-backfillallfull-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);
        std::fs::create_dir_all(&src_root).unwrap();

        let repo = Repo::init(&src_root).unwrap();
        std::fs::write(src_root.join("a.txt"), b"one").unwrap();
        repo.commit("t", "c1").unwrap();
        drop(repo);

        let dst = Repo::clone_url(src_root.to_str().unwrap(), &dst_root).unwrap();
        let err = dst.backfill_all().unwrap_err();
        assert!(
            err.to_string().contains("not a partial clone"),
            "backfill --all on a full clone must error clearly, got: {err}"
        );

        drop(dst);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }

    /// Loopback `sc+http://` server standing in for `sc serve --http`
    /// (mirrors `http_transport::tests::spawn_loopback_server`, duplicated
    /// here rather than exposed `pub(crate)` across modules for one test).
    fn spawn_backfill_http_server(root: std::path::PathBuf) -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || loop {
            let (sock, _addr) = match listener.accept() {
                Ok(x) => x,
                Err(_) => return,
            };
            let mut reader = std::io::BufReader::new(sock.try_clone().unwrap());
            let mut sock = sock;
            let _target = match crate::http_transport::read_client_opening(&mut reader) {
                Ok(t) => t,
                Err(_) => return,
            };
            crate::http_transport::write_status(&mut sock, 200).unwrap();
            if crate::wire::serve(&root, &mut reader, &mut sock).is_err() {
                return;
            }
        });
        (port, handle)
    }

    /// Partial clone + backfill driven over the real `sc+http://` loopback
    /// transport (P26), not just a local path — proves Task 3's filtered
    /// `get_pack` and this task's `.sc/promisor`/backfill wiring both work
    /// over the wire, not only `LocalTransport`.
    #[test]
    fn partial_clone_and_backfill_over_http_loopback() {
        let pid = std::process::id();
        let src_root = std::env::temp_dir().join(format!("scl-pclonehttp-src-{pid}"));
        let dst_root = std::env::temp_dir().join(format!("scl-pclonehttp-dst-{pid}"));
        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);

        let (src, _tip, docs_blob_id, _docs_tree_id) = tmp_repo_with_src_and_docs(&src_root);

        let (port, server) = spawn_backfill_http_server(src_root.clone());
        let url = format!("sc+http://127.0.0.1:{port}/repo");

        let dst = Repo::clone_url_filtered(&url, &dst_root, Some(&["src/".to_string()])).unwrap();
        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                !store.contains(&docs_blob_id),
                "docs/ must be gapped over http too"
            );
        }

        dst.backfill(&["docs/".to_string()]).unwrap();
        {
            let store_arc = dst.vfs().store();
            let store = store_arc.lock().unwrap();
            assert!(
                store.contains(&docs_blob_id),
                "docs/ must be backfilled over http too"
            );
        }

        drop(dst);
        drop(src);
        // The loopback server loops accepting connections until one of the
        // per-connection calls errors (e.g. EOF on shutdown) — dropping the
        // repos above doesn't stop it, so just detach rather than join.
        drop(server);
        std::fs::remove_dir_all(&src_root).unwrap();
        std::fs::remove_dir_all(&dst_root).unwrap();
    }
}
