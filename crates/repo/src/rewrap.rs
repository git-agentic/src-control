//! `sc rewrap` (P17): one-commit bulk cutover of every secret and protected
//! blob at the tip to the current recipient/escrow sets. Composes the P11
//! rotate machinery (secrets) and the P7 grant-style wrap lookup (paths);
//! skip-and-report semantics — see ADR-0027 for why not all-or-nothing.

use scl_core::{Object, ObjectId, WrappedKey};
use scl_crypto::{PublicKey, SecretKey};

use crate::error::{Error, Result};
use crate::repo::Repo;

/// What a `rewrap` run did (or would do, on dry-run).
#[derive(Debug)]
pub struct RewrapReport {
    pub secrets_rewrapped: Vec<String>,
    pub blobs_rewrapped: usize,
    /// Protected blobs sealed by an older release or under another rule
    /// (ADR-0078), re-sealed under a fresh DEK and id.
    pub blobs_resealed: usize,
    /// Already-randomized protected blobs re-sealed under a fresh DEK because
    /// the run asked to rotate (`rewrap_with` / `sc rewrap --rotate`).
    pub blobs_rotated: usize,
    /// (entry label e.g. "secret DB_PASS" / "path secret/db.txt", reason)
    pub skipped: Vec<(String, String)>,
    /// The commit id; None on --dry-run or when nothing needed rewrapping.
    pub commit: Option<ObjectId>,
}

impl Repo {
    /// Re-seal every secret (fresh DEK, current recipients + escrow) and
    /// replace every protected blob's wrap list (rule's granted set + escrow)
    /// at the tip, as ONE commit and ONE oplog record. Entries `identity`
    /// cannot open are skipped and reported. Still-convergent (pre-P33)
    /// protected blobs are eagerly upgraded while we're here: decrypted with
    /// the unwrapped DEK, re-sealed for their path (`encrypt_path_bound`),
    /// and the tree entry retargeted to the new ciphertext id with the
    /// `RANDOMIZED` perms bit — so the root tree changes exactly when an
    /// upgrade happened. Randomized blobs from before path binding are upgraded
    /// the same way (ADR-0078). Once every entry is bound the run is
    /// policy/registry-only again and the root tree id is untouched (the P17
    /// property). Cuts the LIVE TIP only — history keeps old wraps, old
    /// convergent ciphertext, and old secret objects (content addressing;
    /// same boundary as rotation, ADR-0019).
    pub fn rewrap(
        &self,
        identity: &SecretKey,
        escrows: &[PublicKey],
        known_keys: &[PublicKey],
        dry_run: bool,
    ) -> Result<RewrapReport> {
        self.rewrap_with(identity, escrows, known_keys, dry_run, false)
    }

    /// [`Repo::rewrap`] with `rotate`: also re-seal every already-randomized
    /// protected blob under a FRESH DEK (the protected-path analogue of
    /// `sc secret rotate`, ADR-0051). A plain rewrap replaces wrap lists only,
    /// so a recipient revoked earlier who kept an old wrap can still open the
    /// tip's ciphertext; rotating makes that ciphertext unreadable to them. It
    /// changes ciphertext ids, so the root tree changes. History is untouched
    /// (rotation is not erasure).
    pub fn rewrap_with(
        &self,
        identity: &SecretKey,
        escrows: &[PublicKey],
        known_keys: &[PublicKey],
        dry_run: bool,
        rotate: bool,
    ) -> Result<RewrapReport> {
        self.rewrap_allowing(identity, escrows, known_keys, dry_run, rotate, &[])
    }

    /// Remove protected files that do not belong where they are: sealed by an
    /// older release, or under a narrower rule that is gone. A commit cannot do
    /// this, since it takes an absent protected file for one it may not read. The
    /// checked-out copy goes too, or the next commit would seal it here.
    pub fn drop_unbound(&self, identity: &SecretKey, paths: &[String]) -> Result<ObjectId> {
        self.refuse_on_private("sc rewrap --drop-unbound")?;
        self.refuse_on_partial("sc rewrap --drop-unbound")?;
        self.guard_states()?;
        let tip = self.head_tip()?.ok_or(Error::Unborn)?;
        let snap = self.snapshot(&tip)?;
        let mut protection = snap.protection;
        let mut files = Vec::new();
        let mut copies = Vec::new();
        {
            let arc = self.store_arc();
            let mut store = arc.lock().unwrap();
            let mut entries = crate::worktree::tree_file_entries_with_perms(&mut store, snap.root)?;
            for path in paths {
                let shown = scl_core::sanitize_display_line(path);
                let Some((id, _, perms)) = entries.remove(path) else {
                    return Err(Error::InvalidArgument(format!(
                        "no file {shown} at the tip"
                    )));
                };
                let Object::Blob(sealed) = store.get(&id)? else {
                    return Err(Error::CorruptObject(id));
                };
                let rule = crate::protect::matching_prefix(&protection, path);
                // A reader can also tell a file that was sealed for another path.
                let foreign = || {
                    let deks: Vec<_> = protection
                        .wrapped
                        .get(&id)
                        .into_iter()
                        .flatten()
                        .filter_map(|w| scl_crypto::unwrap_dek_with(w, identity).ok())
                        .collect();
                    !deks.is_empty()
                        && deks
                            .iter()
                            .all(|dek| scl_crypto::open_path(&sealed, dek, path).is_err())
                };
                if perms & scl_core::PROTECTED == 0
                    || (crate::protect::bound_problem(&sealed, path, rule).is_none() && !foreign())
                {
                    return Err(Error::InvalidArgument(format!(
                        "{shown} belongs where it is, so it is not removed this way"
                    )));
                }
                let full = crate::worktree::safe_join(&self.layout().root, path)?;
                match std::fs::symlink_metadata(&full) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                    Ok(meta) => {
                        let plain = crate::worktree::decrypt_protected(
                            &sealed,
                            &id,
                            &protection,
                            Some(identity),
                            path,
                        );
                        if crate::worktree::under_symlink(&self.layout().root, path)
                            || !meta.is_file()
                            || plain.is_none_or(|p| {
                                std::fs::read(&full).ok().as_deref() != Some(&p[..])
                            })
                        {
                            return Err(Error::InvalidArgument(format!(
                                "{shown} on disk is not the checked-out copy; move it away first"
                            )));
                        }
                        copies.push(full);
                    }
                }
                if !entries.values().any(|e| e.0 == id) {
                    protection.wrapped.remove(&id);
                }
            }
            for (path, (id, mode, perms)) in entries {
                let Object::Blob(bytes) = store.get(&id)? else {
                    return Err(Error::CorruptObject(id));
                };
                files.push((path, bytes.to_vec(), mode, perms));
            }
        }
        let root = self.vfs.write_tree_with_perms(&files)?;
        // Before the ref moves: an absent protected file is carried, but a copy
        // left behind would be sealed again.
        for copy in copies {
            std::fs::remove_file(copy)?;
        }
        // A new file at the path must not be judged by the one removed.
        let mut cache = self.open_protected_cache()?;
        for path in paths {
            cache.forget(path);
        }
        cache.save_best_effort();
        let head = crate::refs::current_branch(self.layout())?;
        let id = self.commit_snapshot(
            root,
            vec![tip],
            snap.secrets,
            protection,
            "system",
            &format!("remove {} protected file(s)", paths.len()),
        )?;
        crate::oplog::record(
            self.layout(),
            "rewrap --drop-unbound",
            &head,
            &head,
            &[(head.clone(), Some(tip), Some(id))],
        )?;
        Ok(id)
    }

    /// [`Repo::rewrap_with`] where `allow` names files or directories sealed before
    /// path binding that the caller checked. A writer without keys can have moved
    /// such a file, so it is otherwise skipped (ADR-0078).
    pub fn rewrap_allowing(
        &self,
        identity: &SecretKey,
        escrows: &[PublicKey],
        known_keys: &[PublicKey],
        dry_run: bool,
        rotate: bool,
        allow: &[String],
    ) -> Result<RewrapReport> {
        self.refuse_on_private("sc rewrap")?;
        self.refuse_on_partial("sc rewrap")?;
        // Refuse mid-merge/mid-pick: completion unions the OLD wraps back in
        // over rewrap's cutover, silently resurrecting a stripped recipient
        // at the tip (final-review I1). Checked even on --dry-run — a
        // dry-run report computed against a state that's about to be
        // unioned away would be just as misleading as a real commit.
        if crate::merge_state::in_progress(self.layout()) {
            return Err(Error::MergeInProgress);
        }
        if crate::pick_state::in_progress(self.layout()) {
            return Err(Error::PickInProgress);
        }
        if crate::rebase_state::in_progress(self.layout()) {
            return Err(Error::RebaseInProgress);
        }
        let tip = self.head_tip()?.ok_or(Error::Unborn)?;
        let snap = self.snapshot(&tip)?;
        let mut skipped: Vec<(String, String)> = Vec::new();
        // Wraps minted here come from repository data (wrap labels, rules), so
        // an entry whose target set holds a key this clone never accepted is
        // skipped, not sealed (ADR-0059). The escrow set passed in is local. The
        // record loads at the first entry that wraps anything, so a rewrap with
        // nothing to wrap does not depend on it being readable.
        let mut accepted: Option<crate::accepted::Accepted> = None;

        // ---- Secrets half: fresh-DEK reseal to current set + escrow. ----
        let mut registry = snap.secrets.clone();
        let mut secrets_rewrapped = Vec::new();
        let mut new_secret_objs: Vec<(String, Object)> = Vec::new();
        for (name, sid) in registry.clone() {
            let secret = {
                let arc = self.store_arc();
                let obj = arc.lock().unwrap().get(&sid)?;
                match obj {
                    Object::Secret(s) => s,
                    _ => {
                        skipped.push((
                            format!("secret {name}"),
                            "registry entry is not a secret".into(),
                        ));
                        continue;
                    }
                }
            };
            // The secret is sealed under its own name and the AEAD binds it. An
            // entry registered under another name would be approved here by the
            // registry name and resealed under the sealed one, so it is skipped
            // (as `secret_rotate` refuses it) before anything is opened.
            if secret.name != name {
                skipped.push((
                    format!("secret {name}"),
                    format!(
                        "registry entry points at a secret sealed as {:?}; \
                         rotate it with --value instead",
                        secret.name
                    ),
                ));
                continue;
            }
            // Resolve current recipient ids to pubkeys from the known pool.
            let mut targets: Vec<PublicKey> = Vec::new();
            let mut unresolvable = None;
            for w in &secret.wrapped_keys {
                match known_keys
                    .iter()
                    .find(|k| k.recipient_id().as_str() == w.recipient_id)
                {
                    Some(pk) => {
                        if !targets
                            .iter()
                            .any(|t| t.recipient_id() == pk.recipient_id())
                        {
                            targets.push(pk.clone());
                        }
                    }
                    None => {
                        unresolvable = Some(w.recipient_id.clone());
                        break;
                    }
                }
            }
            if let Some(rid) = unresolvable {
                skipped.push((
                    format!("secret {name}"),
                    format!("recipient id {rid} not resolvable to a public key (add to recipients.toml)"),
                ));
                continue;
            }
            let targets = crate::secrets::append_dedup(targets, escrows);
            let value = match scl_crypto::open(&secret, identity) {
                Ok(v) => v,
                Err(_) => {
                    skipped.push((
                        format!("secret {name}"),
                        "identity cannot open this secret".into(),
                    ));
                    continue;
                }
            };
            // A secret opens, so it gets a fresh seal: that is a wrap to every
            // target, and the record is read now.
            if accepted.is_none() {
                accepted = Some(self.accepted()?.with_escrow(escrows));
            }
            let pending = accepted
                .as_ref()
                .expect("loaded above")
                .unaccepted(&crate::accepted::secret_scope(&name), &targets);
            if !pending.is_empty() {
                skipped.push((
                    format!("secret {name}"),
                    crate::accepted::describe_inline(&pending),
                ));
                continue;
            }
            crate::secrets::require_recipients(&targets)?;
            if dry_run {
                secrets_rewrapped.push(name);
                continue;
            }
            let sealed = scl_crypto::seal(&secret.name, &value, &targets);
            new_secret_objs.push((name, Object::Secret(sealed)));
        }

        // ---- Paths half: replace wrap lists with granted + escrow; eagerly
        // upgrade still-convergent (pre-P33) blobs to randomized. ----
        let mut protection = snap.protection.clone();
        let mut blobs_rewrapped = 0usize;
        let mut blobs_resealed = 0usize;
        let mut blobs_rotated = 0usize;
        // path -> (new blob id, new perms) for eagerly-upgraded entries; the
        // commit tail rebuilds the root iff this is non-empty.
        let mut retargets: std::collections::BTreeMap<String, (ObjectId, u8)> =
            std::collections::BTreeMap::new();
        // Old convergent blob ids some path upgraded FROM. Their wrap-map
        // entries are removed only AFTER the loop, and only if no tree entry
        // still references them (review Critical): two paths can share ONE
        // convergent blob id (pre-P33 dedup of identical plaintext), and
        // removing the shared entry inside the loop stripped the wraps out
        // from under the second path — it was then skipped with "no wrapped
        // DEKs recorded for blob" and left pointing at a wrap-orphaned blob
        // at the tip: silent access loss no re-run could repair.
        let mut upgraded_from: std::collections::BTreeSet<ObjectId> =
            std::collections::BTreeSet::new();
        // Main-tree protected cache: recording (path, plaintext, new id) for
        // each upgraded path is what keeps the next `sc status`/`commit`
        // quiet — rewrap never rematerializes the working tree, so the
        // on-disk plaintext (and its stat) is untouched while its sealed id
        // changes. Never opened on dry-run (no mutation, nothing to record).
        let mut main_cache = if dry_run {
            None
        } else {
            Some(self.open_protected_cache()?)
        };
        let entries = {
            let arc = self.store_arc();
            let mut store = arc.lock().unwrap();
            crate::worktree::tree_file_entries_with_perms(&mut store, snap.root)?
        };
        for (path, (blob_id, _mode, perms)) in &entries {
            if perms & scl_core::PROTECTED == 0 {
                continue;
            }
            let Some(rule) = crate::protect::matching_prefix(&protection, path) else {
                skipped.push((
                    format!("path {path}"),
                    "no governing rule (bit/rule mismatch)".into(),
                ));
                continue;
            };
            let granted = rule.granted_keys();
            let scope = crate::accepted::path_scope(&rule.prefix);
            if granted.is_empty() {
                skipped.push((
                    format!("path {path}"),
                    "rule has no granted recipients (crossed revokes?); run `sc grant` first"
                        .into(),
                ));
                continue;
            }
            let Some(wks) = protection.wrapped.get(blob_id) else {
                skipped.push((
                    format!("path {path}"),
                    "no wrapped DEKs recorded for blob".into(),
                ));
                continue;
            };
            let my_id = identity.public().recipient_id().to_string();
            let Some(wk) = wks.iter().find(|w| w.recipient_id == my_id) else {
                skipped.push((
                    format!("path {path}"),
                    "identity is not a recipient of this blob".into(),
                ));
                continue;
            };
            let dek = match scl_crypto::unwrap_dek_with(wk, identity) {
                Ok(d) => d,
                Err(e) => {
                    skipped.push((format!("path {path}"), format!("wrap failed to open: {e}")));
                    continue;
                }
            };
            // The target recipient set — exactly granted + escrow — shared
            // by both arms below.
            let mut target_pks: Vec<PublicKey> =
                granted.iter().map(|b| PublicKey::from_bytes(*b)).collect();
            for e in escrows {
                if !target_pks
                    .iter()
                    .any(|t| t.recipient_id() == e.recipient_id())
                {
                    target_pks.push(e.clone());
                }
            }
            let convergent = perms & scl_core::RANDOMIZED == 0;
            // An entry mints a wrap when it is re-sealed under a fresh DEK, or
            // when a target has no wrap yet. Reusing every existing wrap copies
            // them and needs no approval, so the record is not read.
            let wrap_missing = target_pks.iter().any(|pk| {
                !wks.iter()
                    .any(|w| w.recipient_id == pk.recipient_id().as_str())
            });
            // The record is read at the last moment: a re-seal checks it after
            // its ciphertext has opened, so a corrupt blob is skipped as that
            // even when the record is unreadable.
            let unaccepted = |accepted: &mut Option<crate::accepted::Accepted>| -> Result<_> {
                if accepted.is_none() {
                    *accepted = Some(self.accepted()?.with_escrow(escrows));
                }
                Ok(accepted
                    .as_ref()
                    .expect("loaded above")
                    .unaccepted(&scope, &target_pks))
            };
            let cipher = {
                let arc = self.store_arc();
                let obj = arc.lock().unwrap().get(blob_id)?;
                match obj {
                    Object::Blob(b) => b,
                    _ => {
                        skipped.push((format!("path {path}"), "tree entry is not a blob".into()));
                        continue;
                    }
                }
            };
            let opened = match scl_crypto::open_path(&cipher, &dek, path) {
                Ok(o) => o,
                Err(e) => {
                    // Corruption-shaped, not an authorization failure
                    // (the wrap itself opened): named, not fatal.
                    skipped.push((
                        format!("path {path}"),
                        format!("ciphertext failed to open: {e}"),
                    ));
                    continue;
                }
            };
            // Sealing it here vouches for its place, now and for readers added later.
            // Neither the tree nor the wrap labels prove that it belongs here.
            let allowed = allow
                .iter()
                .any(|p| crate::protect::path_under_prefix(path, p));
            let problem = crate::protect::bound_problem(&cipher, path, Some(rule));
            if let Some(why) = problem.filter(|_| !allowed) {
                skipped.push((
                    format!("path {path}"),
                    format!(
                        "{why}; if everyone on its rule may read it, run again with --allow-unbound \
                         and its path or directory, or remove it with --drop-unbound and its path"
                    ),
                ));
                continue;
            }
            let current =
                opened.bound && scl_crypto::bound_rule(&cipher) == Some(rule.prefix.as_str());
            if convergent || rotate || !current {
                // Sealed by an older version: eager upgrade. Current with
                // `rotate`: a genuine cutover to a fresh DEK. Either way
                // re-seal and retarget the tree entry and wraps to the fresh
                // ciphertext id.
                let pt = opened.bytes;
                let pending = unaccepted(&mut accepted)?;
                if !pending.is_empty() {
                    skipped.push((
                        format!("path {path}"),
                        crate::accepted::describe_inline(&pending),
                    ));
                    continue;
                }
                if dry_run {
                    if convergent || !current {
                        blobs_resealed += 1;
                    } else {
                        blobs_rotated += 1;
                    }
                    continue;
                }
                let (new_cipher, new_dek) = scl_crypto::encrypt_path_bound(&pt, path, &rule.prefix);
                let new_id = {
                    let arc = self.store_arc();
                    let i = arc.lock().unwrap().put(Object::blob(new_cipher))?;
                    i
                };
                let mut new_wks: Vec<WrappedKey> = target_pks
                    .iter()
                    .map(|pk| scl_crypto::wrap_dek_for(&new_dek, pk))
                    .collect();
                new_wks.sort_by(|a, b| a.recipient_id.cmp(&b.recipient_id));
                // The OLD id's wrap entry is NOT removed here — another tree
                // path may share this convergent blob id and still needs the
                // wraps to upgrade itself (or, if it skips, to stay
                // decryptable). Deferred cleanup below the loop.
                protection.wrapped.insert(new_id, new_wks);
                upgraded_from.insert(*blob_id);
                retargets.insert(
                    path.clone(),
                    (new_id, scl_core::PROTECTED | scl_core::RANDOMIZED),
                );
                if let Some(c) = main_cache.as_mut() {
                    // Recorded unconditionally for upgraded paths: if the
                    // working file diverged locally, the keyed tag simply
                    // won't match its plaintext — a benign spurious reseal
                    // at the next commit, never incorrectness.
                    c.record(path, &pt, new_id);
                }
                if convergent || !current {
                    blobs_resealed += 1;
                } else {
                    blobs_rotated += 1;
                }
                continue;
            }
            if wrap_missing {
                let pending = unaccepted(&mut accepted)?;
                if !pending.is_empty() {
                    skipped.push((
                        format!("path {path}"),
                        crate::accepted::describe_inline(&pending),
                    ));
                    continue;
                }
            }
            if dry_run {
                blobs_rewrapped += 1;
                continue;
            }
            // Randomized: rebuild the wrap list only — exactly granted +
            // escrow, reusing prior wrap bytes for recipients already
            // present (id-stability), fresh wraps for the rest.
            // Tombstoned/stale wraps are dropped. Ciphertext id unchanged.
            let prior = wks.clone();
            let mut new_wks: Vec<WrappedKey> = Vec::new();
            for pk in &target_pks {
                let rid = pk.recipient_id().to_string();
                match prior.iter().find(|w| w.recipient_id == rid) {
                    Some(existing) => new_wks.push(existing.clone()),
                    None => new_wks.push(scl_crypto::wrap_dek_for(&dek, pk)),
                }
            }
            new_wks.sort_by(|a, b| a.recipient_id.cmp(&b.recipient_id));
            protection.wrapped.insert(*blob_id, new_wks);
            blobs_rewrapped += 1;
        }

        // Deferred old-id wrap cleanup: drop an upgraded-from convergent id's
        // wrap entry only when NO tree entry still points at it after the
        // retargets are applied — a path that shared the blob but was skipped
        // (no rule / not a recipient / …) keeps its wraps, so no entry is
        // ever left wrap-orphaned at the tip.
        if !upgraded_from.is_empty() {
            let still_referenced: std::collections::BTreeSet<ObjectId> = entries
                .iter()
                .filter(|(p, _)| !retargets.contains_key(p.as_str()))
                .map(|(_, (id, _, _))| *id)
                .collect();
            for old in &upgraded_from {
                if !still_referenced.contains(old) {
                    protection.wrapped.remove(old);
                }
            }
        }

        // ---- Nothing to do / dry-run: report only. ----
        if dry_run
            || (secrets_rewrapped.is_empty()
                && new_secret_objs.is_empty()
                && blobs_rewrapped == 0
                && blobs_resealed == 0
                && blobs_rotated == 0)
        {
            return Ok(RewrapReport {
                secrets_rewrapped,
                blobs_rewrapped,
                blobs_resealed,
                blobs_rotated,
                skipped,
                commit: None,
            });
        }

        // ---- One commit + one oplog record. ----
        for (name, obj) in new_secret_objs {
            let id = {
                let arc = self.store_arc();
                let i = arc.lock().unwrap().put(obj)?;
                i
            };
            registry.insert(name.clone(), id);
            secrets_rewrapped.push(name);
        }
        // Rebuild the root tree iff any convergent blob was re-sealed: walk
        // the tip's entries again, swapping in each retargeted path's new
        // ciphertext id + `RANDOMIZED` perms and keeping every other entry's
        // bytes/mode/perms verbatim. With no retargets the root is untouched
        // byte-for-byte (policy-only, the P17 property — a second rewrap
        // converges back to tree-identical).
        let new_root = if retargets.is_empty() {
            snap.root
        } else {
            let mut all: Vec<(String, Vec<u8>, scl_core::FileMode, u8)> =
                Vec::with_capacity(entries.len());
            {
                let arc = self.store_arc();
                let mut store = arc.lock().unwrap();
                for (path, (blob_id, mode, perms)) in &entries {
                    let (id, p) = match retargets.get(path) {
                        Some((new_id, new_perms)) => (*new_id, *new_perms),
                        None => (*blob_id, *perms),
                    };
                    let bytes = match store.get(&id)? {
                        Object::Blob(b) => b.to_vec(),
                        _ => return Err(Error::CorruptObject(id)),
                    };
                    all.push((path.clone(), bytes, *mode, p));
                }
                // Store lock dropped here: write_tree_with_perms locks it.
            }
            self.vfs.write_tree_with_perms(&all)?
        };
        let head = crate::refs::current_branch(self.layout())?;
        let before = crate::refs::read_branch_tip(self.layout(), &head)?;
        let mut msg = format!(
            "rewrap: {} secret(s), {} blob(s)",
            secrets_rewrapped.len(),
            blobs_rewrapped
        );
        if blobs_resealed > 0 {
            msg.push_str(&format!(", {blobs_resealed} re-sealed randomized"));
        }
        if blobs_rotated > 0 {
            msg.push_str(&format!(", {blobs_rotated} rotated"));
        }
        let id = self.commit_snapshot(new_root, vec![tip], registry, protection, "system", &msg)?;
        crate::oplog::record(
            self.layout(),
            "rewrap",
            &head,
            &head,
            &[(head.clone(), before, Some(id))],
        )?;
        // Persist the cache only after the commit has landed (never `?` a
        // save — cache trouble must not fail a rewrap that already
        // succeeded; worst case is a spurious reseal next commit).
        if !retargets.is_empty() {
            if let Some(c) = &main_cache {
                c.save_best_effort();
            }
        }
        Ok(RewrapReport {
            secrets_rewrapped,
            blobs_rewrapped,
            blobs_resealed,
            blobs_rotated,
            skipped,
            commit: Some(id),
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::error::Error;
    use crate::repo::Repo;

    fn tmp_root(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("scl-rewrap-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rewrap_adds_escrow_to_pre_escrow_secret_in_one_commit() {
        let root = tmp_root("secret-escrow");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_esc_sk, esc_pk) = scl_crypto::generate_keypair();
        repo.secret_add("DB_PASS", b"hunter2", std::slice::from_ref(&alice_pk))
            .unwrap();
        repo.secret_add("API_KEY", b"tok", std::slice::from_ref(&alice_pk))
            .unwrap();
        let tip_before = repo.head_tip().unwrap().unwrap();

        let report = repo
            .rewrap(
                &alice_sk,
                std::slice::from_ref(&esc_pk),
                std::slice::from_ref(&alice_pk),
                false,
            )
            .unwrap();
        assert_eq!(report.secrets_rewrapped.len(), 2);
        assert!(report.skipped.is_empty());
        let commit = report.commit.expect("must commit");

        // ONE commit: new tip's sole parent is the old tip.
        assert_eq!(repo.snapshot(&commit).unwrap().parents, vec![tip_before]);
        // Both secrets now sealed to alice + escrow.
        for name in ["DB_PASS", "API_KEY"] {
            let rids = repo.secret_recipients(name).unwrap();
            assert_eq!(rids.len(), 2, "{name} must gain the escrow key");
            assert!(rids.contains(&esc_pk.recipient_id()));
        }
        // Root unchanged (policy/registry-only).
        assert_eq!(
            repo.snapshot(&commit).unwrap().root,
            repo.snapshot(&tip_before).unwrap().root
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_strips_reattached_wraps_after_pre_revoke_merge() {
        // The ADR-0026 R1 scenario, closed: merge re-attaches a revoked
        // recipient's wrap; rewrap strips it from the tip.
        let root = tmp_root("r1-strip");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_bob_sk, bob_pk) = scl_crypto::generate_keypair();
        repo.protect("secret/", std::slice::from_ref(&alice_pk), None)
            .unwrap();
        std::fs::create_dir_all(root.join("secret")).unwrap();
        std::fs::write(root.join("secret/db.txt"), b"hunter2").unwrap();
        repo.commit("me", "add").unwrap();
        repo.grant("secret/", &alice_sk, &bob_pk).unwrap();
        repo.branch("pre-revoke").unwrap();
        repo.switch("pre-revoke").unwrap();
        std::fs::write(root.join("readme.txt"), b"work").unwrap();
        repo.commit("me", "feature").unwrap();
        repo.switch("main").unwrap();
        repo.revoke("secret/", &bob_pk.recipient_id()).unwrap();
        repo.merge("pre-revoke", "me").unwrap();

        // Precondition (per ADR-0026 Consequences): bob's wrap is BACK at tip.
        let tip = repo.head_tip().unwrap().unwrap();
        let prot = repo.snapshot(&tip).unwrap().protection;
        let bob_id = bob_pk.recipient_id();
        assert!(
            prot.wrapped
                .values()
                .any(|wks| wks.iter().any(|w| w.recipient_id == bob_id.as_str())),
            "test setup must reproduce the R1 re-attachment"
        );

        let report = repo
            .rewrap(&alice_sk, &[], std::slice::from_ref(&alice_pk), false)
            .unwrap();
        assert!(report.blobs_rewrapped >= 1);
        assert!(report.skipped.is_empty());

        // Tip wraps no longer include bob anywhere; root unchanged.
        let commit = report.commit.unwrap();
        let snap = repo.snapshot(&commit).unwrap();
        assert!(
            !snap
                .protection
                .wrapped
                .values()
                .any(|wks| wks.iter().any(|w| w.recipient_id == bob_id.as_str())),
            "rewrap must strip the revoked recipient's re-attached wrap"
        );
        assert_eq!(snap.root, repo.snapshot(&tip).unwrap().root);
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_skips_unopenable_entries_and_reports() {
        let root = tmp_root("skip");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_bob_sk, bob_pk) = scl_crypto::generate_keypair();
        // One secret alice can open, one she cannot (bob-only).
        repo.secret_add("mine", b"a", std::slice::from_ref(&alice_pk))
            .unwrap();
        repo.secret_add("theirs", b"b", std::slice::from_ref(&bob_pk))
            .unwrap();

        let known = [alice_pk.clone(), bob_pk.clone()];
        let report = repo.rewrap(&alice_sk, &[], &known, false).unwrap();
        assert_eq!(report.secrets_rewrapped, vec!["mine".to_string()]);
        assert_eq!(report.skipped.len(), 1);
        assert!(report.skipped[0].0.contains("theirs"));
        assert!(report.commit.is_some(), "partial success still commits");
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_skips_secret_with_unresolvable_recipient_id() {
        // A wrap whose recipient_id has no pubkey in the known pool cannot be
        // re-sealed to that recipient — must be reported, not silently dropped.
        let root = tmp_root("unresolvable");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_ghost_sk, ghost_pk) = scl_crypto::generate_keypair();
        repo.secret_add("shared", b"v", &[alice_pk.clone(), ghost_pk])
            .unwrap();
        // ghost's pubkey is NOT in the known pool.
        let report = repo
            .rewrap(&alice_sk, &[], std::slice::from_ref(&alice_pk), false)
            .unwrap();
        assert!(report.secrets_rewrapped.is_empty());
        assert_eq!(report.skipped.len(), 1);
        assert!(report.skipped[0].1.contains("not resolvable"));
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_dry_run_commits_nothing() {
        let root = tmp_root("dry");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_e, esc_pk) = scl_crypto::generate_keypair();
        repo.secret_add("s", b"v", std::slice::from_ref(&alice_pk))
            .unwrap();
        let tip_before = repo.head_tip().unwrap();
        let report = repo
            .rewrap(
                &alice_sk,
                std::slice::from_ref(&esc_pk),
                std::slice::from_ref(&alice_pk),
                true,
            )
            .unwrap();
        assert_eq!(
            report.secrets_rewrapped.len(),
            1,
            "dry-run still REPORTS the work"
        );
        assert!(report.commit.is_none());
        assert_eq!(repo.head_tip().unwrap(), tip_before, "tip must not move");
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_is_undoable_as_one_operation() {
        let root = tmp_root("undo");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_e, esc_pk) = scl_crypto::generate_keypair();
        repo.secret_add("s", b"v", std::slice::from_ref(&alice_pk))
            .unwrap();
        let tip_before = repo.head_tip().unwrap().unwrap();
        repo.rewrap(
            &alice_sk,
            std::slice::from_ref(&esc_pk),
            std::slice::from_ref(&alice_pk),
            false,
        )
        .unwrap();
        repo.undo().unwrap();
        assert_eq!(
            repo.head_tip().unwrap().unwrap(),
            tip_before,
            "one undo reverts the whole rewrap"
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_reports_empty_granted_rule_not_silently() {
        // Crossed revokes can empty a rule (see Task 2 of P16). Simulate the
        // merged state directly, then rewrap: the blob must land in skipped
        // with a reason pointing at `sc grant`.
        let root = tmp_root("empty-rule");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        repo.protect("secret/", std::slice::from_ref(&alice_pk), None)
            .unwrap();
        std::fs::create_dir_all(root.join("secret")).unwrap();
        std::fs::write(root.join("secret/db.txt"), b"x").unwrap();
        repo.commit("me", "add").unwrap();
        // Tombstone alice directly in a synthetic snapshot (bypasses the CLI
        // guard, which is exactly what a crossed-revoke merge does).
        let tip = repo.head_tip().unwrap().unwrap();
        let mut snap = repo.snapshot(&tip).unwrap();
        for rule in snap.protection.prefixes.iter_mut() {
            for e in rule.recipients.iter_mut() {
                e.epoch += 1;
                e.state = scl_core::RecipientState::Revoked;
            }
        }
        repo.commit_snapshot(
            snap.root,
            vec![tip],
            snap.secrets,
            snap.protection,
            "test",
            "empty rule",
        )
        .unwrap();

        let report = repo
            .rewrap(&alice_sk, &[], std::slice::from_ref(&alice_pk), false)
            .unwrap();
        assert_eq!(report.blobs_rewrapped, 0);
        assert_eq!(report.skipped.len(), 1);
        assert!(
            report.skipped[0].1.contains("sc grant"),
            "reason must point at sc grant"
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    // ---- P33 Task 10: eager convergent → randomized upgrade ----

    use scl_core::{
        FileMode, Object, ObjectId, ProtectPrefix, Protection, RecipientEntry, RecipientState,
        PROTECTED, RANDOMIZED,
    };

    /// Seed the tip with pre-P33 CONVERGENT protected entries under
    /// `secret/`. The CLI can no longer mint convergent ciphertext (commit
    /// seals randomized since Task 6), so this seals via the low-level
    /// `encrypt_path` and writes the tree + protection registry directly.
    /// Each entry: (path, plaintext, recipient the DEK is wrapped for,
    /// wrap_wrong_dek — when true, the wrap holds a DEK that does NOT open
    /// the ciphertext, simulating corruption the unwrap can't detect).
    fn seed_convergent_tip(
        repo: &Repo,
        rule_pk: &scl_crypto::PublicKey,
        entries: &[(&str, &[u8], &scl_crypto::PublicKey, bool)],
    ) {
        // The test names the rule's key, like `protect --to` does.
        repo.accept_keys("path:secret/", std::slice::from_ref(rule_pk))
            .unwrap();
        let mut prot = Protection::default();
        prot.prefixes.push(ProtectPrefix {
            prefix: "secret/".into(),
            recipients: vec![RecipientEntry {
                key: rule_pk.to_bytes(),
                epoch: 1,
                state: RecipientState::Granted,
            }],
        });
        let mut files = Vec::new();
        for (path, pt, pk, wrap_wrong) in entries {
            let (cipher, dek) = scl_crypto::encrypt_path(pt);
            let id = Object::blob(cipher.clone()).id();
            let wrapped_dek = if *wrap_wrong {
                let (_c, other) = scl_crypto::encrypt_path(b"a different plaintext entirely");
                other
            } else {
                dek
            };
            // One wrap per recipient per blob id, as a real pre-P33 commit's
            // reuse_prior_wraps produced — identical plaintext at two paths
            // dedups to ONE shared blob id with ONE wrap list.
            let wks = prot.wrapped.entry(id).or_default();
            let rid = pk.recipient_id().to_string();
            if !wks.iter().any(|w| w.recipient_id == rid) {
                wks.push(scl_crypto::wrap_dek_for(&wrapped_dek, pk));
            }
            files.push((path.to_string(), cipher, FileMode::FILE, PROTECTED));
        }
        let root = repo.vfs.write_tree_with_perms(&files).unwrap();
        let parents = repo.head_tip().unwrap().into_iter().collect();
        repo.commit_snapshot(
            root,
            parents,
            Default::default(),
            prot,
            "test",
            "seed convergent",
        )
        .unwrap();
    }

    /// The tip tree's (blob id, perms) at `path`.
    fn entry_at(repo: &Repo, tip: ObjectId, path: &str) -> (ObjectId, u8) {
        let snap = repo.snapshot(&tip).unwrap();
        let arc = repo.store_arc();
        let mut store = arc.lock().unwrap();
        let entries = crate::worktree::tree_file_entries_with_perms(&mut store, snap.root).unwrap();
        let (id, _mode, perms) = *entries.get(path).expect("entry present");
        (id, perms)
    }

    /// Decrypt `path`'s ciphertext at `tip` via wrap presence (as `sc run`/
    /// `decrypt_with` do): unwrap the DEK with `sk`, open the blob.
    fn decrypt_at(repo: &Repo, tip: ObjectId, path: &str, sk: &scl_crypto::SecretKey) -> Vec<u8> {
        let snap = repo.snapshot(&tip).unwrap();
        let (id, _perms) = entry_at(repo, tip, path);
        let wks = snap.protection.wrapped.get(&id).expect("wraps recorded");
        let me = sk.public().recipient_id().to_string();
        let wk = wks
            .iter()
            .find(|w| w.recipient_id == me)
            .expect("identity has a wrap");
        let dek = scl_crypto::unwrap_dek_with(wk, sk).unwrap();
        let cipher = {
            let arc = repo.store_arc();
            let obj = arc.lock().unwrap().get(&id).unwrap();
            match obj {
                Object::Blob(b) => b.to_vec(),
                _ => panic!("tree entry is not a blob"),
            }
        };
        scl_crypto::open_path(&cipher, &dek, path)
            .unwrap()
            .bytes
            .to_vec()
    }

    #[test]
    fn rewrap_upgrades_convergent_blobs_and_second_run_is_policy_only() {
        let root = tmp_root("upgrade");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        seed_convergent_tip(
            &repo,
            &alice_pk,
            &[("secret/x", b"top secret", &alice_pk, false)],
        );
        let tip0 = repo.head_tip().unwrap().unwrap();
        let (old_id, old_perms) = entry_at(&repo, tip0, "secret/x");
        assert_eq!(old_perms, PROTECTED, "fixture must be convergent");
        let known = [alice_pk.clone()];

        // Dry-run counts the upgrade without mutating anything.
        let dry = repo
            .rewrap_allowing(&alice_sk, &[], &known, true, false, &["secret/".into()])
            .unwrap();
        assert_eq!(dry.blobs_resealed, 1, "dry-run still REPORTS the upgrade");
        assert!(dry.commit.is_none());
        assert_eq!(repo.head_tip().unwrap().unwrap(), tip0, "tip must not move");

        let r1 = repo
            .rewrap_allowing(&alice_sk, &[], &known, false, false, &["secret/".into()])
            .unwrap();
        assert_eq!(r1.blobs_resealed, 1);
        assert!(r1.skipped.is_empty());
        let tip1 = repo.head_tip().unwrap().unwrap();
        let (id1, perms1) = entry_at(&repo, tip1, "secret/x");
        assert!(perms1 & RANDOMIZED != 0, "entry must be flagged randomized");
        assert!(perms1 & PROTECTED != 0, "entry must stay protected");
        assert_ne!(id1, old_id, "randomized reseal mints a fresh ciphertext id");
        assert_eq!(
            decrypt_at(&repo, tip1, "secret/x", &alice_sk),
            b"top secret".to_vec()
        );
        // Old convergent id's wrap entry is dropped from the live tip; the
        // new id carries the fresh wraps.
        let snap1 = repo.snapshot(&tip1).unwrap();
        assert!(!snap1.protection.wrapped.contains_key(&old_id));
        assert!(snap1.protection.wrapped.contains_key(&id1));

        let r2 = repo
            .rewrap_allowing(&alice_sk, &[], &known, false, false, &["secret/".into()])
            .unwrap();
        assert_eq!(r2.blobs_resealed, 0, "second rewrap is policy-only again");
        if r2.commit.is_some() {
            let tip2 = repo.head_tip().unwrap().unwrap();
            assert_eq!(
                entry_at(&repo, tip2, "secret/x").0,
                id1,
                "ciphertext id stable"
            );
            assert_eq!(
                repo.snapshot(&tip2).unwrap().root,
                snap1.root,
                "root untouched byte-for-byte (P17 policy-only property)"
            );
        }
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_upgrades_two_paths_sharing_one_convergent_blob() {
        // Review Critical: identical plaintext at two paths pre-P33 dedups
        // to ONE convergent blob id shared by both tree entries. The old
        // in-loop wrap removal stripped the shared entry after the FIRST
        // path upgraded, so the second was skipped ("no wrapped DEKs") and
        // left pointing at a wrap-orphaned blob — silent access loss no
        // re-run could repair. Both paths must upgrade, decryptable, and no
        // tree entry may reference a wrapless blob at the new tip.
        let root = tmp_root("shared-blob");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        seed_convergent_tip(
            &repo,
            &alice_pk,
            &[
                ("secret/a", b"same plaintext", &alice_pk, false),
                ("secret/b", b"same plaintext", &alice_pk, false),
            ],
        );
        let tip0 = repo.head_tip().unwrap().unwrap();
        let (old_a, _) = entry_at(&repo, tip0, "secret/a");
        let (old_b, _) = entry_at(&repo, tip0, "secret/b");
        assert_eq!(old_a, old_b, "fixture must share ONE convergent blob id");

        let known = [alice_pk.clone()];
        let report = repo
            .rewrap_allowing(&alice_sk, &[], &known, false, false, &["secret/".into()])
            .unwrap();
        assert!(report.skipped.is_empty(), "got {:?}", report.skipped);
        assert_eq!(report.blobs_resealed, 2, "both paths re-sealed");

        let tip1 = repo.head_tip().unwrap().unwrap();
        let snap1 = repo.snapshot(&tip1).unwrap();
        let (id_a, perms_a) = entry_at(&repo, tip1, "secret/a");
        let (id_b, perms_b) = entry_at(&repo, tip1, "secret/b");
        assert!(perms_a & RANDOMIZED != 0 && perms_b & RANDOMIZED != 0);
        assert_ne!(
            id_a, id_b,
            "per-path randomized reseal also closes the intra-tip equality oracle"
        );
        assert_eq!(
            decrypt_at(&repo, tip1, "secret/a", &alice_sk),
            b"same plaintext".to_vec()
        );
        assert_eq!(
            decrypt_at(&repo, tip1, "secret/b", &alice_sk),
            b"same plaintext".to_vec()
        );
        // The shared old id is unreferenced after both retargets → removed.
        assert!(!snap1.protection.wrapped.contains_key(&old_a));
        // Invariant the Critical violated: every PROTECTED tree entry's id
        // has wraps at the tip — nothing is wrap-orphaned.
        let arc = repo.store_arc();
        let entries = {
            let mut store = arc.lock().unwrap();
            crate::worktree::tree_file_entries_with_perms(&mut store, snap1.root).unwrap()
        };
        for (p, (id, _m, perms)) in &entries {
            if perms & PROTECTED != 0 {
                assert!(
                    snap1.protection.wrapped.contains_key(id),
                    "{p} points at a wrap-orphaned blob"
                );
            }
        }
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn undo_of_reseal_commit_restores_convergent_tip_without_spurious_status() {
        // Minor (same review): `sc undo` of a reseal commit must restore the
        // convergent tip and report a clean status — the convergent diff
        // branch re-encrypts the on-disk plaintext keylessly, so it needs no
        // cache entry, and the stale randomized cache tag is harmless.
        let root = tmp_root("undo-reseal");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        std::fs::create_dir_all(root.join("secret")).unwrap();
        std::fs::write(root.join("secret/x"), b"top secret").unwrap();
        seed_convergent_tip(
            &repo,
            &alice_pk,
            &[("secret/x", b"top secret", &alice_pk, false)],
        );
        let tip0 = repo.head_tip().unwrap().unwrap();
        let known = [alice_pk.clone()];

        let r = repo
            .rewrap_allowing(&alice_sk, &[], &known, false, false, &["secret/".into()])
            .unwrap();
        assert_eq!(r.blobs_resealed, 1);
        // Post-reseal, the cache keeps the untouched on-disk plaintext quiet.
        let s = repo.status().unwrap();
        assert!(s.modified.is_empty(), "post-reseal: got {:?}", s.modified);

        repo.undo().unwrap();
        assert_eq!(
            repo.head_tip().unwrap().unwrap(),
            tip0,
            "one undo reverts the whole reseal commit"
        );
        let (_id, perms) = entry_at(&repo, tip0, "secret/x");
        assert_eq!(perms & RANDOMIZED, 0, "tip entry is convergent again");
        let s = repo.status().unwrap();
        assert!(s.modified.is_empty(), "post-undo: got {:?}", s.modified);
        assert!(s.added.is_empty(), "post-undo: got {:?}", s.added);
        assert!(s.deleted.is_empty(), "post-undo: got {:?}", s.deleted);
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_skips_unopenable_convergent_blob_and_upgrades_the_rest() {
        // Skip-and-report for the new decrypt step: a convergent blob whose
        // wrap opens but whose ciphertext does NOT (corruption-shaped) lands
        // in `skipped`, named; the openable one still upgrades; the run
        // still commits (existing partial-success semantics).
        let root = tmp_root("convergent-skip");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        seed_convergent_tip(
            &repo,
            &alice_pk,
            &[
                ("secret/good", b"ok", &alice_pk, false),
                ("secret/bad", b"nope", &alice_pk, true),
            ],
        );
        let known = [alice_pk.clone()];
        let report = repo
            .rewrap_allowing(&alice_sk, &[], &known, false, false, &["secret/".into()])
            .unwrap();
        assert_eq!(report.blobs_resealed, 1, "the openable blob still upgrades");
        assert_eq!(report.skipped.len(), 1);
        assert!(report.skipped[0].0.contains("secret/bad"));
        assert!(
            report.skipped[0].1.contains("ciphertext failed to open"),
            "got {:?}",
            report.skipped[0]
        );
        assert!(report.commit.is_some(), "partial success still commits");
        let tip = repo.head_tip().unwrap().unwrap();
        let (_gid, gperms) = entry_at(&repo, tip, "secret/good");
        assert!(gperms & RANDOMIZED != 0);
        // The unopenable entry is left exactly as it was: convergent, same
        // id, wraps intact — nothing silently dropped.
        let (bid, bperms) = entry_at(&repo, tip, "secret/bad");
        assert_eq!(bperms & RANDOMIZED, 0);
        assert!(repo
            .snapshot(&tip)
            .unwrap()
            .protection
            .wrapped
            .contains_key(&bid));
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rewrap_refuses_during_in_progress_merge() {
        // final-review I1: rewrap must not cut over while a conflicted
        // merge is live — completion would union the OLD wraps back in on
        // top of rewrap's cutover, silently resurrecting a stripped wrap.
        let root = tmp_root("in-progress-merge");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        std::fs::write(root.join("f.txt"), b"a\nb\nc\n").unwrap();
        repo.commit("me", "base").unwrap();
        repo.branch("feature").unwrap();
        std::fs::write(root.join("f.txt"), b"a\nX\nc\n").unwrap();
        repo.commit("me", "ours").unwrap();
        repo.switch("feature").unwrap();
        std::fs::write(root.join("f.txt"), b"a\nY\nc\n").unwrap();
        repo.commit("me", "theirs").unwrap();
        repo.switch("main").unwrap();
        let _ = repo.merge("feature", "me").unwrap_err();
        assert!(repo.merge_in_progress());

        let err = repo
            .rewrap(&alice_sk, &[], std::slice::from_ref(&alice_pk), false)
            .unwrap_err();
        assert!(matches!(err, Error::MergeInProgress), "got {err:?}");

        // Same guard must fire on --dry-run: a report against a state
        // that's about to be unioned away would be equally misleading.
        let err = repo
            .rewrap(&alice_sk, &[], std::slice::from_ref(&alice_pk), true)
            .unwrap_err();
        assert!(matches!(err, Error::MergeInProgress), "got {err:?}");
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ADR-0051: a plain rewrap strips a revoked recipient's wrap but leaves
    /// the ciphertext and its DEK alone, so a recipient who kept the old wrap
    /// still opens the tip; `--rotate` re-seals under a fresh DEK and closes it.
    #[test]
    fn rotate_makes_the_tip_unreadable_with_a_revoked_recipients_old_dek() {
        let root = tmp_root("rotate");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (bob_sk, bob_pk) = scl_crypto::generate_keypair();
        repo.protect("secret/", std::slice::from_ref(&alice_pk), None)
            .unwrap();
        std::fs::create_dir_all(root.join("secret")).unwrap();
        std::fs::write(root.join("secret/db.txt"), b"hunter2").unwrap();
        repo.commit("me", "add").unwrap();
        repo.grant("secret/", &alice_sk, &bob_pk).unwrap();
        let tip0 = repo.head_tip().unwrap().unwrap();
        let (old_id, perms) = entry_at(&repo, tip0, "secret/db.txt");
        assert_ne!(perms & scl_core::RANDOMIZED, 0, "premise: randomized");

        // Bob's DEK, as he holds it from before the revoke.
        let bob_dek = {
            let wks = repo.snapshot(&tip0).unwrap().protection.wrapped[&old_id].clone();
            let w = wks
                .iter()
                .find(|w| w.recipient_id == bob_pk.recipient_id().to_string())
                .expect("bob holds a wrap");
            scl_crypto::unwrap_dek_with(w, &bob_sk).unwrap()
        };
        let opens_with_bob_dek = |tip: ObjectId| {
            let (id, _) = entry_at(&repo, tip, "secret/db.txt");
            let cipher = {
                let arc = repo.store_arc();
                let obj = arc.lock().unwrap().get(&id).unwrap();
                match obj {
                    Object::Blob(b) => b.to_vec(),
                    other => panic!("not a blob: {other:?}"),
                }
            };
            scl_crypto::open_path(&cipher, &bob_dek, "secret/db.txt").is_ok()
        };
        repo.revoke("secret/", &bob_pk.recipient_id()).unwrap();

        // Plain rewrap: wraps change, ciphertext does not, bob's old DEK opens.
        let plain = repo
            .rewrap(&alice_sk, &[], std::slice::from_ref(&alice_pk), false)
            .unwrap();
        let tip1 = plain.commit.unwrap();
        assert_eq!(entry_at(&repo, tip1, "secret/db.txt").0, old_id);
        assert_eq!(plain.blobs_rotated, 0);
        assert!(opens_with_bob_dek(tip1), "the gap rotation closes");

        // Dry-run reports without committing.
        let dry = repo
            .rewrap_with(&alice_sk, &[], std::slice::from_ref(&alice_pk), true, true)
            .unwrap();
        assert_eq!(dry.blobs_rotated, 1);
        assert!(dry.commit.is_none());
        assert_eq!(repo.head_tip().unwrap(), Some(tip1));

        // Rotate: new ciphertext id, same plaintext for alice, bob's DEK fails.
        let rot = repo
            .rewrap_with(&alice_sk, &[], std::slice::from_ref(&alice_pk), false, true)
            .unwrap();
        assert_eq!(rot.blobs_rotated, 1);
        assert_eq!(rot.blobs_resealed, 0, "nothing was convergent");
        assert!(rot.skipped.is_empty());
        let tip2 = rot.commit.unwrap();
        let (new_id, perms2) = entry_at(&repo, tip2, "secret/db.txt");
        assert_ne!(new_id, old_id, "a fresh seal has a new id");
        assert_ne!(perms2 & scl_core::RANDOMIZED, 0);
        assert!(!opens_with_bob_dek(tip2), "the old DEK no longer opens it");
        assert_eq!(
            decrypt_at(&repo, tip2, "secret/db.txt", &alice_sk),
            b"hunter2"
        );
        let snap2 = repo.snapshot(&tip2).unwrap();
        assert!(
            !snap2.protection.wrapped.contains_key(&old_id),
            "the old ciphertext's wraps are dropped from the tip"
        );
        assert_eq!(repo.snapshot(&tip2).unwrap().parents, vec![tip1]);
        // The unchanged working file still reads as clean: no spurious diff.
        let st = repo.status().unwrap();
        assert!(
            st.modified.is_empty() && st.deleted.is_empty() && st.added.is_empty(),
            "status after rotate: {st:?}"
        );

        // Rotating again is again a fresh seal (not a no-op), and undo restores.
        let again = repo
            .rewrap_with(&alice_sk, &[], std::slice::from_ref(&alice_pk), false, true)
            .unwrap();
        let tip3 = again.commit.unwrap();
        assert_ne!(entry_at(&repo, tip3, "secret/db.txt").0, new_id);
        repo.undo().unwrap();
        assert_eq!(repo.head_tip().unwrap(), Some(tip2));

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A path the identity cannot open is skipped by a rotating run, as by a
    /// plain one, and the rest of the sweep still lands.
    #[test]
    fn rotate_skips_a_path_the_identity_cannot_open_and_rotates_the_rest() {
        let root = tmp_root("rotate-skip");
        let repo = Repo::init(&root).unwrap();
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_bob_sk, bob_pk) = scl_crypto::generate_keypair();
        repo.protect("mine/", std::slice::from_ref(&alice_pk), None)
            .unwrap();
        repo.protect("theirs/", std::slice::from_ref(&bob_pk), None)
            .unwrap();
        std::fs::create_dir_all(root.join("mine")).unwrap();
        std::fs::create_dir_all(root.join("theirs")).unwrap();
        std::fs::write(root.join("mine/a.txt"), b"alice's").unwrap();
        std::fs::write(root.join("theirs/b.txt"), b"bob's").unwrap();
        repo.commit("me", "add").unwrap();
        let tip0 = repo.head_tip().unwrap().unwrap();
        let theirs_before = entry_at(&repo, tip0, "theirs/b.txt").0;
        let mine_before = entry_at(&repo, tip0, "mine/a.txt").0;

        let report = repo
            .rewrap_with(&alice_sk, &[], std::slice::from_ref(&alice_pk), false, true)
            .unwrap();
        assert_eq!(report.blobs_rotated, 1);
        assert_eq!(
            report.skipped.len(),
            1,
            "bob's path is reported, not hidden"
        );
        let tip = report.commit.unwrap();
        assert_ne!(entry_at(&repo, tip, "mine/a.txt").0, mine_before);
        assert_eq!(
            entry_at(&repo, tip, "theirs/b.txt").0,
            theirs_before,
            "an unopenable blob is left exactly as it was"
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
