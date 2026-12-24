//! Which private-branch versions this clone trusts (ADR-0079).
//!
//! A manifest is repository data. Any writer can push one, and a wrapped key
//! says nothing about who chose it. Each manifest therefore proves that its
//! author held the previous branch key, and this clone remembers the last
//! version it verified. A version that does not lead back to that one is refused
//! before anything is read or sealed with it. A clone that has no record yet asks
//! for one, since a forged branch can be consistent in itself.

use std::collections::BTreeMap;

use scl_core::{BranchManifest, Object, ObjectId};
use scl_crypto::{BranchIndex, SecretKey, Zeroizing};

use crate::error::{Error, Result};
use crate::private::PrivateCtx;
use crate::refs;
use crate::repo::Repo;

type Kek = Zeroizing<[u8; 32]>;

/// Versions one check walks. Each costs an index decryption, and any writer can
/// push a long chain.
const MAX_STEPS: usize = 10_000;

/// The id of everything in a manifest except its index.
pub(crate) fn core_id(manifest: &BranchManifest) -> [u8; 32] {
    let bare = BranchManifest {
        index_ct: Vec::new(),
        ..manifest.clone()
    };
    *Object::Manifest(bare).id().as_bytes()
}

/// Fill in `manifest`'s index. `prev_kek` is the key of `manifest.prev`.
pub(crate) fn seal_manifest(
    mut manifest: BranchManifest,
    index: &BranchIndex,
    kek: &[u8; 32],
    prev_kek: Option<&[u8; 32]>,
) -> BranchManifest {
    manifest.index_ct = index.seal(kek, &core_id(&manifest), prev_kek);
    manifest
}

impl Repo {
    fn private_tips(&self) -> Result<BTreeMap<String, ObjectId>> {
        let text = match std::fs::read_to_string(self.layout().private_tips_path()) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(e.into()),
        };
        let bad = || Error::BadRef("damaged .sc/private-tips".into());
        text.lines()
            .map(|line| {
                let (name, id) = line.split_once(' ').ok_or_else(bad)?;
                Ok((name.to_string(), id.parse().map_err(|_| bad())?))
            })
            .collect()
    }

    /// The version of `branch` this clone last verified.
    pub fn trusted_private_tip(&self, branch: &str) -> Result<Option<ObjectId>> {
        Ok(self.private_tips()?.remove(branch))
    }

    /// Remember `tip` as verified, or forget the branch.
    pub(crate) fn set_private_tip(&self, branch: &str, tip: Option<ObjectId>) -> Result<()> {
        let mut tips = self.private_tips()?;
        if tips.get(branch).copied() == tip {
            return Ok(());
        }
        match tip {
            Some(id) => tips.insert(branch.to_string(), id),
            None => tips.remove(branch),
        };
        let body: String = tips
            .iter()
            .map(|(name, id)| format!("{name} {}\n", id.to_hex()))
            .collect();
        scl_core::fsutil::atomic_write_durable(
            &self.layout().private_tips_path(),
            body.as_bytes(),
        )?;
        Ok(())
    }

    /// Refuse a pull journal that no longer contains the event this clone saw
    /// last. Signatures bind an event to the ones before it, not to those after,
    /// so a publisher could otherwise drop an objection.
    /// Returns whether this clone has seen the pull before.
    pub(crate) fn check_pull_head(&self, policy: &str, id: &str, head: ObjectId) -> Result<bool> {
        let Some(seen) = self.trusted_private_tip(&pull_key(policy, id))? else {
            return Ok(false);
        };
        let mut cursor = Some(head);
        while let Some(at) = cursor {
            if at == seen {
                return Ok(true);
            }
            cursor = self.manifest_at(&at)?.and_then(|m| m.prev);
        }
        Err(Error::InvalidArgument(format!(
            "pull {id} no longer contains {}, which this clone has seen: a publisher removed \
             signed events. Do not review or merge it. Ask the other members what they see",
            seen.to_hex()
        )))
    }

    /// Refuse when a pull this clone has seen is gone from the remote.
    pub(crate) fn check_pulls_present(
        &self,
        policy: &str,
        refs: &BTreeMap<String, ObjectId>,
    ) -> Result<()> {
        let prefix = pull_key(policy, "");
        for name in self.private_tips()?.keys() {
            if let Some(id) = name
                .strip_prefix(&prefix)
                .filter(|id| !refs.contains_key(*id))
            {
                return Err(Error::InvalidArgument(format!(
                    "pull {id}, which this clone has seen, is gone from the remote: a publisher \
                     removed it. Ask the other members before you review or merge anything"
                )));
            }
        }
        Ok(())
    }

    /// Remember the verified head of a pull journal.
    pub(crate) fn set_pull_head(&self, policy: &str, id: &str, head: ObjectId) -> Result<()> {
        self.set_private_tip(&pull_key(policy, id), Some(head))
    }

    /// Point `branch` at a manifest this clone just made.
    pub(crate) fn write_private_tip(&self, branch: &str, tip: &ObjectId) -> Result<()> {
        // The ref first: if this stops halfway, the older record still leads to the tip.
        refs::write_branch_tip(self.layout(), branch, tip)?;
        self.set_private_tip(branch, Some(*tip))
    }

    /// Accept a version of `branch` after comparing its id with a member: the
    /// current one, or the one last fetched from `remote`, which this clone then
    /// moves to. That is for a clone that cannot check the steps in between,
    /// because it had no access yet or they come from an older release.
    pub fn trust_private_branch(&self, branch: &str, tip: ObjectId, remote: &str) -> Result<()> {
        let (current, _) = self
            .branch_manifest(branch)?
            .ok_or_else(|| Error::NotPrivateBranch(branch.to_string()))?;
        if current == tip {
            return self.set_private_tip(branch, Some(tip));
        }
        let fetched = refs::read_remote_tip(self.layout(), remote, branch)?;
        if fetched != Some(tip) || self.manifest_at(&tip)?.is_none() {
            return Err(Error::InvalidArgument(format!(
                "{branch} is at {} here and {} on {remote}; neither is the version you confirmed. \
                 Run `sc fetch {remote}` and compare again",
                current.to_hex(),
                fetched.map_or("nothing".into(), |id| id.to_hex())
            )));
        }
        self.guard_states()?;
        if refs::current_branch(self.layout())? == branch {
            return Err(Error::InvalidArgument(format!(
                "{branch} is checked out at an older version. To leave it, compare its id {} with \
                 a member too and confirm it, then switch to another branch and confirm the new one",
                current.to_hex()
            )));
        }
        let continues = {
            let store_arc = self.vfs().store();
            let mut store = store_arc.lock().unwrap();
            crate::merge::is_ancestor(&mut store, current, tip)?
        };
        if !continues {
            return Err(Error::InvalidArgument(format!(
                "{branch} has versions here that {remote} does not contain; publish or push them \
                 first, or use a new clone"
            )));
        }
        self.write_private_tip(branch, &tip)?;
        let head = refs::current_branch(self.layout())?;
        crate::oplog::record(
            self.layout(),
            &format!("branch trust {branch}"),
            &head,
            &head,
            &[(branch.to_string(), Some(current), Some(tip))],
        )
    }

    /// Move `branch` to the version last fetched from `remote`, if that version
    /// provably continues the one this clone verified. Nobody has to compare ids.
    pub fn update_private_branch(
        &self,
        branch: &str,
        remote: &str,
        identity: &SecretKey,
    ) -> Result<(ObjectId, Vec<String>)> {
        self.guard_states()?;
        self.refuse_on_partial("sc branch update")?;
        let local = self.open_private_branch(branch, Some(identity))?;
        let new = refs::read_remote_tip(self.layout(), remote, branch)?
            .ok_or_else(|| Error::NoSuchBranch(format!("{remote}/{branch}")))?;
        let Some(manifest) = self.manifest_at(&new)? else {
            return Err(Error::InvalidArgument(format!(
                "{remote}/{branch} is public now; `sc merge {remote}/{branch}` into a public branch \
                 brings it in"
            )));
        };
        {
            let store_arc = self.vfs().store();
            let mut store = store_arc.lock().unwrap();
            if crate::merge::is_ancestor(&mut store, new, local.manifest_id)? {
                return Err(Error::UpToDate);
            }
        }
        let (ctx, link) = crate::private::open_unverified(branch, new, manifest, Some(identity))?;
        self.check_private_tip(branch, &ctx, link, identity)?;
        let mut skipped = Vec::new();
        if refs::current_branch(self.layout())? == branch {
            let dirty = self.status_private(Some(identity))?;
            if !dirty.modified.is_empty() || !dirty.deleted.is_empty() {
                return Err(Error::InvalidArgument(
                    "working tree has uncommitted changes; undo them or move them away, update, \
                     then make them again. If an earlier update was interrupted, use a new clone"
                        .into(),
                ));
            }
            skipped = self.lay_private_update(&local, &ctx, identity)?;
        }
        self.write_private_tip(branch, &new)?;
        let head = refs::current_branch(self.layout())?;
        crate::oplog::record(
            self.layout(),
            &format!("branch update {branch}"),
            &head,
            &head,
            &[(branch.to_string(), Some(local.manifest_id), Some(new))],
        )?;
        Ok((new, skipped))
    }

    /// [`Repo::check_private_tip`], then remember the version.
    pub(crate) fn verify_private_tip(
        &self,
        branch: &str,
        ctx: &PrivateCtx,
        link: Option<scl_crypto::IndexLink>,
        identity: &SecretKey,
    ) -> Result<()> {
        self.check_private_tip(branch, ctx, link, identity)?;
        self.set_private_tip(branch, Some(ctx.manifest_id))
    }

    /// Check that `ctx` leads back to the version this clone trusts, one step at
    /// a time. Each step must carry proof made with the key of the version before.
    fn check_private_tip(
        &self,
        branch: &str,
        ctx: &PrivateCtx,
        link: Option<scl_crypto::IndexLink>,
        identity: &SecretKey,
    ) -> Result<()> {
        let refuse = |reason| {
            Err(Error::PrivateUnverified {
                branch: branch.to_string(),
                tip: ctx.manifest_id,
                reason,
            })
        };
        // Anyone can make a branch that is consistent in itself, so a first use
        // has nothing to check against and a person has to confirm it.
        let Some(trusted) = self.trusted_private_tip(branch)? else {
            return refuse("this clone has not used it before");
        };
        let mut id = ctx.manifest_id;
        let mut manifest = ctx.manifest.clone();
        let mut kek: Kek = ctx.kek.clone();
        let mut link = link;
        let mut steps = 0;
        while id != trusted {
            steps += 1;
            if steps > MAX_STEPS {
                return refuse("it is too far from the version this clone used last");
            }
            let Some(made) = link else {
                return refuse("it was written before versions proved their origin");
            };
            let Some(prev) = manifest.prev else {
                return refuse("it does not contain the version this clone used last");
            };
            let Some(before) = self.manifest_at(&prev)? else {
                return refuse("an earlier version is missing");
            };
            // Most steps keep the key, and a reader added later may hold no other wrap.
            let opened = BranchIndex::open(&before.index_ct, &kek, &core_id(&before))
                .map(|(_, l)| (kek.clone(), l))
                .ok()
                .or_else(|| {
                    let (k, _, l) = open_manifest(&before, identity).ok()??;
                    Some((k, l))
                });
            let Some((prev_kek, prev_link)) = opened else {
                return refuse("your key does not open an earlier version");
            };
            if !made.follows(&prev_kek, &core_id(&manifest), &kek) {
                return refuse("someone without the branch key made it");
            }
            (id, manifest, kek, link) = (prev, before, prev_kek, prev_link);
        }
        Ok(())
    }
}

/// Branch names hold no slash, so a pull cannot be mistaken for one. A journal
/// verifies under one policy only, so records are kept per policy.
fn pull_key(policy: &str, id: &str) -> String {
    format!("pull/{policy}/{id}")
}

/// Unwrap a manifest's key and open its index. Tries the reader's own wrap
/// first, then every other one, since a label can be stale. `None` when no wrap
/// is for this reader.
pub(crate) fn open_manifest(
    manifest: &BranchManifest,
    identity: &SecretKey,
) -> Result<Option<(Kek, BranchIndex, Option<scl_crypto::IndexLink>)>> {
    let me = identity.public().recipient_id();
    let mut wraps: Vec<_> = manifest.kek_wraps.iter().collect();
    wraps.sort_by_key(|w| w.recipient_id != me.as_str());
    let Some(kek) = wraps
        .into_iter()
        .find_map(|w| scl_crypto::unwrap_kek_with(w, identity).ok())
    else {
        return Ok(None);
    };
    let (index, link) =
        BranchIndex::open(&manifest.index_ct, &kek, &core_id(manifest)).map_err(|_| {
            Error::BadRef("private branch is damaged or was changed without its key".into())
        })?;
    Ok(Some((kek, index, link)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scl_crypto::{generate_keypair, PublicKey};
    use std::path::PathBuf;

    struct World {
        root: PathBuf,
        repo: Repo,
        alice: SecretKey,
        first: ObjectId,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn world(readers: &[PublicKey]) -> World {
        let root = std::env::temp_dir().join(format!("scl-trust-{}", scl_crypto::random_hex(8)));
        std::fs::create_dir(&root).unwrap();
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("f"), "0").unwrap();
        repo.commit("t", "base").unwrap();
        let (alice, _) = generate_keypair();
        repo.branch_private("fix", &alice, readers, &[]).unwrap();
        repo.switch_with_identity("fix", Some(&alice)).unwrap();
        let first = repo.branch_manifest("fix").unwrap().unwrap().0;
        let w = World {
            root,
            repo,
            alice,
            first,
        };
        w.commit("1");
        w
    }

    impl World {
        fn commit(&self, text: &str) {
            std::fs::write(self.root.join("f"), text).unwrap();
            self.repo
                .commit_private("t", text, Some(&self.alice))
                .unwrap();
        }

        fn tip(&self) -> (ObjectId, BranchManifest) {
            self.repo.branch_manifest("fix").unwrap().unwrap()
        }

        fn kek(&self, m: &BranchManifest, sk: &SecretKey) -> Kek {
            open_manifest(m, sk).unwrap().unwrap().0
        }

        /// Push an empty successor of `prev` under `kek`, as a writer could.
        fn plant(&self, prev: ObjectId, kek: &[u8; 32], prev_kek: &[u8; 32]) -> ObjectId {
            let m = self.repo.manifest_at(&prev).unwrap().unwrap();
            let index = BranchIndex {
                inner_tip: Some(m.base),
                entries: Default::default(),
            };
            let fake = BranchManifest {
                base: m.base,
                prev: Some(prev),
                anchors: vec![],
                closure: vec![],
                index_ct: vec![],
                kek_wraps: vec![scl_crypto::wrap_kek_for(kek, &self.alice.public())],
            };
            self.put(seal_manifest(fake, &index, kek, Some(prev_kek)))
        }

        fn put(&self, m: BranchManifest) -> ObjectId {
            let arc = self.repo.vfs().store();
            let id = arc.lock().unwrap().put(Object::Manifest(m)).unwrap();
            id
        }

        /// Why a clone that confirmed the first version refuses `tip`, if it does.
        fn clone_refuses(&self, tip: ObjectId, sk: &SecretKey) -> Option<String> {
            self.clone_from(Some(self.first), tip, sk)
        }

        fn clone_from(
            &self,
            seen: Option<ObjectId>,
            tip: ObjectId,
            sk: &SecretKey,
        ) -> Option<String> {
            let (now, _) = self.tip();
            refs::write_branch_tip(self.repo.layout(), "fix", &tip).unwrap();
            let dst = self.root.with_extension("clone");
            let clone = Repo::clone_to(&self.root, &dst).unwrap();
            clone.set_private_tip("fix", seen).unwrap();
            let err = clone.log_private_of("fix", sk).err().map(|e| e.to_string());
            drop(clone);
            std::fs::remove_dir_all(&dst).unwrap();
            refs::write_branch_tip(self.repo.layout(), "fix", &now).unwrap();
            err
        }
    }

    impl Repo {
        fn log_private_of(&self, branch: &str, sk: &SecretKey) -> Result<()> {
            self.open_private_branch(branch, Some(sk)).map(|_| ())
        }
    }

    #[test]
    fn a_writer_without_the_key_cannot_replace_or_replay_a_version() {
        let w = world(&[]);
        let (old, old_m) = w.tip();
        w.commit("2");
        let (tip, m) = w.tip();
        assert_eq!(w.clone_refuses(tip, &w.alice), None);

        let own = scl_crypto::generate_kek();
        for guess in [&own, &scl_crypto::generate_kek()] {
            let planted = w.plant(tip, &own, guess);
            assert!(w.clone_refuses(planted, &w.alice).is_some());
            // Nor can it hide behind one more version of its own.
            let second = w.plant(planted, &own, &own);
            assert!(w.clone_refuses(second, &w.alice).is_some());
        }
        // An intermediate version no reader can open must not pass as a gap.
        let mut hidden = w
            .repo
            .manifest_at(&w.plant(tip, &own, &own))
            .unwrap()
            .unwrap();
        hidden.kek_wraps.clear();
        let second = w.plant(w.put(hidden), &own, &own);
        assert!(w.clone_refuses(second, &w.alice).is_some());

        let mut replay = m.clone();
        replay.prev = Some(tip);
        replay.index_ct = old_m.index_ct.clone();
        assert!(w.clone_refuses(w.put(replay), &w.alice).is_some());
        // This clone has seen version 2, so version 1 is refused outright.
        refs::write_branch_tip(w.repo.layout(), "fix", &old).unwrap();
        assert!(matches!(
            w.repo.log_private_of("fix", &w.alice),
            Err(Error::PrivateUnverified { .. })
        ));
    }

    /// A forged branch is consistent in itself, so nothing but a confirmed
    /// version can tell it apart.
    #[test]
    fn a_first_use_is_confirmed_and_a_forged_start_or_fork_never_passes() {
        let (bob, bob_pk) = generate_keypair();
        let w = world(std::slice::from_ref(&bob_pk));
        let (pre, m) = w.tip();
        let old = w.kek(&m, &bob);
        w.repo
            .branch_revoke("fix", &w.alice, &bob_pk.recipient_id(), &[w.alice.public()])
            .unwrap();
        let (tip, _) = w.tip();
        let own = scl_crypto::generate_kek();
        let fork = w.plant(pre, &own, &old);
        let index = BranchIndex {
            inner_tip: Some(m.base),
            entries: Default::default(),
        };
        let mut root = w.repo.manifest_at(&fork).unwrap().unwrap();
        root.prev = None;
        let root = w.put(seal_manifest(root, &index, &own, None));
        for id in [tip, fork, root] {
            let why = w.clone_from(None, id, &w.alice).unwrap();
            assert!(why.contains("not used it before"), "{why}");
        }
        assert_eq!(w.clone_from(Some(tip), tip, &w.alice), None);
        for forged in [fork, root] {
            assert!(w.clone_from(Some(tip), forged, &w.alice).is_some());
        }
    }

    #[test]
    fn a_pull_cannot_lose_an_event_this_clone_has_seen() {
        let w = world(&[]);
        let (one, _) = w.tip();
        w.commit("2");
        let (two, _) = w.tip();
        w.commit("3");
        let (three, _) = w.tip();
        let id = "sc-pr-1";
        assert!(!w.repo.check_pull_head("p", id, one).unwrap());
        w.repo.set_pull_head("p", id, two).unwrap();
        assert!(w.repo.check_pull_head("p", id, two).unwrap());
        assert!(w.repo.check_pull_head("p", id, three).unwrap());
        assert!(!w.repo.check_pull_head("p", "sc-pr-2", one).unwrap());
        assert!(!w.repo.check_pull_head("changed", id, one).unwrap());
        let refs = BTreeMap::from([(id.to_string(), three)]);
        w.repo.check_pulls_present("p", &refs).unwrap();
        assert!(w.repo.check_pulls_present("p", &BTreeMap::new()).is_err());
        w.repo
            .check_pulls_present("changed", &BTreeMap::new())
            .unwrap();
        let own = scl_crypto::generate_kek();
        for lost in [one, w.plant(one, &own, &own)] {
            let err = w
                .repo
                .check_pull_head("p", id, lost)
                .unwrap_err()
                .to_string();
            assert!(err.contains("removed signed events"), "{err}");
        }
    }

    #[test]
    fn a_revoked_reader_cannot_bring_the_old_key_back() {
        let (bob, bob_pk) = generate_keypair();
        let w = world(std::slice::from_ref(&bob_pk));
        let old = w.kek(&w.tip().1, &bob);
        w.repo
            .branch_revoke("fix", &w.alice, &bob_pk.recipient_id(), &[w.alice.public()])
            .unwrap();
        let (tip, _) = w.tip();
        assert_eq!(
            w.clone_refuses(tip, &w.alice),
            None,
            "revoke itself verifies"
        );
        assert!(w
            .clone_refuses(w.plant(tip, &old, &old), &w.alice)
            .is_some());

        // Undo must not do it either, however it is reached.
        assert!(w
            .repo
            .undo_with_identity(Some(&w.alice))
            .unwrap_err()
            .to_string()
            .contains("replaced"));
        w.commit("after");
        w.repo.undo_with_identity(Some(&w.alice)).unwrap();
        assert_eq!(w.tip().0, tip);
        w.repo.log_private_of("fix", &w.alice).unwrap();
    }

    /// A pushed version can copy an old wrap, so undo must not judge by it.
    #[test]
    fn undo_refuses_a_branch_that_moved_since() {
        let (_, bob) = generate_keypair();
        let w = world(std::slice::from_ref(&bob));
        let (old, old_m) = w.tip();
        w.commit("2");
        let log = std::fs::read(w.repo.layout().oplog_path()).unwrap();
        w.repo
            .branch_revoke("fix", &w.alice, &bob.recipient_id(), &[w.alice.public()])
            .unwrap();
        std::fs::write(w.repo.layout().oplog_path(), log).unwrap();
        let (revoked, mut m) = w.tip();
        m.prev = Some(revoked);
        m.kek_wraps = vec![old_m.kek_wraps[0].clone()];
        let pushed = w.put(m);
        refs::write_branch_tip(w.repo.layout(), "fix", &pushed).unwrap();
        assert!(w
            .repo
            .undo()
            .unwrap_err()
            .to_string()
            .contains("changed after"));
        assert_ne!(w.tip().0, old);
    }

    #[test]
    fn an_existing_clone_updates_without_comparing_ids_again() {
        let (bob, bob_pk) = generate_keypair();
        let w = world(std::slice::from_ref(&bob_pk));
        let dst = w.root.with_extension("update");
        // A clone checks out the branch its source is on, so not the private one here.
        w.repo.switch_with_identity("main", Some(&w.alice)).unwrap();
        let clone = Repo::clone_to(&w.root, &dst).unwrap();
        w.repo.switch_with_identity("fix", Some(&w.alice)).unwrap();
        let (tip, _) = w.tip();
        clone.trust_private_branch("fix", tip, "origin").unwrap();
        clone.switch_with_identity("fix", Some(&bob)).unwrap();
        let update = || {
            clone.fetch("origin").unwrap();
            clone.update_private_branch("fix", "origin", &bob)
        };
        let at = || clone.branch_manifest("fix").unwrap().unwrap().0;
        assert!(matches!(update(), Err(Error::UpToDate)));

        // Several versions and a grant in one step.
        w.commit("2");
        let (_, carol) = generate_keypair();
        w.repo.branch_grant("fix", &w.alice, &carol).unwrap();
        w.commit("3");
        std::fs::write(dst.join("f"), "mine").unwrap();
        assert!(update().unwrap_err().to_string().contains("uncommitted"));
        assert_eq!(
            (at(), std::fs::read_to_string(dst.join("f")).unwrap()),
            (tip, "mine".into())
        );
        std::fs::write(dst.join("f"), "1").unwrap();
        assert_eq!(update().unwrap().0, w.tip().0);
        assert_eq!(std::fs::read_to_string(dst.join("f")).unwrap(), "3");
        clone.log_private_of("fix", &bob).unwrap();

        // Undo takes the files back too, for which it needs the key.
        assert!(matches!(clone.undo(), Err(Error::PrivateNoAccess(_))));
        clone.undo_with_identity(Some(&bob)).unwrap();
        assert_eq!(at(), tip);
        assert_eq!(std::fs::read_to_string(dst.join("f")).unwrap(), "1");
        assert_eq!(update().unwrap().0, w.tip().0);
        clone.switch_with_identity("main", Some(&bob)).unwrap();
        assert!(clone
            .undo()
            .unwrap_err()
            .to_string()
            .contains("sc switch fix"));
        w.commit("4");
        assert_eq!(update().unwrap().0, w.tip().0);
        clone.undo().unwrap();
        assert_ne!(at(), w.tip().0);
        assert_eq!(update().unwrap().0, w.tip().0);

        // A forged version, and one from after bob was revoked, change nothing.
        let (good, _) = w.tip();
        let own = scl_crypto::generate_kek();
        let mut forged = w
            .repo
            .manifest_at(&w.plant(good, &own, &own))
            .unwrap()
            .unwrap();
        forged.kek_wraps = vec![scl_crypto::wrap_kek_for(&own, &bob_pk)];
        let index = BranchIndex {
            inner_tip: Some(forged.base),
            entries: Default::default(),
        };
        let forged = w.put(seal_manifest(forged, &index, &own, Some(&own)));
        refs::write_branch_tip(w.repo.layout(), "fix", &forged).unwrap();
        assert!(matches!(update(), Err(Error::PrivateUnverified { .. })));
        refs::write_branch_tip(w.repo.layout(), "fix", &good).unwrap();
        w.repo
            .branch_revoke(
                "fix",
                &w.alice,
                &bob_pk.recipient_id(),
                &[w.alice.public(), carol],
            )
            .unwrap();
        assert!(matches!(update(), Err(Error::PrivateNoAccess(_))));
        assert_eq!(at(), good);
        assert_eq!(clone.trusted_private_tip("fix").unwrap(), Some(good));

        // Work on both sides is refused, never dropped.
        w.repo.branch_grant("fix", &w.alice, &bob_pk).unwrap();
        clone.switch_with_identity("fix", Some(&bob)).unwrap();
        std::fs::write(dst.join("g"), "bob").unwrap();
        clone.commit_private("b", "bob", Some(&bob)).unwrap();
        let mine = at();
        assert!(update().is_err());
        assert_eq!(at(), mine);
        drop(clone);
        std::fs::remove_dir_all(&dst).unwrap();
    }

    #[test]
    fn a_reader_added_after_a_key_change_confirms_the_version_once() {
        let (_, bob) = generate_keypair();
        let (carol, carol_pk) = generate_keypair();
        let w = world(std::slice::from_ref(&bob));
        w.repo.branch_grant("fix", &w.alice, &carol_pk).unwrap();
        assert_eq!(
            w.clone_refuses(w.tip().0, &carol),
            None,
            "same key throughout"
        );
        let keep = [w.alice.public()];
        w.repo
            .branch_revoke(
                "fix",
                &w.alice,
                &carol_pk.recipient_id(),
                &[keep[0].clone(), bob.clone()],
            )
            .unwrap();
        w.repo
            .branch_revoke("fix", &w.alice, &bob.recipient_id(), &keep)
            .unwrap();
        let (dave, dave_pk) = generate_keypair();
        w.repo.branch_grant("fix", &w.alice, &dave_pk).unwrap();
        let (tip, _) = w.tip();
        assert!(w
            .clone_refuses(tip, &dave)
            .unwrap()
            .contains("earlier version"));

        let dst = w.root.with_extension("dave");
        let clone = Repo::clone_to(&w.root, &dst).unwrap();
        assert!(clone
            .trust_private_branch("fix", ObjectId::of(b"x"), "origin")
            .is_err());
        clone.trust_private_branch("fix", tip, "origin").unwrap();
        clone.log_private_of("fix", &dave).unwrap();
        drop(clone);
        std::fs::remove_dir_all(&dst).unwrap();
    }

    /// A clone made before its owner had access, or before the upgrade, takes a
    /// fetched version that a member confirmed.
    #[test]
    fn a_confirmed_fetched_version_is_adopted_only_if_it_continues_the_local_one() {
        let w = world(&[]);
        w.repo.switch_with_identity("main", Some(&w.alice)).unwrap();
        let dst = w.root.with_extension("adopt");
        let clone = Repo::clone_to(&w.root, &dst).unwrap();
        w.repo.switch_with_identity("fix", Some(&w.alice)).unwrap();
        let (dave, dave_pk) = generate_keypair();
        w.commit("2");
        w.repo.branch_grant("fix", &w.alice, &dave_pk).unwrap();
        let (tip, _) = w.tip();
        assert!(
            clone.trust_private_branch("fix", tip, "origin").is_err(),
            "not fetched"
        );
        clone.fetch("origin").unwrap();
        assert!(matches!(
            clone.update_private_branch("fix", "origin", &dave),
            Err(Error::PrivateNoAccess(_))
        ));
        assert!(clone
            .trust_private_branch("fix", ObjectId::of(b"x"), "origin")
            .is_err());
        clone.trust_private_branch("fix", tip, "origin").unwrap();
        clone.switch_with_identity("fix", Some(&dave)).unwrap();
        assert_eq!(std::fs::read_to_string(dst.join("f")).unwrap(), "2");

        // Local work that the remote lacks is never dropped.
        std::fs::write(dst.join("g"), "dave").unwrap();
        clone.commit_private("d", "dave", Some(&dave)).unwrap();
        clone.switch_with_identity("main", Some(&dave)).unwrap();
        w.commit("3");
        clone.fetch("origin").unwrap();
        let mine = clone.branch_manifest("fix").unwrap().unwrap().0;
        assert!(clone
            .trust_private_branch("fix", w.tip().0, "origin")
            .is_err());
        assert_eq!(clone.branch_manifest("fix").unwrap().unwrap().0, mine);
        drop(clone);
        std::fs::remove_dir_all(&dst).unwrap();
    }

    #[test]
    fn a_branch_from_an_older_release_is_confirmed_then_protected() {
        let w = world(&[]);
        let (_, mut m) = w.tip();
        let (kek, index, _) = open_manifest(&m, &w.alice).unwrap().unwrap();
        m.index_ct = index.encrypt(&kek);
        let old = w.put(m);
        assert!(w
            .clone_refuses(old, &w.alice)
            .unwrap()
            .contains("before versions"));
        refs::write_branch_tip(w.repo.layout(), "fix", &old).unwrap();
        w.repo.trust_private_branch("fix", old, "origin").unwrap();
        w.commit("2");
        let (tip, m) = w.tip();
        // From here on, going back to the older form is not accepted.
        let mut down = m.clone();
        down.prev = Some(tip);
        down.index_ct = index.encrypt(&kek);
        let down = w.put(down);
        refs::write_branch_tip(w.repo.layout(), "fix", &down).unwrap();
        assert!(w.repo.log_private_of("fix", &w.alice).is_err());
    }
}
