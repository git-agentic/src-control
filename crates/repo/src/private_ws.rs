//! Private agent checkouts never pass through the public snapshot pipeline.
use std::{collections::BTreeMap, fs, path::Path};

use scl_core::{BranchManifest, Object, ObjectId, Snapshot, PROTECTED};
use scl_crypto::{Identity, PublicKey, SecretKey};

use crate::{
    error::{Error, Result},
    layout::Layout,
    private::PrivateCtx,
    refs,
    repo::Repo,
    workspace::{create_session_root, HarvestResult},
    worktree,
    ws::{
        ensure_idle, label_prefix, open_session, read_manifest, write_manifest, ws_dir, WsEntry,
        WsHarvestOutcome, WsSession,
    },
};

type AgentFiles = Vec<(String, Vec<u8>, scl_core::FileMode)>;

impl Repo {
    pub(crate) fn private_agent_base(
        &self,
        agents: usize,
        grants: &[String],
        identity: Option<&SecretKey>,
    ) -> Result<PrivateCtx> {
        self.guard_states()?;
        self.refuse_on_partial("private workspaces")?;
        let branch = refs::current_branch(self.layout())?;
        let ctx = self.open_private_branch(&branch, identity)?;
        let id = identity
            .expect("opened private branch")
            .public()
            .recipient_id();
        if agents == 0 || grants.len() != agents || grants.iter().any(|g| g != id.as_str()) {
            return Err(Error::InvalidArgument(
                "supply --private-recipient matching the identity once per agent".into(),
            ));
        }
        self.agent_snapshot(&ctx)?;
        Ok(ctx)
    }

    pub(crate) fn agent_snapshot(&self, ctx: &PrivateCtx) -> Result<Snapshot> {
        let arc = self.vfs().store();
        let mut store = arc.lock().unwrap();
        let snap = self.get_inner_snapshot(&mut store, ctx, &ctx.inner_tip()?)?;
        if !self.sparse_spec()?.is_full()
            || !snap.protection.prefixes.is_empty()
            || self
                .inner_tree_files(&mut store, ctx, snap.root)?
                .values()
                .any(|e| e.2 & PROTECTED != 0)
        {
            return Err(Error::PrivateUnsupported(
                "private workspaces with sparse or protected paths".into(),
            ));
        }
        Ok(snap)
    }

    pub(crate) fn private_session_base(
        &self,
        s: &WsSession,
        identity: Option<&SecretKey>,
        require_current: bool,
    ) -> Result<PrivateCtx> {
        let sk = identity.ok_or_else(|| Error::PrivateNoAccess(s.base_branch.clone()))?;
        if s.private_recipient.as_deref() != Some(sk.public().recipient_id().as_str()) {
            return Err(Error::PrivateNoAccess(s.base_branch.clone()));
        }
        let current = self.open_private_branch(&s.base_branch, identity)?;
        if current.manifest_id == s.base_snapshot {
            return Ok(current);
        }
        if require_current {
            return Err(Error::InvalidArgument(
                "private branch moved; refresh the session first".into(),
            ));
        }
        let manifest = self
            .manifest_at(&s.base_snapshot)?
            .ok_or_else(|| Error::NotPrivateBranch(s.base_branch.clone()))?;
        // The session recorded this version when it was the verified tip.
        self.open_vouched(&s.base_branch, s.base_snapshot, manifest, identity)
    }

    pub(crate) fn check_private_dir(&self, s: &WsSession, e: &WsEntry) -> Result<()> {
        let root = ws_dir(self.layout(), s.name.as_deref());
        if e.dir != root.join(e.index.to_string())
            || !fs::symlink_metadata(root)?.is_dir()
            || !fs::symlink_metadata(&e.dir)?.is_dir()
        {
            return Err(Error::InvalidArgument(
                "invalid private checkout directory".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn checkout_agent(&self, ctx: &PrivateCtx, dir: &Path) -> Result<()> {
        let snap = self.agent_snapshot(ctx)?;
        let arc = self.vfs().store();
        let mut store = arc.lock().unwrap();
        fs::create_dir(dir)?;
        for (path, (id, mode, _)) in self.inner_tree_files(&mut store, ctx, snap.root)? {
            let full = worktree::safe_join(dir, &path)?;
            fs::create_dir_all(full.parent().unwrap())?;
            worktree::write_file(&full, &self.inner_blob(&mut store, ctx, &id)?, mode)?;
        }
        Ok(())
    }

    /// Fork private checkouts for trusted commands, one explicit grant per agent.
    pub fn ws_fork_private(
        &self,
        name: Option<&str>,
        agents: u32,
        author: &str,
        identity: Option<&SecretKey>,
        grants: &[String],
    ) -> Result<WsSession> {
        let ctx = self.private_agent_base(agents as usize, grants, identity)?;
        if read_manifest(self.layout(), name)?.is_some() {
            return Err(Error::InvalidArgument("session already open".into()));
        }
        let root = ws_dir(self.layout(), name);
        let mut s = WsSession {
            name: name.map(str::to_owned),
            private_recipient: Some(grants[0].clone()),
            base_snapshot: ctx.manifest_id,
            base_branch: refs::current_branch(self.layout())?,
            author: author.into(),
            sparse: vec![],
            pending_refresh: None,
            workspaces: vec![],
        };
        create_session_root(&root)?;
        let result = (|| {
            // A killed fork is abandonable before the first plaintext write.
            write_manifest(self.layout(), &s)?;
            for index in 1..=agents {
                let dir = root.join(index.to_string());
                self.checkout_agent(&ctx, &dir)?;
                s.workspaces.push(WsEntry {
                    index,
                    dir,
                    live: true,
                    landed_tip: None,
                });
            }
            write_manifest(self.layout(), &s)
        })();
        if let Err(e) = result {
            fs::remove_dir_all(root)?;
            return Err(e);
        }
        Ok(s)
    }

    pub(crate) fn agent_files(
        &self,
        ctx: &PrivateCtx,
        dir: &Path,
    ) -> Result<(Snapshot, AgentFiles, bool)> {
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(Error::InvalidArgument("invalid private checkout".into()));
        }
        let snap = self.agent_snapshot(ctx)?;
        let arc = self.vfs().store();
        let prior = self.inner_tree_files(&mut arc.lock().unwrap(), ctx, snap.root)?;
        let files = worktree::read_worktree(&Layout::at(dir), &prior.keys().cloned().collect())?;
        let changed = files.len() != prior.len()
            || files.iter().any(|(path, bytes, mode)| {
                prior.get(path) != Some(&(Object::blob(bytes.clone()).id(), *mode, 0))
            });
        Ok((snap, files, changed))
    }

    pub(crate) fn seal_agent(
        &self,
        ctx: &PrivateCtx,
        dir: &Path,
        branch: &str,
        author: &str,
        sk: &SecretKey,
    ) -> Result<HarvestResult> {
        let (snap, files, changed) = self.agent_files(ctx, dir)?;
        if !changed {
            return Ok(HarvestResult::Unchanged);
        }
        let report = self.scan_files(&files)?;
        if !report.is_empty() {
            return Ok(HarvestResult::Rejected(report));
        }
        if refs::read_branch_tip(self.layout(), branch)?.is_some() {
            return Err(Error::BadRef(format!("branch already exists: {branch}")));
        }
        let mut entries = BTreeMap::new();
        let mut blobs = BTreeMap::new();
        for (path, bytes, mode) in files {
            let id = Object::blob(bytes.clone()).id();
            blobs.entry(id).or_insert(bytes);
            entries.insert(path, (id, mode, 0));
        }
        self.seal_agent_tree(ctx, snap, entries, blobs, branch, author, sk)
            .map(HarvestResult::Committed)
    }

    pub(crate) fn seal_agent_tree(
        &self,
        ctx: &PrivateCtx,
        snap: Snapshot,
        entries: BTreeMap<String, (ObjectId, scl_core::FileMode, u8)>,
        blobs: BTreeMap<ObjectId, Vec<u8>>,
        branch: &str,
        author: &str,
        sk: &SecretKey,
    ) -> Result<ObjectId> {
        let arc = self.vfs().store();
        let mut store = arc.lock().unwrap();
        let carried = self.inner_tree_closure(&mut store, ctx, snap.root)?;
        let mut index = ctx.index.clone();
        self.seal_commit(
            &mut store,
            ctx,
            &mut index,
            &carried,
            entries,
            blobs,
            vec![ctx.inner_tip()?],
            snap.secrets,
            snap.protection,
            author,
            "private workspace",
        )?;
        // Never reuse the source KEK. Other source readers have no grant on the output.
        let kek = scl_crypto::generate_kek();
        let manifest = BranchManifest {
            base: ctx.manifest.base,
            prev: Some(ctx.manifest_id),
            anchors: ctx.manifest.anchors.clone(),
            closure: index.entries.values().map(|e| e.sealed).collect(),
            index_ct: Vec::new(),
            kek_wraps: vec![scl_crypto::wrap_kek_for(&kek, &sk.public())],
        };
        // No link: this is a new branch, and must not pass as the next version of the source.
        let manifest = crate::private_trust::seal_manifest(manifest, &index, &kek, None);
        let mid = store.put(Object::Manifest(manifest))?;
        drop(store);
        self.accept_keys(&crate::accepted::branch_scope(branch), &[sk.public()])?;

        Ok(mid)
    }

    pub(crate) fn check_proposal_tip(&self, local: ObjectId, base: ObjectId) -> Result<()> {
        if local != base {
            return Err(Error::InvalidArgument("private branch moved".into()));
        }
        let branch = refs::current_branch(self.layout())?;
        if let Some(remote) = refs::read_remote_tip(self.layout(), "origin", &branch)? {
            if remote != base
                && !crate::merge::is_ancestor(
                    &mut self.vfs().store().lock().unwrap(),
                    remote,
                    base,
                )?
            {
                return Err(Error::InvalidArgument(
                    "fetched origin supersedes or diverges from private base".into(),
                ));
            }
        }
        Ok(())
    }

    fn proposal_base(&self, base: ObjectId, sk: &SecretKey) -> Result<PrivateCtx> {
        let ctx = self.open_private_branch(&refs::current_branch(self.layout())?, Some(sk))?;
        self.check_proposal_tip(ctx.manifest_id, base)?;
        Ok(ctx)
    }

    /// Check before allocating a batch and again before committing its results.
    pub fn check_proposal_reviewer(&self, branch: &str, reviewer: &PublicKey) -> Result<()> {
        let (_, _, manifest) = self
            .head_private()?
            .ok_or_else(|| Error::InvalidArgument("expected private source".into()))?;
        if refs::read_branch_tip(self.layout(), branch)?.is_some()
            || refs::read_remote_tip(self.layout(), "origin", branch)?.is_some()
            || !crate::private::wrapped_ids(&manifest).contains(reviewer.recipient_id().as_str())
        {
            return Err(Error::InvalidArgument(
                "proposal exists or reviewer missing from base".into(),
            ));
        }
        Ok(())
    }

    /// The bundle has a fresh index and no access to the private source history.
    pub fn seal_proposal(
        &self,
        base: ObjectId,
        branch: &str,
        sk: &SecretKey,
        reviewer: PublicKey,
        bytes: Vec<u8>,
    ) -> Result<ObjectId> {
        self.guard_states()?;
        let ctx = self.proposal_base(base, sk)?;
        self.check_proposal_reviewer(branch, &reviewer)?;
        let mut keys = vec![sk.public()];
        if reviewer.recipient_id() != keys[0].recipient_id() {
            keys.push(reviewer);
        }
        let mid = self.seal_bundle(&ctx, None, &keys, bytes)?;
        self.accept_keys(&crate::accepted::branch_scope(branch), &keys)?;
        self.record_agent_branch(branch, mid)?;
        Ok(mid)
    }

    pub(crate) fn seal_bundle(
        &self,
        ctx: &PrivateCtx,
        prev: Option<ObjectId>,
        keys: &[PublicKey],
        bytes: Vec<u8>,
    ) -> Result<ObjectId> {
        let mut index = scl_crypto::BranchIndex {
            inner_tip: None,
            entries: BTreeMap::new(),
        };
        let id = Object::blob(bytes.clone()).id();
        let arc = self.vfs().store();
        let mut store = arc.lock().unwrap();
        self.seal_commit(
            &mut store,
            ctx,
            &mut index,
            &Default::default(),
            BTreeMap::from([("receipts".into(), (id, scl_core::FileMode::FILE, 0))]),
            BTreeMap::from([(id, bytes)]),
            vec![ctx.manifest.base],
            Default::default(),
            Default::default(),
            "agent",
            "sealed receipts",
        )?;
        let kek = scl_crypto::generate_kek();
        let manifest = BranchManifest {
            base: ctx.manifest.base,
            prev,
            anchors: vec![],
            closure: index.entries.values().map(|e| e.sealed).collect(),
            index_ct: Vec::new(),
            kek_wraps: keys
                .iter()
                .map(|k| scl_crypto::wrap_kek_for(&kek, k))
                .collect(),
        };
        // No link: every event in a bundle carries its own signature.
        let manifest = crate::private_trust::seal_manifest(manifest, &index, &kek, None);
        let mid = store.put(Object::Manifest(manifest))?;
        Ok(mid)
    }

    /// Read a local or fetched bundle without switching branches.
    pub fn open_proposal(
        &self,
        base: ObjectId,
        branch: &str,
        sk: &SecretKey,
    ) -> Result<Option<Vec<u8>>> {
        self.proposal_base(base, sk)?;
        let Some(mid) = refs::read_branch_tip(self.layout(), branch)?.or(refs::read_remote_tip(
            self.layout(),
            "origin",
            branch,
        )?) else {
            return Ok(None);
        };
        let manifest = self
            .manifest_at(&mid)?
            .ok_or_else(|| Error::NotPrivateBranch(branch.into()))?;
        // The receipts inside are signed.
        let ctx = self.open_vouched(branch, mid, manifest, Some(sk))?;
        Ok(Some(self.read_bundle(ctx)?))
    }

    pub(crate) fn read_bundle(&self, ctx: PrivateCtx) -> Result<Vec<u8>> {
        let arc = self.vfs().store();
        let mut store = arc.lock().unwrap();
        let root = self
            .get_inner_snapshot(&mut store, &ctx, &ctx.inner_tip()?)?
            .root;
        let entries = self.inner_tree_files(&mut store, &ctx, root)?;
        let (id, _, _) = entries
            .get("receipts")
            .ok_or_else(|| Error::InvalidArgument("missing receipts".into()))?;
        self.inner_blob(&mut store, &ctx, id)
    }

    /// Push only the exact manifest recorded locally after execution.
    pub fn push_proposal(&self, branch: &str, mid: ObjectId) -> Result<ObjectId> {
        if self.manifest_at(&mid)?.is_none() {
            return Err(Error::NotPrivateBranch(branch.into()));
        }
        self.push_named("origin", branch.into(), true, Some(mid))
    }

    /// Attach a signed, recipient-only transcript to each private output manifest.
    pub fn ws_harvest_signed(
        &self,
        name: Option<&str>,
        author: Option<&str>,
        identity: &Identity,
        body: &[u8],
    ) -> Result<Vec<WsHarvestOutcome>> {
        let s = open_session(self.layout(), name)?;
        if identity.signing.is_none() {
            return Err(Error::InvalidArgument(
                "private transcripts require a signing identity".into(),
            ));
        }
        self.harvest_private_session(s, author, Some(&identity.enc), Some((identity, body)))
    }

    pub(crate) fn harvest_private_session(
        &self,
        mut s: WsSession,
        author: Option<&str>,
        identity: Option<&SecretKey>,
        transcript: Option<(&Identity, &[u8])>,
    ) -> Result<Vec<WsHarvestOutcome>> {
        self.guard_states()?;
        if s.pending_refresh.is_some() {
            return Err(Error::InvalidArgument(
                "finish the private refresh first".into(),
            ));
        }
        let ctx = self.private_session_base(&s, identity, false)?;
        let sk = identity.expect("authorized private session");
        let name = s.name.as_deref();
        let live = s
            .workspaces
            .iter()
            .filter(|e| e.live)
            .cloned()
            .collect::<Vec<_>>();
        for e in &live {
            ensure_idle(self.layout(), name, e.index)?;
            self.check_private_dir(&s, e)?;
        }
        for e in &live {
            let branch = format!("{}-{}", label_prefix(name), e.index);
            if refs::read_branch_tip(self.layout(), &branch)?.is_some() {
                return Err(Error::BadRef(format!("private output already exists: {branch}; inspect it before abandoning the checkout")));
            }
        }
        let head = refs::current_branch(self.layout())?;
        let mut out = vec![];
        for e in live {
            let index = e.index;
            let branch = format!("{}-{index}", label_prefix(name));
            match self.seal_agent(&ctx, &e.dir, &branch, author.unwrap_or(&s.author), sk)? {
                HarvestResult::Unchanged => out.push(WsHarvestOutcome::Unchanged { index }),
                HarvestResult::Rejected(report) => {
                    out.push(WsHarvestOutcome::Rejected {
                        index,
                        report: format!("{} findings", report.findings.len()),
                    });
                    continue;
                }
                HarvestResult::Committed(manifest) => {
                    let transcript = transcript
                        .map(|(id, body)| self.attach_private_transcript(manifest, id, body))
                        .transpose()?;
                    self.write_private_tip(&branch, &manifest)?;
                    crate::oplog::record(
                        self.layout(),
                        "private workspace",
                        &head,
                        &head,
                        &[(branch.clone(), None, Some(manifest))],
                    )?;
                    out.push(WsHarvestOutcome::Private {
                        index,
                        branch,
                        manifest,
                        transcript,
                    });
                }
            }
            s.workspaces
                .iter_mut()
                .find(|w| w.index == index)
                .unwrap()
                .live = false;
            write_manifest(self.layout(), &s)?;
            fs::remove_dir_all(e.dir)?;
        }
        if s.workspaces.iter().all(|e| !e.live) {
            fs::remove_dir_all(ws_dir(self.layout(), name))?;
        }
        Ok(out)
    }
}
