//! Local private pulls. Review and squash use the same immutable manifest pair.
use std::collections::{BTreeMap, BTreeSet};

use scl_core::{BranchManifest, Object, ObjectId, Snapshot, Store};
use scl_crypto::{PublicKey, SecretKey};

use crate::error::{Error, Result};
use crate::merge::{three_way_files, FileEntry};
use crate::private::{copy_closure_public, wrapped_ids, PrivateCtx};
use crate::repo::{push_file_diff, Repo};
use crate::worktree::tree_file_entries_with_perms;

enum Purpose<'a> {
    Review,
    Publish,
    Check(&'a std::path::Path),
}

/// Keep every name on its own diff header line and distinct from any other.
fn shown(path: &str) -> String {
    scl_core::sanitize_display_line(&path.replace('\\', "\\\\")).into_owned()
}

struct PullTree {
    target: PrivateCtx,
    snapshot: Snapshot,
    entries: BTreeMap<String, FileEntry>,
    blobs: BTreeMap<ObjectId, Vec<u8>>,
    diff: String,
}

impl Repo {
    /// Render the change to the target locally, including empty files, binary
    /// identities and executable bits. Neither input needs a local branch.
    pub fn private_pull_diff(
        &self,
        source: ObjectId,
        target: ObjectId,
        integrated: Option<ObjectId>,
        sk: &SecretKey,
        readers: &[PublicKey],
    ) -> Result<String> {
        Ok(self
            .private_pull_tree(source, target, integrated, sk, readers, Purpose::Review)?
            .diff)
    }

    pub(crate) fn checkout_pull(
        &self,
        source: ObjectId,
        target: ObjectId,
        integrated: Option<ObjectId>,
        sk: &SecretKey,
        readers: &[PublicKey],
        dir: &std::path::Path,
    ) -> Result<ObjectId> {
        let tree =
            self.private_pull_tree(source, target, integrated, sk, readers, Purpose::Check(dir))?;
        Ok(crate::private::build_tree_objects(&tree.entries)?.0)
    }

    /// Seal a squash with only the target tip as parent. The caller must
    /// conditionally publish this manifest against the reviewed refs.
    pub fn private_pull_merge(
        &self,
        source: ObjectId,
        target: ObjectId,
        integrated: Option<ObjectId>,
        sk: &SecretKey,
        readers: &[PublicKey],
    ) -> Result<ObjectId> {
        let PullTree {
            target,
            snapshot,
            entries,
            blobs,
            ..
        } = self.private_pull_tree(source, target, integrated, sk, readers, Purpose::Publish)?;
        let arc = self.vfs().store();
        let mut store = arc.lock().unwrap();
        let mut index = target.index.clone();
        let carried = self.inner_tree_closure(&mut store, &target, snapshot.root)?;
        self.seal_commit(
            &mut store,
            &target,
            &mut index,
            &carried,
            entries,
            blobs,
            vec![target.inner_tip()?],
            snapshot.secrets,
            snapshot.protection,
            "private pull",
            "squash private pull",
        )?;
        // Never reuse source keys or infer trusted public keys from wrap labels.
        let kek = scl_crypto::generate_kek();
        let manifest = BranchManifest {
            base: target.manifest.base,
            prev: Some(target.manifest_id),
            anchors: target.manifest.anchors.clone(),
            closure: index.entries.values().map(|e| e.sealed).collect(),
            index_ct: Vec::new(),
            kek_wraps: readers
                .iter()
                .map(|pk| scl_crypto::wrap_kek_for(&kek, pk))
                .collect(),
        };
        let manifest =
            crate::private_trust::seal_manifest(manifest, &index, &kek, Some(&target.kek));
        Ok(store.put(Object::Manifest(manifest))?)
    }

    fn private_pull_tree(
        &self,
        source: ObjectId,
        target: ObjectId,
        integrated: Option<ObjectId>,
        sk: &SecretKey,
        readers: &[PublicKey],
        purpose: Purpose<'_>,
    ) -> Result<PullTree> {
        self.guard_states()?;
        self.refuse_on_partial("private pull requests")?;
        let ids: BTreeSet<_> = readers
            .iter()
            .map(|pk| pk.recipient_id().as_str().to_owned())
            .collect();
        let open = |label: &str, id| {
            let m = self
                .manifest_at(&id)?
                .ok_or_else(|| Error::NotPrivateBranch(label.into()))?;
            if ids.len() != readers.len()
                || !ids.contains(sk.public().recipient_id().as_str())
                || m.kek_wraps.len() != ids.len()
                || wrapped_ids(&m) != ids
            {
                return Err(Error::InvalidArgument(
                    "private pull recipients must match trusted readers".into(),
                ));
            }
            // The pull journal or forge history vouches for both tips.
            self.open_vouched(label, id, m, Some(sk))
        };
        let target = open("target", target)?;
        let source = open("source", source)?;
        if target.manifest.base != source.manifest.base {
            return Err(Error::PrivateUnsupported(
                "private pulls with different public bases".into(),
            ));
        }
        let prior = integrated
            .map(|id| open("integrated source", id))
            .transpose()?;
        let prior_snapshot = prior
            .as_ref()
            .map(|ctx| self.agent_snapshot(ctx))
            .transpose()?;
        let ours = self.agent_snapshot(&target)?;
        let theirs = self.agent_snapshot(&source)?;
        let arc = self.vfs().store();
        let mut store = arc.lock().unwrap();
        let public = store.get_snapshot(&target.manifest.base)?;
        let base = prior_snapshot.as_ref().unwrap_or(&public);
        if [&ours, &theirs, base, &public]
            .iter()
            .any(|s| s.secrets != base.secrets || s.protection != Default::default())
        {
            return Err(Error::PrivateUnsupported(
                "private pulls with secret changes or protected paths".into(),
            ));
        }

        // Load the public base first so no encrypted index can supply it.
        let mut ram = Store::with_budget(usize::MAX / 2);
        copy_closure_public(&mut store, public.root, &mut ram)?;
        if let Some(ctx) = prior {
            self.copy_closure_inner(&mut store, &ctx, base.root, &mut ram)?;
        }
        self.copy_closure_inner(&mut store, &target, ours.root, &mut ram)?;
        self.copy_closure_inner(&mut store, &source, theirs.root, &mut ram)?;
        let base_files = tree_file_entries_with_perms(&mut ram, base.root)?;
        let mut old = tree_file_entries_with_perms(&mut ram, ours.root)?;
        let incoming = tree_file_entries_with_perms(&mut ram, theirs.root)?;
        for tree in [&base_files, &old, &incoming] {
            scl_vfs::check_new_paths(tree.keys().map(String::as_str))?;
            if tree.values().any(|e| e.2 != 0) {
                return Err(Error::PrivateUnsupported(
                    "private pulls with file permission flags".into(),
                ));
            }
        }
        // A mode-only edit versus a deletion is also a conflict, even if
        // blob-id resolution alone would silently accept the deletion.
        let conflict = || Error::InvalidArgument("private pull has conflicting changes".into());
        for path in old.keys().chain(incoming.keys()) {
            let b = base_files.get(path).map(|e| e.1);
            let o = old.get(path).map(|e| e.1);
            let t = incoming.get(path).map(|e| e.1);
            if o != t && o != b && t != b {
                return Err(conflict());
            }
        }
        let merged = three_way_files(
            &mut ram,
            Some((base.root, &base.protection)),
            (ours.root, &ours.protection),
            (theirs.root, &theirs.protection),
            None,
        )?;
        if !merged.conflicts.is_empty() {
            return Err(conflict());
        }
        let files: Vec<_> = merged
            .files
            .into_iter()
            .map(|f| (f.path, f.bytes, f.mode))
            .collect();
        if matches!(purpose, Purpose::Publish) {
            let report = self.scan_files(&files)?;
            if !report.is_empty() {
                return Err(Error::SecretDetected(report));
            }
        }
        if let Purpose::Check(dir) = purpose {
            std::fs::create_dir(dir)?;
            for (path, bytes, mode) in &files {
                // The sandbox archive excludes Git metadata and carries only regular files.
                if path.split('/').any(|p| p.eq_ignore_ascii_case(".git"))
                    || !matches!(*mode, scl_core::FileMode::FILE | scl_core::FileMode::EXEC)
                {
                    return Err(Error::PrivateUnsupported("unsupported check input".into()));
                }
                let full = crate::worktree::safe_join(dir, path)?;
                std::fs::create_dir_all(full.parent().unwrap())?;
                std::fs::write(&full, bytes)?;
                // Preserve the signed mode regardless of the reviewer's umask.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&full, std::fs::Permissions::from_mode(mode.0))?;
                }
            }
        }
        let mut entries = BTreeMap::new();
        let mut blobs = BTreeMap::new();
        let mut diff = String::new();
        for (path, bytes, mode) in files {
            let id = Object::blob(bytes.clone()).id();
            let before = old.remove(&path);
            if before != Some((id, mode, 0)) {
                let prev = if let Some((oid, m, _)) = before {
                    diff.push_str(&format!("old {:o} {oid} {}\n", m.0, shown(&path)));
                    self.inner_blob(&mut store, &target, &oid)?
                } else {
                    Vec::new()
                };
                diff.push_str(&format!("new {:o} {id} {}\n", mode.0, shown(&path)));
                if prev != bytes {
                    push_file_diff(&mut diff, &shown(&path), &prev, &bytes);
                }
                blobs.insert(id, bytes);
            }
            entries.insert(path, (id, mode, 0));
        }
        for (path, (id, mode, _)) in old {
            diff.push_str(&format!("old {:o} {id} {}\n", mode.0, shown(&path)));
            let prev = self.inner_blob(&mut store, &target, &id)?;
            push_file_diff(&mut diff, &shown(&path), &prev, &[]);
        }
        if diff.is_empty() {
            return Err(Error::UpToDate);
        }
        Ok(PullTree {
            target,
            snapshot: ours,
            entries,
            blobs,
            diff,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn exercise(
        target_path: &str,
        check: impl FnOnce(&Repo, ObjectId, ObjectId, &SecretKey, &[PublicKey]),
    ) {
        let root = std::env::temp_dir().join(format!("scl-pull-{}", scl_crypto::random_hex(12)));
        fs::create_dir(&root).unwrap();
        let repo = Repo::init(&root).unwrap();
        fs::write(root.join("shared"), "base\n").unwrap();
        repo.commit("tester", "base").unwrap();
        let (sk, pk) = scl_crypto::generate_keypair();
        for branch in ["source", "target"] {
            repo.branch_private(branch, &sk, &[], &[]).unwrap();
        }
        let edit = |branch: &str, path: &str, text: &str| {
            repo.switch_with_identity(branch, Some(&sk)).unwrap();
            fs::write(root.join(path), text).unwrap();
            repo.commit_private("tester", branch, Some(&sk)).unwrap();
            repo.branch_manifest(branch).unwrap().unwrap().0
        };
        let source = edit("source", "shared", "incoming\n");
        let target = edit("target", target_path, "ours\n");
        check(&repo, source, target, &sk, &[pk]);
        assert_eq!(repo.head_tip().unwrap(), Some(target));
        assert_eq!(
            fs::read_to_string(root.join(target_path)).unwrap(),
            "ours\n"
        );
        drop(repo);
        fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn private_pull_keeps_source_newline_removal_after_target_edit() {
        exercise("shared", |repo, _, target, sk, readers| {
            repo.switch_with_identity("source", Some(sk)).unwrap();
            fs::write(repo.layout().root.join("shared"), "base").unwrap();
            repo.commit_private("tester", "remove final newline", Some(sk))
                .unwrap();
            let source = repo.branch_manifest("source").unwrap().unwrap().0;
            repo.switch_with_identity("target", Some(sk)).unwrap();
            let diff = repo
                .private_pull_diff(source, target, None, sk, readers)
                .unwrap();
            assert!(diff.contains("+ours\n\\ No newline at end of file"));
            let merged = repo
                .private_pull_merge(source, target, None, sk, readers)
                .unwrap();
            let m = repo.manifest_at(&merged).unwrap().unwrap();
            let ctx = repo.open_vouched("merged", merged, m, Some(sk)).unwrap();
            let root = repo.agent_snapshot(&ctx).unwrap().root;
            let arc = repo.vfs().store();
            let mut store = arc.lock().unwrap();
            let files = repo.inner_tree_files(&mut store, &ctx, root).unwrap();
            assert_eq!(
                repo.inner_blob(&mut store, &ctx, &files["shared"].0)
                    .unwrap(),
                b"ours"
            );
        });
    }

    #[test]
    fn private_pull_squashes_reviewed_changes_only() {
        exercise("local", |repo, source, target, sk, readers| {
            let diff = repo
                .private_pull_diff(source, target, None, sk, readers)
                .unwrap();
            assert!(
                diff.contains("+incoming") && diff.contains("new 644 ") && !diff.contains("ours")
            );
            let merged = repo
                .private_pull_merge(source, target, None, sk, readers)
                .unwrap();
            let m = repo.manifest_at(&merged).unwrap().unwrap();
            assert_eq!(m.prev, Some(target));
            let ctx = repo.open_vouched("merged", merged, m, Some(sk)).unwrap();
            let before = repo.open_private_branch("target", Some(sk)).unwrap();
            assert_ne!(ctx.kek.as_slice(), before.kek.as_slice());
            let snap = repo.agent_snapshot(&ctx).unwrap();
            assert_eq!(snap.parents, vec![before.inner_tip().unwrap()]);
            let arc = repo.vfs().store();
            let mut store = arc.lock().unwrap();
            let files = repo.inner_tree_files(&mut store, &ctx, snap.root).unwrap();
            for (path, expected) in [("local", "ours\n"), ("shared", "incoming\n")] {
                let id = files[path].0;
                assert!(!store.contains(&id));
                assert_eq!(
                    repo.inner_blob(&mut store, &ctx, &id).unwrap(),
                    expected.as_bytes()
                );
            }
        });
    }

    #[test]
    fn review_ignores_local_scanner_configuration_but_merge_checks_it() {
        exercise("local", |repo, source, target, sk, readers| {
            fs::write(repo.layout().dot_sc.join("scanner-allowlist.toml"), "[").unwrap();
            repo.private_pull_diff(source, target, None, sk, readers)
                .unwrap();
            assert!(matches!(
                repo.private_pull_merge(source, target, None, sk, readers),
                Err(Error::BadConfig(_))
            ));
        });
    }

    #[test]
    fn private_pull_names_cannot_forge_a_diff_header() {
        assert_eq!(shown("dir/a b.txt"), "dir/a b.txt");
        assert_eq!(shown("a\nnew 1 \\n\t"), "a\\x0anew 1 \\\\n\\x09");
        // Nor hide part of a name or show it in another order.
        assert_eq!(
            shown("a\u{202e}txt.\u{200b}rs"),
            "a\\u{202e}txt.\\u{200b}rs"
        );
    }

    #[test]
    fn private_pull_rejects_conflict_noop_and_untrusted_readers() {
        exercise("shared", |repo, source, target, sk, readers| {
            assert!(
                matches!(repo.private_pull_diff(source,target,None,sk,readers),Err(Error::InvalidArgument(msg)) if msg.contains("conflicting"))
            );
            assert!(repo
                .private_pull_merge(source, target, None, sk, readers)
                .is_err());
            assert!(matches!(
                repo.private_pull_merge(target, target, None, sk, readers),
                Err(Error::UpToDate)
            ));
            let (_, other) = scl_crypto::generate_keypair();
            assert!(
                matches!(repo.private_pull_merge(target,target,None,sk,&[sk.public(),other]),Err(Error::InvalidArgument(msg)) if msg.contains("recipients"))
            );
        });
    }

    #[test]
    fn private_pull_bounds_divergent_line_merge_for_review_and_merge() {
        let root =
            std::env::temp_dir().join(format!("scl-pull-lcs-{}", scl_crypto::random_hex(12)));
        fs::create_dir(&root).unwrap();
        let repo = Repo::init(&root).unwrap();
        let path = root.join("shared");
        let base = "base\n".repeat(2_000);
        let source_text = "source\n".repeat(2_000);
        let target_text = "target\n".repeat(2_000);
        fs::write(&path, &base).unwrap();
        repo.commit("tester", "base").unwrap();

        let (sk, pk) = scl_crypto::generate_keypair();
        for branch in ["source", "target"] {
            repo.branch_private(branch, &sk, &[], &[]).unwrap();
        }
        let edit = |branch: &str, text: &str| {
            repo.switch_with_identity(branch, Some(&sk)).unwrap();
            // Rewriting the existing file preserves its regular-file mode.
            fs::write(&path, text).unwrap();
            repo.commit_private("tester", branch, Some(&sk)).unwrap();
            repo.branch_manifest(branch).unwrap().unwrap().0
        };
        let source = edit("source", &source_text);
        let target = edit("target", &target_text);
        let readers = [pk];
        let head = fs::read(repo.layout().head_path()).unwrap();

        let assert_unchanged = || {
            assert_eq!(fs::read(repo.layout().head_path()).unwrap(), head);
            assert_eq!(repo.head_tip().unwrap(), Some(target));
            assert_eq!(fs::read(&path).unwrap(), target_text.as_bytes());
        };

        crate::diff3::take_lcs_budget_refusal();
        let review = repo.private_pull_diff(source, target, None, &sk, &readers);
        assert!(matches!(
            review,
            Err(Error::InvalidArgument(msg)) if msg.contains("conflicting changes")
        ));
        assert!(crate::diff3::take_lcs_budget_refusal());
        assert_unchanged();

        crate::diff3::take_lcs_budget_refusal();
        let merge = repo.private_pull_merge(source, target, None, &sk, &readers);
        assert!(matches!(
            merge,
            Err(Error::InvalidArgument(msg)) if msg.contains("conflicting changes")
        ));
        assert!(crate::diff3::take_lcs_budget_refusal());
        assert_unchanged();

        drop(repo);
        fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }
}
