//! `scl-gitio` — the Git interop boundary.
//!
//! This is the only crate that links `gix`. It imports an existing Git
//! repository's `HEAD` tree into the content-addressed [`Store`] in-process (no
//! subprocess, no dependency on a `git` binary at runtime), returning a snapshot
//! id that worktrees can fork from. Keeping Git behind one crate keeps the rest
//! of the system Git-agnostic.

mod export;
pub use export::{export_branch, read_ref, ExportOptions, ExportReport};

mod import;
pub use import::{import_history, ImportReport};

pub mod bridge;

use std::path::Path;

use anyhow::{Context, Result};
use gix::objs::tree::EntryKind as GitEntryKind;
use scl_core::{EntryKind, FileMode, Object, ObjectId, Snapshot, Store, Tree, TreeEntry};

/// Import the `HEAD` commit's tree of the Git repo at `repo_path` into `store`,
/// returning the id of an equivalent snapshot object.
pub fn import_head(store: &mut Store, repo_path: &Path) -> Result<ObjectId> {
    let repo = gix::open(repo_path)
        .with_context(|| format!("opening git repo at {}", repo_path.display()))?;
    let commit = repo.head_commit().context("resolving HEAD commit")?;
    let tree = commit.tree().context("reading HEAD tree")?;

    let root = import_tree(store, &repo, &tree)?;

    let snap = Object::Snapshot(Snapshot {
        root,
        parents: vec![],
        author: "git-import".into(),
        timestamp: 0,
        message: format!("import HEAD {}", commit.id().shorten_or_id()),
        secrets: std::collections::BTreeMap::new(),
        protection: Default::default(),
    });
    store.put(snap).context("storing imported snapshot")
}

pub(crate) fn import_tree(
    store: &mut Store,
    repo: &gix::Repository,
    tree: &gix::Tree,
) -> Result<ObjectId> {
    let mut entries: Vec<TreeEntry> = Vec::new();

    for entry in tree.iter() {
        let entry = entry.map_err(|e| anyhow::anyhow!("decoding tree entry: {e}"))?;
        let name = entry.filename().to_string();
        let oid = entry.oid().to_owned();

        match entry.mode().kind() {
            GitEntryKind::Tree => {
                let obj = repo.find_object(oid).context("finding subtree")?;
                let subtree = obj.into_tree();
                let sub_id = import_tree(store, repo, &subtree)?;
                entries.push(TreeEntry {
                    name,
                    kind: EntryKind::Tree,
                    id: sub_id,
                    mode: FileMode(0o755),
                    perms: 0,
                });
            }
            GitEntryKind::Blob | GitEntryKind::BlobExecutable | GitEntryKind::Link => {
                let obj = repo.find_object(oid).context("finding blob")?;
                let data = obj.data.clone();
                let id = store.put(Object::blob(data))?;
                let mode = match entry.mode().kind() {
                    GitEntryKind::BlobExecutable => FileMode::EXEC,
                    GitEntryKind::Link => FileMode(0o120000),
                    _ => FileMode::FILE,
                };
                entries.push(TreeEntry {
                    name,
                    kind: EntryKind::Blob,
                    id,
                    mode,
                    perms: 0,
                });
            }
            // Submodule pointers carry no content in this repo; skip for the MVP.
            GitEntryKind::Commit => continue,
        }
    }

    let tree = Tree::new(entries);
    // Names that are not UTF-8 are converted, and two can become the same one.
    if let Some(pair) = tree.entries.windows(2).find(|p| p[0].name == p[1].name) {
        anyhow::bail!(
            "two files in one directory are both named {:?} after conversion to UTF-8; rename one \
             in Git, then import again",
            pair[0].name
        );
    }
    store
        .put(Object::Tree(tree))
        .context("storing imported tree")
}

/// Write the files of Git tree `tree` into the new directory `dir`, byte for byte: no attribute,
/// filter or line-ending rule applies. What a later archive would leave out or a checkout cannot
/// hold (submodules, `.git`, `.sc`, names that are not UTF-8) is an error, so the files are either
/// exactly that tree or there is no result. `limit` bounds the size of a tar archive of them.
#[cfg(unix)]
pub fn write_tree(repo: &Path, tree: &str, dir: &Path, limit: u64) -> Result<()> {
    let repo = gix::open_opts(repo, gix::open::Options::isolated())?;
    let tree = gix::ObjectId::from_hex(tree.as_bytes())?;
    write_entries(&repo, tree, dir, &mut { limit })
}

#[cfg(unix)]
fn write_entries(
    repo: &gix::Repository,
    tree: gix::ObjectId,
    dir: &Path,
    left: &mut u64,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
    // Every step below fails on an existing path, so nothing is written through a planted link.
    std::fs::create_dir(dir)?;
    let tree = repo.find_object(tree)?.try_into_tree()?;
    for entry in tree.iter() {
        let entry = entry?;
        let name = std::str::from_utf8(entry.filename()).context("a file name is not UTF-8")?;
        anyhow::ensure!(
            !name.contains('/')
                && !name.eq_ignore_ascii_case(".git")
                && scl_core::check_tree_path(name, false).is_ok(),
            "the tree holds the reserved or unsafe name {name:?}"
        );
        let (kind, id, path) = (entry.mode().kind(), entry.oid().to_owned(), dir.join(name));
        let size = match kind {
            GitEntryKind::Commit => anyhow::bail!("the tree holds the submodule {name:?}"),
            GitEntryKind::Tree => 0,
            _ => repo.find_header(id)?.size(),
        };
        // A tar entry is a 512-byte header and whole 512-byte blocks.
        *left = size
            .checked_next_multiple_of(512)
            .and_then(|blocks| left.checked_sub(blocks)?.checked_sub(512))
            .context("the tree is too large for the sandbox")?;
        if kind == GitEntryKind::Tree {
            write_entries(repo, id, &path, left)?;
            continue;
        }
        let blob = repo.find_object(id)?.try_into_blob()?;
        if kind == GitEntryKind::Link {
            std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(&blob.data), &path)?;
            continue;
        }
        let exec = kind == GitEntryKind::BlobExecutable;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(if exec { 0o755 } else { 0o644 })
            .open(&path)?
            .write_all(&blob.data)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use scl_core::StoreConfig;
    use std::process::Command;

    #[cfg(unix)]
    #[test]
    fn a_written_tree_is_exact_or_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("scl-gitio-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let repo = gix::init_bare(root.join("git")).unwrap();
        let tree = |entries: &[(GitEntryKind, &[u8], gix::ObjectId)]| {
            let entries = entries
                .iter()
                .map(|(kind, name, oid)| gix::objs::tree::Entry {
                    mode: (*kind).into(),
                    filename: name.to_vec().into(),
                    oid: *oid,
                })
                .collect();
            let id = repo.write_object(gix::objs::Tree { entries }).unwrap();
            id.detach()
        };
        let blob = |data: &[u8]| repo.write_blob(data).unwrap().detach();
        let write = |id: gix::ObjectId, name: &str, limit: u64| {
            let out = root.join(name);
            write_tree(&root.join("git"), &id.to_string(), &out, limit).map(|()| out)
        };
        use GitEntryKind::{Blob, BlobExecutable, Commit, Link, Tree as Dir};
        // Rules a checkout or `git archive` would follow.
        let rules = b"* text eol=crlf ident\nhidden export-ignore\nstamp export-subst\n";
        let stamp = b"$Format:%H$ $Id$\n";
        let sub = tree(&[(BlobExecutable, b"run", blob(b"#!/bin/sh\n"))]);
        let good = tree(&[
            (Blob, b".gitattributes", blob(rules)),
            (Dir, b"bin", sub),
            (Blob, b"hidden", blob(b"kept\n")),
            (Link, b"link", blob(b"../outside")),
            (Blob, b"stamp", blob(stamp)),
        ]);
        // Six headers and five contents of one block each.
        let size = 512 * (6 + 5);
        let out = write(good, "good", size).unwrap();
        assert_eq!(std::fs::read(out.join(".gitattributes")).unwrap(), rules);
        assert_eq!(std::fs::read(out.join("hidden")).unwrap(), b"kept\n");
        assert_eq!(std::fs::read(out.join("stamp")).unwrap(), stamp);
        assert_eq!(
            std::fs::read_link(out.join("link")).unwrap(),
            Path::new("../outside")
        );
        let exec = |p: &str| out.join(p).metadata().unwrap().permissions().mode() & 0o100 != 0;
        assert!(exec("bin/run") && !exec("stamp"));
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 5);

        let refused = |id, name: &str, limit, why: &str| {
            let error = write(id, name, limit).unwrap_err().to_string();
            assert!(error.contains(why), "{name}: {error}");
        };
        refused(good, "large", size - 1, "too large");
        let x = blob(b"x");
        let module = tree(&[(Commit, b"module", x)]);
        refused(module, "module", 1 << 20, "submodule");
        for (i, name) in [&b".sc"[..], b".git", b".GIT", b"a/b", b".."]
            .iter()
            .enumerate()
        {
            let bad = tree(&[(Blob, name, x)]);
            refused(bad, &format!("name{i}"), 1 << 20, "reserved or unsafe");
            let nested = tree(&[(Dir, b"d", bad)]);
            refused(nested, &format!("nested{i}"), 1 << 20, "reserved or unsafe");
        }
        refused(tree(&[(Blob, b"\xff", x)]), "bytes", 1 << 20, "not UTF-8");
        // A link and a directory of the same name must not write outside.
        std::fs::create_dir(root.join("outside")).unwrap();
        let twice = tree(&[(Link, b"d", blob(b"../outside")), (Dir, b"d", sub)]);
        refused(twice, "twice", 1 << 20, "exists");
        assert_eq!(std::fs::read_dir(root.join("outside")).unwrap().count(), 0);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn names_that_collide_as_utf8_are_refused() {
        let dir = std::env::temp_dir().join(format!("scl-gitio-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let repo = gix::init_bare(&dir).unwrap();
        let blob = repo.write_blob(b"x").unwrap().detach();
        let tree = |names: &[&[u8]]| {
            let entries = names
                .iter()
                .map(|n| gix::objs::tree::Entry {
                    mode: GitEntryKind::Blob.into(),
                    filename: n.to_vec().into(),
                    oid: blob,
                })
                .collect();
            let id = repo.write_object(gix::objs::Tree { entries }).unwrap();
            id.object().unwrap().into_tree()
        };
        let mut store = Store::new(StoreConfig::default());
        // Git sorts `a.b` before the directory-like `a0`; the import sorts by byte.
        let ok = import_tree(&mut store, &repo, &tree(&[b"a.b", b"a0", b"\xff"])).unwrap();
        let bytes = store.get(&ok).unwrap().encode();
        assert!(Object::decode(&bytes).is_ok());
        let err = import_tree(&mut store, &repo, &tree(&[b"\xfe", b"\xff"])).unwrap_err();
        assert!(err.to_string().contains("rename one"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Create a throwaway git repo with the `git` binary and import it.
    #[test]
    fn import_head_reconstructs_tree() {
        let dir = std::env::temp_dir().join(format!("scl-gitio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("README.md"), b"git repo").unwrap();
        std::fs::write(dir.join("src/main.rs"), b"fn main() {}").unwrap();

        let git = |args: &[&str]| {
            Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@e")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@e")
                .output()
                .unwrap()
        };
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "init"]);

        let mut store = Store::new(StoreConfig::default());
        let snap = import_head(&mut store, &dir).unwrap();

        // Verify by forking a worktree and reading imported content.
        let s = store.get_snapshot(&snap).unwrap();
        let root = s.root;
        let root_tree = store.get_tree(&root).unwrap();
        assert!(root_tree.get("README.md").is_some());
        assert!(root_tree.get("src").is_some());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
