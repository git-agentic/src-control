//! The paths a stopped merge, cherry-pick or rebase wrote to the working tree
//! as plaintext (`.sc/CONFLICT_PLAINTEXT`, NUL-separated: a path can hold a
//! newline but never a NUL).
//!
//! A protected path's conflict text, or a clean content merge of one, is never
//! put in the CAS (ADR-0025), so no tree records that the file was written.
//! Two things need to know: completion, which would otherwise read a path the
//! user deleted from disk as "absent because the committer cannot read it" and
//! carry the parent's ciphertext back, and abort, whose removal walk only sees
//! the trees and would leave the decrypted text behind (ADR-0049 q16, q18).
//!
//! One file serves all three operations because only one can be in progress.
//! It is replaced at every stop and cleared with the operation's own state.
//! Read it only while an operation is in progress: residue from a crash is
//! otherwise inert.

use std::collections::BTreeSet;

use crate::error::Result;
use crate::layout::Layout;

fn path(layout: &Layout) -> std::path::PathBuf {
    layout.dot_sc.join("CONFLICT_PLAINTEXT")
}

/// Record `paths` as written to the working tree in plaintext. An empty list
/// removes the record.
pub(crate) fn write(layout: &Layout, paths: &[String]) -> Result<()> {
    if paths.is_empty() {
        return clear(layout);
    }
    let tmp = layout.dot_sc.join("CONFLICT_PLAINTEXT.tmp");
    std::fs::write(&tmp, paths.join("\0"))?;
    std::fs::rename(&tmp, path(layout))?;
    Ok(())
}

/// The recorded paths, empty when there is no record.
pub(crate) fn read(layout: &Layout) -> Result<BTreeSet<String>> {
    match std::fs::read_to_string(path(layout)) {
        Ok(text) => Ok(text
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(e.into()),
    }
}

/// Drop both records, and the stopped-op widen's (`.sc/sparse-widen`): all of
/// them end with the stopped merge, pick or rebase.
pub(crate) fn clear(layout: &Layout) -> Result<()> {
    remove_if_present(&layout.sparse_widen_path())?;
    remove_if_present(&path(layout))?;
    remove_if_present(&sidecar_path(layout))
}

fn remove_if_present(p: &std::path::Path) -> Result<()> {
    match std::fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn sidecar_path(layout: &Layout) -> std::path::PathBuf {
    layout.dot_sc.join("CONFLICT_SIDECARS")
}

/// Record the `<path>.theirs` sidecars a stop wrote, by full path. They are
/// kept apart from the plaintext list because completion counts a plaintext
/// path as tracked, and a sidecar must never be committed. An empty list
/// removes the record.
pub(crate) fn write_sidecars(layout: &Layout, paths: &[String]) -> Result<()> {
    if paths.is_empty() {
        return remove_if_present(&sidecar_path(layout));
    }
    save_sidecars(layout, &paths.join("\0"))
}

fn save_sidecars(layout: &Layout, text: &str) -> Result<()> {
    scl_core::fsutil::atomic_write_durable(&sidecar_path(layout), text.as_bytes())?;
    Ok(())
}

fn sidecar_record(layout: &Layout) -> Result<String> {
    match std::fs::read_to_string(sidecar_path(layout)) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.into()),
    }
}

/// Both untouched and pending sidecars stay excluded from snapshots.
pub(crate) fn read_sidecars(layout: &Layout) -> Result<BTreeSet<String>> {
    Ok(sidecar_record(layout)?
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect())
}

// A crash must not bring back a scratch file after its record is retired.
// If its parent disappeared too, sync the nearest surviving directory.
fn sync_removal(full: &std::path::Path) -> Result<()> {
    for dir in full.ancestors().skip(1) {
        if crate::worktree::lstat(dir)?.is_some_and(|meta| meta.is_dir()) {
            return Ok(scl_core::fsutil::fsync_dir(dir)?);
        }
    }
    Err(std::io::Error::other("missing sidecar parent").into())
}

fn sidecar_file(layout: &Layout, rel: &str) -> Result<std::path::PathBuf> {
    let full = crate::worktree::safe_join(&layout.root, rel)?;
    if crate::worktree::under_symlink(&layout.root, rel) {
        return Err(crate::Error::InvalidArgument(format!(
            "blocked sidecar parent for {rel}"
        )));
    }
    Ok(full)
}

/// Sweep a stop, or just one path for resolve. A double NUL separates
/// untouched paths from those whose unlink may have happened (#399).
/// No valid path is empty. Old, single-NUL records have no pending paths.
pub(crate) fn sweep_sidecars(
    layout: &Layout,
    only: Option<&str>,
    tracked: &mut dyn FnMut(&str) -> bool,
) -> Result<()> {
    let record = sidecar_record(layout)?;
    let (active, pending) = record.split_once("\0\0").unwrap_or((&record, ""));
    for rel in pending.split('\0').filter(|p| !p.is_empty()) {
        // Even identical bytes could be a newly created file. Never unlink
        // a second time when the first outcome is unknown.
        if tracked(rel) {
            continue;
        }
        let full = sidecar_file(layout, rel)?;
        if crate::worktree::lstat(&full)?.is_some() {
            return Err(crate::Error::InvalidArgument(format!(
                "interrupted sidecar cleanup: move {rel} aside and retry"
            )));
        }
        sync_removal(&full)?;
    }

    let mut keep = Vec::new();
    let mut remove = Vec::new();
    for rel in active.split('\0').filter(|p| !p.is_empty()) {
        if only.is_some_and(|path| path != rel) {
            keep.push(rel.to_owned());
        } else if !tracked(rel) {
            remove.push(rel.to_owned());
        }
    }
    if !remove.is_empty() {
        save_sidecars(
            layout,
            &format!("{}\0\0{}", keep.join("\0"), remove.join("\0")),
        )?;
        #[cfg(test)]
        interrupt(false)?;
        for (i, rel) in remove.iter().enumerate() {
            let removed = sidecar_file(layout, rel).and_then(|full| {
                remove_if_present(&full)?;
                Ok(full)
            });
            let full = match removed {
                Ok(full) => full,
                Err(e) => {
                    // A known failure leaves the unswept suffix retryable. If
                    // this write fails the pending record still protects it.
                    keep.extend_from_slice(&remove[i..]);
                    write_sidecars(layout, &keep)?;
                    return Err(e);
                }
            };
            #[cfg(test)]
            interrupt(true)?;
            sync_removal(&full)?;
        }
    }
    write_sidecars(layout, &keep)
}

#[cfg(test)]
thread_local! {
    pub(crate) static INTERRUPT_AFTER_UNLINK: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn interrupt(after_unlink: bool) -> Result<()> {
    if INTERRUPT_AFTER_UNLINK.get() == Some(after_unlink) {
        INTERRUPT_AFTER_UNLINK.set(None);
        return Err(std::io::Error::other("interrupted sidecar cleanup").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn blocked_parent_leaves_unattempted_sidecars_retryable() {
        let root = std::env::temp_dir().join(format!("scl-blocked-sidecar-{}", std::process::id()));
        let layout = Layout::at(&root);
        std::fs::create_dir_all(&layout.dot_sc).unwrap();
        let paths = ["dir/a.theirs".to_owned(), "b.theirs".to_owned()];
        write_sidecars(&layout, &paths).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::fs::write(root.join("real/a.theirs"), b"scratch").unwrap();
        std::fs::write(root.join("b.theirs"), b"scratch").unwrap();
        std::os::unix::fs::symlink("real", root.join("dir")).unwrap();
        sweep_sidecars(&layout, None, &mut |_| false).unwrap_err();
        std::fs::remove_file(root.join("dir")).unwrap();
        std::fs::rename(root.join("real"), root.join("dir")).unwrap();
        sweep_sidecars(&layout, None, &mut |_| false).unwrap();
        for path in paths {
            assert!(!root.join(path).exists());
        }
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn interrupted_resolve_keeps_other_sidecars_and_respects_restored_files() {
        let root = std::env::temp_dir().join(format!("scl-sidecar-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = Layout::at(&root);
        std::fs::create_dir_all(&layout.dot_sc).unwrap();
        let paths = ["a.theirs".to_owned(), "b.theirs".to_owned()];
        write_sidecars(&layout, &paths).unwrap();
        for rel in &paths {
            std::fs::write(root.join(rel), b"scratch").unwrap();
        }
        INTERRUPT_AFTER_UNLINK.set(Some(true));
        sweep_sidecars(&layout, Some(&paths[0]), &mut |_| false).unwrap_err();
        assert!(!root.join(&paths[0]).exists());
        assert_eq!(
            read_sidecars(&layout).unwrap(),
            BTreeSet::from(paths.clone())
        );
        // Abort restored a tracked file at the pending path.
        std::fs::write(root.join(&paths[0]), b"tracked").unwrap();
        sweep_sidecars(&layout, None, &mut |rel| rel == paths[0]).unwrap();
        assert_eq!(std::fs::read(root.join(&paths[0])).unwrap(), b"tracked");
        assert!(!root.join(&paths[1]).exists());
        assert!(read_sidecars(&layout).unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn write_read_clear_roundtrip() {
        let root =
            std::env::temp_dir().join(format!("scl-conflict-plaintext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layout = Layout::at(&root);
        std::fs::create_dir_all(&layout.dot_sc).unwrap();
        assert!(read(&layout).unwrap().is_empty());
        write(&layout, &["a/b.txt".into(), "c.txt".into()]).unwrap();
        assert_eq!(
            read(&layout).unwrap().into_iter().collect::<Vec<_>>(),
            vec!["a/b.txt", "c.txt"]
        );
        write(&layout, &["odd\nname.txt".into()]).unwrap();
        assert_eq!(
            read(&layout).unwrap().into_iter().collect::<Vec<_>>(),
            vec!["odd\nname.txt"],
            "a newline in a path survives"
        );
        write(&layout, &[]).unwrap();
        assert!(read(&layout).unwrap().is_empty(), "an empty list clears");
        write(&layout, &["x".into()]).unwrap();
        write_sidecars(&layout, &["x.theirs".into()]).unwrap();
        assert_eq!(
            read_sidecars(&layout)
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["x.theirs"]
        );
        write_sidecars(&layout, &["x.theirs".into(), "y.theirs".into()]).unwrap();
        sweep_sidecars(&layout, Some("x.theirs"), &mut |_| false).unwrap();
        assert_eq!(
            read_sidecars(&layout)
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["y.theirs"]
        );
        sweep_sidecars(&layout, Some("y.theirs"), &mut |_| false).unwrap();
        assert!(
            read_sidecars(&layout).unwrap().is_empty(),
            "last one removes the file"
        );
        write_sidecars(&layout, &["x.theirs".into()]).unwrap();
        clear(&layout).unwrap();
        assert!(read(&layout).unwrap().is_empty());
        assert!(read_sidecars(&layout).unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
