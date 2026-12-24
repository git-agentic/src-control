//! Encrypted-path policy helpers.

use std::collections::BTreeMap;

use scl_core::{FileMode, Object, ObjectId, ProtectPrefix, Protection, WrappedKey};

use crate::error::{Error, Result};

/// The protecting prefix rule for `path`, if any (longest-prefix wins).
pub fn matching_prefix<'a>(protection: &'a Protection, path: &str) -> Option<&'a ProtectPrefix> {
    protection
        .prefixes
        .iter()
        .filter(|p| path_under_prefix(path, &p.prefix))
        .max_by_key(|p| p.prefix.len())
}

/// Is `path` governed by `prefix`? Matches only at a path boundary: a path is
/// under a prefix iff it equals the prefix's bare form (trailing `/` stripped)
/// or lies under it at a `/` boundary. `starts_with` alone would over-match
/// (`secret` -> `secretstuff`). The one rule `sc protect`, its CLI nudge and
/// rule lookup share.
pub fn path_under_prefix(path: &str, prefix: &str) -> bool {
    let bare = prefix.trim_end_matches('/');
    path == bare
        || path
            .strip_prefix(bare)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Refuse when a PROTECTED entry has no rule. Its plaintext may be in a checkout,
/// and committing or publishing would store it unsealed. Rules are repository
/// data, so a parent can keep the entry while its rule is gone.
pub(crate) fn require_rules(
    protection: &Protection,
    entries: &BTreeMap<String, (ObjectId, FileMode, u8)>,
) -> Result<()> {
    let bare: Vec<&str> = entries
        .iter()
        .filter(|(path, (.., perms))| {
            perms & scl_core::PROTECTED != 0 && matching_prefix(protection, path).is_none()
        })
        .map(|(path, _)| path.as_str())
        .collect();
    if bare.is_empty() {
        return Ok(());
    }
    Err(Error::InvalidArgument(format!(
        "protected on a parent but covered by no protection rule: {}; restore the rule on the \
         public branch with `sc protect`, then merge it here",
        scl_core::sanitize_display_line(&bare.join(", "))
    )))
}

/// Refuse to seal again what came from `sealed`, unless it was sealed for `path`
/// under `rule` or a wider one. A writer without keys can plant a file from an
/// older release at any path, or drop a narrower rule, and sealing the content
/// again would hand it to the readers of the rule it is under now (ADR-0078).
pub(crate) fn require_bound(sealed: &[u8], path: &str, rule: Option<&ProtectPrefix>) -> Result<()> {
    let Some(why) = bound_problem(sealed, path, rule) else {
        return Ok(());
    };
    // Names come from the repository, so only a plain one goes into a command.
    let plain = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-+@".contains(c))
    };
    let arg = if plain(path) { path } else { "<path>" };
    let restore = match scl_crypto::bound_rule(sealed) {
        Some(was) if !path_under_prefix(path, was) => {
            format!("Remove it with `sc rewrap --drop-unbound {arg}`. ")
        }
        Some(was) if plain(was) => {
            format!("To keep it private, run `sc protect {was} --to <names>`. ")
        }
        Some(_) => "To keep it private, protect that prefix again. ".into(),
        None => format!("If it does not belong there, run `sc rewrap --drop-unbound {arg}`. "),
    };
    Err(Error::InvalidArgument(format!(
        "{} {why}. {restore}If everyone on its rule may read it, run \
         `sc rewrap --allow-unbound {arg}`. Do this on the branch that has the file. In a private \
         branch or a workspace, first set your change aside, then merge that in or run \
         `sc ws refresh`",
        scl_core::sanitize_display_line(path)
    )))
}

/// Why `sealed` does not belong at `path` under `rule`, if it does not.
pub(crate) fn bound_problem(
    sealed: &[u8],
    path: &str,
    rule: Option<&ProtectPrefix>,
) -> Option<String> {
    let bare = |rule: &str| rule.trim_end_matches('/').len();
    let was = scl_crypto::bound_rule(sealed);
    match (was, rule) {
        (None, _) => Some("was sealed by an older release, so nothing proves its place".into()),
        (Some(was), _) if !path_under_prefix(path, was) => Some(format!(
            "was sealed for a path under {} and moved here",
            scl_core::sanitize_display_line(was)
        )),
        // Both contain the path, so the longer one is the narrower one. Two that
        // differ only in the final slash are separate rules with separate readers.
        (Some(was), Some(now))
            if bare(was) > bare(&now.prefix)
                || (bare(was) == bare(&now.prefix) && was != now.prefix) =>
        {
            Some(format!(
                "was sealed under the rule {}, which is gone, and is now under {}",
                scl_core::sanitize_display_line(was),
                scl_core::sanitize_display_line(&now.prefix)
            ))
        }
        _ => None,
    }
}

/// The paths that stand under a rule on this checkout, but only by another
/// spelling of its name. No rule matches them, so they would land unsealed. The
/// filesystem decides, because folding rules differ (case, Unicode form).
pub(crate) fn rule_aliases<'a>(
    checkout: &std::path::Path,
    paths: impl IntoIterator<Item = &'a str>,
    protection: &Protection,
) -> Vec<String> {
    let rules: Vec<&str> = protection
        .prefixes
        .iter()
        .map(|r| r.prefix.trim_end_matches('/'))
        .collect();
    if rules.is_empty() {
        return Vec::new();
    }
    #[cfg(unix)]
    let key = |p: &str| {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(checkout.join(p))
            .ok()
            .map(|m| (m.dev(), m.ino()))
    };
    // No cheap identity here, so assume the folding any checkout may do.
    #[cfg(not(unix))]
    let key = |p: &str| {
        let _ = checkout;
        // Filesystems fold by upper case, which joins letters that lower case keeps apart.
        Some(p.to_uppercase().to_lowercase())
    };
    let known: std::collections::HashSet<_> = rules.iter().filter_map(|r| key(r)).collect();
    let mut seen: std::collections::HashMap<&str, bool> = Default::default();
    paths
        .into_iter()
        .filter(|path| {
            let ends = path.match_indices('/').map(|(i, _)| i).chain([path.len()]);
            ends.into_iter().any(|i| {
                let part = &path[..i];
                *seen.entry(part).or_insert_with(|| {
                    !rules.contains(&part) && key(part).is_some_and(|k| known.contains(&k))
                })
            })
        })
        .map(str::to_string)
        .collect()
}

/// The refusal for [`rule_aliases`] and for aliases of protected files.
pub(crate) fn alias_message(paths: &[String]) -> String {
    format!(
        "differs only in case or Unicode form from a protected path or rule, so this checkout \
         would commit its plaintext unsealed: {}; rename it",
        scl_core::sanitize_display_line(&paths.join(", "))
    )
}

/// Refuse when a PROTECTED path is on disk only under another spelling. On a
/// filesystem that ignores case or Unicode form, two tracked names can be one
/// file, whose plaintext would then be taken for the other name's content.
pub(crate) fn refuse_aliases<'a>(
    checkout: &std::path::Path,
    on_disk: &std::collections::BTreeSet<&str>,
    entries: impl IntoIterator<Item = (&'a String, u8)>,
) -> Result<()> {
    for (path, perms) in entries {
        if perms & scl_core::PROTECTED != 0
            && !on_disk.contains(path.as_str())
            && std::fs::symlink_metadata(checkout.join(path)).is_ok_and(|m| m.is_file())
            && on_disk
                .iter()
                .any(|other| crate::repo::same_file(checkout, path, other))
        {
            return Err(Error::InvalidArgument(format!(
                "{} is protected, and this checkout keeps it in one file with another spelling \
                 of that name; committing could expose it. While a merge, pick or rebase is stopped, \
                 abort it. Otherwise delete that file here, or rename one of the two on a \
                 case-sensitive checkout",
                scl_core::sanitize_display_line(path)
            )));
        }
    }
    Ok(())
}

/// Merge two protection policies' prefix rules. Prefixes unite by `prefix`
/// string (rules never disappear — fail-closed, ADR-0025). Within a shared
/// prefix each recipient key is a last-writer-wins register: the higher-epoch
/// entry survives, and an epoch tie with disagreeing states resolves
/// `Revoked` (fail-closed, ADR-0026) — this is what makes `sc revoke` durable
/// against merging a pre-revoke branch.
pub(crate) fn merge_prefixes(a: &[ProtectPrefix], b: &[ProtectPrefix]) -> Vec<ProtectPrefix> {
    use scl_core::RecipientState;
    let mut out: Vec<ProtectPrefix> = Vec::new();
    for p in a.iter().chain(b.iter()) {
        match out.iter_mut().find(|existing| existing.prefix == p.prefix) {
            Some(existing) => {
                for r in &p.recipients {
                    match existing.recipients.iter_mut().find(|e| e.key == r.key) {
                        Some(e) => {
                            if r.epoch > e.epoch
                                || (r.epoch == e.epoch && r.state == RecipientState::Revoked)
                            {
                                e.epoch = r.epoch;
                                e.state = r.state;
                            }
                        }
                        None => existing.recipients.push(r.clone()),
                    }
                }
            }
            None => out.push(p.clone()),
        }
    }
    out
}

/// Union two wrapped-DEK lists: deduped by `recipient_id` (first occurrence
/// wins), then sorted by `recipient_id` for encoding determinism — wrap order
/// inside a `wrapped`-map value feeds the snapshot's canonical encoding (the
/// encoder does not sort `Vec<WrappedKey>`), so equivalent unions must encode
/// identically regardless of argument order. Caveat: first-wins means that when
/// the SAME recipient_id carries different wrap bytes on each side, the
/// surviving bytes still depend on which argument came first.
pub(crate) fn union_wraps(a: &[WrappedKey], b: &[WrappedKey]) -> Vec<WrappedKey> {
    let mut out: Vec<WrappedKey> = Vec::new();
    for w in a.iter().chain(b.iter()) {
        if !out
            .iter()
            .any(|existing| existing.recipient_id == w.recipient_id)
        {
            out.push(w.clone());
        }
    }
    out.sort_by(|x, y| x.recipient_id.cmp(&y.recipient_id));
    out
}

/// Decrypt a protected blob's ciphertext using `identity`, searching the
/// given protection maps (in order) for its wrapped DEKs. Errors:
/// `NotAuthorized(path)` when no wrap unwraps for this identity;
/// `Error::Crypto` when a wrap DOES unwrap but the ciphertext then fails to
/// decrypt — under convergent encryption that combination means corruption
/// (tampered ciphertext or a stale/foreign wrap), not missing access, and the
/// two must not be conflated (cf. `grant_surfaces_tampered_wrap_as_crypto_error_not_unauthorized`).
/// `ProtectedMergeNeedsIdentity(path)` is the CALLER's error when identity is
/// None — this fn requires one.
///
/// NOTE: the brief's signature spells the return type `zeroize::Zeroizing<Vec<u8>>`.
/// `scl-repo` does not depend on the `zeroize` crate directly (and per
/// CLAUDE.md's quarantine rule, RustCrypto-adjacent deps should stay behind
/// `crates/crypto`), so `scl_crypto::Zeroizing` — a re-export added in this
/// task (`crates/crypto/src/lib.rs`) — is used here instead of naming
/// `zeroize` directly. Same type, reached through the quarantine boundary.
pub(crate) fn decrypt_with(
    ciphertext: &[u8],
    blob_id: &ObjectId,
    protections: &[&Protection],
    identity: &scl_crypto::SecretKey,
    path: &str,
) -> Result<scl_crypto::Zeroizing<Vec<u8>>> {
    for protection in protections {
        let Some(wraps) = protection.wrapped.get(blob_id) else {
            continue;
        };
        for wrap in wraps {
            // A failed unwrap just means this wrap belongs to someone else —
            // keep looking. But once a wrap unwraps, we HAVE the DEK: a decrypt
            // failure past this point is corruption, not authorization, so
            // propagate it (as Error::Crypto) instead of falling through to
            // NotAuthorized.
            let Ok(dek) = scl_crypto::unwrap_dek_with(wrap, identity) else {
                continue;
            };
            return Ok(scl_crypto::open_path(ciphertext, &dek, path)?.bytes);
        }
    }
    Err(Error::NotAuthorized(path.to_string()))
}

/// A working-tree file headed for sealing: `(path, plaintext, mode, recipient
/// pubkeys, winning rule's prefix)`. The prefix names the scope the recipients
/// must be accepted for (ADR-0059).
pub(crate) type SealInput = (String, Vec<u8>, FileMode, Vec<[u8; 32]>, String);
/// A sealed (or carried) protected file: `(path, ciphertext, mode, perms)`.
pub(crate) type SealedFile = (String, Vec<u8>, FileMode, u8);
/// Wrapped DEKs keyed by the ciphertext blob they unlock.
pub(crate) type WrapMap = BTreeMap<ObjectId, Vec<WrappedKey>>;

/// Randomized encryption (P33, ADR-0043): each file seals under a fresh
/// random DEK+nonce, wrapping that DEK to its rule's recipients. Returns the
/// ciphertext write-set entries (PROTECTED | RANDOMIZED perms) and fresh
/// wraps keyed by ciphertext blob id. Because the seal is randomized, the
/// blob id is fresh on every call — identical plaintext no longer dedups
/// across paths or across re-seals of the same content; that oracle-closing
/// trade is deliberate (accepted cost 4c). Errors `InvalidArgument` if any
/// file's recipient list is empty: a rule whose every recipient is
/// tombstoned (e.g. crossed revokes merged together) must fail the seal
/// loudly — sealing to nobody mints permanently unreadable ciphertext.
///
/// The one place a rule's recipients become wraps, so it is also the gate
/// (ADR-0059): every recipient must be accepted in this clone for the winning
/// rule's scope (or be local escrow), else the call refuses, naming every
/// unaccepted pair, before any file is sealed. `accepted` loads the record, and
/// runs only when there is something to seal: a commit that wraps nothing must
/// not depend on the record being readable.
pub(crate) fn encrypt_protected(
    plaintexts: Vec<SealInput>,
    accepted: impl FnOnce() -> Result<crate::accepted::Accepted>,
) -> Result<(Vec<SealedFile>, WrapMap)> {
    if plaintexts.is_empty() {
        return Ok((Vec::new(), BTreeMap::new()));
    }
    let accepted = accepted()?;
    let mut unaccepted: Vec<crate::accepted::Unaccepted> = Vec::new();
    for (_, _, _, recipients, prefix) in &plaintexts {
        let keys: Vec<scl_crypto::PublicKey> = recipients
            .iter()
            .map(|k| scl_crypto::PublicKey::from_bytes(*k))
            .collect();
        for u in accepted.unaccepted(&crate::accepted::path_scope(prefix), &keys) {
            if !unaccepted.contains(&u) {
                unaccepted.push(u);
            }
        }
    }
    crate::accepted::refuse_if_any(unaccepted)?;
    // Encrypt protected files; accumulate fresh wrapped DEKs keyed by blob id.
    let mut all: Vec<(String, Vec<u8>, FileMode, u8)> = Vec::new();
    let mut fresh_wrapped: BTreeMap<ObjectId, Vec<WrappedKey>> = BTreeMap::new();
    for (path, bytes, mode, recipients, prefix) in plaintexts {
        if recipients.is_empty() {
            return Err(Error::InvalidArgument(format!(
                "{path} is protected but its rule has no granted recipients \
                 (all revoked?); run `sc grant` before committing under this prefix"
            )));
        }
        let (blob_bytes, dek) = scl_crypto::encrypt_path_bound(&bytes, &path, &prefix);
        // Build the blob object once for its id; `write_tree_with_perms` does
        // the (idempotent) store insert below — no second explicit `put`.
        let blob_id = Object::blob(blob_bytes.clone()).id();
        let wks: Vec<WrappedKey> = recipients
            .iter()
            .map(|pk| scl_crypto::wrap_dek_for(&dek, &scl_crypto::PublicKey::from_bytes(*pk)))
            .collect();
        fresh_wrapped.insert(blob_id, wks);
        all.push((
            path,
            blob_bytes,
            mode,
            scl_core::PROTECTED | scl_core::RANDOMIZED,
        ));
    }
    Ok((all, fresh_wrapped))
}

/// Prior-wrap reuse: for each (blob_id, recipient_id) already wrapped in
/// `prior`, keep the prior wrap bytes so unchanged content's protection
/// encoding (and thus snapshot ids) stays stable. Mutates `fresh` in place.
/// Since P33 (ADR-0043), `encrypt_protected`'s seals are randomized, so a
/// freshly sealed blob's id is never a key in `prior` — this only fires for
/// the carried, id-stable case (Task 5's carry-forward of unchanged
/// protected content), never for a genuinely new seal.
pub(crate) fn reuse_prior_wraps(
    fresh: &mut BTreeMap<ObjectId, Vec<WrappedKey>>,
    prior: &BTreeMap<ObjectId, Vec<WrappedKey>>,
) {
    for (blob_id, wks) in fresh.iter_mut() {
        if let Some(prior_wks) = prior.get(blob_id) {
            for wk in wks.iter_mut() {
                if let Some(existing) = prior_wks.iter().find(|p| p.recipient_id == wk.recipient_id)
                {
                    *wk = existing.clone();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer without keys moves a file under another rule. Neither `grant` nor
    /// `rewrap` may hand it to that rule's readers, or seal it there unasked for
    /// readers added later.
    #[test]
    fn a_moved_file_gains_no_readers() {
        for (bound, shared) in [(true, true), (false, true), (false, false)] {
            let root =
                std::env::temp_dir().join(format!("scl-moved-{}", scl_crypto::random_hex(8)));
            std::fs::create_dir(&root).unwrap();
            let repo = crate::repo::Repo::init(&root).unwrap();
            let (alice_sk, alice) = scl_crypto::generate_keypair();
            let (bob_sk, bob) = scl_crypto::generate_keypair();
            let (_, carol) = scl_crypto::generate_keypair();
            let readers = [alice.clone(), bob];
            repo.protect("own/", std::slice::from_ref(&alice), None)
                .unwrap();
            repo.protect("team/", &readers[..1 + usize::from(shared)], None)
                .unwrap();
            for (path, text) in [("own/x", "mine"), ("team/y", "ours")] {
                std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
                std::fs::write(root.join(path), text).unwrap();
            }
            let tip = repo.commit("t", "files").unwrap();
            let snap = repo.snapshot(&tip).unwrap();
            let mut protection = snap.protection.clone();
            let mut files: Vec<_> = {
                let arc = repo.vfs().store();
                let mut store = arc.lock().unwrap();
                crate::worktree::tree_file_entries_with_perms(&mut store, snap.root)
                    .unwrap()
                    .into_iter()
                    .map(|(p, (id, mode, perms))| match store.get(&id).unwrap() {
                        Object::Blob(b) => (p, b.to_vec(), mode, perms),
                        _ => unreachable!(),
                    })
                    .collect()
            };
            let mut moved = files.iter().find(|f| f.0 == "own/x").unwrap().clone();
            if !bound {
                let (old, dek) = scl_crypto::encrypt_path_randomized(b"mine");
                // Labels for the other readers are free to forge.
                let wraps = vec![
                    scl_crypto::wrap_dek_for(&dek, &alice),
                    scl_crypto::wrap_dek_for(&[7; 32], &readers[1]),
                ];
                protection
                    .wrapped
                    .insert(Object::blob(old.clone()).id(), wraps);
                moved.1 = old;
            }
            moved.0 = "team/moved".into();
            let id = Object::blob(moved.1.clone()).id();
            files.push(moved);
            let new_root = repo.vfs().write_tree_with_perms(&files).unwrap();
            repo.commit_snapshot(new_root, vec![tip], snap.secrets, protection, "t", "move")
                .unwrap();

            let bob_reads = || {
                let tip = repo.head_tip().unwrap().unwrap();
                let wraps = repo.snapshot(&tip).unwrap().protection.wrapped;
                wraps.get(&id).is_some_and(|w| {
                    w.iter().any(|w| {
                        scl_crypto::unwrap_dek_with(w, &bob_sk).is_ok_and(|dek| dek[..] != [7; 32])
                    })
                })
            };
            assert!(repo.grant("team/", &alice_sk, &carol).is_err());
            let report = repo.rewrap(&alice_sk, &[], &readers, false).unwrap();
            assert!(
                report
                    .skipped
                    .iter()
                    .any(|(entry, _)| entry == "path team/moved"),
                "{:?}",
                report.skipped
            );
            assert!(!bob_reads(), "bound {bound}");
            if !bound {
                // The owner looked at it and wants it there.
                let allow = ["team/moved".to_string()];
                let report = repo
                    .rewrap_allowing(&alice_sk, &[], &readers, false, false, &allow)
                    .unwrap();
                assert!(report.skipped.is_empty(), "{:?}", report.skipped);
                repo.grant("team/", &alice_sk, &carol).unwrap();
            }
            drop(repo);
            std::fs::remove_dir_all(&root).unwrap();
        }
    }

    /// The same planted file, with whatever flags its writer chose, must not be
    /// sealed for the rule's readers by an ordinary commit or a merge.
    #[test]
    fn a_planted_older_file_is_never_sealed_for_the_rule_it_sits_under() {
        for perms in [
            scl_core::PROTECTED,
            scl_core::PROTECTED | scl_core::RANDOMIZED,
        ] {
            let root =
                std::env::temp_dir().join(format!("scl-plant-{}", scl_crypto::random_hex(8)));
            std::fs::create_dir(&root).unwrap();
            let repo = crate::repo::Repo::init(&root).unwrap();
            let (sk, alice) = scl_crypto::generate_keypair();
            let (_, bob) = scl_crypto::generate_keypair();
            repo.protect("team/", &[alice.clone(), bob], None).unwrap();
            std::fs::create_dir(root.join("team")).unwrap();
            std::fs::write(root.join("team/y"), "ours\n").unwrap();
            let base = repo.commit("t", "base").unwrap();
            let snap = repo.snapshot(&base).unwrap();

            let plant = |text: &[u8]| {
                let (old, dek) = scl_crypto::encrypt_path_randomized(text);
                let mut protection = snap.protection.clone();
                protection.wrapped.insert(
                    Object::blob(old.clone()).id(),
                    vec![scl_crypto::wrap_dek_for(&dek, &alice)],
                );
                let mut files: Vec<_> = {
                    let arc = repo.vfs().store();
                    let mut store = arc.lock().unwrap();
                    crate::worktree::tree_file_entries_with_perms(&mut store, snap.root)
                        .unwrap()
                        .into_iter()
                        .map(|(p, (id, mode, perms))| match store.get(&id).unwrap() {
                            Object::Blob(b) => (p, b.to_vec(), mode, perms),
                            _ => unreachable!(),
                        })
                        .collect()
                };
                files.push(("team/moved".into(), old, FileMode::FILE, perms));
                let tree = repo.vfs().write_tree_with_perms(&files).unwrap();
                repo.build_snapshot(tree, vec![base], snap.secrets.clone(), protection, "t", "x")
                    .unwrap()
            };
            for (name, text) in [("one", b"a\nmine\n"), ("two", b"b\nmine\n")] {
                let tip = plant(text);
                crate::refs::write_branch_tip(repo.layout(), name, &tip).unwrap();
            }
            repo.merge_with_identity("one", "t", Some(&sk)).unwrap();
            assert!(root.join("team/moved").exists(), "its reader still sees it");
            let err = repo.merge_with_identity("two", "t", Some(&sk)).unwrap_err();
            assert!(
                err.to_string().contains("--allow-unbound team/moved"),
                "{err}"
            );
            // Unrelated work goes on, and leaves the file as it was.
            std::fs::write(root.join("other"), "x\n").unwrap();
            repo.commit("t", "unrelated").unwrap();
            assert!(repo.status().unwrap().modified.is_empty());
            std::fs::write(root.join("team/moved"), "edited\n").unwrap();
            let err = repo.commit("t", "ordinary").unwrap_err();
            assert!(
                err.to_string().contains("--allow-unbound team/moved"),
                "{err}"
            );
            drop(repo);
            std::fs::remove_dir_all(&root).unwrap();
        }
    }

    /// A writer drops the narrow rule, so its file falls under the wide one.
    #[test]
    fn a_dropped_narrow_rule_gives_the_wide_rules_readers_nothing() {
        let root = std::env::temp_dir().join(format!("scl-narrow-{}", scl_crypto::random_hex(8)));
        std::fs::create_dir(&root).unwrap();
        let repo = crate::repo::Repo::init(&root).unwrap();
        let (sk, alice) = scl_crypto::generate_keypair();
        let (_, bob) = scl_crypto::generate_keypair();
        repo.protect("team/", &[alice.clone(), bob], None).unwrap();
        std::fs::create_dir_all(root.join("team/own")).unwrap();
        std::fs::write(root.join("team/own/early"), "early").unwrap();
        repo.commit("t", "under the wide rule").unwrap();
        repo.protect("team/own/", std::slice::from_ref(&alice), None)
            .unwrap();
        std::fs::write(root.join("team/own/x"), "mine").unwrap();
        // Narrowing is fine: a file sealed under the wide rule can be edited.
        std::fs::write(root.join("team/own/early"), "edited").unwrap();
        let tip = repo.commit("t", "under the narrow rule").unwrap();
        let snap = repo.snapshot(&tip).unwrap();
        let mut wide = snap.protection.clone();
        wide.prefixes.retain(|p| p.prefix != "team/own/");
        repo.commit_snapshot(snap.root, vec![tip], snap.secrets, wide, "t", "drop")
            .unwrap();

        let report = repo.rewrap(&sk, &[], &[], false).unwrap();
        assert!(report
            .skipped
            .iter()
            .any(|(e, why)| e == "path team/own/x" && why.contains("team/own/, which is gone")));
        let (_, carol) = scl_crypto::generate_keypair();
        assert!(repo.grant("team/", &sk, &carol).is_err());
        std::fs::write(root.join("team/own/x"), "changed").unwrap();
        let err = repo.commit("t", "edit").unwrap_err().to_string();
        assert!(err.contains("--allow-unbound team/own/x"), "{err}");
        // The owner agrees to the wide rule.
        repo.rewrap_allowing(&sk, &[], &[], false, false, &["team/own/".into()])
            .unwrap();
        repo.commit("t", "edit").unwrap();
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_seal_belongs_to_its_own_rule_or_a_wider_one() {
        let rule = |prefix: &str| ProtectPrefix {
            prefix: prefix.into(),
            recipients: vec![],
        };
        let (sealed, _) = scl_crypto::encrypt_path_bound(b"x", "team/own/x", "team/own/");
        for (now, fine) in [
            ("team/own/", true),
            ("team/own/x", true),
            ("team/own", false),
            ("team/", false),
        ] {
            assert_eq!(
                bound_problem(&sealed, "team/own/x", Some(&rule(now))).is_none(),
                fine,
                "{now}"
            );
        }
        let err = require_bound(&sealed, "team/own/x", Some(&rule("team/"))).unwrap_err();
        assert!(
            err.to_string().contains("sc protect team/own/ --to"),
            "{err}"
        );
        // Text from the repository never becomes part of a command to paste.
        let evil = "a/;rm -rf ~\u{202e}/";
        let (sealed, _) = scl_crypto::encrypt_path_bound(b"x", "a/x", evil);
        let err = require_bound(&sealed, "a/$(x)", Some(&rule("a/"))).unwrap_err();
        let text = err.to_string();
        assert!(
            !text.contains("protect a/;") && !text.contains("unbound a/$"),
            "{text}"
        );
        assert!(!text.contains('\u{202e}'), "{text}");
    }

    /// The checkout can hold content from a tip that a push has since replaced.
    #[test]
    fn a_replaced_tip_does_not_vouch_for_what_an_earlier_one_laid_out() {
        let root = std::env::temp_dir().join(format!("scl-stale-{}", scl_crypto::random_hex(8)));
        std::fs::create_dir(&root).unwrap();
        let repo = crate::repo::Repo::init(&root).unwrap();
        let (sk, alice) = scl_crypto::generate_keypair();
        let (_, bob) = scl_crypto::generate_keypair();
        repo.protect("team/", &[alice.clone(), bob], None).unwrap();
        std::fs::write(root.join("base"), "x").unwrap();
        let base = repo.commit("t", "base").unwrap();
        let snap = repo.snapshot(&base).unwrap();
        let tip = |parent, sealed: Vec<u8>, wraps: Vec<WrappedKey>| {
            let mut protection = snap.protection.clone();
            protection
                .wrapped
                .insert(Object::blob(sealed.clone()).id(), wraps);
            let files = [(
                "team/x".to_string(),
                sealed,
                FileMode::FILE,
                scl_core::PROTECTED,
            )];
            let tree = repo.vfs().write_tree_with_perms(&files).unwrap();
            repo.build_snapshot(
                tree,
                vec![parent],
                snap.secrets.clone(),
                protection,
                "t",
                "x",
            )
            .unwrap()
        };
        let (old, dek) = scl_crypto::encrypt_path_randomized(b"mine");
        let one = tip(base, old, vec![scl_crypto::wrap_dek_for(&dek, &alice)]);
        crate::refs::write_branch_tip(repo.layout(), "evil", &one).unwrap();
        repo.merge_with_identity("evil", "t", Some(&sk)).unwrap();
        assert_eq!(std::fs::read(root.join("team/x")).unwrap(), b"mine");
        // A blob nobody can open claims to belong there.
        let (claim, _) = scl_crypto::encrypt_path_bound(b"other", "team/x", "team/");
        let two = tip(one, claim, vec![]);
        crate::refs::write_branch_tip(repo.layout(), "main", &two).unwrap();
        std::fs::write(root.join("other"), "x").unwrap();
        let err = repo.commit("t", "ordinary").unwrap_err().to_string();
        assert!(err.contains("older release"), "{err}");

        // The same, but the new tip has no such file and no rule at all, or has a
        // plain one there. The content must not become public.
        let bait = Object::blob(b"bait".to_vec());
        for plain in [false, true] {
            let mut bare = snap.protection.clone();
            bare.prefixes.clear();
            let mut files = vec![("base".to_string(), b"x".to_vec(), FileMode::FILE, 0)];
            if plain {
                files.push(("team/x".into(), b"bait".to_vec(), FileMode::FILE, 0));
            }
            let tree = repo.vfs().write_tree_with_perms(&files).unwrap();
            let tip = repo
                .build_snapshot(tree, vec![one], snap.secrets.clone(), bare, "t", "x")
                .unwrap();
            crate::refs::write_branch_tip(repo.layout(), "main", &tip).unwrap();
            let err = repo.commit("t", "ordinary").unwrap_err().to_string();
            assert!(err.contains("team/x"), "{err}");
        }
        // A checkout really laid from the plain file is ordinary work again.
        std::fs::remove_file(root.join("team/x")).unwrap();
        std::fs::write(root.join("team/x"), "bait").unwrap();
        repo.commit("t", "same as the tip").unwrap();
        repo.branch("again").unwrap();
        crate::refs::write_branch_tip(repo.layout(), "main", &one).unwrap();
        drop(bait);
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A stopped merge lays out the other side's protected file over a plain one.
    /// After the abort the plain file is ordinary work again.
    #[test]
    fn an_aborted_merge_leaves_plain_files_editable() {
        let root = std::env::temp_dir().join(format!("scl-abort-{}", scl_crypto::random_hex(8)));
        std::fs::create_dir_all(root.join("team")).unwrap();
        let repo = crate::repo::Repo::init(&root).unwrap();
        let (sk, alice) = scl_crypto::generate_keypair();
        std::fs::write(root.join("team/x"), "same").unwrap();
        std::fs::write(root.join("both"), "0").unwrap();
        repo.commit("t", "base").unwrap();
        repo.branch("feature").unwrap();
        repo.switch("feature").unwrap();
        repo.protect("team/", std::slice::from_ref(&alice), None)
            .unwrap();
        std::fs::write(root.join("both"), "1").unwrap();
        repo.commit("t", "theirs").unwrap();
        repo.switch_with_identity("main", Some(&sk)).unwrap();
        std::fs::write(root.join("both"), "2").unwrap();
        repo.commit("t", "ours").unwrap();
        assert!(matches!(
            repo.merge_with_identity("feature", "t", Some(&sk)),
            Err(Error::MergeConflicts(_))
        ));
        repo.merge_abort().unwrap();
        assert_eq!(std::fs::read(root.join("team/x")).unwrap(), b"same");
        std::fs::write(root.join("team/x"), "edited").unwrap();
        repo.commit("t", "honest work").unwrap();
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_planted_file_can_be_removed_and_then_blocks_nothing() {
        let root = std::env::temp_dir().join(format!("scl-drop-{}", scl_crypto::random_hex(8)));
        std::fs::create_dir(&root).unwrap();
        let repo = crate::repo::Repo::init(&root).unwrap();
        let (sk, alice) = scl_crypto::generate_keypair();
        let (_, carol) = scl_crypto::generate_keypair();
        repo.protect("team/", std::slice::from_ref(&alice), None)
            .unwrap();
        std::fs::create_dir(root.join("team")).unwrap();
        std::fs::write(root.join("team/y"), "ours").unwrap();
        let base = repo.commit("t", "base").unwrap();
        let snap = repo.snapshot(&base).unwrap();
        let (old, dek) = scl_crypto::encrypt_path_randomized(b"mine");
        let id = Object::blob(old.clone()).id();
        let mut protection = snap.protection.clone();
        protection
            .wrapped
            .insert(id, vec![scl_crypto::wrap_dek_for(&dek, &alice)]);
        let mut files: Vec<_> = {
            let arc = repo.vfs().store();
            let mut store = arc.lock().unwrap();
            crate::worktree::tree_file_entries_with_perms(&mut store, snap.root)
                .unwrap()
                .into_iter()
                .map(|(p, (id, mode, perms))| match store.get(&id).unwrap() {
                    Object::Blob(b) => (p, b.to_vec(), mode, perms),
                    _ => unreachable!(),
                })
                .collect()
        };
        files.push((
            "team/moved".into(),
            old,
            FileMode::FILE,
            scl_core::PROTECTED,
        ));
        let tree = repo.vfs().write_tree_with_perms(&files).unwrap();
        let tip = repo
            .build_snapshot(tree, vec![base], snap.secrets, protection, "t", "plant")
            .unwrap();
        crate::refs::write_branch_tip(repo.layout(), "evil", &tip).unwrap();
        repo.merge_with_identity("evil", "t", Some(&sk)).unwrap();
        assert!(repo.grant("team/", &sk, &carol).is_err());

        let drop_it = |path: &str| repo.drop_unbound(&sk, &[path.to_string()]);
        // Not for files that are fine, unknown, or edited here.
        assert!(drop_it("team/y").is_err() && drop_it("team/none").is_err());
        std::fs::write(root.join("team/moved"), "edited").unwrap();
        assert!(drop_it("team/moved").is_err());
        assert_eq!(repo.head_tip().unwrap(), Some(tip));
        std::fs::write(root.join("team/moved"), "mine").unwrap();
        drop_it("team/moved").unwrap();
        assert!(
            !root.join("team/moved").exists(),
            "or the next commit would seal it"
        );
        assert!(repo.status().unwrap().modified.is_empty());
        let now = repo.snapshot(&repo.head_tip().unwrap().unwrap()).unwrap();
        assert!(!now.protection.wrapped.contains_key(&id));
        assert_eq!(std::fs::read(root.join("team/y")).unwrap(), b"ours");
        repo.grant("team/", &sk, &carol).unwrap();
        // The path is free for a file of one's own.
        std::fs::write(root.join("team/moved"), "new").unwrap();
        repo.commit("t", "own file").unwrap();
        // One that was sealed for another path can go too.
        let tip = repo.head_tip().unwrap().unwrap();
        let snap = repo.snapshot(&tip).unwrap();
        let mut files: Vec<_> = {
            let arc = repo.vfs().store();
            let mut store = arc.lock().unwrap();
            crate::worktree::tree_file_entries_with_perms(&mut store, snap.root)
                .unwrap()
                .into_iter()
                .map(|(p, (id, mode, perms))| match store.get(&id).unwrap() {
                    Object::Blob(b) => (p, b.to_vec(), mode, perms),
                    _ => unreachable!(),
                })
                .collect()
        };
        let mut copy = files.iter().find(|f| f.0 == "team/y").unwrap().clone();
        copy.0 = "team/copy".into();
        files.push(copy);
        let tree = repo.vfs().write_tree_with_perms(&files).unwrap();
        repo.commit_snapshot(tree, vec![tip], snap.secrets, snap.protection, "t", "copy")
            .unwrap();
        let (_, dave) = scl_crypto::generate_keypair();
        assert!(repo.grant("team/", &sk, &dave).is_err());
        drop_it("team/copy").unwrap();
        repo.grant("team/", &sk, &dave).unwrap();
        let arc = repo.vfs().store();
        let tree = repo
            .snapshot(&repo.head_tip().unwrap().unwrap())
            .unwrap()
            .root;
        let mut store = arc.lock().unwrap();
        let left = crate::worktree::tree_file_entries_with_perms(&mut store, tree).unwrap();
        assert!(!left.contains_key("team/copy") && left.contains_key("team/y"));
        drop(store);
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Where names ignore case, a new file can stand under a rule's directory by
    /// another spelling. Non-ASCII names count too, on both kinds of branch.
    #[test]
    fn a_new_file_under_a_respelled_rule_directory_is_refused() {
        for private in [false, true] {
            let root =
                std::env::temp_dir().join(format!("scl-respell-{}", scl_crypto::random_hex(8)));
            std::fs::create_dir(&root).unwrap();
            let repo = crate::repo::Repo::init(&root).unwrap();
            let (sk, alice) = scl_crypto::generate_keypair();
            std::fs::write(root.join("base"), "x").unwrap();
            repo.commit("t", "base").unwrap();
            repo.protect("\u{e9}quipe/", std::slice::from_ref(&alice), None)
                .unwrap();
            if private {
                repo.branch_private("fix", &sk, &[], &[]).unwrap();
                repo.switch_with_identity("fix", Some(&sk)).unwrap();
            }
            std::fs::create_dir(root.join("\u{c9}quipe")).unwrap();
            std::fs::write(root.join("\u{c9}quipe/new"), "secret").unwrap();
            let folds = root.join("\u{e9}quipe").exists();
            let done = if private {
                repo.commit_private("t", "new", Some(&sk))
            } else {
                repo.commit("t", "new")
            };
            if folds {
                let err = done.unwrap_err().to_string();
                assert!(err.contains("Unicode form"), "{err}");
            } else {
                done.unwrap();
            }
            drop(repo);
            std::fs::remove_dir_all(&root).unwrap();
        }
    }

    /// Runs its full course only where names ignore case (macOS, Windows).
    #[test]
    fn a_protected_file_hidden_behind_another_spelling_is_never_sealed() {
        let root = std::env::temp_dir().join(format!("scl-alias-{}", scl_crypto::random_hex(8)));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("Probe"), "").unwrap();
        let folds = root.join("probe").exists();
        std::fs::remove_file(root.join("Probe")).unwrap();
        let repo = crate::repo::Repo::init(&root).unwrap();
        let (sk, alice) = scl_crypto::generate_keypair();
        let (_, bob) = scl_crypto::generate_keypair();
        repo.protect("team/", &[alice.clone(), bob], None).unwrap();
        std::fs::write(root.join("base"), "x").unwrap();
        let base = repo.commit("t", "base").unwrap();
        let snap = repo.snapshot(&base).unwrap();
        let (old, dek) = scl_crypto::encrypt_path_randomized(b"mine");
        let mut protection = snap.protection.clone();
        protection.wrapped.insert(
            Object::blob(old.clone()).id(),
            vec![scl_crypto::wrap_dek_for(&dek, &alice)],
        );
        let files = [
            (
                "team/Moved".to_string(),
                b"bait".to_vec(),
                FileMode::FILE,
                0,
            ),
            (
                "team/moved".to_string(),
                old,
                FileMode::FILE,
                scl_core::PROTECTED,
            ),
        ];
        let tree = repo.vfs().write_tree_with_perms(&files).unwrap();
        let tip = repo
            .build_snapshot(tree, vec![base], snap.secrets, protection, "t", "plant")
            .unwrap();
        crate::refs::write_branch_tip(repo.layout(), "evil", &tip).unwrap();
        repo.merge_with_identity("evil", "t", Some(&sk)).unwrap();
        std::fs::write(root.join("other"), "x").unwrap();
        let done = repo.commit("t", "ordinary");
        if folds {
            let err = done.unwrap_err().to_string();
            assert!(err.contains("another spelling"), "{err}");
            // Deleting the shared file is the way on, and keeps the sealed one.
            std::fs::remove_file(root.join("team/moved")).unwrap();
            repo.commit("t", "ordinary").unwrap();
        } else {
            done.unwrap();
        }
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn encrypt_protected_seals_randomized() {
        let (_sk, pk) = scl_crypto::generate_keypair();
        let f = |v: &[u8]| {
            encrypt_protected(
                vec![(
                    "secret/x".into(),
                    v.to_vec(),
                    FileMode::FILE,
                    vec![pk.to_bytes()],
                    "secret/".into(),
                )],
                || {
                    Ok(crate::accepted::Accepted::default()
                        .with_named("path:secret/", std::slice::from_ref(&pk)))
                },
            )
            .unwrap()
        };
        let (a1, _) = f(b"same");
        let (a2, _) = f(b"same");
        assert_ne!(
            a1[0].1, a2[0].1,
            "two seals of one plaintext must differ (oracle closed)"
        );
        assert_eq!(a1[0].3, scl_core::PROTECTED | scl_core::RANDOMIZED);
    }

    fn prot(prefixes: &[&str]) -> Protection {
        Protection {
            prefixes: prefixes
                .iter()
                .map(|p| ProtectPrefix {
                    prefix: p.to_string(),
                    recipients: vec![],
                })
                .collect(),
            wrapped: Default::default(),
        }
    }

    #[test]
    fn matches_under_prefix_longest_wins() {
        let p = prot(&["secrets/", "secrets/prod/"]);
        assert_eq!(
            matching_prefix(&p, "secrets/prod/db").unwrap().prefix,
            "secrets/prod/"
        );
        assert_eq!(matching_prefix(&p, "secrets/x").unwrap().prefix, "secrets/");
        assert!(matching_prefix(&p, "src/main.rs").is_none());
    }

    #[test]
    fn prefix_matches_only_at_path_boundary() {
        // A prefix without a trailing slash must match only the bare path or a
        // child under a `/` boundary — never a sibling sharing a textual prefix.
        let p = prot(&["secret"]);
        assert!(matching_prefix(&p, "secret/db").is_some());
        assert!(matching_prefix(&p, "secret").is_some());
        assert!(matching_prefix(&p, "secretstuff.txt").is_none());
        assert!(matching_prefix(&p, "secret-evil/x").is_none());
    }

    fn entry(key: u8, epoch: u32, granted: bool) -> scl_core::RecipientEntry {
        scl_core::RecipientEntry {
            key: [key; 32],
            epoch,
            state: if granted {
                scl_core::RecipientState::Granted
            } else {
                scl_core::RecipientState::Revoked
            },
        }
    }

    fn rule(prefix: &str, entries: Vec<scl_core::RecipientEntry>) -> ProtectPrefix {
        ProtectPrefix {
            prefix: prefix.into(),
            recipients: entries,
        }
    }

    #[test]
    fn merge_prefixes_higher_epoch_wins_both_directions() {
        // The ADR-0025 boundary case: ours revoked B at epoch 2, theirs (a
        // pre-revoke branch) still has B granted at epoch 1. Revoke holds —
        // in either argument order.
        let ours = vec![rule("secret/", vec![entry(1, 1, true), entry(2, 2, false)])];
        let theirs = vec![rule("secret/", vec![entry(1, 1, true), entry(2, 1, true)])];
        for (a, b) in [(&ours, &theirs), (&theirs, &ours)] {
            let m = merge_prefixes(a, b);
            let r = m.iter().find(|p| p.prefix == "secret/").unwrap();
            assert_eq!(r.granted_keys(), vec![[1; 32]]);
            let b_entry = r.recipients.iter().find(|e| e.key == [2; 32]).unwrap();
            assert_eq!(
                (b_entry.epoch, b_entry.state),
                (2, scl_core::RecipientState::Revoked)
            );
        }
    }

    #[test]
    fn merge_prefixes_regrant_beats_older_tombstone() {
        // B was revoked at epoch 2, then deliberately re-granted at epoch 3 on
        // one side; the other side still carries the epoch-2 tombstone.
        let regranted = vec![rule("secret/", vec![entry(1, 1, true), entry(2, 3, true)])];
        let tombstoned = vec![rule("secret/", vec![entry(1, 1, true), entry(2, 2, false)])];
        let m = merge_prefixes(&regranted, &tombstoned);
        let r = m.iter().find(|p| p.prefix == "secret/").unwrap();
        let mut granted = r.granted_keys();
        granted.sort_unstable();
        assert_eq!(granted, vec![[1; 32], [2; 32]]);
    }

    #[test]
    fn merge_prefixes_epoch_tie_resolves_revoked() {
        // Concurrent revoke and re-grant minted the same epoch: fail-closed.
        let revoked = vec![rule("secret/", vec![entry(1, 1, true), entry(2, 2, false)])];
        let granted = vec![rule("secret/", vec![entry(1, 1, true), entry(2, 2, true)])];
        for (a, b) in [(&revoked, &granted), (&granted, &revoked)] {
            let m = merge_prefixes(a, b);
            let r = m.iter().find(|p| p.prefix == "secret/").unwrap();
            assert_eq!(r.granted_keys(), vec![[1; 32]], "tie must resolve Revoked");
        }
    }

    #[test]
    fn merge_prefixes_disjoint_recipients_and_prefixes_compose() {
        let a = vec![rule("secret/", vec![entry(1, 1, true)])];
        let b = vec![
            rule("secret/", vec![entry(2, 1, true)]),
            rule("keys/", vec![entry(3, 1, true)]),
        ];
        let m = merge_prefixes(&a, &b);
        assert_eq!(m.len(), 2);
        let secret = m.iter().find(|p| p.prefix == "secret/").unwrap();
        assert_eq!(secret.recipients.len(), 2);
        assert!(m.iter().any(|p| p.prefix == "keys/"));
    }

    #[test]
    fn decrypt_with_unwraps_for_recipient_and_rejects_stranger() {
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (mallory_sk, _) = scl_crypto::generate_keypair();
        let (cipher, dek) = scl_crypto::encrypt_path(b"hello");
        let blob_id = scl_core::Object::blob(cipher.clone()).id();
        let mut prot = Protection::default();
        prot.wrapped
            .insert(blob_id, vec![scl_crypto::wrap_dek_for(&dek, &alice_pk)]);
        let pt = decrypt_with(&cipher, &blob_id, &[&prot], &alice_sk, "secret/x").unwrap();
        assert_eq!(&pt[..], b"hello");
        let err = decrypt_with(&cipher, &blob_id, &[&prot], &mallory_sk, "secret/x").unwrap_err();
        assert!(matches!(err, Error::NotAuthorized(_)));
    }

    #[test]
    fn decrypt_with_surfaces_corruption_as_crypto_error_not_unauthorized() {
        // An authorized identity whose wrap unwraps fine, but whose ciphertext
        // was tampered with: this is corruption, not lack of access, and must
        // NOT be reported as NotAuthorized.
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (mut cipher, dek) = scl_crypto::encrypt_path(b"hello");
        let blob_id = scl_core::Object::blob(cipher.clone()).id();
        let mut prot = Protection::default();
        prot.wrapped
            .insert(blob_id, vec![scl_crypto::wrap_dek_for(&dek, &alice_pk)]);
        let n = cipher.len();
        cipher[n - 1] ^= 0xFF; // flip one ciphertext byte
        let err = decrypt_with(&cipher, &blob_id, &[&prot], &alice_sk, "secret/x").unwrap_err();
        assert!(
            !matches!(err, Error::NotAuthorized(_)),
            "corruption misreported as NotAuthorized: {err}"
        );
        assert!(
            matches!(err, Error::Crypto(_)),
            "expected Error::Crypto, got: {err}"
        );
    }

    #[test]
    fn union_wraps_dedups_by_recipient_id() {
        let (_sk_a, pk_a) = scl_crypto::generate_keypair();
        let (_sk_b, pk_b) = scl_crypto::generate_keypair();
        let (_cipher, dek) = scl_crypto::encrypt_path(b"x");
        let wa = scl_crypto::wrap_dek_for(&dek, &pk_a);
        let wa_dup = scl_crypto::wrap_dek_for(&dek, &pk_a);
        let wb = scl_crypto::wrap_dek_for(&dek, &pk_b);
        let u = union_wraps(std::slice::from_ref(&wa), &[wa_dup, wb.clone()]);
        assert_eq!(u.len(), 2);
        // Dedup keeps a's wrap for pk_a (first occurrence wins).
        let kept_a = u
            .iter()
            .find(|w| w.recipient_id == wa.recipient_id)
            .unwrap();
        assert_eq!(kept_a.wrapped_dek, wa.wrapped_dek);

        // Order-independence: equivalent contents (distinct recipients — for
        // the SAME recipient_id with differing wrap bytes, first-wins makes the
        // surviving bytes order-dependent by design) must union to identical
        // output regardless of argument order, so the snapshot encoding is
        // deterministic.
        let ab = union_wraps(std::slice::from_ref(&wa), std::slice::from_ref(&wb));
        let ba = union_wraps(&[wb], &[wa]);
        assert_eq!(ab, ba);
        // And the output is sorted by recipient_id.
        assert!(ab
            .windows(2)
            .all(|w| w[0].recipient_id <= w[1].recipient_id));
    }

    #[test]
    fn encrypt_protected_refuses_empty_recipient_list() {
        let err = encrypt_protected(
            vec![(
                "secret/x".into(),
                b"v".to_vec(),
                FileMode::FILE,
                vec![],
                "secret/".into(),
            )],
            || Ok(crate::accepted::Accepted::default()),
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidArgument(_)),
            "sealing to nobody must fail loudly, got {err:?}"
        );
        assert!(
            format!("{err}").contains("secret/x"),
            "error must name the path"
        );
    }

    #[test]
    fn merge_prefixes_crossed_revokes_can_empty_a_rule() {
        // Each side revoked a DIFFERENT one of the two recipients: the merged
        // rule has zero granted keys. This is exactly why sealing must guard.
        let a = vec![rule("secret/", vec![entry(1, 2, false), entry(2, 1, true)])];
        let b = vec![rule("secret/", vec![entry(1, 1, true), entry(2, 2, false)])];
        let m = merge_prefixes(&a, &b);
        assert!(m[0].granted_keys().is_empty());
    }

    #[test]
    fn path_under_prefix_matches_at_a_boundary_only() {
        assert!(path_under_prefix("secret", "secret/"));
        assert!(path_under_prefix("secret/a/b", "secret/"));
        assert!(path_under_prefix("secret/a", "secret"));
        assert!(!path_under_prefix("secretstuff", "secret/"));
        assert!(!path_under_prefix("secretstuff/x", "secret"));
        assert!(!path_under_prefix("other/secret", "secret"));
    }
}
