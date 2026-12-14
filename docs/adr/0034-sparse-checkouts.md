# ADR-0034: Sparse checkouts / sub-tree sharing

- **Status:** Accepted; private-branch merge-in under a sparse spec is decided in [ADR-0044](0044-per-branch-access-control.md) (#240)
- **Date:** 2026-07-08
- **Phase:** 24
- **Builds on:** ADR-0011 (working tree), ADR-0025 (absent-entry carry discipline), ADR-0003 (snapshot model)

## Context

The working tree is all-or-nothing: `switch` materializes the whole
snapshot, and `commit` reads the whole tree. Monorepo-scale use wants to
materialize one subtree and leave the rest on the CAS — and P15 already
built the key discipline (commits carrying forward absent entries the
checkout skipped, for protected files a keyless user can't read).
Sparseness generalizes that carry to user-chosen prefixes.

## Decision

Sparse CHECKOUT only (user-decided): all objects stay in the CAS, only a
subset materializes to disk. Partial clone (objects outside the prefix
never fetched — promisor store, prefix-scoped packs) is deferred.
Spec: `docs/superpowers/specs/2026-07-08-p24-sparse-checkouts-design.md`.

A persistent sparse spec (user-decided over a per-switch flag) at
`.sc/sparse` — local, uncommitted, a prefix set matching P7's
`matching_prefix` boundary rule; empty/absent = full materialization.
`sc sparse set <prefix…>` / `sc sparse show` / `sc sparse disable`.

The whole feature is ONE generalized predicate: `commit` already carries
forward absent files it cannot prove were deleted (the ADR-0025 P15
discipline). P24 widens the carry from "absent AND protected-and-not-a-
recipient" to "absent AND (that OR outside the sparse set)." So an
out-of-sparse absent file is carried from the tip verbatim (byte-
identical subtree); an in-sparse absent file is a genuine deletion.
`tracked_paths`/`read_worktree`/`diff_worktree` scope to the spec the
same way. No new object model, no snapshot format change.

Interactions settled: a clean merge/pick/rebase change to an out-of-
sparse path lands in the CAS without materializing (P15 tree-id
precedent); a CONFLICT there is reported with a "widen your sparse set to
resolve `<path>`" message rather than auto-materializing (and `sc resolve`
errors the same way, while `sc conflicts` still inspects via DAG-derived
versions). Protected and sparse are orthogonal — the carry composes.
`sc ws` workspaces inherit the host's `.sc/sparse` at fork time; the
fork-time spec is persisted in `session.toml` and reused for that
workspace's diff/harvest regardless of later host spec changes (final-
review fix — see Consequences).

## Consequences

- Working in one subtree of a large repo leaves the rest off disk;
  commits don't disturb absent parts (byte-identical carried subtrees).
- The memory-budget story (ADR-0006) composes: sparse materialization
  bounds checkout cost the way the budget bounds resident blobs.
- gc is unchanged: all objects stay reachable (sparse is a disk view, not
  an object-set change).
- **Closed (#210): no out-of-sparse plaintext during a mixed conflict.**
  `Repo::materialize_conflict_state` (`crates/repo/src/repo.rs`) gates its
  conflict *markers* against the sparse spec up front, and since #210 the
  same gate covers the `to_encrypt` inputs (content-merged protected files,
  and ours' carried-plain files under a theirs-only rule). One outside the
  sparse view refuses the merge, cherry-pick or rebase with a widen hint
  (`sc sparse set`) before anything is written, exactly like an
  out-of-sparse conflicted path, so a stop, its completion and its abort
  leave nothing out of view on disk. From `rebase --continue` the hint
  says to widen with `sc sparse set` and rerun `--continue` (a widen is
  allowed mid-stop since #224, see refinement 5). Sidecars need no gate on
  a full clone: each is `<conflicted path>.theirs` beside a conflicted path
  that already passed the gate (so it is in view even under a file-exact
  spec such as `src/a.bin`), and abort and completion remove it; a partial
  clone checks the sidecar by its base path (#224), so a file-exact spec no
  longer refuses a valid in-view binary conflict (ADR-0049). The earlier build wrote that
  plaintext outside the view and left it there after completion (only
  abort removed it); this was never data loss or a new disclosure, only a
  view wider than advertised. The cost is that such a merge now needs the
  view widened first; the alternative, sealing the plaintext at the stop,
  would need its fresh wraps persisted with the decided root and was not
  worth the surface. The check already existed for partial clones
  (ADR-0049 decision 8); it now applies to every clone.

## Alternatives considered

- **Shallow (history-truncating) clone instead:** orthogonal axis; does
  not help tree width, punts on the carry discipline.
- **Virtual filesystem (FUSE) materialization:** rejected for the same
  reasons as ADR-0005.

## Refinements discovered during the build

Every prior phase's Refinements section holds this one to the same bar:
every claim below is checked against the shipped code, not the plan.

1. **The whole feature is one generalized carry predicate.** `commit`'s
   absent-path carry (`crates/repo/src/repo.rs`, `snapshot_files`'s carry
   block) widened from "absent AND still-protected-and-not-a-recipient" to
   "absent AND (that OR `!sparse.matches(path)`)" — a single `||` added to
   an existing condition, no new code path. A review pass caught a
   subtlety the design didn't call out: the carried entry's perms byte had
   to change from a hardcoded `scl_core::PROTECTED` to the *source* entry's
   own perms, because once a carried-plain out-of-sparse file could reach
   that arm (previously only protected paths could), hardcoding
   `PROTECTED` would silently mark a plain file protected on the next
   materialize. Mutation-pinned by
   `commit_carries_out_of_sparse_absent_path_verbatim`, which asserts both
   the carried blob id *and* `perms & PROTECTED == 0`.
2. **`materialize`'s dual-loop filter, and two self-caught reader bugs.**
   `crates/repo/src/worktree.rs::materialize` filters both its write loop
   (`if !sparse.matches(path) { continue; }`) and its `old_root` removal
   loop (`if !target.contains_key(p) || !sparse.matches(p) { remove }`) —
   the removal loop's sparse check is what makes `Repo::set_sparse`
   narrowing prune files that are still tracked by the target tree but now
   fall outside the spec. `Repo::set_sparse` calls `materialize` with
   `old_root = Some(head_root)` — target and old root are the same commit,
   so the write loop only re-touches files already on disk and the removal
   loop does the narrowing. Before this landed, two HEAD-vs-disk readers
   (`diff_worktree` and `diff_unified`) both misreported an out-of-sparse
   path as a user deletion; both were caught and fixed in the same pass
   (each now short-circuits `!sparse.matches(path)` to "expected absent,"
   the same treatment an unauthorized protected file already got from P15).
3. **The widen-error site, and what it does and doesn't cover.** A
   CONFLICTED protected/text path outside the sparse view can't be shown
   to the user (nowhere on disk to put markers without silently
   materializing a path they asked to exclude). The gate lives at the very
   top of `Repo::materialize_conflict_state` (`crates/repo/src/repo.rs`) —
   it checks every path in the operation's own `conflicted_paths` list
   against `sparse.matches` and returns `Error::InvalidArgument` with a
   "run `sc sparse set` to include it" hint *before* `carried` is written
   to the CAS, so no out-of-sparse marker is ever written, not even
   transiently. `crates/repo/src/conflicts.rs::resolve_path` carries the
   identical gate for `sc resolve`; `conflict_versions` deliberately does
   NOT gate, since inspecting a conflict (`sc conflicts <path>`) doesn't
   write to disk. A CLEAN out-of-sparse change never reaches either gate —
   it resolves on tree ids inside `three_way`/replay and lands via the
   ordinary `materialize` skip-write path, no markers involved at all. See
   the Consequences section above: since #210 the `to_encrypt`
   writes for an in-sparse conflict that co-occurs with an out-of-sparse
   clean change are refused by the same gate.
4. **`sc ws` inherits the host's sparse view, structurally, not by
   convention — and, after a final-review fix, durably against later host
   spec changes.** `Repo::sparse_spec()` is read once in `ws_fork` and
   threaded as a parameter into `workspace::materialize_workspace`
   (`crates/repo/src/ws.rs` / `workspace.rs`) — a forked workspace's
   checkout is sparse-filtered exactly like the host repo's own working
   tree, pinned by `ws_fork_inherits_sparse`. The original build left one
   gap, found in final review: `ws_harvest` re-read the host's *current*
   `.sc/sparse` at harvest time rather than the spec the workspace was
   actually materialized under, so a legitimate `sparse set`/`disable` on
   the host between fork and harvest made the never-materialized subtree
   read as a user deletion and silently drop it from the branch tip
   (`snapshot_files`'s carry predicate saw the wrong spec). The fix
   persists the fork-time prefixes in `WsSession`/`session.toml` and
   threads *that* recorded spec into `ws_changed_for` and `ws_harvest`'s
   call into `harvest_workspace` (which now also passes it on into
   `snapshot_files`, which takes the carry's sparse view as an explicit
   parameter instead of reading `self.sparse_spec()` ambiently) — so
   harvest always diffs and commits against the view the workspace was
   actually given, pinned by
   `ws_harvest_uses_fork_time_sparse_not_ambient`. The same
   parameterization closed a companion gap in `sc work`'s one-shot
   ephemeral agents, which stay full-checkout (`Sparse::default()`): before
   the fix, a host sparse spec made `snapshot_files` read the *host's*
   narrow view during harvest and silently revert an agent's genuine
   deletion of an out-of-sparse path, pinned by
   `sc_work_full_agent_deletion_survives_host_sparse`.
5. **`set_sparse`/`disable_sparse` refuse mid-conflict, except a strict
   widen.** Re-laying the working tree while a merge/pick/rebase is in
   progress would either destroy in-progress conflict markers or narrow
   away a path a conflicted operation still needs on disk — both refuse
   with the same `MergeInProgress`/`PickInProgress`/`RebaseInProgress`
   errors the P21 policy-op guards already use elsewhere, added in review
   before Task 4 landed rather than discovered after. `disable_sparse`,
   narrowing and sideways specs still refuse. Since #224 `set_sparse` accepts
   a spec that `Sparse::covers` the current one (every old prefix is matched
   by a new one) while the stop has a recorded decided root
   (`MERGE`/`PICK`/`REBASE_DECIDED_ROOT`), so `rebase --continue`'s
   out-of-view refusal can be fixed without losing the resolved commits.
   `Repo::widen_while_stopped` (`crates/repo/src/sparse.rs`) does not
   re-lay HEAD. For the decided root, the tip and (rebase) the accumulator
   it fills the new view's closure (lazy partial clones), preflights the
   view and runs `refuse_untracked_for_view_change`, then writes
   only the files `old` did not match (`worktree::lay_out_added_view`) and
   stores the spec last, so a crash leaves extra out-of-view files, never a
   view with files missing. The paths are recorded in `.sc/sparse-widen` before
   the first write (each file is written atomically) and the record is
   removed with the spec write or with the stopped op. A retry treats a
   recorded file already on disk with the decided root's bytes as its own
   earlier write; an unrecorded file, even with equal bytes, or a changed one
   still refuses (the file's executable bit is not compared, but
   `lay_out_added_view` applies the recorded mode after each atomic write, #237). The record is NUL-separated (a path may hold a newline or a carriage
   return, never a NUL), read and rewritten with one splitter, like
   `CONFLICT_PLAINTEXT`. It starts with the stop's decided-root id and is ignored
   when that does not match (a stale record). When the stop ends with the old
   view still in force (abort of a merge, pick or rebase, or the completion
   after an interrupted widen) `Repo::remove_widen_residue` deletes the
   recorded files that lie outside the view and still have the decided tree's
   bytes, before the op's state is cleared: the abort's own walk follows the
   other side's tree and the restored view, so it cannot see an ours-only
   file or a subtree never fetched for theirs. A file the user edited since is
   left by this cleanup, and by the abort's own walk (refinement 8). At completion a kept edited
   file outside the view is, on a full clone, read like any tracked file and committed
   with the user's edit (intended: it is their change, and a sparse full clone reads
   tracked files wherever they sit); on a partial clone the commit is refused naming
   the file, because the result cannot graft it, until it is moved away. On a partial
   clone, completion also drops the `.sc/sparse-prev` bound the interrupted widen
   left, so a later materialize cannot delete tracked files under it unchecked. The cleanup runs before the working tree is read for completion, and a retry with a
   different target keeps the earlier target's paths recorded. On a
   partial clone the new view is recorded in `.sc/sparse-prev` before the
   writes, so the abort's removal walk covers files an interrupted widen
   laid; the marker is restored to its prior state once the spec is stored.
   The untracked-file guard checks only paths the old view did not match
   (those it laid out are not written, and a stopped op may have turned one
   into a directory). Widening to the same spec is a quiet no-op. The guard never counts a case
   alias of a laid-out path as tracked, for a stopped-op widen and for a plain
   `sparse set`/`disable` alike (#241): both spellings come from one tree, so on a
   case-insensitive filesystem a newly visible `SRC/a.txt` is the laid-out
   `src/a.txt` itself, and writing it would replace that file's bytes (for a stopped
   op, the user's resolution). The alias exemption stays for switch and the other
   ops, where the old and new trees differ and a case-only rename is real; there it
   needs a case-insensitive filesystem (probed with `.SC`, only when a case-variant
   tracked path exists) and the same device and inode. A crash between an atomic write's temp file
   (`<name>.<pid>.<n>.tmp`) and its rename leaves that temp file beside the target;
   it is not recorded, delete it. The
   decided root is the right source: it is what completion carries an
   out-of-view path from (refinement 6). For a resumed rebase (`resolved`) the accumulator
   can differ from it outside the view, but the next `--continue` re-lays
   the tree from the accumulator under the new spec, so what the widen laid
   is overwritten there. A full spec is `disable` and stays refused. Markers, the resolution,
   `CONFLICT_PLAINTEXT` and sidecars are all in the old view, so they are not
   touched; the dirty-tree check is skipped (HEAD is stale mid-op). A
   protected file that comes into view is not decrypted (the stop does not
   persist its wrap map): it stays absent, is reported as skipped, and
   completion carries it from the decided root as for any absent protected
   path. Abort restores the original tip over the widened view and the spec
   stays widened. No oplog record is written (the spec change moves no
   ref); the repo lock is held by the CLI as for any mutation.
6. **Completion carries from the decided root, not the parents (#238).**
   A stopped merge, cherry-pick or rebase on a public branch records a
   decided root (`MERGE`/`PICK`/`REBASE_DECIDED_ROOT`). A merge into a
   private branch records none, because an inner tree must not sit in
   unsealed `.sc/` state; `commit_private` re-derives the merge outcome
   instead and carries from that (#240, ADR-0044 "Merge-in
   under a sparse spec"), and its stop lays out only in-view files and
   refuses an out-of-view conflict before any write. `snapshot_files` carries an absent
   out-of-view or still-protected path from the decided root. Earlier builds
   also read the tip and merge head, so a path the other side had cleanly
   deleted (an out-of-view file, or a protected file) came back from the tip
   and the deletion was silently lost; a file the other side turned into a
   directory was carried beside it, a corrupt tree. With a decided root the
   parents are no longer consulted: on a full clone it holds every surviving
   entry (protected ones as ciphertext), and conflicted paths and sealing
   inputs are on disk or in `CONFLICT_PLAINTEXT`. They stay the full fallback
   for state written without a decided root. Pinned by `sparse_completion.rs`
   (merge, pick, rebase: deletion kept, clean add and modify land, ours-side
   out-of-view changes kept, equal to the run without sparse; file to
   directory; an out-of-view exec bit; a protected deletion).
7. **An untracked file where the result adds an out-of-view path is refused
   (#248).** Nothing is written outside the view, but a later commit reads the
   working tree, and a file on disk wins over the decided root (refinement 6),
   so a user's untracked or ignored file at a path the other side adds there
   was committed in place of the addition, silently, on the public stop and on
   the private merge-in stop. `refuse_untracked_overwrite` now also runs
   `refuse_untracked_out_of_view`: for every file the result holds outside the
   view that the tree the working tree reflects does not, it reuses
   `stop_write_blocker` (a file, directory or symlink on the path, or a file
   where a parent directory must be) and refuses before any write, naming the
   path and telling the user to move it away and retry. It covers the
   conflict stop of merge, cherry-pick and rebase, and the operations that
   never stop (clean merge, fast-forward, clean pick and rebase, undo, switch,
   and the private `materialize_private`), because their result is exact but
   the next ordinary commit would take the user's file instead. A path the old
   tree already tracks is not an addition and is not checked here (a user's
   copy of it is read as an edit; a stop's `materialize` leaves it, refinement 8),
   nor is anything in the view (the existing guard). Completion still reads a file
   the user creates after a stop at such a path; that is their resolution, as
   for an edited tracked file (refinement 5). On a partial clone the guard sees
   only the subtrees the store holds, so an addition inside a carried, absent
   subtree is not checked; it is not silent, because the commit then fails with
   `GappedPathContent` naming the path (move the file away and retry). Refusing up front would mean fetching or guessing the absent subtree's paths (a disk probe under a changed absent directory would refuse unrelated files), so the limit stays. Pinned by `sparse_completion.rs`
   and `private_sparse.rs`.
8. **`materialize` and abort remove only what is provably the stop's (#255,
   #256).** Two data-loss holes shared one cause: the removal pass deleted every
   path the old tree tracked and the target did not, with no look at the disk.
   On a sparse checkout that included every out-of-view path the old tree
   tracks (on a full clone the walk is unbounded and the target is
   view-filtered), so a user's local copy of one was deleted by any stop; on
   abort it removed any in-view path theirs held that the tip did not, so a
   file the user created there after the stop went too. One rule now: a path is
   deleted or overwritten only if (a) the tree being replaced tracks it and the
   disk file is a regular file with exactly those bytes (`worktree::disk_is_blob`:
   one chunked read of the disk file, hashed with `Object::blob_id_of_reader`, so
   memory stays flat for a big file; no store access and no size lookup, so it
   also works on a partial clone's gap), or (b) the stop recorded it
   (`CONFLICT_PLAINTEXT`, `CONFLICT_SIDECARS`, the `sparse-widen` journal) and it
   still matches what was laid where that is checkable. A path that fails the
   test is left alone: out of the view it is the user's copy and is not
   reported (completion still reads it as an edit, refinement 5); in view,
   `materialize_restore` lists it in `Materialized::kept`. The decision is made
   for every candidate before the first removal, and the #247 directory
   pre-check uses the same set, so a kept file under a directory a target file
   must replace refuses atomically instead of failing mid-write.
   Choice: an abort **completes and reports** rather than refusing, because it
   must still restore the tip and drop the stop's state, and a refusal on a
   kept resolution edit would leave the user unable to abort; `AbortReport`
   (`skipped` for protected paths without a key, `kept` for these) is returned
   by `merge_abort[_with_identity]`, `cherry_pick_abort` and `rebase_abort`, and
   `sc` prints each kept path. The stop itself never refuses on this account
   (the guards of refinement 7 and #250 still do). A restore also writes over a
   file only if it is still the stopped tree's bytes (or already the restored
   ones), or the stop owns it: recorded plaintext or a path left conflicted
   (`active_conflicts`), where an edit is the resolution abort discards. So a
   user's edit of an untouched file, or a file or symlink put at a path the
   stopped tree lacked, is kept and reported. A conflict already resolved with
   `sc resolve` leaves the conflict list and is reported as kept if its bytes
   differ.
   A kept file or symlink standing where a parent directory of a target path
   must be (a stop laid a file `zz` over a tracked `zz/a`, and the user changed
   it) is refused before any removal or write with a message naming it
   (`worktree::refuse_blocked_parents`, also in `materialize_private`): writing
   through it would fail halfway or, for a symlink to a directory, land outside
   the working tree. A restore with no replaced tree (residue without a decided
   root) skips the "not tracked by the stopped tree" check, which would
   otherwise keep every differing tip path.
   Details: `merge_abort` now takes the stop's decided root as the replaced
   tree (theirs' tree also holds paths the result deleted, which the stop never
   wrote), falling back to theirs only without one. A protected old path is
   plaintext and cannot be compared without a key: forward operations (already
   dirty-checked) still remove it, a restore only if recorded, which is why the
   public stop now records the carried protected files it decrypted, as the
   private stop already did. Recorded plaintext, a path left conflicted
   (a modify/delete conflict's surviving file included) and sidecars are
   removed without a byte check, as regular files only (a symlink or directory
   there is kept and reported, including by `remove_conflict_plaintext`): the user's edit of them is the resolution abort
   discards. For sidecars, cleanup first atomically records the batch pending
   unlink after a double NUL in `CONFLICT_SIDECARS` (#399). Both sections
   still exclude scratch from completion. On retry a missing pending path is
   done, a restored tracked file stays, and any other pending file stops cleanup
   until moved aside. Even identical bytes could belong to a replacement.
   A reported unlink error returns the failed and remaining paths to the
   ordinary list for retry. Recording the decrypted files also changes completion: a recorded protected
   path the user deleted during the stop is committed as deleted instead of
   being carried back from a parent (the rule plain files already followed).
   Only a regular file is unlinked as protected plaintext. A forward op still
   removes a user's plaintext copy at an out-of-view protected tracked path
   (leftover plaintext of a protected file must not linger; `sparse set` and
   `switch` do the same), a stated limit. A stop recorded by an older
   build lacks the decrypted entries, so aborting it keeps such a file
   (reported as kept); delete it by hand. The private-to-public switch's own
   removal skips out-of-view paths and surfaces unlink errors too. Limits: a user file whose bytes equal the tracked or laid ones is
   indistinguishable from the stop's own write and goes; a failed unlink other
   than "not found" is now an error instead of being swallowed. Pinned by
   `user_file_safety.rs` (merge, pick, rebase) and `private_abort.rs`.
9. **A carried absent path never sits beside a directory of the same name
   (#278).** The absent-path carry (a still-protected path the committer has
   no key for, a path outside the sparse view) cannot tell "absent because
   skipped" from "absent because replaced", so it brings the tip's file back
   even when the checkout now holds a directory at that path (or a file where
   the tip had a protected directory). Before, the commit wrote a tree with a
   blob and a tree under one name. Every snapshot now goes through one tree
   builder (`scl_vfs::Repo::build_root`) that refuses a path that is both a file
   and the parent of another path in the same snapshot, with
   `scl_vfs::Error::FileDirCollision { file, child }` naming both, before any
   tree object is written; the ref does not move. We refuse instead of letting
   the directory win: dropping the carry would destroy ciphertext the committer
   cannot read (the rule that makes absent protected paths carry at all), and
   the same holds for an out-of-view file. The fix is the user's: remove the
   directory, or restore the file (`sc switch` with a key, `sparse set`
   widening). The check sees one snapshot only, so a file-to-directory change
   across commits (#247) is untouched. It covers plain commit,
   amend, merge/pick/rebase completion (`snapshot_files` ends in it), `sc ws
   harvest` (the error surfaces with no candidate branch and the session still
   open), `sc ws refresh` (an error before any write) and `sc work` (that
   agent's harvest result is the error). Private branches carry absent
   out-of-view and protected paths too and assemble sealed trees in
   `private::build_tree_objects`, which runs the same check
   (`scl_vfs::check_file_dir_collisions`) before building. A workspace that
   collides stops `sc ws harvest` with the error (workspaces already landed
   stay landed; the failing one stays live and can be fixed in place), unlike a
   scanner hit, which is a per-workspace outcome. Limit: on a partial clone
   the out-of-view graft (`graft_out_of_sparse`) runs after the builder and
   resolves such a collision by itself; it is not covered by this check.
   Snapshots written before this check may already hold the collision; they
   still read, but a commit or replay that rebuilds their tree is refused, and
   `sc branch publish` (which rebuilds every inner snapshot) refuses a private
   branch whose history holds one.
   Pinned for plain commit, merge completion, `ws harvest`, `ws refresh` and a
   private commit by `crates/repo/src/file_dir_collision.rs`; amend, pick and
   rebase completion share `snapshot_files` and are covered by construction.
