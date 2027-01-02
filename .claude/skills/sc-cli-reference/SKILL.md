---
name: sc-cli-reference
description: Full annotated reference for the sc CLI in src-control — every subcommand with flag semantics and gotchas, plus each demo/*.sh proof script. Use before running, scripting, or explaining any `sc` command, demo, or proof script.
---

# sc CLI & demo reference

Annotated command reference migrated from the root `CLAUDE.md` (2026-07-15).
Semantics noted here are current facts; the authoritative rationale lives in
the ADRs under `docs/adr/` and the design in `ARCHITECTURE.md`.


```sh
cd apps/desktop && npm run tauri dev         # native desktop development app
cd apps/desktop && npm run tauri build -- --bundles app  # validated macOS production bundle
sc agent --plan <plan.json> review --compare | scl-desktop --agent-review   # incognito agent proposal compare (P45, ≤16 MiB)
sc watch --plan <plan.json> | scl-desktop --agent-watch                     # incognito agent progress stream (P46, ≤10×512 B)
sc forge private_report | scl-desktop --private-pulls                       # incognito private-pull viewer (P58, ≤16 MiB)
cargo run --bin sc -- demo [--agents 4] [--repo <path>] [--budget-mb 8] [--spill] [--checkout]
                                             # parallel-agent demo (defaults: --agents 4, --budget-mb 8,
                                             # --checkout is true by default: materializes each worktree
                                             # to a session temp dir, then cleans up)
cargo run --bin sc -- import --repo <path>   # import a Git repo's HEAD
bash demo/run_demo.sh                         # independent zero-residue proof
cargo run --bin sc -- keygen [--out <file>]  # (default ~/.sc/identity; 0600 on unix, owner-only DACL on Windows) v2 identity: one seed derives BOTH an X25519
                                             # encryption key and an Ed25519 signing key (P22);
                                             # a pre-P22 v1 (scl-sk-) identity still parses and
                                             # still encrypts, but cannot sign
cargo run --bin sc -- secret-demo [--budget-mb 8]  # committed-secrets authorize/deny/grant proof
# Identity default everywhere a command takes --identity: the flag, then $SC_IDENTITY,
# then ~/.sc/identity (a missing file just skips protected paths where decryption is optional).
# Exception: `transcript drop` signs only with an explicit --identity (otherwise the tombstone
# is unsigned and local-only).

# Persistent repo commands (sc init creates .sc/ in the working directory):
cargo run --bin sc -- init                   # initialize a new persistent repo
cargo run --bin sc -- commit -m "msg"        # snapshot working tree as a commit
                                             # honors .scignore at the repo root (gitignore
                                             # subset; hides untracked matches only — tracked
                                             # paths are never ignored)
cargo run --bin sc -- status                 # working-tree changes vs HEAD (--json for scripts)
cargo run --bin sc -- diff                   # line-level unified diff vs HEAD
cargo run --bin sc -- log                    # history: id, date, author, message, (merge) marker
                                             # (--json for scripts; also on secret list)
                                             # commit/merge author: --author > $SC_AUTHOR > OS user
cargo run --bin sc -- branch <name>          # create a new branch at current tip
cargo run --bin sc -- branch <name> --private --to <recipient>... [--identity <key>]
                                             # create a PRIVATE branch (P34): commits/trees/
                                             # blobs sealed to the recipient set (creator +
                                             # escrow always wrapped in); opaque to non-
                                             # recipients until publish; flat name only
                                             # (grammar unchanged); KEEP identity files OUTSIDE
                                             # the working tree (a committed key is sealed in
                                             # and vanishes on the next switch)
cargo run --bin sc -- branch grant <name> --to <recipient> --identity <key>   # wrap the branch
                                             # KEK for another recipient — O(1), no object churn
cargo run --bin sc -- branch revoke <name> --recipient-id <id> --identity <key>   # revoke +
                                             # atomically rotate the KEK + rewrap for everyone
                                             # remaining (zero content plaintext, zero id churn;
                                             # a revoked recipient keeps what they already
                                             # fetched — rotation ≠ erasure)
cargo run --bin sc -- branch trust <name> [--tip <full id>]   # show or confirm the version this
                                             # clone trusts, after comparing it with a member
                                             # (ADR-0079)
cargo run --bin sc -- branch update <name> [--remote origin] --identity <key>   # after `sc fetch`:
                                             # take the fetched version if it continues the
                                             # confirmed one
cargo run --bin sc -- branch publish <name> --identity <key>   # replay the sealed history as
                                             # PUBLIC commits (messages/authors kept, new ids by
                                             # construction, published commits start unsigned);
                                             # scanner runs over decrypted content before any
                                             # public write; branch becomes ordinary + public
cargo run --bin sc -- branch list [--json] [--identity <key>]   # list branches; private ones
                                             # marked (private) / (private, no access)
cargo run --bin sc -- switch <name> [--identity <key>]   # switch branch + materialize working
                                             # tree; a private branch needs a recipient --identity
cargo run --bin sc -- status --identity <key>   # (and diff/log) need --identity on a private branch
cargo run --bin sc -- merge <public-branch> --identity <key>   # ON a private branch: merges the
                                             # public branch IN (keeps an embargo current); the
                                             # reverse (merge/cherry-pick/rebase FROM a private
                                             # branch) is refused — publish first
cargo run --bin sc -- merge --abort --identity <key>   # ON a private branch: abort a stopped merge
                                             # (restores the private tip's checkout; the key is
                                             # required, a keyless abort refuses and leaves the stop)
cargo run --bin sc -- merge <ref> [--identity <key>]   # three-way merge (ff when possible; exits
                                             # 1 on conflicts; --identity only needed when a
                                             # protected path diverged in content on both sides)
cargo run --bin sc -- conflicts [<path>] [--identity <key>] [--json]
                                             # no path: lists conflicted paths + kind (text/
                                             # binary/protected); with path: base/ours/theirs,
                                             # decrypted under --identity for protected paths (P23)
cargo run --bin sc -- resolve --ours|--theirs <path>... [--identity <key>]
                                             # writes the chosen side's clean content, drops
                                             # sidecars, clears the path from the active
                                             # merge/pick/rebase conflict record (P23)
cargo run --bin sc -- scan                   # preview the commit-time secret scan
cargo run --bin sc -- clone <src> <dst>      # copy a repo (objects + refs)
cargo run --bin sc -- protect <prefix> --to <recipient>   # encrypt matching paths (P7); sealing
                                             # is randomized since P33 (ADR-0043)
cargo run --bin sc -- protect [--list] [--json]   # list the protection rules (no prefix = list)
cargo run --bin sc -- grant <prefix> --to <recipient> --identity <key>   # path-protection grant
cargo run --bin sc -- revoke <prefix> --recipient-id <id>                # path-protection revoke;
                                             # tombstone-durable across merges of pre-revoke
                                             # branches (P16)
                                             # NB: top-level grant/revoke act on protected
                                             # path prefixes; `secret grant/revoke` act on
                                             # named secrets — two different surfaces
bash demo/run_protect_demo.sh                # encrypted-paths proof (P7): protected path commits
                                             # as ciphertext, unreadable in a keyless clone,
                                             # decrypts only for the recipient
cargo run --bin sc -- secret add <name> --to <recipient> --value <val>
                                             # omit --value to read the secret from stdin
                                             # (keeps it out of `ps` and shell history);
                                             # `secret rotate --value-stdin` likewise
cargo run --bin sc -- secret grant <name> --to <recipient> --identity <key>
cargo run --bin sc -- secret revoke <name> --recipient-id <id>
cargo run --bin sc -- secret list [--json]
cargo run --bin sc -- run [--identity <key>] [--secrets-fd N] -- <cmd> [args…]   # inject decrypted secrets + run command;
                                              # --secrets-fd N (unix, N in 3..=1023) passes them on fd N as
                                              # NUL-terminated NAME=VALUE records instead of env vars
                                              # (SC_SECRETS_FD names N); ADR-0052
cargo run --bin sc -- gc                      # pack reachable objects + prune unreachable
cargo run --bin sc -- gc --prune-expire 7d    # custom grace window (default 24h)
cargo run --bin sc -- export --to <git-repo>  # write current branch history to Git
cargo run --bin sc -- export --to <git-repo> --ref <ref>  # update this Git ref instead of
                                             # refs/heads/<current-branch>
cargo run --bin sc -- export --to <git-repo> --include-encrypted  # allow protected ciphertext
bash demo/run_repo_demo.sh                   # end-to-end persistent repo proof
bash demo/run_remote_demo.sh                 # local-path remote round trip (P6): clone, then
                                             # fetch+merge and push between two local repos
cargo run --bin sc -- remote list            # name, URL and kind ([sc] / [git]) of each remote
cargo run --bin sc -- remote add <name> <git-path> --git   # register a git-backed remote
cargo run --bin sc -- fetch [<git-remote>]                  # import git history -> remote-tracking ref (remote defaults to origin; same for push)
cargo run --bin sc -- push <git-remote> [--include-encrypted]  # export sc history -> git ref (ff-only)
bash demo/run_git_remote_demo.sh                            # git-as-a-remote round-trip proof
cargo run --bin sc -- remote add <name> ssh://[user@]host[:port]/path   # ssh-native remote
cargo run --bin sc -- clone ssh://host/path <dst>   # clone over ssh (spawns `ssh … sc serve --stdio`)
cargo run --bin sc -- serve --stdio <path>          # wire-protocol server (invoked via ssh; not interactive)
bash demo/run_ssh_remote_demo.sh                    # ssh transport round-trip proof (SC_SSH shim, no sshd)
cargo run --bin sc -- secret rotate <name> [--value <new> | --value-stdin] [--to <recipient>...] [--identity <key>]
                                                                # re-seal under a fresh DEK (omit value for same value, fresh DEK)
cargo run --bin sc -- escrow set <pubkey-or-name>              # break-glass recovery key
                                                                # (replace-with-one sugar, P17)
bash demo/run_lifecycle_demo.sh                                # rotation + escrow proof
cargo run --bin sc -- rewrap [--identity <key>] [--dry-run] [--rotate] [--allow-unbound <path>] | --drop-unbound <path>   # one-commit bulk reseal of all
                                              # secrets + protected wrap lists to current
                                              # recipient/escrow sets (skip-and-report;
                                              # exits 1 when entries were skipped); also
                                              # eagerly re-seals any still-CONVERGENT (pre-P33)
                                              # protected blob RANDOMIZED (P33) — so a rewrap
                                              # that upgrades content is no longer tree-identical,
                                              # while a second rewrap over an all-randomized tip
                                              # converges back to policy-only; --rotate also re-seals
                                              # every protected blob under a FRESH key (ADR-0051), so
                                              # a recipient with an old wrap cannot open the tip
cargo run --bin sc -- escrow add <pubkey-or-name>    # append a break-glass key (list)
cargo run --bin sc -- escrow remove <id-or-name>
cargo run --bin sc -- escrow show                    # lists all escrow keys
cargo run --bin sc -- policy status           # report pending recipients at HEAD without accepting
cargo run --bin sc -- policy accept <scope> --key <scl-pk|id>[,...] [--allow-unknown]
                                              # accept recipients for path:<prefix>, secret:<NAME> or
                                              # branch:<name> (local .sc/accepted-recipients; a seal
                                              # refuses a key you never accepted, ADR-0059; works
                                              # while a merge/pick/rebase is stopped)
cargo run --bin sc -- policy forget <scope> <scl-pk|id>   # stop accepting one
bash demo/run_rewrap_demo.sh                          # bulk rewrap + escrow-list proof
bash demo/run_randomized_demo.sh                      # randomized protected-encryption proof
                                              # (P33): same plaintext → different ciphertext ids
                                              # (oracle closed), quiet history for unchanged
                                              # content, cost-4a identical-edit conflict, and
                                              # sc rewrap policy-only on an all-randomized tip —
                                              # run twice, zero residue (the convergent→randomized
                                              # rewrap UPGRADE and pre-P33 dual-read are unit-
                                              # test-pinned, since the current binary can no
                                              # longer write a convergent blob)
cargo run --bin sc -- work --agents 3 [--name <base>] [--budget-mb <n>] [--author <a>] [--private-recipient <id>...] -- <cmd>
                                                 # fork agent workspaces (default 2), run <cmd> in each,
                                                 # harvest changed ones to <base>-<i> branches
                                                 # (default base `work`; on a private branch repeat
                                                 # --private-recipient <id> once per agent, P41);
                                                 # --budget-mb bounds the session's shared object cache
                                                 # (--with-secrets --identity <key> injects
                                                 # decrypted secrets into each agent env)
cargo run --bin sc -- work --agents 2 --with-secrets --secrets-fd 3 --secret 1:DB_URL --secret 2:API_KEY -- <cmd>
                                                 # Unix, one pipe per agent, unlisted agents get EOF
bash demo/run_work_demo.sh                       # parallel-agents round-trip proof
cargo run --bin sc -- ws sandbox 1 [--session <n>] --image <repo@sha256:digest> [--seconds 300] [--profile standard|large] [--secret NAME] [--identity <key>] -- <cmd>
                                                 # Linux, disposable Docker copy (--seconds 1..=600), signed JSON on stdout
                                                 # large: 4 CPUs, 16 GiB RAM, 12 GiB /work, 4096 tasks (ADR-0062 addendum)
                                                 # --proofs <dir>: reuse a pass this identity signed for the same job (no --secret)
cargo run --bin sc -- verify-execution <receipt.json> --signer <trusted-scl-sig-key>
# Operator-owned plan outside the repo. See docs/adr/0063..0066.
cargo run --bin sc -- agent [--plan <plan.json>] start   # interactive guided private plan setup (P46; default path under ~/.local/state/src-control/plans/)
cargo run --bin sc -- agent --plan <plan.json> setup --reviewer <scl-pk-key> --image <pinned-image> [--seconds 60] [--write <path>...] --job <script>...
cargo run --bin sc -- agent --plan <plan.json> share
cargo run --bin sc -- agent --plan <new-plan.json> receive <proposal> --digest <trusted-batch>
cargo run --bin sc -- agent --plan <plan.json> run [--approve-plan <batch>]
cargo run --bin sc -- agent --plan <plan.json> retry <agent-index> --out <new-plan.json>  # retry one failed 1-based slot under a new batch digest (P46)
cargo run --bin sc -- watch --plan <plan.json> [--once]  # follow local agent plan progress (also pipes to `scl-desktop --agent-watch`)
cargo run --bin sc -- watch [--after <n>] [--once]       # follow sc-forge /sc/events feed (SC_FORGE_REPO + SC_FORGE_TOKEN, ADR-0061)
cargo run --bin sc -- agent status [--dir <dir>]         # discover guided plans in default state dir or --dir (P46)
cargo run --bin sc -- agent --plan <plan.json> status
cargo run --bin sc -- agent --plan <plan.json> review [--interactive | --compare]
cargo run --bin sc -- agent --plan <plan.json> accept <reviewed-digest>
# Private plans only, opted-in sc+git or sc+forge origin. See docs/adr/0064-private-agent-proposals.md.
cargo run --bin sc -- agent --plan <plan.json> push
cargo run --bin sc -- agent --plan <plan.json> mcp [--allow-run --approve-plan <batch>] [--allow-push] [--approve <reviewed-digest>]
bash demo/run_agent_demo.sh                              # Linux/Docker/jq disposable sandbox + private agent proposal proof (P46)
# Private branch, trusted agents only. Repeat the active identity's ID once per agent.
cargo run --bin sc -- ws fork --agents 1 --name review --private-recipient <id>
cargo run --bin sc -- ws run --session review 1 --with-secrets --secrets-fd 5 --secret DB_URL -- <cmd>
cargo run --bin sc -- ws harvest --session review --transcript ../conversation.txt --sign
cargo run --bin sc -- ws fork --agents N [--name <n>] [--identity <key>] [--author <a>]  # durable multi-invocation
                                              # (--agents default 2; --author is stored in the
                                              # manifest and is the harvest default; an explicit
                                              # harvest --author wins)
                                              # session: materializes N checkouts under
                                              # .sc/ws/<i>/ and persists a manifest (P20).
                                              # --name opens a further named session in
                                              # .sc/ws-<n>/ beside the unnamed one (ADR-0056);
                                              # a name already open is refused
cargo run --bin sc -- ws open <name> [--setup "<cmd>"] [--identity <key>] [--author <a>]  # find or create
                                              # the one-workspace session <name>; stdout is only
                                              # its path (cd "$(sc ws open <name>)"); --setup runs
                                              # there via sh until it has succeeded once
eval "$(sc ws shell)"                         # bash/zsh function `scgo <name>`: open it and cd there,
                                              # with tab completion of open session names
cargo run --bin sc -- doctor                   # inspect workspace locations and recovery sessions
cargo run --bin sc -- ws relocate [--session <n>] # rebind existing local checkouts after a move/copy
cargo run --bin sc -- ws list [--session <n>] # every open session's workspaces, changed/unchanged
                                              # (or just session <n>'s)
cargo run --bin sc -- ws run [--session <n>] <i> [--with-secrets --identity <key>] -- <cmd>   # run <cmd> in
                                              # workspace i (SC_WORKSPACE/SC_WORKSPACE_DIR set);
                                              # the repo lock is released while <cmd> runs
                                              # (ADR-0056), so other sc commands stay usable
cargo run --bin sc -- ws run 1 --with-secrets --secrets-fd 3 --secret DB_URL -- <cmd>  # Unix, repeat --secret for more
cargo run --bin sc -- ws harvest [--session <n>] [--into <branch>] [--identity <key>]   # probe + auto-merge
                                              # every live workspace onto the landing branch
                                              # (default the session's base branch, which must
                                              # be checked out); clean lands cumulatively,
                                              # conflicts fall back to work-<i> (<n>-<i> for a
                                              # named session); with several sessions the first
                                              # harvest wins, a later conflicting one falls back.
                                              # Omitting --session means the unnamed session,
                                              # never a guessed named one
cargo run --bin sc -- ws refresh [--session <n>] [--onto <branch>] [--identity <key>]   # move every live
                                              # workspace of the session onto the checked-out
                                              # branch's tip (or <branch>), keeping its edits
                                              # (dirty files included; no commit is made) and
                                              # untracked files; the session's base branch becomes
                                              # that branch. Refuses before any write on a conflict
                                              # (lists workspace + paths), a running `ws run`, a
                                              # scanner hit, a view gap, a user file in the way,
                                              # or a protected path it needs --identity to
                                              # decrypt. Whole session only (no per-index form).
                                              # An interrupted refresh leaves a marker: harvest
                                              # refuses until `ws refresh` is run again to finish it
cargo run --bin sc -- ws abandon [--session <n>] [<i>]  # drop one workspace or the whole session
bash demo/run_ws_demo.sh                      # durable-session proof (P20): fork, edit across separate
                                              # invocations, cumulative auto-merge harvest with a
                                              # conflicting fallback branch, undo/redo of landings,
                                              # two named sessions at once (ADR-0056), `ws refresh`
                                              # onto a newer tip keeping edits; ends with zero
                                              # `.sc/ws*` residue
cargo run --bin sc -- cherry-pick <ref> [--identity <key>]   # replay one commit onto the
                                              # current branch (--identity as above)
cargo run --bin sc -- cherry-pick <ref> --mainline <N>       # replay a merge commit relative
                                              # to its Nth (1-indexed) parent; required for
                                              # merge commits, refused on non-merges (P19)
cargo run --bin sc -- cherry-pick --abort     # abandon a stopped pick; restores the
                                              # untouched tip (no oplog record — no ref
                                              # ever moved) (P19)
cargo run --bin sc -- rebase <target> [--identity <key>]     # replay current branch onto
                                              # <target>; a conflict STOPS (not aborts) with
                                              # persisted state — resolve then --continue
                                              # (default since P19; --identity as above)
cargo run --bin sc -- rebase --continue [--identity <key>]   # resume a stopped rebase;
                                              # any number of stops still collapses into ONE
                                              # oplog record / ONE undo (P19)
cargo run --bin sc -- rebase --abort          # abandon a stopped rebase; restores the
                                              # pre-rebase working tree (P19)
cargo run --bin sc -- amend [-m <msg>]        # rebuild the tip from the working tree, tip's
                                              # own parents kept, message kept unless -m (P19)
cargo run --bin sc -- undo [--identity <key>]                    # revert the last operation (again = redo)
cargo run --bin sc -- oplog                   # list recent operations
bash demo/run_history_demo.sh                 # cherry-pick/rebase/undo round-trip proof
bash demo/run_protected_merge_demo.sh         # protected merge & replay proof (P15)
bash demo/run_revoke_demo.sh                  # revocation-tombstone durability proof (P16)
cargo run --bin sc -- clone <git-url> <dst> [--git]   # auto-detects hosted-git URL forms
                                              # (https://, http://, scp-style git@host:path,
                                              # file://) and routes through the git mirror
                                              # bridge (P18); bare ssh:// stays sc-native (P12)
                                              # unless --git forces the mirror path; network
                                              # forms require git on PATH (SC_GIT to override
                                              # the binary)
cargo run --bin sc -- remote add <name> <url> --git   # --git also accepts network URL forms
                                              # (https://, http://, scp-style, ssh://) as of
                                              # P18, alongside P10's local .git paths; --git
                                              # stays required in every case; network forms
                                              # require git on PATH (SC_GIT to override)
bash demo/run_network_git_demo.sh             # hosted-git round trip over file:// (P18; prints
                                              # the real-GitHub recipe: sc remote add origin
                                              # git@github.com:… --git)
cargo run --bin sc -- commit -m "msg" --sign [--identity <key>]   # sign the new tip (P22;
                                              # requires a v2 identity — see `sc keygen`)
cargo run --bin sc -- amend [-m <msg>] --sign [--identity <key>]  # sign the amended tip (P22)
cargo run --bin sc -- sign <ref> [--identity <key>]   # retroactively sign any ref's tip
                                              # snapshot (P22; also the MVP path for signing a
                                              # merge/pick/rebase result — re-sign after)
cargo run --bin sc -- verify [<ref>] [--require]   # walk history (all parents, not just
                                              # mainline), report each commit's signature
                                              # status (trusted ✓ / untrusted ? / INVALID ✗ /
                                              # unsigned); --require exits 1 unless every
                                              # commit is trusted (P22)
cargo run --bin sc -- transcript attach <ref> <file> [--agent <name>] [--sign] [--identity <key>]
                                              # seal an agent-session transcript (P30) and attach
                                              # it to <ref>'s tip; body sealed to the full
                                              # [recipients] set + escrow — plaintext never enters
                                              # the CAS (keyless clone gets ciphertext only);
                                              # --sign attests the transcript id (opt-in)
cargo run --bin sc -- transcript show <ref> [--identity <key>]   # decrypt + print a tip's
                                              # transcripts (needs --identity)
cargo run --bin sc -- transcript list [<ref>] [--json]   # list transcripts (never decrypts)
cargo run --bin sc -- transcript sign <ref> [--identity <key>]   # retroactively sign a tip's
                                              # transcript(s) (P30)
cargo run --bin sc -- clone|fetch|push --no-transcripts ...   # leave transcripts (P30) out of one
                                              # transfer (#211): clone/fetch hash-check then discard
                                              # received transcripts + their signatures (sender
                                              # still sends them, so no bandwidth saved); push
                                              # does not send them. Per command, not remembered:
                                              # a later plain fetch brings them in; a plain push
                                              # carries them only once the branch moves again.
                                              # Snapshots transfer and verify as usual; no-op for
                                              # git remotes. Bucket remotes (sc+wal://, sc+s3://)
                                              # serve transcripts and signatures (#229), so the
                                              # flag works there like on any native remote
cargo run --bin sc -- transcript drop <id> [--identity <key>]   # drop a transcript by id/hex prefix (see `list`): writes
                                              # a tombstone that travels with fetch/clone so a peer
                                              # that still has it cannot restore it; gc reclaims the
                                              # body (loose: after the grace window; already packed: next gc). Not erasure. --identity
                                              # signs the tombstone; peers honor it only if that key
                                              # is under [signers] trusted (unsigned = local-only).
                                              # Propagates on the peer's next fetch (ADR-0038 addendum);
                                              # a signed tombstone also rides when the dropper's gc
                                              # collected its snapshot, and a remote holding one from
                                              # before it trusted the signer honors it once its
                                              # trusted-signer set changes (#230)
cargo run --bin sc -- ws harvest --transcript <path> [--sign] [--identity <key>]   # attach the
                                              # file to each harvested workspace's landed snapshot
                                              # (P30; landing status prints before the attach)
bash demo/run_transcript_demo.sh              # session-transcript proof (P30): attach --sign,
                                              # clone rides the pack, keyless clone = ciphertext,
                                              # identity decrypts byte-exact, sc log marker, gc
                                              # prunes a transcript with its dead snapshot
bash demo/run_provenance_demo.sh              # signed-history + rewrite-attack proof (P22):
                                              # alice signs, clone verifies clean, `sc amend`
                                              # in the clone is caught by `sc verify --require`
                                              # while the original stays clean, bob's
                                              # retroactive `sc sign` shows ? until trusted
bash demo/run_merge_ergonomics_demo.sh        # sc conflicts/sc resolve proof (P23): a text
                                              # conflict and a protected (identity-decrypted)
                                              # conflict both resolved end-to-end with no
                                              # hand-edited markers
cargo run --bin sc -- sparse set <prefix…> [--identity <key>]   # narrow the working tree to
                                              # these path prefixes; re-lays disk now (P24). Warns per
                                              # prefix that matches no tracked path; at least one
                                              # prefix is required (`sparse disable` is the full view).
                                              # While a merge/pick/rebase is stopped only a widen is
                                              # accepted (new prefixes must cover the old ones): it
                                              # lays out the newly in-view files, leaves protected
                                              # ones absent, and `--continue` then proceeds (#224)
cargo run --bin sc -- sparse show [--json]    # list the active sparse prefixes ("disabled" if
                                              # the spec is empty/absent) (P24)
cargo run --bin sc -- sparse disable [--identity <key>]   # clear the spec and rematerialize
                                              # every subtree in full (P24)
bash demo/run_sparse_demo.sh                  # sparse checkout proof (P24): narrow to one of
                                              # three subtrees, edit + commit under sparse, then
                                              # sc sparse disable AND an independent full clone
                                              # both restore the other two byte-identical
bash demo/run_streaming_demo.sh               # streaming pack transfer proof (P25): a forced
                                              # SC_PACK_CHUNK=4096 crosses a ~1 MiB signed blob
                                              # in 250+ chunk frames, byte-for-byte clone, zero
                                              # .sc/tmp residue on either end
cargo run --bin sc -- serve --http <addr> <path> [--read-only] [--allow-public]
                             [--max-connections <n>] [--timeout <secs>] [--max-pack-size <bytes>]
                             [--max-conn-bytes <size>] [--max-object-size <size>]
                                              # sc-native wire protocol over TCP (P26); e.g.
                                              # `sc serve --http 127.0.0.1:8730 .`; exactly one
                                              # of --stdio/--http is required; a non-loopback
                                              # <addr> is refused unless --read-only,
                                              # --allow-public, or — with --tls — a configured
                                              # serve token justifies it (P29, narrowed by P32)
                                              # --max-connections <n>: concurrent-connection cap,
                                              # --http only, default 32, 0=unlimited; at the limit
                                              # a new connection gets busy-status-and-close, no
                                              # queuing (P31)
                                              # --timeout <secs>: session idle/progress timeout,
                                              # --http only, default 300, 0=disabled; read+write,
                                              # persists the whole session, connection-fatal on
                                              # trip; opening keeps its own 30s (P31)
                                              # --max-pack-size <bytes>: incoming-pack aggregate
                                              # cap, both --http and --stdio, default 16 GiB,
                                              # 0=unlimited, floor = the max object size;
                                              # counted mid-stream abort -> EC_TOO_LARGE (P31)
                                              # --max-conn-bytes <bytes|KiB|MiB|GiB>: per-connection
                                              # write budget, both --http and --stdio: every
                                              # PutObject's bytes + per PutPack the larger of
                                              # its spool bytes and the decoded bytes held
                                              # (structural records; all records on --store);
                                              # over it -> typed "connection write budget
                                              # exceeded" error, then the connection closes.
                                              # Default = --max-pack-size (16 GiB if 0) + the
                                              # max object size; must be > 0, >= the max object
                                              # size and >= a nonzero --max-pack-size, else
                                              # startup aborts. Reads unbudgeted. The default is
                                              # ~16.25 GiB and does NOT bound RAM: lower it with
                                              # --max-pack-size; --http warns when a writable
                                              # non-loopback listener uses the default (#233)
                                              # --max-object-size <bytes|KiB|MiB|GiB>: largest
                                              # single object accepted from a peer, default
                                              # 256MiB, range 2MiB..1GiB, out of range aborts
                                              # startup (never clamped). Clients use env
                                              # SC_MAX_OBJECT_SIZE (same parse, any command; empty = unset);
                                              # flag beats env. No negotiation: each receiver
                                              # applies its own cap; a larger object fails at
                                              # whichever side receives it (#213)
cargo run --bin sc -- serve token add --label <name> --scope ro|rw [--expires <30m|12h|7d|2w|YYYY-MM-DD>]
                                              # mint an sct-<hex> bearer token in
                                              # .sc/serve-tokens.toml; raw value prints once on
                                              # stdout; --expires: duration or 00:00 UTC date;
                                              # value must be in the future; default never (P29, #209)
cargo run --bin sc -- serve token rotate <label>   # new secret, same label/scope and the same
                                              # ABSOLUTE expires_at (no renewed duration); old one
                                              # dies at once; refused if expired (#209)
cargo run --bin sc -- serve token remove <label>   # drop a token by label (P29)
cargo run --bin sc -- serve token list [--json]    # list labels, scopes, expiry (EXPIRED
                                              # flagged), never the raw value (P29)
                                              # client: SC_HTTP_TOKEN=<raw> plus
                                              # SC_HTTP_REMOTE=sc+https://host:port, or the
                                              # token is not sent (ADR-0040)
                                              # sc+http://... presents the bearer on every
                                              # connection once any token is configured (P29)
cargo run --bin sc -- clone sc+http://host[:port]/repo <dst>   # clone over sc+http:// (P26;
                                              # port defaults to 8730); sc remote add/fetch/push
                                              # accept the same sc+http:// URL form
cargo run --bin sc -- remote add <name> sc+wal://<dir>          # bucket WAL remote on a local
                                              # directory (P36, ADR-0046); `clone` takes the URL
                                              # directly, `fetch`/`push` use the remote's name.
                                              # Local filesystem, one owner: the CAS is an OS file
                                              # lock on <dir>/.cas-lock that waits without a
                                              # timeout (not reliable on NFS; binaries from before
                                              # #264 do not exclude new ones; use S3 for several
                                              # machines)
cargo run --bin sc -- remote add <name> sc+s3://<bucket>/<prefix>   # same, on an S3-compatible
                                              # store; a malformed URL (e.g. no bucket) is rejected
                                              # at `remote add` time. Public content is plaintext at
                                              # rest (the bucket ACL is the perimeter; sealed
                                              # content stays ciphertext); `clone --filter` is
                                              # refused; signatures, transcripts and drop
                                              # tombstones travel like on any native remote (#229)
cargo run --bin sc -- remote add <name> "sc+forge::$SC_FORGE_REPO" [--allow-private-branches]
cargo run --bin sc -- clone "sc+forge::$SC_FORGE_REPO" <dst> [--allow-private-branches]
cargo run --bin sc -- remote set <name> --allow-private-branches|--no-allow-private-branches
                                              # Native push/clone/fetch on sc-forge (P50, ADR-0068):
                                              # requires curl >=8.3, SC_FORGE_REPO (exact
                                              # https://host/owner/repo or http://127.0.0.1:PORT/o/r),
                                              # and SC_FORGE_TOKEN. Set SC_FORGE_SIGNING_IDENTITY
                                              # (absolute path to v2 identity) to sign pushes/rotations/
                                              # private pulls. `sc+forge::` refuses `remote compact`
                                              # (use offline `sc forge-storage`) and `serve --store`.
                                              # See docs/FORGE-OPERATIONS.md for limits and scopes.
cargo run --bin sc -- forge-storage --data-dir <dir> --repo-id <id> [--apply]
                                              # offline inspection and compaction of a stopped sc-forge
                                              # native WAL store under its exclusive data lock (P51,
                                              # ADR-0069; dry-run by default)
cargo run --bin sc -- forge-trust [--status [--json]]
                                              # inspect local pin / verify remote without advancing pin
cargo run --bin sc -- forge-trust --pin <attestation-id|empty> --signer <scl-sig-key>...
                                              # enroll SC_FORGE_REPO native history pin (P52, ADR-0070)
cargo run --bin sc -- forge-trust --rotate-from <current-pin> --signer <scl-sig-key>... [--pin <new-pin>]
                                              # publish or adopt full publisher-set rotation (P53, ADR-0071)
cargo run --bin sc -- forge-trust --recover-from <current-pin> --pin <backup-pin>
                                              # explicitly confirm rollback after a verified backup restore
cargo run --bin sc -- forge-trust --export <path>   # write trust bundle JSON + print BLAKE3 fingerprint (P54)
cargo run --bin sc -- forge-trust --compare <path>  # compare peer bundle against remote without saving
cargo run --bin sc -- forge-trust --import <path>... --confirm <fingerprint>...
                                              # adopt up to 32 verified checkpoints oldest-first (ADR-0072)
cargo run --bin sc -- forge list              # print JSON schemas of all 18 forge tools
cargo run --bin sc -- forge <tool> [json | -] # call one forge tool (default "{}"; `-` reads ≤64 KiB stdin):
                                              # read: events, pulls, pull, status, trust_status, private_tip
                                              # write: private_review, set_status
                                              # private pulls (needs SC_FORGE_REVIEW absolute path):
                                              #   read: private_pulls, private_report, private_pull
                                              #   write: private_open, private_check, private_update,
                                              #          private_comment, private_verdict, private_close,
                                              #          private_merge (P55–P59, ADR-0073..0077)
cargo run --bin sc -- forge-worker [--once] [--interval 15] [--takeover-after 900]
                                              # dedicated encrypted-check worker loop for open private
                                              # pulls (P59, ADR-0077; --interval 1..=3600,
                                              # --takeover-after 1..=86400; --once exits after one pass
                                              # and never takes over abandoned claims)
cargo run --bin sc -- forge-signer --policy <file.json> [--identity <key>] [<pull>]
                                              # Linux + Docker: merge one open pull itself, run the
                                              # file's check (context, image, command, seconds, optional
                                              # profile) in the sandbox on exactly that tree, sign and
                                              # deliver the result (ADR-0080). Without <pull>: print the
                                              # sc_signed_checks entry. Exit 0 = a result was recorded
                                              # (read check.state), else none was confirmed. Needs
                                              # SC_FORGE_REPO and SC_FORGE_TOKEN
cargo run -p scl-forge --example rehearse_approval -- new-key <file> <login>
cargo run -p scl-forge --example rehearse_approval -- sign <file> <login> approve|reject <public-url>
                                              # rehearsal only, on a disposable forge: a software key that
                                              # signs like a security key (ADR-0081). `sign` reads the answer
                                              # of GET /sc/approvals?pull=N and prints the body to POST there
cargo run --bin sc -- mcp [--allow-write] [--private-pulls] [--allow-checks]
                                              # JSON-RPC 2.0 MCP stdio server over SC_FORGE_REPO
                                              # (read-only by default; --allow-checks requires both
                                              # --allow-write and --private-pulls; ADR-0061, P54–P56)
cargo run --bin sc -- remote add <name> sc+git::<git-url> [--allow-private-branches]
                                              # bucket remote stored INSIDE a Git repository as
                                              # refs/sc/* (P39, ADR-0060); <git-url> is https://,
                                              # http://, ssh://, file:///abs, scp-form
                                              # (git@host:o/r.git) or an absolute path. `sc+git:`
                                              # is a reserved prefix (only `sc+git::<url>` parses),
                                              # `--git` is an error on it, no password in the URL
                                              # (use git's credential helper / ssh agent; any
                                              # userinfo on an http(s) URL is refused), SC_GIT
                                              # overrides the git binary. `clone sc+git::<url> <dst>
                                              # [--allow-private-branches]` takes the same URL and
                                              # sets the opt-in on `origin`. Pushing a PRIVATE
                                              # branch needs --allow-private-branches (its name,
                                              # recipient ids and sizes become readable by everyone
                                              # who can read the repo, ciphertext stays after a
                                              # revoke); it refuses before any upload without it.
                                              # `sc remote set <name> --allow-private-branches`
                                              # (or --no-allow-private-branches) changes an
                                              # existing remote.
                                              # Protected paths and secrets need no opt-in. A plain
                                              # `git clone` of the repo never fetches refs/sc/*;
                                              # `git ls-remote` lists them; the same repo can also
                                              # hold a `--git` mirror of public branches. Anyone
                                              # with push to the repo holds bucket put + delete;
                                              # deleting a ref is not erasure. `remote compact`
                                              # and `serve --store` work (below);
                                              # clone --filter refused as for any bucket. Works on
                                              # GitHub (slow: one HTTPS round trip per git call)
cargo run --bin sc -- remote compact <name> [--dry-run] [--prune-expire 24h] [--allow-short-grace]
                                              # bucket remotes only (#216, ADR-0057): merge small
                                              # packs behind one manifest CAS, then delete log
                                              # entries, checkpoints and packs nothing names that
                                              # are older than --prune-expire (same flag and default
                                              # as `sc gc`; keep it well above any push's duration).
                                              # Needs bucket list + delete rights. --dry-run prints
                                              # the plan and writes nothing, but still downloads
                                              # and decodes every candidate pack (S3 egress). Safe beside live
                                              # pushes/fetches within --prune-expire (a writer
                                              # stalled longer than that between uploading a pack
                                              # and committing it can lose the pack); run one at a time. A --prune-expire under 1h is refused
                                              # unless --allow-short-grace (only with no pushes
                                              # or fetches running). On a versioned S3
                                              # bucket deletes only add delete markers (add a
                                              # noncurrent-version lifecycle rule). Relieves the
                                              # 65536-pack checkpoint cap (not the ref cap).
                                              # On `sc+git::` (ADR-0057 addendum) a Git host has no
                                              # trustworthy object age, so the age is counted from
                                              # the compactor's first sighting of each pack and
                                              # checkpoint (refs/sc/compact/sightings): the first
                                              # run deletes nothing it did not already see, a later
                                              # one at least --prune-expire on may (with a zero
                                              # grace a first sighting is immediately old). Run it
                                              # from ONE host (clocks); a malformed record blocks
                                              # the run (delete that ref to start over). Every
                                              # pusher holds delete there; deleting a ref is not
                                              # erasure
cargo run --bin sc -- serve --http <addr> <home> --store sc+wal://<dir>|sc+s3://<bucket>/<prefix>
                                              # serve a bucket remote over sc+http(s):// (P36c):
                                              # all content lives in the bucket (instance is
                                              # disposable); <home> still needs `.sc/` for tokens,
                                              # the TLS identity and scratch space
cargo run --bin sc -- serve --http <addr> <home> --store sc+git::<git-url> [--allow-private-branches]
                                              # the same in front of a Git repository (ADR-0060):
                                              # git must authenticate WITHOUT prompting (ssh agent,
                                              # key without passphrase, credential helper). Without
                                              # --allow-private-branches (refused for any other
                                              # store) the server refuses every private-branch
                                              # object and a ref at a manifest before anything
                                              # reaches the host; only the operator can lift it.
                                              # The git cache lives under <home>/.sc/tmp/, locked
                                              # while a session lives; a start reaps caches whose
                                              # lock is free (unix, one host, not NFS). Every
                                              # fetch runs under a download watchdog (disk per
                                              # fetch; 120 s no-progress deadline); serve mode
                                              # runs git under a /bin/sh group leader and kills
                                              # its group when the fetch ends (no `kill` program
                                              # needed)
bash demo/run_git_carrier_demo.sh             # sc+git:: proof (P39): a bare Git repo as the host;
                                              # protected path + secret + private branch pushed
                                              # (private branch refused without the opt-in), plain
                                              # `git clone` sees no refs/sc, keyless clone sees
                                              # `(private, no access)` and no plaintext, keyed
                                              # clone reads all, public main also mirrored as a
                                              # normal Git branch; `remote compact` twice a grace
                                              # window apart shrinks refs/sc/* (the first run
                                              # deletes nothing) and the clones after it still
                                              # read; second leg against sc-forge;
                                              # no sc-git-bucket-* temp leftovers
bash demo/run_http_remote_demo.sh             # sc-native HTTP transport proof (P26): real
                                              # loopback TCP (no shim, unlike ssh://), clone +
                                              # push + fetch over sc+http://, a signed ~1 MiB
                                              # blob byte-for-byte, zero .sc/tmp residue
cargo run --bin sc -- clone --filter <prefix…> <src> <dst>   # partial clone (P27): fetch
                                              # ONLY objects reachable under these path
                                              # prefixes; writes .sc/promisor + .sc/sparse to
                                              # the same prefixes; not supported over a
                                              # git-bridge remote
cargo run --bin sc -- clone --filter blob:limit=<size> [--filter <prefix…>] [--lazy] <src> <dst>
                                              # blob-size partial clone (ADR-0055, #217):
                                              # <size> is bytes or a KiB/MiB/GiB suffix; blobs of
                                              # AT LEAST that size that no ref tip reaches are
                                              # left out (old revisions of large files), every tip
                                              # and the checkout stay complete; blob:limit=0 = no
                                              # blobs beyond the tips. `blob:` is reserved in
                                              # --filter (blob:none is an error), once only; a
                                              # limit above 1 GiB is an error.
                                              # Server-evaluated: wire v6, upgrade both sides.
                                              # Repair: `sc backfill <file>`, a lazy fill, or
                                              # `backfill --all`. A later `sc fetch` from the
                                              # origin sends the recorded limit (tips stay
                                              # complete); `sc fetch --no-blob-limit` sends none
                                              # for that one fetch. No object-count limit.
cargo run --bin sc -- backfill <prefix…>      # widen a partial clone: fetch objects under
                                              # these prefixes from the promisor origin and
                                              # widen .sc/promisor; errors if this repo isn't
                                              # a partial clone (P27)
cargo run --bin sc -- backfill --all          # fetch EVERY remaining object (no prefix
                                              # restriction), verify the closure is complete,
                                              # then remove .sc/promisor — this repo becomes a
                                              # genuine full clone and merge/pick/rebase/ws
                                              # fork/harvest/sc work/export/sparse disable all
                                              # work again (P27 final review I2)
cargo run --bin sc -- clone --filter <prefix…> --lazy <src> <dst>
                                              # lazy partial clone (P37): also writes
                                              # .sc/promisor-lazy so `sc cat` may fetch missing
                                              # trees/blobs by object id; requires --filter
cargo run --bin sc -- backfill --lazy [prefix…]
                                              # mark an existing partial clone lazy (P37); with
                                              # prefixes, also backfills them; conflicts --all
cargo run --bin sc -- cat <ref>:<path>        # print one file as of a ref (P37; <ref> is a branch
                                              # or remote-tracking ref like origin/main, not HEAD). On a lazy
                                              # partial clone fetches only the absent trees and
                                              # the blob on that path (one GetObjects round trip
                                              # per level). SC_OFFLINE=1 forces the gap error.
                                              # Refuses protected paths and private branches
bash demo/run_lazy_fetch_demo.sh              # by-id fetch proof (P37a): cat of one path adds
                                              # exactly 3 objects (2 trees + blob), the sibling
                                              # stays unfetched, offline/non-lazy keep the gap
                                              # error, and a read-only sc+http server answers
                                              # GetObjects
bash demo/run_blob_limit_demo.sh              # blob-size filter proof (ADR-0055): old large
                                              # blob left out, tip checkout whole, verify/gc/
                                              # push fine, --lazy, prefix+limit, backfill repair,
                                              # a later fetch keeps the limit unless --no-blob-limit
bash demo/run_partial_clone_demo.sh           # partial clone proof (P27): sc clone --filter
                                              # src/ fetches fewer objects than a full clone
                                              # (object-store count + sc verify's gap report);
                                              # docs/lib/ never fetched or materialized; a
                                              # src/ edit committed+pushed from the partial
                                              # clone lands cleanly (full re-clone sees the
                                              # edit AND byte-identical docs/lib); sc backfill
                                              # docs/ shrinks the gap count; sc gc succeeds and
                                              # preserves everything; run twice
bash demo/run_limits_demo.sh                  # listener-limits proof (P31): --max-connections
                                              # busy shed and slot reuse; --timeout and
                                              # --max-pack-size are accepted (timeout expiry
                                              # itself is unit-tested, not shown here)
bash demo/run_http_auth_demo.sh               # sc+http access-control proof (P29): a no-token
                                              # clone is rejected with an authentication error,
                                              # an ro-token clone reads but its push is rejected
                                              # read-only, an rw-token push lands and a later
                                              # ro-token clone sees it, an unjustified 0.0.0.0
                                              # bind is refused while --allow-public opens it
                                              # deliberately, zero .sc/tmp residue anywhere
cargo run --bin sc -- serve --http <addr> <path> --tls [--tls-cert <pem> --tls-key <pem>]
                                              # TLS listener (P32): sc+https://; auto-mints a
                                              # self-signed identity into .sc/serve-tls/ (key
                                              # 0600, key-is-identity) unless PEM given; banner
                                              # prints the SPKI fingerprint; NB gate change:
                                              # tokens justify a non-loopback bind ONLY with
                                              # --tls now — plaintext public needs
                                              # --allow-public (or --read-only)
cargo run --bin sc -- serve fingerprint [<path>]   # print (minting if absent) the serve-TLS
                                              # SPKI fingerprint (sha256:<hex>); needs a repo
                                              # (.sc/) — found from the cwd, or <path>
cargo run --bin sc -- clone sc+https://host[:port]/repo <dst>   # TLS clone (P32); accept-new
                                              # TOFU: first connect pins into
                                              # $XDG_CONFIG_HOME/sc/known_hosts, else
                                              # ~/.config/sc/known_hosts (SC_HTTPS_KNOWN_HOSTS
                                              # overrides), mismatch always hard-fails;
                                              # SC_HTTPS_FINGERPRINT=<sha256:hex> pre-pins (CI),
                                              # SC_HTTPS_STRICT=1 refuses unknown hosts;
                                              # SC_HTTPS_CA_FILE=<pem> | SC_HTTPS_CA=system validate the
                                              # chain, dates and name against a CA instead of
                                              # pinning (no pin file read/written; ADR-0054);
                                              # remote add/fetch/push accept the same URL form
cargo run --bin sc -- tls list [--json]       # pins in the known_hosts file (ADR-0053)
cargo run --bin sc -- tls forget <host[:port]>   # drop the pins for a host and port (port defaults to 8730;
                                              # changed server key); a later
                                              # accept-new connect (no SC_HTTPS_STRICT, no
                                              # SC_HTTPS_FINGERPRINT) re-pins; errors if nothing
                                              # was pinned
cargo run --bin sc -- tls pin <host[:port]> <sha256:hex>   # pin without connecting (replaces)
cargo run --bin sc -- tls path                # the pin file in effect
bash demo/run_tls_demo.sh                     # sc+https proof (P32): TLS round trip w/ signed
                                              # chunked blob, TOFU pin/mismatch/strict/pre-pin,
                                              # tightened plaintext gate — run twice
bash demo/run_private_branch_demo.sh          # private branch proof (P34): alice stages an
                                              # embargoed fix on a private branch, keeps it
                                              # current by merging main IN; a keyless clone gets
                                              # ciphertext + a name marker only (content/paths/
                                              # message opaque, every read surface refuses);
                                              # grant admits bob, revoke rotates the KEK so a
                                              # post-revoke clone can't open it while bob's pre-
                                              # revoke clone still can (rotation ≠ erasure);
                                              # private→public integration + git export refuse;
                                              # publish flips it public atomically — run twice,
                                              # zero residue
```

