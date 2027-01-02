//! `sc` — the src-control CLI.
//!
//! The headline command is `sc demo`, which spins up N in-memory agent
//! worktrees in parallel, has each edit and check out independently, tears
//! everything down, and proves no residual files remain on disk.

mod agent;
mod forge;
mod sandbox;
#[cfg(unix)]
mod signer;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use scl_core::{Backend, FileMode, SpillPolicy, Store, StoreConfig};
use scl_repo::signatures::{PublicTrustConfig, SignerError, SignersSection};
use scl_vfs::Repo;

#[derive(clap::Args)]
struct WorkspaceSecrets {
    /// Inject all registered secrets into the environment unless --secrets-fd is set.
    #[arg(long)]
    with_secrets: bool,
    /// Unix descriptor (3..=1023) for explicitly selected secrets only.
    #[arg(long, requires_all = ["with_secrets", "secret"])]
    secrets_fd: Option<i32>,
    /// Repeat for each grant. Use INDEX:NAME for work (1-based), NAME for ws run.
    /// Agents without grants receive EOF.
    #[arg(long, requires = "secrets_fd")]
    secret: Vec<String>,
}

#[derive(Parser)]
#[command(name = "sc", version, about = "src-control: in-memory agent worktrees")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run and review a pinned batch of isolated agent proposals.
    Agent(agent::Args),
    /// Verify a sandbox receipt against a trusted scl-sig key before reading its output.
    VerifyExecution {
        receipt: PathBuf,
        #[arg(long)]
        signer: String,
    },
    /// Stream repository events as JSON lines using SC_FORGE_REPO and SC_FORGE_TOKEN.
    Watch {
        /// Follow a local agent plan instead of the forge feed.
        #[arg(long, conflicts_with = "after")]
        plan: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        after: u64,
        /// Return the current page without waiting.
        #[arg(long)]
        once: bool,
    },
    /// Show or enroll trusted history for SC_FORGE_REPO. Use empty only for a new store.
    #[command(group(clap::ArgGroup::new("bundle")
        .args(["export", "compare", "import"])
        .conflicts_with_all(["status", "json", "pin", "signer", "rotate_from", "recover_from"])))]
    ForgeTrust {
        /// Independently verified attestation ID, or empty for the first publisher.
        #[arg(long)]
        pin: Option<String>,
        /// Authorized public signing key (repeat for multiple publishers).
        #[arg(long)]
        signer: Vec<String>,
        /// Replace all publishers at this exact local pin. Add --pin NEW to adopt a rotation.
        #[arg(long, requires = "signer", conflicts_with = "recover_from")]
        rotate_from: Option<String>,
        /// List local publishers and verify the remote without advancing the pin.
        #[arg(long, conflicts_with_all = ["pin", "signer", "rotate_from", "recover_from"])]
        status: bool,
        /// Emit verified status as JSON.
        #[arg(long, requires = "status")]
        json: bool,
        /// Write a new checkpoint file and print its fingerprint for independent confirmation.
        #[arg(long)]
        export: Option<PathBuf>,
        /// Check a peer checkpoint against the same remote history without saving.
        #[arg(long)]
        compare: Option<PathBuf>,
        /// Adopt checkpoints oldest first, including each missed rotation (repeatable).
        #[arg(long, requires = "confirm")]
        import: Vec<PathBuf>,
        /// Independently authenticated fingerprint for each --import in the same order.
        #[arg(long, requires = "import", conflicts_with_all = ["export", "compare"])]
        confirm: Vec<String>,
        /// Confirm the full current local pin before accepting a restored backup.
        #[arg(long, requires = "pin", conflicts_with = "signer")]
        recover_from: Option<String>,
    },
    /// Inspect a stopped forge's native repository and plan compaction.
    ForgeStorage {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        repo_id: std::num::NonZeroU64,
        /// Merge small packs and sweep aged debris after taking a stopped backup.
        #[arg(long)]
        apply: bool,
    },
    /// Call a forge tool with a JSON object. Use "list" for schemas.
    Forge {
        tool: String,
        #[arg(default_value = "{}")]
        arguments: String,
    },
    /// Run pinned checks for open private pulls as a trusted worker.
    ForgeWorker {
        /// Check what is waiting now, then exit. Never takes over a claim.
        #[arg(long)]
        once: bool,
        /// Seconds between looks at the forge.
        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..=3600))]
        interval: u64,
        /// Seconds before another worker's unchanged claim counts as abandoned.
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..=86400))]
        takeover_after: u64,
    },
    /// Run the host's own check on what a pull request would merge and sign the result (Linux).
    /// Without a number, print the entry for the branch rule's sc_signed_checks.
    #[cfg(unix)]
    ForgeSigner {
        /// JSON file on this host: context, image, command, seconds and optional profile.
        #[arg(long)]
        policy: PathBuf,
        /// V2 identity whose signing key the branch rule pins.
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Open pull request in SC_FORGE_REPO.
        pull: Option<std::num::NonZeroU64>,
    },
    /// Serve repository tools over MCP stdio (read-only by default).
    Mcp {
        #[arg(long)]
        allow_write: bool,
        /// Allow this client to see decrypted private pull content.
        #[arg(long)]
        private_pulls: bool,
        /// Allow executing the pinned private pull check in local Docker.
        #[arg(long, requires_all=["allow_write","private_pulls"])]
        allow_checks: bool,
    },
    /// Spin up N parallel in-memory agent worktrees, edit + checkout each, then
    /// tear down and verify zero residual files on disk.
    Demo(DemoArgs),
    /// Import a Git repo's HEAD into the store and print a summary.
    Import {
        /// Path to a Git repository.
        #[arg(long)]
        repo: PathBuf,
    },
    /// Generate a v2 identity (private file written to disk 0600): a single
    /// seed deriving both an X25519 encryption key and an Ed25519 signing key.
    Keygen {
        /// Where to write the private identity (default: ~/.sc/identity).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Phase 2 proof: add a committed secret, deny an unauthorized context,
    /// decrypt + inject in an authorized one, then grant — all in RAM.
    SecretDemo(SecretDemoArgs),
    /// Create a new persistent repo (.sc/) in the current directory.
    Init,
    /// Snapshot the working tree as a commit on the current branch.
    Commit {
        #[arg(short, long)]
        message: String,
        /// Author recorded on the snapshot (default: $SC_AUTHOR, then the OS
        /// username).
        #[arg(long)]
        author: Option<String>,
        /// Sign the resulting commit with your identity's signing key
        /// (requires a v2 identity; see `sc keygen`).
        #[arg(long)]
        sign: bool,
        /// Identity file for --sign (default ~/.sc/identity or $SC_IDENTITY).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Replace the tip commit with one built from the current working tree.
    /// Parents are kept from the tip (merge and root commits amend
    /// naturally); the message is kept unless `-m` overrides it. Refuses
    /// while unborn or while a merge/pick/rebase is in progress.
    Amend {
        /// New message; omit to keep the tip's existing message.
        #[arg(short, long)]
        message: Option<String>,
        /// Author recorded on the amended snapshot (default: $SC_AUTHOR,
        /// then the OS username).
        #[arg(long)]
        author: Option<String>,
        /// Sign the resulting commit with your identity's signing key
        /// (requires a v2 identity; see `sc keygen`).
        #[arg(long)]
        sign: bool,
        /// Identity file for --sign (default ~/.sc/identity or $SC_IDENTITY).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Show working-tree changes against HEAD.
    Status {
        /// Emit machine-readable JSON instead of the human listing.
        #[arg(long)]
        json: bool,
        /// Recipient identity — required when the current branch is private
        /// (default `--identity`/`SC_IDENTITY`/`~/.sc/identity`).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Show line-level working-tree changes against HEAD (unified diff).
    Diff {
        /// Recipient identity — required when the current branch is private
        /// (default `--identity`/`SC_IDENTITY`/`~/.sc/identity`).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Show commit history from HEAD.
    Log {
        /// Emit machine-readable JSON instead of the human listing.
        #[arg(long)]
        json: bool,
        /// Recipient identity — required when the current branch is private
        /// (default `--identity`/`SC_IDENTITY`/`~/.sc/identity`).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Create a new branch at the current tip (add --private to seal it to a
    /// recipient set, ADR-0044), or manage private branches via subcommands.
    #[command(args_conflicts_with_subcommands = true)]
    Branch {
        #[command(subcommand)]
        op: Option<BranchOp>,
        /// Branch name to create.
        name: Option<String>,
        /// Create a PRIVATE branch: commits/trees/blobs sealed to the
        /// recipient set; opaque to everyone else until `sc branch publish`.
        #[arg(long, requires = "name")]
        private: bool,
        /// Recipient names (from `.sc/recipients.toml`) to seal the branch
        /// to. The creator's identity is always wrapped in; so is the
        /// configured escrow set.
        #[arg(long, value_delimiter = ',', requires = "private")]
        to: Vec<String>,
        /// Creator identity for --private (default
        /// `--identity`/`SC_IDENTITY`/`~/.sc/identity`).
        #[arg(long, requires = "private")]
        identity: Option<PathBuf>,
    },
    /// Switch HEAD to a branch and materialize it. Protected files decrypt when
    /// the resolved identity is a recipient, and are skipped otherwise.
    Switch {
        name: String,
        /// Identity file for decrypting protected files (default
        /// `--identity`/`SC_IDENTITY`/`~/.sc/identity`). Missing file → protected
        /// files are simply skipped.
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Committed-secret operations.
    Secret {
        #[command(subcommand)]
        op: SecretOp,
    },
    /// Merge a branch into the current branch (or fast-forward).
    ///
    /// On conflicts this command prints the conflicted files and exits 1 — the
    /// working tree is left with conflict markers and a merge in progress, so
    /// `sc merge x && sc commit` cannot commit the markers. Resolve, then
    /// `sc commit` (or `sc merge --abort`).
    Merge {
        /// Branch to merge in.
        branch: Option<String>,
        /// Abandon an in-progress merge and restore the working tree. When given,
        /// the BRANCH argument is ignored. On a private branch it needs
        /// `--identity` (the tip is sealed).
        #[arg(long)]
        abort: bool,
        /// Author recorded on the merge snapshot (default: $SC_AUTHOR, then the
        /// OS username).
        #[arg(long)]
        author: Option<String>,
        /// Identity key to decrypt protected paths that diverged in content on
        /// both sides (ciphertext-id fast paths need no identity at all), and
        /// to open a private branch.
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Replay one commit from another branch onto the current branch.
    ///
    /// On conflicts this behaves like `sc merge`: markers + a pick in
    /// progress are left on disk (exit 1), resolve then `sc commit`.
    CherryPick {
        /// Branch or remote-tracking ref whose tip commit to pick.
        #[arg(value_name = "ref", conflicts_with = "abort")]
        refname: Option<String>,
        /// Abandon an in-progress cherry-pick and restore the working tree.
        #[arg(long, conflicts_with_all = ["refname", "mainline"])]
        abort: bool,
        /// Replay a merge commit relative to its Nth parent (1-based); required
        /// when the picked commit is a merge, refused otherwise.
        #[arg(long)]
        mainline: Option<u32>,
        /// Commit author (default $SC_AUTHOR, then the OS username).
        #[arg(long)]
        author: Option<String>,
        /// Identity key to decrypt protected paths that diverged in content on
        /// both sides (ciphertext-id fast paths need no identity at all).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Replay the current branch's commits onto another branch's tip.
    ///
    /// A conflict STOPS the rebase (exit 1): P4-style markers are left on
    /// disk and the branch ref does not move — resolve then
    /// `sc rebase --continue`, or `sc rebase --abort` to give up and restore
    /// the pre-rebase tree. A resumed rebase (any number of stops) still
    /// collapses into a single `sc undo`-able operation.
    Rebase {
        /// Branch or remote-tracking ref to rebase onto.
        target: Option<String>,
        /// Resume a stopped rebase after resolving conflicts.
        #[arg(long, conflicts_with = "target")]
        r#continue: bool,
        /// Abandon a stopped rebase; restores the pre-rebase working tree.
        #[arg(long, conflicts_with_all = ["target", "continue"])]
        abort: bool,
        /// Commit author (default $SC_AUTHOR, then the OS username).
        #[arg(long)]
        author: Option<String>,
        /// Identity key to decrypt protected paths that diverged in content on
        /// both sides (ciphertext-id fast paths need no identity at all).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// List conflicts for the in-progress operation, or show one path's versions.
    Conflicts {
        /// A path to show base/ours/theirs for; omit to list all conflicts.
        path: Option<String>,
        /// Identity for protected-path decryption.
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Emit machine-readable JSON instead of the human listing.
        #[arg(long)]
        json: bool,
    },
    /// Resolve conflicted paths to one side without editing markers.
    Resolve {
        /// Take our side of the conflict.
        #[arg(long, conflicts_with = "theirs")]
        ours: bool,
        /// Take their side of the conflict.
        #[arg(long)]
        theirs: bool,
        /// Paths to resolve.
        #[arg(required = true)]
        paths: Vec<String>,
        /// Identity for protected-path decryption.
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Scan the working tree for plaintext secrets without committing.
    Scan,
    /// Decrypt authorized secrets, inject them, and run a command.
    ///
    /// Injected secrets are visible to the child and any same-user process,
    /// crash dump, or shell wrapper — an authorized local-process boundary,
    /// not isolation.
    ///
    /// With `--secrets-fd N` the secrets stay out of the environment: they
    /// arrive on file descriptor N as NUL-terminated NAME=VALUE records (read
    /// to EOF), and SC_SECRETS_FD=N names it.
    Run {
        /// Identity file (default ~/.sc/identity or $SC_IDENTITY).
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Hand the secrets to the command on this file descriptor (3 to
        /// 1023) instead of in its environment. Unix only.
        #[arg(long, value_name = "FD")]
        secrets_fd: Option<i32>,
        /// Command and args after `--`.
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Fork N agent workspaces from HEAD, run a command in each, and harvest
    /// changed workspaces to `<name>-<i>` branches.
    Work {
        /// Number of workspaces to fork.
        #[arg(long, default_value_t = 2)]
        agents: usize,
        /// For trusted private agents, repeat the identity's recipient ID once
        /// per checkout. Sealed output branches go only to this recipient.
        #[arg(long)]
        private_recipient: Vec<String>,
        /// Branch/label base name (branches are `<name>-1..N`).
        #[arg(long, default_value = "work")]
        name: String,
        /// Memory budget for the session's shared object cache, in MiB.
        #[arg(long)]
        budget_mb: Option<usize>,
        #[command(flatten)]
        secrets: WorkspaceSecrets,
        /// Identity file (protected-path checkout and --with-secrets;
        /// default ~/.sc/identity or $SC_IDENTITY).
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Commit author for harvested branches (default $SC_AUTHOR, then the
        /// OS username).
        #[arg(long)]
        author: Option<String>,
        /// Agent command and args after `--`.
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Check workspace locations and report recovery steps.
    Doctor,
    /// Manage a durable `sc ws` session: workspaces forked from HEAD that
    /// survive the process exiting (unlike `sc work`'s one-shot session).
    Ws {
        #[command(subcommand)]
        op: WsOp,
    },
    /// Clone a repo (local path, `ssh://`, `sc+http(s)://`, `sc+wal://`/`sc+s3://`,
    /// `sc+git::<git-url>`, `sc+forge::https://host/owner/repo` or Git URL) into a new directory.
    Clone {
        src: String,
        dst: PathBuf,
        /// Force cloning via the system-git mirror bridge. Unambiguous git
        /// URL forms (https/http, scp-style `git@host:path`, file://) are
        /// auto-detected and need no flag; `--git` is only required for
        /// `ssh://` git hosts, because bare `ssh://` already means an
        /// sc-native remote (ADR-0022/ADR-0028).
        #[arg(long)]
        git: bool,
        /// Partial clone (P27): only fetch objects under this path prefix
        /// (repeatable). Writes `.sc/promisor` + `.sc/sparse`; missing
        /// objects can later be pulled in with `sc backfill`. Also accepts
        /// `blob:limit=<size>` (bytes, or a KiB/MiB/GiB suffix; ADR-0055),
        /// once: blobs of at least that size are left out unless a ref tip
        /// reaches them, so old versions of large files stay on the server.
        /// `blob:` is reserved (a prefix cannot start with it); `blob:limit=0`
        /// leaves out every blob no tip reaches. Not supported over a
        /// git-bridge remote.
        #[arg(long)]
        filter: Vec<String>,
        /// Mark the partial clone lazy (P37): `sc cat` may fetch the trees
        /// and blobs it needs from the promisor remote by object id, instead
        /// of failing with a gap error. `SC_OFFLINE=1` turns it off per
        /// process. Requires `--filter`.
        #[arg(long, requires = "filter")]
        lazy: bool,
        /// Leave transcript objects (P30) out of this transfer: the server
        /// still sends them, the client hash-checks and discards them, so
        /// this transfer writes none and indexes none. Per command, not
        /// remembered by the clone; a later plain fetch brings them in.
        /// Does nothing for git remotes, which carry no transcripts.
        #[arg(long)]
        no_transcripts: bool,
        /// Let `origin` receive private branches (`sc+git::` or `sc+forge::`): pushing one
        /// makes its name, recipient ids and sizes readable by everyone who
        /// can read the repository, and the ciphertext stays there after
        /// any later revoke.
        #[arg(long)]
        allow_private_branches: bool,
    },
    /// Serve a repo to a remote `sc` client, either over stdin/stdout
    /// (invoked by `ssh` for ssh:// remotes) or over TCP (`sc+http://`
    /// remotes, P26), or manage `.sc/serve-tokens.toml` access tokens
    /// (P29). Exactly one of `--stdio`/`--http` is required unless a
    /// `token` subcommand is given.
    #[command(args_conflicts_with_subcommands = true)]
    Serve {
        /// Manage `.sc/serve-tokens.toml` access tokens (`sc serve token
        /// add/remove/list`).
        #[command(subcommand)]
        sub: Option<ServeSub>,
        /// Speak the wire protocol on stdin/stdout.
        #[arg(long)]
        stdio: bool,
        /// Listen on this address (e.g. `0.0.0.0:8730`) and speak the wire
        /// protocol to each `sc+http://` client over TCP, thread-per-connection.
        #[arg(long)]
        http: Option<String>,
        /// Reject all mutating verbs (server-wide read-only floor),
        /// regardless of any token's own scope.
        #[arg(long)]
        read_only: bool,
        /// Permit a non-loopback bind with no configured access tokens
        /// (open public read/write). Without this or `--read-only` or a
        /// configured token, binding a non-loopback address is refused.
        #[arg(long)]
        allow_public: bool,
        /// Maximum concurrent connections (`--http` only); 0 = unlimited.
        /// Default 32 (git-daemon parity). At the limit new connections get an
        /// immediate busy status and close. (P31)
        #[arg(long)]
        max_connections: Option<u32>,
        /// Session idle timeout in seconds (`--http` only); 0 = disabled.
        /// Default 300. A connection making zero-byte progress for this long is
        /// dropped. (P31)
        #[arg(long)]
        timeout: Option<u64>,
        /// Maximum incoming pack size in bytes (both --http and --stdio);
        /// 0 = unlimited. Default 16 GiB. Must be at least the max object
        /// size (default 256 MiB) when non-zero. (P31)
        #[arg(long)]
        max_pack_size: Option<u64>,
        /// Per-connection budget over everything a peer makes the server
        /// write (every PutObject, structural objects included, plus per
        /// PutPack the larger of its spool bytes and the decoded bytes held):
        /// bytes, or a number with a KiB/MiB/GiB suffix (both --http and
        /// --stdio). Exceeding it replies an error and closes the
        /// connection; reads are not budgeted. Default: --max-pack-size (16
        /// GiB if unlimited) plus the max object size. Must be greater than
        /// zero, at least the max object size, and at least --max-pack-size
        /// (a nonzero one). (#233)
        #[arg(long, value_name = "SIZE")]
        max_conn_bytes: Option<String>,
        /// Largest single object accepted from a peer: bytes, or a number
        /// with a KiB/MiB/GiB suffix. Default 256MiB, range 2MiB to 1GiB;
        /// out-of-range values are refused at startup, never clamped. Clients
        /// set it with `SC_MAX_OBJECT_SIZE`. Each receiver applies its own
        /// cap, so a larger object fails at whichever side is receiving it.
        /// (#213)
        #[arg(long, value_name = "SIZE")]
        max_object_size: Option<String>,
        /// Serve TLS (`sc+https://`): auto-mints a self-signed identity into
        /// `.sc/serve-tls/` unless --tls-cert/--tls-key supply a PEM pair.
        /// `--http` only. (P32)
        #[arg(long)]
        tls: bool,
        /// PEM certificate chain for --tls; must be given together with
        /// --tls-key (enforced in run_serve, not by clap).
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// PEM private key for --tls; must be given together with
        /// --tls-cert (enforced in run_serve, not by clap).
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Serve a bucket WAL remote (`sc+wal://…`, `sc+s3://…` or
        /// `sc+git::<git-url>`) instead of this repo's own object store (P36c).
        /// `<path>` remains the serve home: its `.sc/` still provides access
        /// tokens, the TLS identity, and scratch space — but all served content
        /// lives in the bucket, making this instance disposable. A `sc+git::`
        /// store needs git to authenticate without prompting (ssh agent, a key
        /// without a passphrase, or a credential helper): a daemon cannot answer
        /// a prompt.
        #[arg(long)]
        store: Option<String>,
        /// Accept private branches into a `sc+git::` store (`--store` only).
        /// Without it the server refuses every private-branch object and ref
        /// before anything reaches the Git host: the host shows the branch
        /// name, recipient ids and sizes to everyone who can read the
        /// repository and keeps the ciphertext after any later revoke. The
        /// opt-in is the operator's, never a client's. (ADR-0060)
        #[arg(long)]
        allow_private_branches: bool,
        /// Repo root to serve (the directory containing `.sc/`). Required
        /// unless a `token`/`fingerprint` subcommand is used.
        path: Option<PathBuf>,
    },
    /// Manage remotes.
    Remote {
        #[command(subcommand)]
        op: RemoteOp,
    },
    /// Fetch objects + branch tips from a remote into remote-tracking refs.
    Fetch {
        #[arg(default_value = "origin")]
        remote: String,
        /// Leave transcript objects (P30) out of this fetch: the server
        /// still sends them, the client hash-checks and discards them, so
        /// this fetch writes none and indexes none (a new signature over a
        /// transcript you already hold is dropped too). Per command, not
        /// remembered; a later plain fetch brings them in. Does nothing for
        /// git remotes, which carry no transcripts.
        #[arg(long)]
        no_transcripts: bool,
        /// A clone made with `--filter blob:limit=<size>` sends that limit on
        /// every fetch from its origin, so blobs of at least that size that no fetched tip
        /// reaches arrive as gaps (tips stay complete). This switch sends no
        /// limit for this one fetch: history arrives in full. Per command,
        /// not remembered; the recorded limit stays. Does nothing for a clone
        /// without a limit.
        #[arg(long)]
        no_blob_limit: bool,
    },
    /// Push the current branch to a remote (fast-forward-only).
    Push {
        #[arg(default_value = "origin")]
        remote: String,
        /// For git remotes: allow pushing protected ciphertext and dropping secrets.
        #[arg(long)]
        include_encrypted: bool,
        /// Do not send transcript objects (P30) or their signatures. Sealed
        /// bodies stay sealed either way; snapshots still transfer. Does
        /// nothing for git remotes, which never carry transcripts.
        #[arg(long)]
        no_transcripts: bool,
    },
    /// Protect a path prefix: files under it are encrypted for the named
    /// recipients on commit (randomized sealing since P33, ADR-0043; ciphertext
    /// from before P33 stays equality-confirmable, ADR-0014). With `--list` (or
    /// no prefix), list the rules. For low-entropy secrets (API keys, `.env`
    /// files, credentials), prefer `sc secret` instead.
    Protect {
        /// Path prefix to protect (e.g. `secret/`). Omit to list.
        prefix: Option<String>,
        /// Recipient names (from `.sc/recipients.toml`).
        #[arg(long, value_delimiter = ',')]
        to: Vec<String>,
        /// List protected prefixes instead of adding one.
        #[arg(long)]
        list: bool,
        /// Machine-readable output for --list.
        #[arg(long)]
        json: bool,
    },
    /// Grant a recipient read access to an already-protected prefix (policy-only;
    /// no file objects change). Requires your identity to re-wrap the DEK.
    Grant {
        /// The protected path prefix.
        prefix: String,
        /// Recipient names to grant (from `.sc/recipients.toml`).
        #[arg(long, value_delimiter = ',')]
        to: Vec<String>,
        /// Your identity file (must currently be a recipient of the prefix).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Revoke a recipient's access to a protected prefix (by recipient id).
    Revoke {
        /// The protected path prefix.
        prefix: String,
        /// Recipient id to revoke.
        #[arg(long)]
        recipient_id: String,
    },
    /// Garbage-collect: pack reachable objects, prune unreachable ones.
    Gc {
        /// Prune unreachable loose objects older than this (e.g. 24h, 7d).
        #[arg(long, default_value = "24h")]
        prune_expire: String,
    },
    /// Export the current branch's history into a Git repository.
    Export {
        /// Target Git repo path (created bare if absent).
        #[arg(long)]
        to: PathBuf,
        /// Ref to update (default: `refs/heads/<current-branch>`).
        #[arg(long)]
        r#ref: Option<String>,
        /// Allow exporting protected ciphertext and dropping secrets.
        #[arg(long)]
        include_encrypted: bool,
    },
    /// Manage the break-glass escrow recipient (auto-included at seal/protect).
    Escrow {
        #[command(subcommand)]
        op: EscrowOp,
    },
    /// Manage which recipients this clone has accepted (local, never
    /// transferred): a seal refuses to wrap to a key a rule, secret or private
    /// branch lists but you never accepted for it.
    Policy {
        #[command(subcommand)]
        op: PolicyOp,
    },
    /// Re-seal every secret and protected file's wrap list at the tip to the
    /// current recipient + escrow sets, in one undoable commit.
    Rewrap {
        /// Identity able to open the entries being re-wrapped.
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Report what would be re-wrapped without committing.
        #[arg(long)]
        dry_run: bool,
        /// Also re-seal every protected file under a fresh key, so a
        /// recipient revoked earlier cannot open the tip with an old wrap.
        /// Changes ciphertext ids (and the root tree); history is untouched.
        #[arg(long)]
        rotate: bool,
        /// Seal this file or directory again for everyone on its rule, although it
        /// comes from an older release or from a narrower rule that is gone. Check
        /// first that they may all read it (repeatable).
        #[arg(long, value_name = "PATH")]
        allow_unbound: Vec<String>,
        /// Only remove this protected file, which does not belong where it is: it
        /// comes from an older release or a rule that is gone (repeatable).
        #[arg(long, value_name = "PATH", conflicts_with_all = ["dry_run", "rotate", "allow_unbound"])]
        drop_unbound: Vec<String>,
    },
    /// Revert the last operation (run again to redo).
    Undo {
        /// Identity file. Used only to restore a private checkout, or for a switch
        /// onto or off a private branch.
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// List recent operations, newest first.
    Oplog,
    /// Sign a ref's tip snapshot with your identity's signing key.
    Sign {
        /// Branch or remote-tracking ref to sign the tip of.
        r#ref: String,
        /// Identity file (requires a v2 identity; default ~/.sc/identity or
        /// $SC_IDENTITY).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Verify signatures across a ref's full history (all parents, not just
    /// the mainline).
    Verify {
        /// Branch or remote-tracking ref to verify (default: HEAD).
        r#ref: Option<String>,
        /// Exit 1 if any commit in the walked history is not Trusted.
        #[arg(long)]
        require: bool,
    },
    /// Sparse-checkout operations.
    Sparse {
        #[command(subcommand)]
        op: SparseOp,
    },
    /// Manage the `sc+https://` pins in the user-level known_hosts file
    /// (`$XDG_CONFIG_HOME/sc/known_hosts`, or `$SC_HTTPS_KNOWN_HOSTS`).
    Tls {
        #[command(subcommand)]
        op: TlsOp,
    },
    /// Widen a partial clone: fetch objects under these prefixes from the
    /// promisor origin and widen `.sc/promisor` to include them. Errors if
    /// this repo is not a partial clone.
    Backfill {
        /// Path prefixes to backfill (repeatable).
        prefixes: Vec<String>,
        /// Fetch EVERY remaining out-of-filter object (no prefix
        /// restriction) and, once the object closure is verified complete,
        /// remove `.sc/promisor` — this repo becomes a genuine full clone
        /// and merge/pick/rebase/`ws harvest`/`sc work`/export/sparse
        /// disable all work again. Mutually exclusive with `prefixes`
        /// (P27 final review I2).
        #[arg(long, conflicts_with = "lazy")]
        all: bool,
        /// Mark this partial clone lazy (P37): `sc cat` may fetch missing
        /// trees and blobs by object id (`SC_OFFLINE=1` disables it per
        /// process). May be given with no prefixes.
        #[arg(long)]
        lazy: bool,
    },
    /// Print one file as of a ref: `sc cat <ref>:<path>` (P37). On a lazy
    /// partial clone, missing trees and the blob are fetched by object id.
    /// Public content only: protected paths and private branches are refused.
    /// `<ref>` is a branch or remote-tracking ref (`main`, `origin/main`);
    /// `HEAD` is not accepted.
    Cat {
        /// `<ref>:<path>`, e.g. `main:docs/api/guide.md`.
        target: String,
    },
    /// Session transcript operations (P30): attach a sealed agent-session
    /// transcript to a commit, list/inspect them, and sign them.
    Transcript {
        #[command(subcommand)]
        op: TranscriptOp,
    },
}

#[derive(Subcommand)]
enum TranscriptOp {
    /// Seal a transcript file and attach it to a ref's tip snapshot.
    Attach {
        /// Branch or remote-tracking ref whose tip snapshot the transcript
        /// is attached to.
        r#ref: String,
        /// Path to the transcript body (plaintext on disk; sealed before
        /// storage — the plaintext never enters the CAS).
        file: PathBuf,
        /// Agent name recorded on the transcript (default: "unknown").
        #[arg(long)]
        agent: Option<String>,
        /// Sign the resulting transcript with your identity's signing key
        /// (requires a v2 identity; see `sc keygen`).
        #[arg(long)]
        sign: bool,
        /// Identity file (default ~/.sc/identity or $SC_IDENTITY). Only
        /// used when --sign is given (recipients for sealing come from
        /// `.sc/recipients.toml`, so no identity is needed to attach).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Decrypt and print every transcript attached to a ref's tip snapshot.
    Show {
        /// Branch or remote-tracking ref whose tip snapshot's transcripts
        /// are shown.
        r#ref: String,
        /// Identity able to decrypt the transcript(s) (required).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// List transcripts: for one ref's tip (with a signature status per
    /// transcript), or across the whole history when no ref is given.
    List {
        /// Branch or remote-tracking ref to list transcripts for (default:
        /// every commit in the current branch's history).
        r#ref: Option<String>,
        /// Emit machine-readable JSON instead of the human listing.
        #[arg(long)]
        json: bool,
    },
    /// Drop a transcript by id (or unique id prefix) from `sc transcript
    /// list`. Records a tombstone that travels with fetch/push, so a peer
    /// that still has the transcript cannot bring it back; `sc gc` reclaims
    /// the body (a loose one after `--prune-expire`, but one already packed
    /// by an earlier gc at the next gc). Not erasure: peers that never
    /// receive the tombstone keep the sealed body. Without `--identity` the
    /// drop is local-only: peers honor a tombstone only when it is signed by
    /// a key in their `[signers] trusted` list.
    Drop {
        /// Transcript id as shown by `sc transcript list` (hex prefix).
        id: String,
        /// Sign the tombstone with this v2 identity so trusting peers honor
        /// it (default: unsigned, local-only).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Sign every transcript attached to a ref's tip snapshot.
    Sign {
        /// Branch or remote-tracking ref whose tip snapshot's transcripts
        /// are signed.
        r#ref: String,
        /// Identity file (requires a v2 identity; default ~/.sc/identity or
        /// $SC_IDENTITY).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TlsOp {
    /// List the pinned `host:port` fingerprints, in file order.
    List {
        /// Emit JSON instead of `host:port sha256:<hex>` lines.
        #[arg(long)]
        json: bool,
    },
    /// Remove every pin for a host (the recovery for a changed server key).
    /// The port defaults to 8730.
    Forget {
        /// `host` or `host:port`.
        target: String,
    },
    /// Pin a host to a fingerprint (replacing any pin it had), e.g. one
    /// printed by `sc serve fingerprint`, without connecting first.
    Pin {
        /// `host` or `host:port`.
        target: String,
        /// `sha256:<hex>` (or bare hex), as `sc serve fingerprint` prints it.
        fingerprint: String,
    },
    /// Print the pin file in effect.
    Path,
}

#[derive(Subcommand)]
enum SparseOp {
    /// Print the repo's current sparse-checkout prefixes.
    Show {
        /// Emit machine-readable JSON instead of the human listing.
        #[arg(long)]
        json: bool,
    },
    /// Set the sparse-checkout prefixes and re-lay the working tree to match.
    Set {
        /// Path prefixes that stay materialized on disk (replaces any prior spec).
        prefixes: Vec<String>,
        /// Identity file for decrypting protected files newly brought into view
        /// (default `--identity`/`SC_IDENTITY`/`~/.sc/identity`). Missing file →
        /// protected files are simply skipped.
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Disable sparse checkout and re-materialize the working tree in full.
    Disable {
        /// Identity file for decrypting protected files (same resolution as `set`).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum EscrowOp {
    /// Replace the whole escrow list with this one key (back-compat sugar).
    Set { key_or_name: String },
    /// Append a key to the escrow list (deduped).
    Add { key_or_name: String },
    /// Remove one escrow key by recipient id or `[recipients]` name.
    Remove { id_or_name: String },
    /// List the configured escrow keys.
    Show,
}

#[derive(Subcommand)]
enum PolicyOp {
    /// Check HEAD's path and secret recipients, or the private branch manifest.
    Status,
    /// Accept recipients for a scope: `path:<prefix>`, `secret:<NAME>` or
    /// `branch:<name>`. Allowed while a merge, pick or rebase is stopped.
    Accept {
        /// The scope the keys are accepted for.
        scope: String,
        /// Public keys (`scl-pk-...`) or recipient ids to accept.
        #[arg(long, required = true, value_delimiter = ',')]
        key: Vec<String>,
        /// Accept a key that is in neither `[recipients]` nor `[escrow]`. A
        /// `path:` scope records full keys, so it still needs the `scl-pk-`
        /// key: an id that does not resolve to one is an error.
        #[arg(long)]
        allow_unknown: bool,
    },
    /// Stop accepting a recipient for a scope.
    Forget {
        /// The scope the key was accepted for.
        scope: String,
        /// Public key (`scl-pk-...`) or recipient id.
        key: String,
    },
}

#[derive(Subcommand)]
enum WsOp {
    /// Execute on a disposable Linux Docker copy and emit a signed JSON receipt.
    Sandbox(sandbox::Args),
    /// Rebind an existing session after copying or moving the whole repository.
    Relocate {
        /// Omit for the unnamed session.
        #[arg(long)]
        session: Option<String>,
    },
    /// Fork N durable workspaces from HEAD under `.sc/ws/<i>/` (or, with
    /// `--name`, a separate named session under `.sc/ws-<name>/<i>/`).
    Fork {
        /// Name the session so several can be open at once; its fallback
        /// branches and `SC_WORKSPACE` become `<name>-<i>`. Omit for the one
        /// unnamed session (`work-<i>`).
        #[arg(long)]
        name: Option<String>,
        /// Number of workspaces to fork.
        #[arg(long, default_value_t = 2)]
        agents: u32,
        /// For trusted private agents, repeat the identity's recipient ID once
        /// per checkout. Sealed output branches go only to this recipient.
        #[arg(long)]
        private_recipient: Vec<String>,
        /// Identity file to decrypt protected paths at checkout (default
        /// ~/.sc/identity or $SC_IDENTITY; optional — unmatched protected
        /// paths are just skipped).
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Author recorded on any commit a later harvest produces (default
        /// $SC_AUTHOR, then the OS username).
        #[arg(long)]
        author: Option<String>,
    },
    /// Open the workspace called NAME, creating it from the current branch if
    /// it does not exist, and print its path: cd "$(sc ws open login-fix)".
    Open {
        /// Session name. A new session gets one workspace.
        name: String,
        /// Command that makes the workspace ready, for example "npm ci". It
        /// runs there with `sh`, again on each open until it has succeeded
        /// once. Its output and all messages go to standard error.
        #[arg(long)]
        setup: Option<String>,
        /// Identity file to decrypt protected paths at checkout (default
        /// ~/.sc/identity or $SC_IDENTITY; optional).
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Author recorded on any commit a later harvest produces (default
        /// $SC_AUTHOR, then the OS username). Used only when creating.
        #[arg(long)]
        author: Option<String>,
    },
    /// Print a shell function for bash and zsh: `scgo NAME` opens a workspace
    /// and goes there, with tab completion for open ones. Load it from
    /// ~/.bashrc, or from ~/.zshrc after compinit: eval "$(sc ws shell)".
    Shell,
    /// List the open sessions' workspaces (changed/unchanged vs base), or one
    /// session's with `--session`.
    List {
        /// Session to address: the name given to `sc ws fork --name`. Omit
        /// for the unnamed session.
        #[arg(long)]
        session: Option<String>,
    },
    /// Run a command in one workspace checkout.
    Run {
        /// Session to address: the name given to `sc ws fork --name`. Omit
        /// for the unnamed session.
        #[arg(long)]
        session: Option<String>,
        /// Workspace index to run in.
        index: u32,
        #[command(flatten)]
        secrets: WorkspaceSecrets,
        /// Identity for --with-secrets decryption.
        #[arg(long)]
        identity: Option<PathBuf>,
        /// The command to run; `--` separates it from flags.
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Abandon one workspace (by index) or the whole session.
    Abandon {
        /// Session to address: the name given to `sc ws fork --name`. Omit
        /// for the unnamed session.
        #[arg(long)]
        session: Option<String>,
        /// Workspace index to abandon. Omit to abandon the whole session.
        index: Option<u32>,
    },
    /// Move a session onto a newer tip, keeping every live workspace's edits
    /// (committed to nothing: the checkout is the state). Refuses, before
    /// changing anything, if any workspace conflicts with the new tip, is
    /// running a command, or cannot be laid out.
    Refresh {
        /// Session to address: the name given to `sc ws fork --name`. Omit
        /// for the unnamed session.
        #[arg(long)]
        session: Option<String>,
        /// Branch to move onto (default: the checked-out branch). The session's
        /// base branch, and so harvest's default landing branch, becomes it.
        #[arg(long)]
        onto: Option<String>,
        /// Identity key to decrypt protected paths the new tip changed (default
        /// ~/.sc/identity or $SC_IDENTITY).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Read-only conflict probe + cumulative auto-merge of every live
    /// workspace onto the landing branch (default: the session's base
    /// branch). Conflicted/rejected workspaces fall back to a `work-<i>`
    /// branch (`<name>-<i>` for a named session) for manual resolution and
    /// keep the session open.
    Harvest {
        /// Session to address: the name given to `sc ws fork --name`. Omit
        /// for the unnamed session.
        #[arg(long)]
        session: Option<String>,
        /// Landing branch; must be the currently-checked-out branch
        /// (default: the session's base branch).
        #[arg(long)]
        into: Option<String>,
        /// Identity key to decrypt protected paths that diverged in content
        /// on both sides (ciphertext-id fast paths need no identity at all).
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Author recorded on any landing commit (default: the author given to
        /// `sc ws fork` for this session).
        #[arg(long)]
        author: Option<String>,
        /// Attach this transcript file to each workspace's landed snapshot
        /// (P30). One transcript per landing.
        #[arg(long)]
        transcript: Option<PathBuf>,
        /// Sign each attached transcript (requires a v2 identity via
        /// --identity).
        #[arg(long)]
        sign: bool,
    },
}

#[derive(Subcommand)]
enum RemoteOp {
    /// Add a named remote.
    Add {
        name: String,
        url: String,
        /// Treat the remote URL as a Git repository (translated via gitio).
        /// Not for `sc+git::` or `sc+forge::` URLs, which carry a native sc store.
        #[arg(long)]
        git: bool,
        /// Let this remote receive private branches (`sc+git::` or `sc+forge::`): pushing
        /// one makes its name, recipient ids and sizes readable by everyone
        /// who can read the repository, and the ciphertext stays there
        /// after any later revoke.
        #[arg(long)]
        allow_private_branches: bool,
    },
    /// Change a setting of an existing remote.
    Set {
        name: String,
        /// Let this remote receive private branches (`sc+git::` or `sc+forge::`); see
        /// `sc remote add --allow-private-branches` for what that exposes.
        #[arg(long, conflicts_with = "no_allow_private_branches")]
        allow_private_branches: bool,
        /// Stop this remote receiving private branches again.
        #[arg(long)]
        no_allow_private_branches: bool,
    },
    /// List configured remotes.
    List,
    /// Compact a bucket remote (`sc+wal://`, `sc+s3://`, `sc+git::`): merge small packs,
    /// then delete log entries, checkpoints and packs no reader or writer can
    /// still need (ADR-0057). Needs bucket list and delete rights (on a Git
    /// repository, push access). Run it from one host.
    Compact {
        name: String,
        /// Plan and report; write and delete nothing.
        #[arg(long)]
        dry_run: bool,
        /// Delete only what has been unreferenced for at least this long
        /// (e.g. 24h, 7d). Keep it well above any push's duration. On an
        /// `sc+git::` remote the age is counted from this command's first
        /// sighting of an object, so the first run deletes nothing it did not
        /// already see (with a zero grace, a first sighting is immediately old).
        #[arg(long, default_value = "24h")]
        prune_expire: String,
        /// Allow a --prune-expire under 1h. Only safe while nothing pushes to
        /// or fetches from the bucket: a push in flight can lose its pack.
        #[arg(long)]
        allow_short_grace: bool,
    },
}

/// Top-level `sc serve` subcommand namespace, distinct from the plain
/// `--stdio`/`--http` serving mode. Currently only `token` (its own nested
/// subcommand group), so `sc serve token add/remove/list` parses as a
/// two-level subcommand path rather than flattening `add`/`remove`/`list`
/// directly under `sc serve`.
#[derive(Subcommand)]
enum ServeSub {
    /// Manage `.sc/serve-tokens.toml` access tokens.
    Token {
        #[command(subcommand)]
        op: ServeTokenOp,
    },
    /// Print this repo's serve-TLS fingerprint (`sha256:<hex>` of the SPKI),
    /// minting `.sc/serve-tls/` if absent — distribute this to clients as
    /// SC_HTTPS_FINGERPRINT or to verify a first-connect pin. (P32)
    Fingerprint { path: Option<PathBuf> },
}

#[derive(Subcommand)]
enum ServeTokenOp {
    /// Generate a token, print the raw value ONCE (to stdout), and store
    /// only its hash + scope in `.sc/serve-tokens.toml`.
    Add {
        #[arg(long)]
        label: String,
        /// Access scope: `ro` (read-only) or `rw` (read-write).
        #[arg(long)]
        scope: String,
        /// Expire the token after a duration (`30m`, `12h`, `7d`, `2w`) or at
        /// 00:00 UTC on a date (`2030-01-31`). Default: never expires.
        #[arg(long)]
        expires: Option<String>,
    },
    /// Remove a token by label.
    Remove { label: String },
    /// Replace a token's secret in one step, keeping its label, scope and
    /// expiry date; prints the new value ONCE. The old secret stops working
    /// immediately. An expired token must be removed and re-added instead.
    Rotate { label: String },
    /// List token labels, scopes and expiry (never the token value itself).
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum BranchOp {
    /// Wrap the private branch's KEK for additional recipients — O(1) per
    /// recipient, no object churn (P34, ADR-0044).
    Grant {
        /// The private branch.
        name: String,
        /// Recipient names (from `.sc/recipients.toml`).
        #[arg(long, value_delimiter = ',')]
        to: Vec<String>,
        /// An authorized recipient identity (required).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Revoke a recipient AND atomically rotate the branch KEK + rewrap for
    /// everyone remaining — zero content plaintext, zero object-id churn.
    /// A revoked recipient keeps what they already fetched (rotation ≠
    /// erasure); they can read nothing sealed after this.
    Revoke {
        /// The private branch.
        name: String,
        /// Recipient id (from `sc keygen` / `sc branch list`).
        #[arg(long)]
        recipient_id: String,
        /// An authorized recipient identity (required — the rewrap must
        /// unwrap the old KEK).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Bring a private branch up to the version last fetched, if it provably
    /// continues the one this clone uses. Run `sc fetch` first.
    Update {
        /// The private branch.
        name: String,
        /// The remote to update from.
        #[arg(long, default_value = "origin")]
        remote: String,
        /// A recipient identity (required).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Show which version of a private branch this clone trusts, or accept the
    /// current one after comparing its full id with a member.
    Trust {
        /// The private branch.
        name: String,
        /// The full version id a member confirmed. It may be the current version
        /// here or the one last fetched, which this clone then moves to. For that,
        /// switch to another branch first.
        #[arg(long)]
        tip: Option<String>,
        /// The remote the fetched version came from.
        #[arg(long, default_value = "origin")]
        remote: String,
    },
    /// Replay the private branch's history as plaintext public commits
    /// (messages/authors/timestamps preserved, new snapshot ids by
    /// construction) and move the branch ref to the published tip. The
    /// secret scanner runs over all decrypted content BEFORE anything
    /// public is written. Published commits start unsigned — re-sign after.
    Publish {
        /// The private branch.
        name: String,
        /// A recipient identity (required — publish decrypts everything).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// List branches; private ones are marked `(private)` or
    /// `(private, no access)` depending on whether the resolved identity
    /// can open them.
    List {
        /// Emit machine-readable JSON instead of the human listing.
        #[arg(long)]
        json: bool,
        /// Identity used only to test access for the marker (default
        /// `--identity`/`SC_IDENTITY`/`~/.sc/identity`; missing is fine).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SecretOp {
    /// Seal a value (read from --value or stdin) to named recipients.
    Add {
        name: String,
        #[arg(long, value_delimiter = ',')]
        to: Vec<String>,
        /// The secret value. WARNING: passed on the command line, so it is
        /// visible in process args (e.g. `ps`) and shell history. Omit it to
        /// read the value from stdin instead (trailing newline trimmed).
        #[arg(long)]
        value: Option<String>,
    },
    /// Grant a recipient access by re-wrapping (requires your identity). Each
    /// granted recipient produces one commit (N recipients -> N commits).
    Grant {
        name: String,
        #[arg(long, value_delimiter = ',')]
        to: Vec<String>,
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Revoke a recipient (by recipient id).
    Revoke {
        name: String,
        #[arg(long)]
        recipient_id: String,
    },
    /// List committed secrets.
    List {
        /// Emit machine-readable JSON instead of the human listing.
        #[arg(long)]
        json: bool,
    },
    /// Rotate a secret's value under a fresh DEK (the cryptographic cutover that
    /// revoke does not perform). With --value, seal a new value (no identity
    /// needed); without, recover the current value with --identity and re-seal it.
    /// Recipients default to the secret's current set; --to overrides.
    Rotate {
        name: String,
        /// New value. Omit to keep the current value (requires --identity).
        /// WARNING: visible in process args and shell history — prefer
        /// --value-stdin for a new value.
        #[arg(long)]
        value: Option<String>,
        /// Read the new value from stdin (trailing newline trimmed), keeping
        /// it out of process args and shell history.
        #[arg(long, conflicts_with = "value")]
        value_stdin: bool,
        /// Recipient names (default: the secret's current recipients).
        #[arg(long, value_delimiter = ',')]
        to: Vec<String>,
        /// Your identity (required when no new value is given, to recover the
        /// current value).
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

#[derive(Parser)]
struct SecretDemoArgs {
    /// Resident blob budget in megabytes.
    #[arg(long, default_value_t = 8)]
    budget_mb: usize,
}

#[derive(Parser)]
struct DemoArgs {
    /// Number of parallel agent worktrees.
    #[arg(long, default_value_t = 4)]
    agents: usize,
    /// Optional Git repo to fork from. Without it, a synthetic repo is generated.
    #[arg(long)]
    repo: Option<PathBuf>,
    /// Resident blob budget in megabytes.
    #[arg(long, default_value_t = 8)]
    budget_mb: usize,
    /// Allow spilling evicted blobs to a session temp dir (removed on teardown).
    #[arg(long, default_value_t = false)]
    spill: bool,
    /// Materialize each agent's worktree to disk (under the session dir) to
    /// exercise the only disk-writing path, then clean it up.
    #[arg(long, default_value_t = true)]
    checkout: bool,
}

/// Fix the process-wide object cap before any command runs: `sc serve
/// --max-object-size` wins over `SC_MAX_OBJECT_SIZE` (empty = unset), which wins over the
/// default. An out-of-range or unparsable value aborts startup (#213).
fn init_max_object_size(flag: Option<&str>) -> Result<()> {
    let (src, raw) = match (flag, std::env::var("SC_MAX_OBJECT_SIZE")) {
        (Some(f), _) => ("--max-object-size", f.to_string()),
        // An empty variable (`SC_MAX_OBJECT_SIZE=`) means unset, so exporting
        // it blank in a profile does not abort every command.
        (None, Ok(e)) if e.trim().is_empty() => return Ok(()),
        (None, Ok(e)) => ("SC_MAX_OBJECT_SIZE", e),
        (None, Err(std::env::VarError::NotPresent)) => return Ok(()),
        (None, Err(e)) => anyhow::bail!("SC_MAX_OBJECT_SIZE: {e}"),
    };
    let n = scl_core::parse_object_size(&raw).map_err(|e| anyhow::anyhow!("{src}: {e}"))?;
    scl_core::set_max_object_size(n).map_err(|e| anyhow::anyhow!("{src}: {e}"))
}

/// Windows gives the main thread a 1 MiB stack, which the clap parse and the
/// large command dispatch overflow in a debug build (`sc.exe` died with a stack
/// overflow before reaching any command). Run on a roomier thread there; other
/// platforms keep the main thread untouched.
#[cfg(windows)]
fn main() -> Result<()> {
    std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(real_main)?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[cfg(not(windows))]
fn main() -> Result<()> {
    real_main()
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    init_max_object_size(match &cli.cmd {
        Cmd::Serve {
            max_object_size, ..
        } => max_object_size.as_deref(),
        _ => None,
    })?;
    match cli.cmd {
        Cmd::Agent(args) => agent::run(args),
        Cmd::Demo(args) => run_demo(args),
        Cmd::Import { repo } => run_import(repo),
        Cmd::Keygen { out } => run_keygen(out),
        Cmd::SecretDemo(args) => run_secret_demo(args),
        Cmd::Watch {
            plan: Some(path),
            once,
            ..
        } => agent::watch(path, once),
        Cmd::Watch {
            plan: None,
            after,
            once,
        } => forge::watch(after, once),
        Cmd::ForgeTrust {
            pin,
            signer,
            recover_from,
            rotate_from,
            status,
            json,
            export,
            compare,
            import,
            confirm,
        } => {
            use scl_repo::bucket_transport::{forge_trust, forge_trust_status, rotate_publishers};
            if let Some(path) = export {
                forge::export_bundle(&path)?;
            } else if let Some(path) = compare {
                forge::compare_bundle(&path)?;
            } else if !import.is_empty() {
                forge::import_bundles(&import, &confirm)?;
            } else if json {
                println!(
                    "{}",
                    serde_json::to_string(&scl_repo::bucket_transport::trust_status()?)?
                );
            } else if status {
                println!("{}", forge_trust_status()?);
            } else if let Some(from) = rotate_from {
                println!("{}", rotate_publishers(&from, pin.as_deref(), &signer)?);
            } else {
                println!(
                    "{}",
                    forge_trust(pin.as_deref(), &signer, recover_from.as_deref())?
                );
            }
            Ok(())
        }
        Cmd::ForgeStorage {
            data_dir,
            repo_id,
            apply,
        } => {
            let report = scl_repo::bucket_transport::forge_storage(&data_dir, repo_id, apply)?;
            print_compact_report(&repo_id.to_string(), "native forge", &report.compact);
            println!(
                "  before: {} files, {} bytes, {} live packs",
                report.files, report.bytes, report.live_packs
            );
            if apply {
                println!("  after: {} bytes", report.after_bytes);
            }
            Ok(())
        }
        Cmd::Forge { tool, arguments } => forge::run(&tool, &arguments),
        Cmd::ForgeWorker {
            once,
            interval,
            takeover_after,
        } => forge::worker(
            once,
            std::time::Duration::from_secs(interval),
            std::time::Duration::from_secs(takeover_after),
        ),
        #[cfg(unix)]
        Cmd::ForgeSigner {
            policy,
            identity,
            pull,
        } => signer::run(&policy, identity, pull),
        Cmd::Mcp {
            allow_write,
            private_pulls,
            allow_checks,
        } => forge::mcp(allow_write, private_pulls, allow_checks),
        Cmd::Init => run_init(),
        Cmd::Commit {
            message,
            author,
            sign,
            identity,
        } => run_commit(&resolve_author(author), &message, sign, identity),
        Cmd::Amend {
            message,
            author,
            sign,
            identity,
        } => run_amend(&resolve_author(author), message, sign, identity),
        Cmd::Status { json, identity } => run_status(json, identity),
        Cmd::Diff { identity } => run_diff(identity),
        Cmd::Log { json, identity } => run_log(json, identity),
        Cmd::Branch {
            op,
            name,
            private,
            to,
            identity,
        } => run_branch(op, name, private, &to, identity),
        Cmd::Switch { name, identity } => run_switch(&name, identity),
        Cmd::Conflicts {
            path,
            identity,
            json,
        } => run_conflicts(path, identity, json),
        Cmd::Resolve {
            ours,
            theirs,
            paths,
            identity,
        } => run_resolve(ours, theirs, paths, identity),
        Cmd::Scan => run_scan(),
        Cmd::Merge {
            branch,
            abort,
            author,
            identity,
        } => run_merge(branch, abort, &resolve_author(author), identity),
        Cmd::CherryPick {
            refname,
            abort,
            mainline,
            author,
            identity,
        } => run_cherry_pick(refname, abort, mainline, &resolve_author(author), identity),
        Cmd::Rebase {
            target,
            r#continue,
            abort,
            author,
            identity,
        } => run_rebase(target, r#continue, abort, &resolve_author(author), identity),
        Cmd::Secret { op } => run_secret(op),
        Cmd::Run {
            identity,
            secrets_fd,
            cmd,
        } => run_run(identity, secrets_fd, cmd),
        Cmd::Work {
            agents,
            private_recipient,
            name,
            budget_mb,
            secrets,
            identity,
            author,
            cmd,
        } => run_work(
            agents,
            name,
            budget_mb,
            secrets,
            identity,
            author,
            cmd,
            private_recipient,
        ),
        Cmd::Doctor => {
            let sessions = open_repo()?.ws_sessions()?;
            println!("workspace locations OK ({} sessions)", sessions.len());
            for s in sessions {
                let flag = s
                    .name
                    .map(|n| format!(" --session {n}"))
                    .unwrap_or_default();
                if s.pending_refresh.is_some() {
                    println!("unfinished refresh: sc ws refresh{flag}");
                } else {
                    println!("inspect edits: sc ws list{flag}");
                }
            }
            Ok(())
        }
        Cmd::VerifyExecution { receipt, signer } => sandbox::verify(&receipt, &signer),
        Cmd::Ws { op } => run_ws(op),
        Cmd::Clone {
            src,
            dst,
            git,
            filter,
            lazy,
            no_transcripts,
            allow_private_branches,
        } => run_clone(
            src,
            dst,
            git,
            filter,
            lazy,
            no_transcripts,
            allow_private_branches,
        ),
        Cmd::Cat { target } => run_cat(&target),
        Cmd::Serve {
            sub,
            stdio,
            http,
            read_only,
            allow_public,
            max_connections,
            timeout,
            max_pack_size,
            max_conn_bytes,
            max_object_size: _,
            tls,
            tls_cert,
            tls_key,
            store,
            allow_private_branches,
            path,
        } => match sub {
            Some(ServeSub::Token { op }) => run_serve_token(op),
            Some(ServeSub::Fingerprint { path }) => {
                let root = match path {
                    Some(p) => p,
                    // Like every repo command, find the repo from a subdirectory.
                    None => scl_repo::layout::Layout::discover(std::env::current_dir()?)?.root,
                };
                println!(
                    "{}",
                    scl_repo::http_transport::serve_tls_fingerprint(&root)?
                );
                Ok(())
            }
            None => {
                let path = path.ok_or_else(|| anyhow::anyhow!("sc serve requires a <path>"))?;
                run_serve(
                    stdio,
                    http,
                    read_only,
                    allow_public,
                    max_connections,
                    timeout,
                    max_pack_size,
                    max_conn_bytes,
                    tls,
                    tls_cert,
                    tls_key,
                    store,
                    allow_private_branches,
                    path,
                )
            }
        },
        Cmd::Remote { op } => run_remote(op),
        Cmd::Fetch {
            remote,
            no_transcripts,
            no_blob_limit,
        } => run_fetch(&remote, no_transcripts, no_blob_limit),
        Cmd::Push {
            remote,
            include_encrypted,
            no_transcripts,
        } => run_push(&remote, include_encrypted, no_transcripts),
        Cmd::Protect {
            prefix,
            to,
            list,
            json,
        } => run_protect(prefix, to, list, json),
        Cmd::Grant {
            prefix,
            to,
            identity,
        } => run_grant(prefix, to, identity),
        Cmd::Revoke {
            prefix,
            recipient_id,
        } => run_revoke(prefix, recipient_id),
        Cmd::Gc { prune_expire } => run_gc(&prune_expire),
        Cmd::Export {
            to,
            r#ref,
            include_encrypted,
        } => run_export(to, r#ref, include_encrypted),
        Cmd::Escrow { op } => run_escrow(op),
        Cmd::Policy { op } => run_policy(op),
        Cmd::Rewrap {
            identity,
            dry_run,
            rotate,
            allow_unbound,
            drop_unbound,
        } => {
            if drop_unbound.is_empty() {
                return run_rewrap(identity, dry_run, rotate, &allow_unbound);
            }
            let id = open_repo()?.drop_unbound(&load_identity(identity)?, &drop_unbound)?;
            println!("removed {} file(s): {}", drop_unbound.len(), id.short());
            println!("note: history still holds them, and their readers keep access there");
            Ok(())
        }
        Cmd::Undo { identity } => run_undo(identity),
        Cmd::Oplog => run_oplog(),
        Cmd::Sign { r#ref, identity } => run_sign(&r#ref, identity),
        Cmd::Verify { r#ref, require } => run_verify(r#ref, require),
        Cmd::Sparse { op } => run_sparse(op),
        Cmd::Tls { op } => run_tls(op),
        Cmd::Backfill {
            prefixes,
            all,
            lazy,
        } => run_backfill(prefixes, all, lazy),
        Cmd::Transcript { op } => run_transcript(op),
    }
}

fn run_tls(op: TlsOp) -> Result<()> {
    use scl_repo::tls_pins;
    let file = tls_pins::known_hosts_path()?;
    match op {
        TlsOp::List { json } => {
            let entries = tls_pins::list(&file)?;
            if json {
                let rows: Vec<_> = entries
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "host": e.host,
                            "port": e.port,
                            "pin": tls_pins::fingerprint(&e.pin),
                        })
                    })
                    .collect();
                // `display()` is lossy for a non-UTF-8 path; a `PathBuf` would fail to serialize.
                print_line(
                    &serde_json::json!({"file": file.display().to_string(), "pins": rows})
                        .to_string(),
                );
            } else {
                for e in &entries {
                    print_line(&format!(
                        "{} {}",
                        tls_pins::host_port(&e.host, e.port),
                        tls_pins::fingerprint(&e.pin)
                    ));
                }
                if entries.is_empty() {
                    eprintln!("no pins in {}", file.display());
                }
            }
            Ok(())
        }
        TlsOp::Forget { target } => {
            let (host, port) = tls_pins::parse_host_port(&target)?;
            let n = tls_pins::forget(&file, &host, port)?;
            if n == 0 {
                anyhow::bail!(
                    "no pin for {} in {}",
                    tls_pins::host_port(&host, port),
                    file.display()
                );
            }
            println!(
                "forgot {n} pin(s) for {}; a later connection pins what it sees \
                 unless SC_HTTPS_STRICT=1 or SC_HTTPS_FINGERPRINT is set (then use `sc tls pin`)",
                tls_pins::host_port(&host, port)
            );
            Ok(())
        }
        TlsOp::Pin {
            target,
            fingerprint,
        } => {
            let (host, port) = tls_pins::parse_host_port(&target)?;
            let pin = tls_pins::parse_fingerprint(&fingerprint)?;
            let replaced = tls_pins::set_pin(&file, &host, port, &pin)?;
            println!(
                "{} {} -> {}",
                if replaced { "re-pinned" } else { "pinned" },
                tls_pins::host_port(&host, port),
                tls_pins::fingerprint(&pin)
            );
            Ok(())
        }
        TlsOp::Path => {
            print_line(&file.display().to_string());
            Ok(())
        }
    }
}

fn run_sparse(op: SparseOp) -> Result<()> {
    match op {
        SparseOp::Show { json } => {
            let repo = open_repo()?;
            let spec = repo.sparse_spec()?;
            if json {
                print_line(
                    &serde_json::json!({
                        "full": spec.is_full(),
                        "prefixes": spec.prefixes(),
                    })
                    .to_string(),
                );
                return Ok(());
            }
            if spec.is_full() {
                print_line("sparse: disabled (full checkout)");
            } else {
                for p in spec.prefixes() {
                    print_line(p);
                }
            }
            Ok(())
        }
        SparseOp::Set { prefixes, identity } => {
            let repo = open_repo()?;
            // No prefix is a full checkout, which is what `sparse disable`
            // says. A partial clone still reaches the library, whose refusal
            // names `sc backfill`.
            if prefixes.is_empty() && repo.promisor()?.is_none() {
                anyhow::bail!(
                    "no prefix given: `sc sparse set` needs at least one path prefix; \
                     use `sc sparse disable` for a full checkout"
                );
            }
            let sk = resolve_identity_opt(identity)?;
            let skipped = repo.set_sparse(&prefixes, sk.as_ref())?;
            println!("sparse set: {} prefix(es)", prefixes.len());
            // After the set: a lazy partial clone fills the new view during
            // it, so a check before would warn about paths that then arrive.
            let partial = repo.promisor()?.is_some();
            for p in repo.sparse_prefixes_matching_nothing(&prefixes)? {
                let way_back = if partial {
                    "this is a partial clone: choose a prefix inside what was fetched, or run \
                     `sc backfill --all` first and then `sc sparse disable`"
                } else {
                    "`sc sparse disable` restores the full checkout"
                };
                eprintln!(
                    "warning: prefix {p:?} matches no tracked path at HEAD, so none of it is on \
                     disk; {way_back}"
                );
            }
            for path in &skipped {
                eprintln!("skipped (no key): {path}");
            }
            Ok(())
        }
        SparseOp::Disable { identity } => {
            let repo = open_repo()?;
            let sk = resolve_identity_opt(identity)?;
            let skipped = repo.disable_sparse(sk.as_ref())?;
            println!("sparse disabled (full checkout)");
            for path in &skipped {
                eprintln!("skipped (no key): {path}");
            }
            Ok(())
        }
    }
}

fn run_import(repo_path: PathBuf) -> Result<()> {
    let mut store = Store::new(StoreConfig::default());
    let snap = scl_gitio::import_head(&mut store, &repo_path)?;
    let repo = Repo::new(store);
    let wt = repo.fork(snap, "import-view")?;
    let files = wt.list()?;
    println!("Imported HEAD of {}", repo_path.display());
    println!("  snapshot: {snap}");
    println!("  files:    {}", files.len());
    for f in files.iter().take(20) {
        println!("    {f}");
    }
    if files.len() > 20 {
        println!("    … and {} more", files.len() - 20);
    }
    Ok(())
}

fn run_demo(args: DemoArgs) -> Result<()> {
    let pid = std::process::id();
    let session_root = std::env::temp_dir().join(format!("scl-session-{pid}"));
    let _ = std::fs::remove_dir_all(&session_root);
    std::fs::create_dir_all(&session_root)?;

    let budget_bytes = args.budget_mb * 1024 * 1024;
    let backend = if args.spill {
        Backend::Ephemeral(SpillPolicy::SpillTo(session_root.join("spill")))
    } else {
        Backend::Ephemeral(SpillPolicy::Disallow)
    };

    println!("=== src-control · in-memory agent worktree demo ===");
    println!(
        "agents={}  budget={} MiB  spill={}  checkout={}",
        args.agents, args.budget_mb, args.spill, args.checkout
    );
    println!("session dir: {}", session_root.display());
    println!();

    let repo = Repo::new(Store::new(StoreConfig {
        budget_bytes,
        backend,
    }));

    // ---- base snapshot: import a Git repo, or synthesize one in memory. ----
    let base = match &args.repo {
        Some(path) => {
            let store = repo.store();
            let mut guard = store.lock().unwrap();
            let snap = scl_gitio::import_head(&mut guard, path)
                .with_context(|| format!("importing {}", path.display()))?;
            drop(guard);
            let n = repo.fork(snap, "probe")?.list()?.len();
            println!("base: imported {} ({} files)", path.display(), n);
            snap
        }
        None => {
            let snap = synth_repo(&repo)?;
            let n = repo.fork(snap, "probe")?.list()?.len();
            println!("base: synthetic repo ({n} files)");
            snap
        }
    };
    println!("base snapshot: {base}");
    println!("store after base load: {}", fmt_stats(&repo));
    println!();

    // ---- fork N worktrees and run them in parallel threads. ----
    let edits = Arc::new(AtomicU64::new(0));
    let results: Vec<AgentResult> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..args.agents)
            .map(|i| {
                let repo = repo.clone();
                let session_root = session_root.clone();
                let edits = edits.clone();
                scope.spawn(move || run_agent(i, repo, base, &session_root, args.checkout, &edits))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Result<Vec<_>>>()
    })?;

    for r in &results {
        println!(
            "  agent-{:<2} forked={}  edited {} file(s)  new snapshot={}  checkout={}",
            r.id,
            base.short(),
            r.edited,
            r.snapshot.short(),
            r.checked_out
        );
    }
    println!();
    println!(
        "total edits across agents: {}",
        edits.load(Ordering::Relaxed)
    );
    println!("store after agents ran:    {}", fmt_stats(&repo));

    // Confirm isolation: each agent produced a distinct snapshot from the base.
    let all_distinct = results.iter().all(|r| r.snapshot != base);
    println!("all agent snapshots differ from base (isolation): {all_distinct}");

    // ---- teardown: drop worktrees implicitly (results moved), remove session. ----
    drop(results);
    drop(repo); // drops Store -> removes spill dir
    std::fs::remove_dir_all(&session_root).ok();

    // ---- zero-residue proof. ----
    let residue = session_root.exists();
    println!();
    println!("=== teardown ===");
    println!("session dir still present: {residue}");
    if residue {
        anyhow::bail!("residual files left on disk at {}", session_root.display());
    }
    println!("RESULT: zero residual files on disk after teardown ✔");
    Ok(())
}

struct AgentResult {
    id: usize,
    edited: usize,
    snapshot: scl_core::ObjectId,
    checked_out: bool,
}

/// One agent: fork the base, make isolated edits, optionally checkout to disk,
/// read its files back, and commit a new snapshot.
fn run_agent(
    id: usize,
    repo: Repo,
    base: scl_core::ObjectId,
    session_root: &std::path::Path,
    checkout: bool,
    edits: &AtomicU64,
) -> Result<AgentResult> {
    let mut wt = repo.fork(base, format!("agent-{id}"))?;

    // Each agent edits a distinct set of files, so overlays don't collide.
    wt.write(
        "README.md",
        format!("# edited by agent-{id}\n").into_bytes(),
        FileMode::FILE,
    );
    wt.write(
        &format!("agents/agent-{id}.log"),
        format!("agent {id} was here\n").into_bytes(),
        FileMode::FILE,
    );
    wt.remove("docs/REMOVE_ME.txt");
    edits.fetch_add(3, Ordering::Relaxed);

    // Read-after-write within the worktree.
    let readme = wt.read("README.md")?;
    debug_assert!(readme.starts_with(b"# edited"));

    let checked_out = if checkout {
        let dest = session_root.join(format!("agent-{id}"));
        wt.checkout(&dest)?;
        // Simulate "running against the checkout": read a file back from disk.
        let _ = std::fs::read(dest.join("README.md"))?;
        true
    } else {
        false
    };

    let snapshot = wt.commit(&format!("agent-{id}"), "agent edits")?;
    Ok(AgentResult {
        id,
        edited: 3,
        snapshot,
        checked_out,
    })
}

/// Generate a synthetic in-memory repo with a mix of small files and a few large
/// blobs, so the memory budget and eviction path get exercised.
fn synth_repo(repo: &Repo) -> Result<scl_core::ObjectId> {
    let mut files: Vec<(String, Vec<u8>, FileMode)> = Vec::new();
    files.push((
        "README.md".into(),
        b"# synthetic repo\n".to_vec(),
        FileMode::FILE,
    ));
    files.push((
        "docs/REMOVE_ME.txt".into(),
        b"delete me\n".to_vec(),
        FileMode::FILE,
    ));
    for i in 0..40 {
        files.push((
            format!("src/module_{i:02}.rs"),
            format!("// module {i}\npub fn f{i}() -> usize {{ {i} }}\n").into_bytes(),
            FileMode::FILE,
        ));
    }
    // A few "large" blobs (1 MiB each) to push against a small budget.
    for i in 0..6 {
        files.push((
            format!("assets/blob_{i}.bin"),
            vec![b'A' + i as u8; 1024 * 1024],
            FileMode::FILE,
        ));
    }
    Ok(repo.commit_files(&files, "synth", "synthetic base")?)
}

fn fmt_stats(repo: &Repo) -> String {
    let s = repo.stats();
    format!(
        "resident_blob={:.1} MiB / {:.0} MiB budget · objects={} · spilled={} · evictions={} · rehydrations={}",
        s.resident_blob_bytes as f64 / 1048576.0,
        s.budget_bytes as f64 / 1048576.0,
        s.resident_objects,
        s.spilled_blobs,
        s.evictions,
        s.rehydrations,
    )
}

// ---- identity-path helpers --------------------------------

/// Default identity path: `$HOME/.sc/identity`.
fn default_identity_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".sc").join("identity")
}

/// Resolve the identity file: `--identity` > `SC_IDENTITY` > default.
fn resolve_identity_path(flag: Option<PathBuf>) -> PathBuf {
    if let Some(p) = flag {
        return p;
    }
    if let Ok(env) = std::env::var("SC_IDENTITY") {
        return PathBuf::from(env);
    }
    default_identity_path()
}

/// `sc keygen`: generate a v2 identity — a single random seed from which both
/// the X25519 encryption key and the Ed25519 signing key are deterministically
/// derived (`scl_crypto::generate_identity_v2`). Only the seed (the `scl-id-`
/// line) is written to disk, owner-only (0600 / Windows DACL), and never
/// echoed to stdout — it is the whole private identity, encryption *and* signing, so it gets the same
/// discipline the v1 private key always had (see the P5-scanner memory: an
/// identity file is scanner-bait and must stay outside any working tree).
/// Both PUBLIC halves are printed, with registration hints for both
/// `.sc/recipients.toml` sections a v2 identity plugs into: `[recipients]`
/// (encryption, unchanged since P7) and `[signing]`/`[signers]` (P22 trust
/// config, new here).
fn run_keygen(out: Option<PathBuf>) -> Result<()> {
    let path = out.unwrap_or_else(default_identity_path);
    if let Some(parent) = path.parent() {
        // Only tighten a directory we create ourselves: chmod-ing a pre-existing
        // parent (e.g. $HOME for `--out ~/identity`, or CWD for `--out ./key`)
        // would retroactively narrow the user's own dir — a footgun.
        #[cfg(unix)]
        let parent_preexisted = parent.as_os_str().is_empty() || parent.exists();
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        if !parent_preexisted {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let (seed_line, identity) = scl_crypto::generate_identity_v2();
    let signing = identity
        .signing
        .as_ref()
        .expect("generate_identity_v2 always derives a signing half");
    let enc_pk = identity.enc.public();
    let sig_pk = signing.public();
    // Create the key file owner-only *atomically* (unix 0600, Windows protected
    // DACL) so the private key is never visible to other users through a
    // window between write and chmod/ACL. `create_new` semantics refuse to
    // clobber an existing identity, on every platform. If Windows cannot apply
    // the ACL, the file gets default permissions and a one-time warning.
    {
        use std::io::Write;
        let mut f = scl_core::owner_only::create_new_owner_only_or_warn(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!(
                    "identity already exists at {} (refusing to overwrite)",
                    path.display()
                )
            } else {
                anyhow::Error::from(e).context(format!("cannot create {}", path.display()))
            }
        })?;
        f.write_all(seed_line.as_bytes())?;
    }
    println!("wrote identity: {}", path.display());
    println!("public key:   {}", enc_pk.to_key_string());
    println!("signing key:    {}", sig_pk.to_key_string());
    println!("recipient id: {}", enc_pk.recipient_id());
    println!("\nAdd to .sc/recipients.toml to grant/protect/seal to this identity:");
    println!("  [recipients]");
    println!("  <name> = \"{}\"", enc_pk.to_key_string());
    println!("\nAdd to .sc/recipients.toml to sign commits and be verifiable:");
    println!("  [signing]");
    println!("  <name> = \"{}\"", sig_pk.to_key_string());
    println!("\nTo TRUST this signer for `sc verify` / `sc log`, list <name> under:");
    println!("  [signers]");
    println!("  trusted = [\"<name>\"]");
    Ok(())
}

// ---- .sc/recipients.toml loader ------------------------------------

/// Parsed `.sc/recipients.toml`: `[recipients] name -> scl-pk-<hex>`, plus an
/// optional `[escrow]` break-glass keys auto-included at seal/protect time,
/// and (P22) an optional `[signing] name -> scl-sig-<hex>` registry of known
/// signer public keys plus `[signers] trusted = […]` selecting which of them
/// are trusted for `sc verify`/`sc log` — the same name/key-registry shape as
/// `[recipients]`, mirrored for the signing half of a v2 identity.
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct RecipientsFile {
    #[serde(default)]
    recipients: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    escrow: Option<EscrowSection>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    signing: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signers: Option<SignersSection>,
}

/// The `[escrow]` section: historically a single `key = "scl-pk-…"`, now a
/// `keys = […]` list. Both forms parse; writes always emit `keys` (P17).
#[derive(serde::Serialize, serde::Deserialize, Default)]
struct EscrowSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    keys: Vec<String>,
}

/// Resolve recipient names to public keys from a recipients file.
fn load_recipients(
    path: &std::path::Path,
) -> Result<std::collections::BTreeMap<String, scl_crypto::PublicKey>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let parsed: RecipientsFile = toml::from_str(&text)?;
    let mut out = std::collections::BTreeMap::new();
    for (name, key_str) in parsed.recipients {
        let pk = scl_crypto::PublicKey::from_key_string(&key_str)
            .map_err(|_| anyhow::anyhow!("bad public key for recipient '{name}'"))?;
        out.insert(name, pk);
    }
    Ok(out)
}

/// Trust map for `Repo::sig_status`: signer pubkey bytes -> display name,
/// built from `[signing]` (name -> `scl-sig-<hex>`) filtered down to the
/// names listed under `[signers] trusted`. A missing file (or a file with
/// neither section) yields an empty trust map — every signature verifies as
/// `Untrusted` rather than `Trusted`, which is the safe default. A name
/// listed in `trusted` with no matching `[signing]` entry is a config error,
/// not a silent skip: trusting a name the operator can't resolve to a key
/// would be a no-op that looks like it did something.
fn load_trust_map(path: &std::path::Path) -> Result<std::collections::HashMap<[u8; 32], String>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(std::collections::HashMap::new())
        }
        Err(e) => return Err(e.into()),
    };
    let parsed: RecipientsFile = toml::from_str(&text)?;
    PublicTrustConfig {
        signing: parsed.signing,
        signers: parsed.signers,
    }
    .trusted_keys()
    .collect::<Result<_, _>>()
    .map_err(|error| match error {
        SignerError::Missing(name) => anyhow::anyhow!(
            "'{name}' is listed in [signers] trusted but has no [signing] entry in {}",
            path.display()
        ),
        SignerError::Invalid(name) => {
            anyhow::anyhow!("bad signing public key for '{name}' in {}", path.display())
        }
    })
}

/// All configured escrow public keys (old `key` + new `keys`, deduped, in
/// file order). Missing file or section → empty vec.
fn load_escrows(path: &std::path::Path) -> Result<Vec<scl_crypto::PublicKey>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let parsed: RecipientsFile = toml::from_str(&text)?;
    let Some(section) = parsed.escrow else {
        return Ok(Vec::new());
    };
    let mut out: Vec<scl_crypto::PublicKey> = Vec::new();
    for k in section.key.iter().chain(section.keys.iter()) {
        let pk = scl_crypto::PublicKey::from_key_string(k)
            .map_err(|_| anyhow::anyhow!("bad escrow public key"))?;
        if !out.iter().any(|e| e.recipient_id() == pk.recipient_id()) {
            out.push(pk);
        }
    }
    Ok(out)
}

/// Write escrow keys to `.sc/recipients.toml`, normalizing to the `keys` list
/// form (never `key`). Preserves `[recipients]`. Removes `[escrow]` if empty.
fn write_escrow_keys(path: &std::path::Path, keys: Vec<scl_crypto::PublicKey>) -> Result<()> {
    let mut file: RecipientsFile = match std::fs::read_to_string(path) {
        Ok(t) => toml::from_str(&t)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RecipientsFile::default(),
        Err(e) => return Err(e.into()),
    };
    file.escrow = if keys.is_empty() {
        None
    } else {
        Some(EscrowSection {
            key: None,
            keys: keys.iter().map(|k| k.to_key_string()).collect(),
        })
    };
    std::fs::write(path, toml::to_string(&file)?)?;
    Ok(())
}

// ---- sc secret-demo ------------------------------------------------

/// Decrypt `name` from `snapshot` using `identity`, inject it into a child
/// process environment, and return what the child read back. Proves the value
/// reaches a real process env without ever touching disk.
fn run_with_secret(
    repo: &Repo,
    snapshot: scl_core::ObjectId,
    name: &str,
    identity: &scl_crypto::SecretKey,
) -> Result<String> {
    let wt = repo.fork(snapshot, "run")?;
    let sid = wt
        .secret_id(name)
        .ok_or_else(|| anyhow::anyhow!("no secret named {name}"))?;
    let secret = repo.store().lock().unwrap().get_secret(&sid)?;
    // Integrity: the registry pointer must name the same secret it points at, so
    // a registry entry can't be silently relabeled to another (same-recipient)
    // secret. The AEAD already binds `secret.name` as AAD; this checks the
    // pointer too.
    if secret.name != name {
        return Err(anyhow::anyhow!(
            "secret name mismatch: registry entry {name} points at a secret named {}",
            secret.name
        ));
    }
    let plaintext = scl_crypto::open(&secret, identity)?; // Err if unauthorized
                                                          // Inject the raw secret bytes verbatim. On unix the value can be non-UTF-8;
                                                          // pass it as an `OsStr` so a binary secret survives intact rather than being
                                                          // silently replaced by "".
    #[cfg(unix)]
    let cmd_env_val = {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::OsStr::from_bytes(&plaintext)
    };
    #[cfg(not(unix))]
    let cmd_env_val = std::str::from_utf8(&plaintext)
        .map_err(|_| anyhow::anyhow!("secret is not valid UTF-8"))?;
    // NOTE: `plaintext` is `Zeroizing` and is wiped when this fn returns. The
    // child's stdout copy below is NOT zeroized; acceptable here because the
    // demo only logs its `.len()`, never the value itself.
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("printf %s \"${name}\""))
        .env(name, cmd_env_val)
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_secret_demo(args: SecretDemoArgs) -> Result<()> {
    let pid = std::process::id();
    let session_root = std::env::temp_dir().join(format!("scl-secret-session-{pid}"));
    let _ = std::fs::remove_dir_all(&session_root);
    std::fs::create_dir_all(&session_root)?;

    println!("=== src-control · committed-secrets demo ===");
    let budget_bytes = args.budget_mb * 1024 * 1024;
    let repo = Repo::new(Store::new(StoreConfig {
        budget_bytes,
        backend: Backend::Ephemeral(SpillPolicy::Disallow),
    }));

    // Two identities, generated in RAM (never written to disk in this demo).
    let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
    let (mallory_sk, mallory_pk) = scl_crypto::generate_keypair();
    println!("alice   recipient: {}", alice_pk.recipient_id());
    println!("mallory recipient: {}", mallory_pk.recipient_id());

    // Base snapshot: one file + one secret sealed to ALICE only.
    let secret_value = b"postgres://app:s3cr3t@db.prod/main";
    let base = repo.commit_files(
        &[("README.md".into(), b"# app\n".to_vec(), FileMode::FILE)],
        "seed",
        "init",
    )?;
    let mut setup = repo.fork(base, "setup")?;
    setup.put_secret(scl_crypto::seal(
        "DB_URL",
        secret_value,
        std::slice::from_ref(&alice_pk),
    ))?;
    let snap = setup.commit("setup", "commit DB_URL")?;
    println!(
        "\ncommitted secret DB_URL (wrapped to alice) in snapshot {}",
        snap.short()
    );

    // 1) Unauthorized context: mallory cannot decrypt.
    println!("\n--- unauthorized context (mallory) ---");
    match run_with_secret(&repo, snap, "DB_URL", &mallory_sk) {
        Ok(v) => anyhow::bail!("SECURITY FAILURE: mallory decrypted DB_URL = {v:?}"),
        Err(e) => println!("mallory run -> DENIED ({e})"),
    }
    // The stored object is still ciphertext.
    let stored = {
        let id = repo.fork(snap, "probe")?.secret_id("DB_URL").unwrap();
        repo.store().lock().unwrap().get_secret(&id)?
    };
    assert_ne!(
        stored.ciphertext, secret_value,
        "stored value must be ciphertext"
    );
    println!(
        "stored DB_URL is ciphertext ({} bytes), not the plaintext ✔",
        stored.ciphertext.len()
    );

    // 2) Authorized context: alice decrypts and injects into a child process.
    println!("\n--- authorized context (alice) ---");
    let got = run_with_secret(&repo, snap, "DB_URL", &alice_sk)?;
    assert_eq!(
        got.as_bytes(),
        secret_value,
        "alice's child must see the plaintext"
    );
    println!(
        "alice run -> child process read DB_URL = <{} bytes, matches> ✔",
        got.len()
    );

    // Materialize alice's worktree to disk (under session_root): the file tree
    // is written, but the secret registry is NOT a file and must never appear.
    // This also makes the zero-residue teardown below non-vacuous: there is real
    // on-disk content to remove and re-verify.
    let checkout_dir = session_root.join("alice-checkout");
    repo.fork(snap, "alice-checkout")?.checkout(&checkout_dir)?;
    assert!(
        checkout_dir.join("README.md").exists(),
        "checkout must materialize the file tree"
    );
    assert!(
        !checkout_dir.join("DB_URL").exists(),
        "the secret must NOT be written as a file by checkout"
    );
    println!("checkout wrote the file tree but no DB_URL secret file ✔");

    // 3) Grant mallory by re-wrapping the DEK (no value rotation).
    println!("\n--- grant mallory (re-wrap DEK) ---");
    let granted = scl_crypto::rewrap_for(&stored, &alice_sk, &mallory_pk)?;
    assert_eq!(
        granted.ciphertext, stored.ciphertext,
        "grant must not rotate the value"
    );
    let mut regrant = repo.fork(snap, "grant")?;
    regrant.put_secret(granted)?;
    let snap2 = regrant.commit("admin", "grant mallory")?;
    let got2 = run_with_secret(&repo, snap2, "DB_URL", &mallory_sk)?;
    assert_eq!(got2.as_bytes(), secret_value, "mallory should now decrypt");
    println!("mallory run after grant -> DB_URL decrypted ✔ (value not rotated)");

    // 4) Teardown + zero-residue proof: remove the session dir (which now holds
    // alice's real checkout from step 2) and verify nothing remains on disk.
    drop(setup);
    drop(repo);
    std::fs::remove_dir_all(&session_root).ok();
    let residue = session_root.exists();
    println!("\n=== teardown ===");
    if residue {
        anyhow::bail!("residual files left on disk at {}", session_root.display());
    }
    println!("RESULT: authorize/deny/grant proven; zero residual files on disk ✔");
    Ok(())
}

// ---- Persistent repo subcommand handlers -----------------------------------

fn open_repo() -> Result<scl_repo::Repo> {
    let cwd = std::env::current_dir()?;
    scl_repo::Repo::open(cwd).map_err(Into::into)
}

fn run_init() -> Result<()> {
    let repo = scl_repo::Repo::init(std::env::current_dir()?)?;
    println!(
        "initialized empty src-control repo at {}",
        repo.layout().dot_sc.display()
    );
    Ok(())
}

/// Sign `snapshot` with `identity` and print the `sc sign`-style
/// confirmation line. Shared by `sc sign` and the `--sign` flag on
/// `commit`/`amend` so the two surfaces can't drift in output shape.
fn sign_and_report(
    repo: &scl_repo::Repo,
    snapshot: scl_core::ObjectId,
    identity: Option<PathBuf>,
) -> Result<()> {
    let identity = load_identity_full(identity)?;
    repo.sign_snapshot(snapshot, &identity)?;
    let signing = identity
        .signing
        .as_ref()
        .expect("sign_snapshot succeeded, so identity carries a signing half");
    println!(
        "signed {} as {}",
        snapshot.short(),
        signing.public().to_key_string()
    );
    Ok(())
}

fn run_commit(author: &str, message: &str, sign: bool, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    if repo.head_private()?.is_some() {
        // Private branch (P34): the commit seals through the branch KEK.
        if sign {
            anyhow::bail!(
                "--sign is not supported on a private branch (signatures bind public \
                 snapshot ids; publish first, then `sc sign`)"
            );
        }
        let sk = resolve_identity_opt(identity)?;
        match repo.commit_private(author, message, sk.as_ref()) {
            Ok(id) => {
                println!("committed {} (private)", id.short());
                return Ok(());
            }
            Err(scl_repo::Error::SecretDetected(report)) => {
                drop(repo);
                eprint!("{report}");
                std::process::exit(1);
            }
            Err(e) => return Err(e.into()),
        }
    }
    match repo.commit(author, message) {
        Ok(id) => {
            println!("committed {}", id.short());
            if sign {
                sign_and_report(&repo, id, identity)?;
            }
            Ok(())
        }
        Err(scl_repo::Error::SecretDetected(report)) => {
            // Drop the repo (releases .sc/lock) before process::exit, which
            // skips destructors and would otherwise leave a stale lock file.
            drop(repo);
            eprint!("{report}");
            std::process::exit(1);
        }
        Err(e) => Err(e.into()),
    }
}

fn run_amend(
    author: &str,
    message: Option<String>,
    sign: bool,
    identity: Option<PathBuf>,
) -> Result<()> {
    let repo = open_repo()?;
    let old = repo.head_tip()?;
    match repo.amend(author, message.as_deref()) {
        Ok(id) => {
            let old_short = old.map(|o| o.short()).unwrap_or_else(|| "?".to_string());
            println!("amended {} -> {}", old_short, id.short());
            if sign {
                sign_and_report(&repo, id, identity)?;
            }
            Ok(())
        }
        Err(scl_repo::Error::SecretDetected(report)) => {
            // Drop the repo (releases .sc/lock) before process::exit, which
            // skips destructors and would otherwise leave a stale lock file.
            drop(repo);
            eprint!("{report}");
            std::process::exit(1);
        }
        Err(e) => Err(e.into()),
    }
}

fn run_scan() -> Result<()> {
    let repo = open_repo()?;
    let report = repo.scan_worktree()?;
    if report.is_empty() {
        println!("scan clean (no secrets detected)");
        return Ok(());
    }
    // Drop the repo (releases .sc/lock) before process::exit, which skips
    // destructors and would otherwise leave a stale lock file.
    drop(repo);
    print!("{report}");
    std::process::exit(1);
}

fn run_status(json: bool, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    if json {
        let s = repo_status(&repo, identity.clone())?;
        let conflicts = conflicts_json(&repo)?;
        let sparse = repo.sparse_spec()?;
        println!(
            "{}",
            serde_json::json!({
                "added": s.added,
                "modified": s.modified,
                "deleted": s.deleted,
                "merge_in_progress": repo.merge_in_progress(),
                "conflicts": conflicts,
                "pick_in_progress": repo.pick_in_progress(),
                "rebase_in_progress": repo.rebase_in_progress(),
                "rebase_resolved": repo.rebase_resolved()?,
                "sparse": sparse.prefixes(),
            })
        );
        return Ok(());
    }
    if repo.merge_in_progress() {
        println!("merge in progress; resolve and `sc commit` (or `sc merge --abort`):");
        let conflicts = repo.active_conflicts()?;
        if conflicts.is_empty() {
            println!("  (all conflicts resolved — ready to `sc commit`)");
        } else {
            for p in &conflicts {
                print_conflict_detail_line(&repo, p)?;
            }
        }
    }
    if repo.pick_in_progress() {
        if let Some(id) = repo.pick_head()? {
            println!("cherry-pick in progress: {}", id.short());
        }
        for p in &repo.active_conflicts()? {
            print_conflict_detail_line(&repo, p)?;
        }
    }
    if repo.rebase_in_progress() {
        if let Some((conflicted, done, total)) = repo.rebase_progress()? {
            if repo.rebase_resolved()? {
                // P21: the conflicted commit is already completed on disk —
                // a prior `--continue` landed it but the fold over the
                // remaining commits then errored (e.g. a later commit needs
                // `--identity`). Nothing to resolve here; just re-run
                // `--continue`, distinct from the "stopped at X" window
                // below where conflict markers are still on disk.
                println!(
                    "rebase in progress: conflict resolved — run 'sc rebase --continue' ({} of {})",
                    done + 1,
                    total
                );
            } else {
                println!(
                    "rebase in progress: stopped at {} ({} of {}); resolve conflicts then 'sc rebase --continue', or 'sc rebase --abort'",
                    conflicted.short(),
                    done + 1,
                    total
                );
                for p in &repo.active_conflicts()? {
                    print_conflict_detail_line(&repo, p)?;
                }
            }
        }
    }
    let s = repo_status(&repo, identity)?;
    let sparse = repo.sparse_spec()?;
    if !sparse.prefixes().is_empty() {
        println!("sparse: {}", sparse.prefixes().join(", "));
    }
    if s.added.is_empty() && s.modified.is_empty() && s.deleted.is_empty() {
        if !repo.merge_in_progress() && !repo.pick_in_progress() && !repo.rebase_in_progress() {
            println!("clean (working tree matches HEAD)");
        }
        return Ok(());
    }
    for p in &s.added {
        println!("A  {p}");
    }
    for p in &s.modified {
        println!("M  {p}");
    }
    for p in &s.deleted {
        println!("D  {p}");
    }
    Ok(())
}

/// Say what an abort did not restore: protected paths it has no key for, and
/// files it left because they are no longer what the stop laid (#255).
fn print_abort_report(report: &scl_repo::AbortReport) {
    for path in &report.skipped {
        eprintln!("skipped (no key): {path}");
    }
    for path in &report.kept {
        eprintln!("left in place (changed since the stop): {path}");
    }
}

fn run_merge(
    branch: Option<String>,
    abort: bool,
    author: &str,
    identity: Option<PathBuf>,
) -> Result<()> {
    let repo = open_repo()?;
    if abort {
        // Only a private branch needs the key to restore its checkout.
        let sk = if repo.head_private()?.is_some() {
            resolve_identity_opt(identity)?
        } else {
            None
        };
        let report = repo.merge_abort_with_identity(sk.as_ref())?;
        println!("merge aborted; working tree restored");
        print_abort_report(&report);
        return Ok(());
    }
    let branch = branch.ok_or_else(|| anyhow::anyhow!("merge: provide a branch or --abort"))?;
    let sk = resolve_identity_opt(identity)?;
    match repo.merge_with_identity(&branch, author, sk.as_ref()) {
        Ok((id, skipped)) => {
            println!("merged {branch}: {}", id.short());
            for path in &skipped {
                eprintln!("skipped (no key): {path}");
            }
            Ok(())
        }
        Err(scl_repo::Error::MergeConflicts(n)) => {
            println!("merge has {n} conflict(s); resolve these files then `sc commit`:");
            for p in repo.merge_conflicts()? {
                println!("  {p}");
            }
            // Exit 1 so `sc merge x && sc commit` can't commit conflict markers.
            // Drop the repo first (releases .sc/lock) — process::exit skips
            // destructors and would otherwise leave a stale lock file.
            drop(repo);
            std::process::exit(1);
        }
        Err(scl_repo::Error::UpToDate) => {
            println!("already up to date");
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn run_cherry_pick(
    refname: Option<String>,
    abort: bool,
    mainline: Option<u32>,
    author: &str,
    identity: Option<PathBuf>,
) -> Result<()> {
    let repo = open_repo()?;
    if abort {
        let report = repo.cherry_pick_abort()?;
        println!("cherry-pick aborted; working tree restored");
        print_abort_report(&report);
        return Ok(());
    }
    let refname = refname.ok_or_else(|| anyhow::anyhow!("cherry-pick needs a ref or --abort"))?;
    // Soft-resolve like `run_merge`: a missing identity file is fine —
    // ciphertext-id fast paths and plain picks need no identity at all.
    let sk = resolve_identity_opt(identity)?;
    match repo.cherry_pick(&refname, author, sk.as_ref(), mainline) {
        Ok(scl_repo::PickResult::Picked(id)) => {
            println!("picked {}", id.short());
            Ok(())
        }
        Ok(scl_repo::PickResult::AlreadyApplied) => {
            println!("already applied — nothing to do");
            Ok(())
        }
        Err(scl_repo::Error::PickConflicts(n)) => {
            println!("cherry-pick has {n} conflict(s); resolve these files then `sc commit`:");
            for p in repo.pick_conflicts()? {
                println!("  {p}");
            }
            // Exit 1 so `sc cherry-pick x && sc commit` can't commit conflict markers.
            // Drop the repo first (releases .sc/lock) — process::exit skips
            // destructors and would otherwise leave a stale lock file.
            drop(repo);
            std::process::exit(1);
        }
        Err(e) => Err(e.into()),
    }
}

fn run_rebase(
    target: Option<String>,
    r#continue: bool,
    abort: bool,
    author: &str,
    identity: Option<PathBuf>,
) -> Result<()> {
    let repo = open_repo()?;
    if abort {
        let report = repo.rebase_abort()?;
        println!("rebase aborted; working tree restored");
        print_abort_report(&report);
        return Ok(());
    }
    // Soft-resolve like `run_merge`/`run_cherry_pick`: a missing identity file
    // is fine — ciphertext-id fast paths and plain rebases need no identity.
    let sk = resolve_identity_opt(identity)?;
    let outcome = if r#continue {
        repo.rebase_continue(author, sk.as_ref())
    } else {
        let target = target
            .ok_or_else(|| anyhow::anyhow!("rebase needs a target, --continue, or --abort"))?;
        repo.rebase(&target, author, sk.as_ref())
    };
    match outcome {
        Ok(scl_repo::RebaseResult::AlreadyUpToDate) => {
            println!("already up to date");
            Ok(())
        }
        Ok(scl_repo::RebaseResult::FastForwarded(id)) => {
            println!("fast-forwarded to {}", id.short());
            Ok(())
        }
        Ok(scl_repo::RebaseResult::Rebased {
            new_tip,
            replayed,
            skipped,
        }) => {
            println!(
                "rebased: {replayed} replayed, {skipped} skipped, tip {}",
                new_tip.short()
            );
            Ok(())
        }
        Ok(scl_repo::RebaseResult::Stopped {
            conflicted,
            paths,
            done,
            total,
        }) => {
            println!(
                "rebase stopped at {} ({} of {}) with {} conflict(s); resolve these files then `sc rebase --continue`:",
                conflicted.short(),
                done + 1,
                total,
                paths.len()
            );
            for p in &paths {
                println!("  {p}");
            }
            // Exit 1 so `sc rebase x && sc commit` can't commit conflict
            // markers — mirrors `run_merge`/`run_cherry_pick`. Drop the repo
            // first (releases .sc/lock) — process::exit skips destructors.
            drop(repo);
            std::process::exit(1);
        }
        Err(e) => Err(e.into()),
    }
}

/// Lower-cased label for a [`scl_repo::ConflictKind`], shared by `sc
/// conflicts` and the per-path detail lines in `sc status`.
fn conflict_kind_label(kind: scl_repo::ConflictKind) -> &'static str {
    match kind {
        scl_repo::ConflictKind::Text => "text",
        scl_repo::ConflictKind::Binary => "binary",
        scl_repo::ConflictKind::Protected => "protected",
    }
}

/// `  <path>  [<kind>]`, with a `(needs --identity)` note for protected
/// paths. Shared by `sc conflicts`'s listing and `sc status`'s per-path
/// detail under each in-progress banner.
fn print_conflict_detail_line(repo: &scl_repo::Repo, path: &str) -> Result<()> {
    let kind = repo.conflict_kind(path)?;
    let note = if kind == scl_repo::ConflictKind::Protected {
        " (needs --identity)"
    } else {
        ""
    };
    println!("  {path}  [{}]{}", conflict_kind_label(kind), note);
    Ok(())
}

/// `[{path, kind}]` for the active op's conflicts (empty array when none is
/// in progress). Shared by `sc status --json` and `sc conflicts --json`.
fn conflicts_json(repo: &scl_repo::Repo) -> Result<serde_json::Value> {
    let mut arr = Vec::new();
    for p in repo.active_conflicts()? {
        let kind = repo.conflict_kind(&p)?;
        arr.push(serde_json::json!({"path": p, "kind": conflict_kind_label(kind)}));
    }
    Ok(serde_json::Value::Array(arr))
}

/// One `--- <label> ---` section of a conflicted path's base/ours/theirs
/// view: the bytes as UTF-8, `<binary N bytes>` when they aren't, or
/// `(absent)` for [`scl_repo::Side::Absent`].
fn print_conflict_side(label: &str, side: &scl_repo::Side) {
    println!("--- {label} ---");
    match side {
        scl_repo::Side::Absent => println!("(absent)"),
        scl_repo::Side::Present(bytes) => match std::str::from_utf8(bytes) {
            Ok(text) => {
                print!("{text}");
                if !text.ends_with('\n') {
                    println!();
                }
            }
            Err(_) => println!("<binary {} bytes>", bytes.len()),
        },
    }
}

/// `sc conflicts [path] [--identity] [--json]`: list the in-progress op's
/// conflicted paths, or show one path's base/ours/theirs.
fn run_conflicts(path: Option<String>, identity: Option<PathBuf>, json: bool) -> Result<()> {
    let repo = open_repo()?;
    if repo.active_conflict_op()?.is_none() {
        println!("no conflicts (no merge/pick/rebase in progress)");
        return Ok(());
    }
    match path {
        None => {
            if json {
                println!("{}", conflicts_json(&repo)?);
            } else {
                for p in repo.active_conflicts()? {
                    print_conflict_detail_line(&repo, &p)?;
                }
            }
            Ok(())
        }
        Some(path) => {
            let sk = resolve_identity_opt(identity)?;
            let versions = repo.conflict_versions(&path, sk.as_ref())?;
            print_conflict_side("base", &versions.base);
            print_conflict_side("ours", &versions.ours);
            print_conflict_side("theirs", &versions.theirs);
            Ok(())
        }
    }
}

/// `sc resolve --ours|--theirs <paths...>`: resolve conflicted paths to one
/// side without editing markers. Continues past a bad path (reporting it)
/// rather than aborting the whole batch, and exits 1 if any path failed —
/// mirroring `run_merge`'s lock-release-before-exit discipline.
fn run_resolve(
    ours: bool,
    theirs: bool,
    paths: Vec<String>,
    identity: Option<PathBuf>,
) -> Result<()> {
    if !ours && !theirs {
        anyhow::bail!("resolve: specify exactly one of --ours or --theirs");
    }
    let (side, label) = if ours {
        (scl_repo::ResolveSide::Ours, "ours")
    } else {
        (scl_repo::ResolveSide::Theirs, "theirs")
    };
    let repo = open_repo()?;
    let sk = resolve_identity_opt(identity)?;
    let mut any_failed = false;
    for path in &paths {
        match repo.resolve_path(path, side, sk.as_ref()) {
            Ok(()) => println!("resolved {path} ({label})"),
            Err(e) => {
                eprintln!("error {path}: {e}");
                any_failed = true;
            }
        }
    }
    if repo.active_conflicts()?.is_empty() {
        match repo.active_conflict_op()? {
            Some(scl_repo::ActiveOp::Merge) | Some(scl_repo::ActiveOp::Pick) => {
                println!("all conflicts resolved — run 'sc commit'");
            }
            Some(scl_repo::ActiveOp::Rebase) => {
                println!("all conflicts resolved — run 'sc rebase --continue'");
            }
            None => {}
        }
    }
    if any_failed {
        // Exit 1 so a scripted `sc resolve ... && sc commit` notices a
        // partial failure. Drop the repo first (releases .sc/lock) —
        // process::exit skips destructors and would otherwise leave a stale
        // lock file, mirroring `run_merge`/`run_cherry_pick`/`run_rebase`.
        drop(repo);
        std::process::exit(1);
    }
    Ok(())
}

/// Render one [`scl_repo::SigStatus`] into `sc log`'s human-readable
/// second line (`None` for `Unsigned` — the brief is explicit that an
/// unsigned commit gets no line at all, not an empty/negative one).
/// Separated from `run_log` so the four states can be unit-tested directly
/// against `SigStatus` values rather than string-matching full CLI output.
fn render_sig_status_line(status: &scl_repo::SigStatus) -> Option<String> {
    match status {
        scl_repo::SigStatus::Trusted(name) => Some(format!("  signed: {name} \u{2713}")),
        scl_repo::SigStatus::Untrusted(signer) => {
            Some(format!("  signed: {}\u{2026} ?", hex::encode(&signer[..4])))
        }
        scl_repo::SigStatus::Invalid => Some("  signature INVALID \u{2717}".to_string()),
        scl_repo::SigStatus::Unsigned => None,
    }
}

/// Render one [`scl_repo::SigStatus`] into the `"signature"` field `sc log
/// --json` embeds per entry.
fn sig_status_json(status: &scl_repo::SigStatus) -> serde_json::Value {
    match status {
        scl_repo::SigStatus::Trusted(name) => {
            serde_json::json!({"status": "trusted", "name": name})
        }
        scl_repo::SigStatus::Untrusted(signer) => {
            serde_json::json!({"status": "untrusted", "signer": hex::encode(signer)})
        }
        scl_repo::SigStatus::Invalid => serde_json::json!({"status": "invalid"}),
        scl_repo::SigStatus::Unsigned => serde_json::json!({"status": "unsigned"}),
    }
}

/// `sc log`'s per-commit transcript presence, precomputed for the WHOLE
/// history in one index read (P30). `transcripts::load` is the on-disk
/// `.sc/transcripts` index only — snapshot -> transcript id pairs — so this
/// never opens the CAS to decrypt a body; only `sc transcript show` does
/// that. `signed` is true when every transcript attached to the snapshot has
/// a non-`Unsigned` status (checking a `SignatureObj`, not the transcript
/// body, so this is still index/CAS-metadata-only, never a decrypt).
struct TranscriptMarker {
    count: usize,
    signed: bool,
}

fn transcript_markers(
    signatures: &mut scl_repo::signatures::SignatureQuery<'_>,
    repo: &scl_repo::Repo,
    trust: &std::collections::HashMap<[u8; 32], String>,
) -> Result<std::collections::BTreeMap<scl_core::ObjectId, TranscriptMarker>> {
    let index = scl_repo::transcripts::load(repo.layout())?;
    let mut by_snapshot: std::collections::BTreeMap<scl_core::ObjectId, Vec<scl_core::ObjectId>> =
        std::collections::BTreeMap::new();
    for (snap, tid) in index {
        by_snapshot.entry(snap).or_default().push(tid);
    }
    let mut out = std::collections::BTreeMap::new();
    for (snap, tids) in by_snapshot {
        let mut signed = !tids.is_empty();
        for tid in &tids {
            if matches!(
                signatures.transcript(tid, trust)?,
                scl_repo::SigStatus::Unsigned
            ) {
                signed = false;
            }
        }
        out.insert(
            snap,
            TranscriptMarker {
                count: tids.len(),
                signed,
            },
        );
    }
    Ok(out)
}

/// Render one snapshot's transcript marker for `sc log`'s human output
/// (`None` when no transcript is attached).
fn render_transcript_marker_line(
    markers: &std::collections::BTreeMap<scl_core::ObjectId, TranscriptMarker>,
    id: &scl_core::ObjectId,
) -> Option<String> {
    let m = markers.get(id)?;
    if m.signed {
        Some(format!("  transcript: {} \u{2713}", m.count))
    } else {
        Some(format!("  transcript: {}", m.count))
    }
}

fn run_log(json: bool, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    let entries = if repo.head_private()?.is_some() {
        let sk = resolve_identity_opt(identity)?;
        repo.log_private(sk.as_ref())?
    } else {
        repo.log()?
    };
    let trust = load_trust_map(&repo.layout().dot_sc.join("recipients.toml"))?;
    // Finish all fallible reads before printing, in history order.
    let mut signatures = repo.signature_query();
    let statuses: Vec<_> = entries
        .iter()
        .map(|(id, _)| signatures.snapshot(id, &trust))
        .collect::<std::result::Result<_, _>>()?;
    // Same precompute discipline for transcript presence (P30) — one index
    // read for the whole history before any printing starts.
    let markers = transcript_markers(&mut signatures, &repo, &trust)?;
    if json {
        let mut arr = Vec::with_capacity(entries.len());
        for ((id, snap), status) in entries.iter().zip(&statuses) {
            let transcript = markers
                .get(id)
                .map(|m| serde_json::json!({"count": m.count, "signed": m.signed}));
            arr.push(serde_json::json!({
                "id": id.to_hex(),
                "author": snap.author,
                "timestamp": snap.timestamp,
                "message": snap.message,
                "parents": snap.parents.iter().map(|p| p.to_hex()).collect::<Vec<_>>(),
                "signature": sig_status_json(status),
                "transcript": transcript,
            }));
        }
        print_line(&serde_json::Value::Array(arr).to_string());
        return Ok(());
    }
    for ((id, snap), status) in entries.iter().zip(&statuses) {
        print_line(&render_log_line(id, snap));
        if let Some(line) = render_sig_status_line(status) {
            print_line(&line);
        }
        if let Some(line) = render_transcript_marker_line(&markers, id) {
            print_line(&line);
        }
    }
    Ok(())
}

/// Print a line to stdout, exiting quietly (code 0) rather than panicking
/// when the reader end of the pipe has already closed — the common
/// `sc log | grep -q x` idiom under `set -o pipefail`, where `grep -q`
/// exits as soon as it finds a match and closes its stdin. The idiomatic
/// Unix fix is to reset SIGPIPE to its default disposition at process
/// startup so the process is killed by the signal like `cat`/`grep`
/// themselves, but that needs `libc`; catching `BrokenPipe` at the point of
/// writing gets the same externally-visible result (clean exit, no panic)
/// without a new dependency.
fn render_log_line(id: &scl_core::ObjectId, snap: &scl_core::Snapshot) -> String {
    let merge = if snap.parents.len() > 1 {
        " (merge)"
    } else {
        ""
    };
    // Author and message are authored by whoever made the commit, not by this user: no raw escapes.
    format!(
        "{} {} {} — {}{}",
        id.short(),
        fmt_utc(snap.timestamp),
        scl_core::sanitize_display_line(&snap.author),
        scl_core::sanitize_display_line(&snap.message),
        merge
    )
}

fn print_line(line: &str) {
    use std::io::Write;
    if let Err(e) = writeln!(std::io::stdout(), "{line}") {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("sc: error writing to stdout: {e}");
        std::process::exit(1);
    }
}

/// Show line-level working-tree changes against HEAD.
fn run_diff(identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    if repo.head_private()?.is_some() {
        let sk = resolve_identity_opt(identity)?;
        print!("{}", repo.diff_unified_private(sk.as_ref())?);
    } else {
        print!("{}", repo.diff_unified()?);
    }
    Ok(())
}

/// Status, dispatching to the private-branch variant (which needs a
/// recipient identity) when HEAD is private.
fn repo_status(repo: &scl_repo::Repo, identity: Option<PathBuf>) -> Result<scl_repo::Status> {
    if repo.head_private()?.is_some() {
        let sk = resolve_identity_opt(identity)?;
        Ok(repo.status_private(sk.as_ref())?)
    } else {
        Ok(repo.status()?)
    }
}

/// Resolve the commit/merge author: explicit `--author`, then `$SC_AUTHOR`,
/// then the OS username, then the historical `"you"` placeholder.
fn resolve_author(flag: Option<String>) -> String {
    flag.or_else(|| {
        std::env::var("SC_AUTHOR")
            .ok()
            .filter(|s| !s.trim().is_empty())
    })
    .or_else(|| std::env::var("USER").ok().filter(|s| !s.trim().is_empty()))
    .or_else(|| {
        std::env::var("USERNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
    })
    .unwrap_or_else(|| "you".to_string())
}

/// Unix seconds → `YYYY-MM-DD HH:MM` UTC, no chrono dependency (civil-from-days
/// per Howard Hinnant's algorithm).
fn fmt_utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60
    )
}

fn run_branch(
    op: Option<BranchOp>,
    name: Option<String>,
    private: bool,
    to: &[String],
    identity: Option<PathBuf>,
) -> Result<()> {
    match op {
        Some(BranchOp::Grant { name, to, identity }) => run_branch_grant(&name, &to, identity),
        Some(BranchOp::Revoke {
            name,
            recipient_id,
            identity,
        }) => run_branch_revoke(&name, &recipient_id, identity),
        Some(BranchOp::Update {
            name,
            remote,
            identity,
        }) => run_branch_update(&name, &remote, identity),
        Some(BranchOp::Trust { name, tip, remote }) => {
            run_branch_trust(&name, tip.as_deref(), &remote)
        }
        Some(BranchOp::Publish { name, identity }) => run_branch_publish(&name, identity),
        Some(BranchOp::List { json, identity }) => run_branch_list(json, identity),
        None => {
            let name = name.ok_or_else(|| anyhow::anyhow!("branch name required"))?;
            if !private {
                open_repo()?.branch(&name)?;
                println!("created branch {name}");
                return Ok(());
            }
            let repo = open_repo()?;
            let sk = load_identity(identity)?;
            let recipients_path = repo.layout().dot_sc.join("recipients.toml");
            // A missing recipients file is fine when --to is empty (creator-
            // only branch); resolving names of course still needs it.
            let pks = if to.is_empty() {
                Vec::new()
            } else {
                let dir = load_recipients(&recipients_path)?;
                resolve_names(&dir, to)?
            };
            let escrows = load_escrows(&recipients_path)?;
            let mid = repo.branch_private(&name, &sk, &pks, &escrows)?;
            let mut ids: Vec<String> = vec![sk.public().recipient_id().to_string()];
            for pk in pks.iter().chain(escrows.iter()) {
                let id = pk.recipient_id().to_string();
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            println!(
                "created PRIVATE branch {name} (manifest {}, sealed to {} key(s) incl. creator + escrow)",
                mid.short(),
                ids.len()
            );
            println!("note: content is opaque to non-recipients until `sc branch publish {name}`");
            Ok(())
        }
    }
}

fn run_branch_grant(name: &str, to: &[String], identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    let sk = load_identity(identity)?;
    let recipients_path = repo.layout().dot_sc.join("recipients.toml");
    let dir = load_recipients(&recipients_path)?;
    let pks = resolve_names(&dir, to)?;
    if pks.is_empty() {
        anyhow::bail!("pass at least one recipient with --to");
    }
    for pk in &pks {
        repo.branch_grant(name, &sk, pk)?;
        println!("granted {} on {name}", pk.recipient_id());
    }
    Ok(())
}

fn run_branch_revoke(name: &str, recipient_id: &str, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    let sk = load_identity(identity)?;
    let revoked = scl_crypto::RecipientId::from_hex(recipient_id)
        .map_err(|_| anyhow::anyhow!("bad recipient id: {recipient_id}"))?;
    // The rewrap needs a public key for every remaining recipient: pool the
    // recipients file, the escrow set, and the caller's own identity, then
    // resolve the manifest's current wrap list (minus the revoked id)
    // against it. An unresolvable id is a loud error in `branch_revoke`,
    // never silent access loss.
    let (_, manifest) = repo
        .branch_manifest(name)?
        .ok_or_else(|| anyhow::anyhow!("branch {name} is not private"))?;
    let recipients_path = repo.layout().dot_sc.join("recipients.toml");
    let mut pool: Vec<scl_crypto::PublicKey> = load_recipients(&recipients_path)
        .map(|m| m.into_values().collect())
        .unwrap_or_default();
    pool.extend(load_escrows(&recipients_path)?);
    pool.push(sk.public());
    let mut remaining: Vec<scl_crypto::PublicKey> = Vec::new();
    for wrap_id in manifest
        .kek_wraps
        .iter()
        .map(|w| w.recipient_id.as_str())
        .filter(|id| *id != revoked.as_str())
    {
        if let Some(pk) = pool.iter().find(|pk| pk.recipient_id().as_str() == wrap_id) {
            if !remaining
                .iter()
                .any(|k| k.recipient_id() == pk.recipient_id())
            {
                remaining.push(pk.clone());
            }
        }
    }
    repo.branch_revoke(name, &sk, &revoked, &remaining)?;
    println!(
        "revoked {recipient_id} on {name}; branch KEK rotated + rewrapped for {} remaining key(s)",
        remaining.len()
    );
    println!("note: a revoked recipient keeps what they already fetched (rotation != erasure)");
    Ok(())
}

fn run_branch_update(name: &str, remote: &str, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    match repo.update_private_branch(name, remote, &load_identity(identity)?) {
        Ok((id, skipped)) => {
            println!("updated {name} to {}", id.short());
            for path in skipped {
                println!(
                    "skipped {} (no access)",
                    scl_core::sanitize_display_line(&path)
                );
            }
            Ok(())
        }
        Err(scl_repo::Error::UpToDate) => {
            println!("{name} is up to date with {remote}/{name}");
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn run_branch_trust(name: &str, tip: Option<&str>, remote: &str) -> Result<()> {
    let repo = open_repo()?;
    if let Some(tip) = tip {
        let tip = tip
            .parse()
            .map_err(|_| anyhow::anyhow!("expected a full version id"))?;
        repo.trust_private_branch(name, tip, remote)?;
    }
    let (current, _) = repo
        .branch_manifest(name)?
        .ok_or_else(|| anyhow::anyhow!("{name} is not private"))?;
    let trusted = repo.trusted_private_tip(name)?;
    println!("current {}", current.to_hex());
    println!(
        "trusted {}",
        trusted.map_or("none".into(), |id| id.to_hex())
    );
    if trusted.is_none() {
        eprintln!(
            "note: the current id came from the remote and proves nothing by itself; confirm it \
             with a member over another channel"
        );
    }
    Ok(())
}

fn run_branch_publish(name: &str, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    let sk = load_identity(identity)?;
    let (tip, resealed) = repo.branch_publish(name, &sk)?;
    println!("published {name} at {}", tip.short());
    if resealed > 0 {
        println!("re-sealed {resealed} protected-path file(s) into public form");
    }
    println!("note: published commits start unsigned — `sc sign {name}` to attest them");
    Ok(())
}

fn run_branch_list(json: bool, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    let sk = resolve_identity_opt(identity)?;
    let mut rows = Vec::new();
    for (name, is_current) in repo.branches()? {
        let (private, access) = match repo.branch_manifest(&name) {
            Ok(Some(_)) => {
                let ok = repo.can_open_private(&name, sk.as_ref()).unwrap_or(false);
                (true, ok)
            }
            _ => (false, true),
        };
        rows.push((name, is_current, private, access));
    }
    if json {
        let arr: Vec<_> = rows
            .iter()
            .map(|(name, current, private, access)| {
                serde_json::json!({
                    "name": name, "current": current,
                    "private": private, "access": access,
                })
            })
            .collect();
        println!("{}", serde_json::json!(arr));
        return Ok(());
    }
    for (name, current, private, access) in rows {
        let star = if current { "*" } else { " " };
        let marker = match (private, access) {
            (false, _) => String::new(),
            (true, true) => " (private)".into(),
            (true, false) => " (private, no access)".into(),
        };
        println!("{star} {}{marker}", scl_core::sanitize_display_line(&name));
    }
    Ok(())
}

fn run_undo(identity: Option<PathBuf>) -> Result<()> {
    let sk = resolve_identity_opt(identity)?;
    let outcome = open_repo()?.undo_with_identity(sk.as_ref())?;
    println!("undid: {}", outcome.desc);
    for path in &outcome.skipped {
        eprintln!("skipped (no key): {path}");
    }
    Ok(())
}

fn run_oplog() -> Result<()> {
    let repo = open_repo()?;
    for rec in repo.oplog()?.iter().rev() {
        println!("{:>4}  {}  {}", rec.seq, fmt_utc(rec.ts), rec.desc);
    }
    Ok(())
}

/// Resolve a branch or remote-tracking ref name to its tip; a missing ref
/// errors clearly rather than the confusing `None` a raw `resolve_tip` call
/// would surface as.
fn resolve_ref_tip(repo: &scl_repo::Repo, refname: &str) -> Result<scl_core::ObjectId> {
    scl_repo::refs::resolve_tip(repo.layout(), refname)?
        .ok_or_else(|| anyhow::anyhow!("no such ref: {refname}"))
}

fn run_sign(refname: &str, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    let tip = resolve_ref_tip(&repo, refname)?;
    sign_and_report(&repo, tip, identity)
}

/// All ancestors of `tip`, `tip` included: BFS over EVERY parent (not just
/// the mainline `Repo::log` follows), deduped. `sc verify` needs this because
/// a merge's non-mainline side can carry an unsigned or badly-signed commit
/// that `sc log`'s first-parent walk would never visit.
fn history_all_parents(
    repo: &scl_repo::Repo,
    tip: scl_core::ObjectId,
) -> Result<Vec<scl_core::ObjectId>> {
    use std::collections::{BTreeSet, VecDeque};
    let mut seen: BTreeSet<scl_core::ObjectId> = BTreeSet::new();
    let mut queue: VecDeque<scl_core::ObjectId> = VecDeque::new();
    let mut order = Vec::new();
    seen.insert(tip);
    queue.push_back(tip);
    while let Some(id) = queue.pop_front() {
        order.push(id);
        let snap = {
            let store = repo.store();
            let mut store = store.lock().unwrap();
            store.get_snapshot(&id)?
        };
        for p in &snap.parents {
            if seen.insert(*p) {
                queue.push_back(*p);
            }
        }
    }
    Ok(order)
}

fn run_verify(refname: Option<String>, require: bool) -> Result<()> {
    let repo = open_repo()?;
    let tip = match refname {
        Some(r) => resolve_ref_tip(&repo, &r)?,
        None => repo
            .head_tip()?
            .ok_or_else(|| anyhow::anyhow!("HEAD is unborn"))?,
    };
    let trust = load_trust_map(&repo.layout().dot_sc.join("recipients.toml"))?;
    let history = history_all_parents(&repo, tip)?;

    let (mut trusted, mut untrusted, mut invalid, mut unsigned) = (0u32, 0u32, 0u32, 0u32);
    let mut signatures = repo.signature_query();
    for id in &history {
        let status = signatures.snapshot(id, &trust)?;
        let label = match &status {
            scl_repo::SigStatus::Trusted(name) => {
                trusted += 1;
                format!("trusted: {name}")
            }
            scl_repo::SigStatus::Untrusted(signer) => {
                untrusted += 1;
                format!("untrusted: {}…", hex::encode(&signer[..4]))
            }
            scl_repo::SigStatus::Invalid => {
                invalid += 1;
                "INVALID".to_string()
            }
            scl_repo::SigStatus::Unsigned => {
                unsigned += 1;
                "unsigned".to_string()
            }
        };
        print_line(&format!("{} {label}", id.short()));
    }
    print_line(&format!(
        "\nsummary: {trusted} trusted, {untrusted} untrusted, {invalid} invalid, {unsigned} unsigned ({} commit(s))",
        history.len()
    ));

    // Partial-clone gap report (P27 Task 5): out-of-filter objects are
    // EXPECTED to be absent on a partial clone, never missing/corrupt — print
    // a count instead of treating them as a verify failure.
    if let Some(gaps) = repo.partial_gap_count(&[tip])? {
        let prefixes = repo.promisor()?.map(|p| p.describe()).unwrap_or_default();
        print_line(&format!(
            "partial: {gaps} object(s) outside filter [{prefixes}]"
        ));
    }

    if require && (untrusted + invalid + unsigned) > 0 {
        // Drop the repo (releases .sc/lock) before process::exit, which skips
        // destructors and would otherwise leave a stale lock file — same
        // discipline as the other exit-1 paths in this file.
        drop(repo);
        std::process::exit(1);
    }
    Ok(())
}

/// Render one [`scl_repo::SigStatus`] into a short label for `sc transcript
/// list`/`sc transcript attach`'s confirmation line — mirrors `sc verify`'s
/// per-line labels.
fn transcript_sig_label(status: &scl_repo::SigStatus) -> String {
    match status {
        scl_repo::SigStatus::Trusted(name) => format!("trusted: {name}"),
        scl_repo::SigStatus::Untrusted(signer) => {
            format!("untrusted: {}…", hex::encode(&signer[..4]))
        }
        scl_repo::SigStatus::Invalid => "INVALID".to_string(),
        scl_repo::SigStatus::Unsigned => "unsigned".to_string(),
    }
}

fn run_transcript(op: TranscriptOp) -> Result<()> {
    let repo = open_repo()?;
    match op {
        TranscriptOp::Attach {
            r#ref,
            file,
            agent,
            sign,
            identity,
        } => {
            let tip = resolve_ref_tip(&repo, &r#ref)?;
            let recipients_path = repo.layout().dot_sc.join("recipients.toml");
            let recips = transcript_recipients(&recipients_path)?;
            let body = std::fs::read(&file)
                .with_context(|| format!("reading transcript file {}", file.display()))?;
            let session_label = file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("session")
                .to_string();
            let agent = agent.unwrap_or_else(|| "unknown".to_string());
            let tid = repo.attach_transcript(tip, &agent, &session_label, &body, &recips)?;
            if sign {
                let ident = load_identity_full(identity)?;
                repo.sign_transcript(tid, &ident)?;
            }
            println!("attached transcript {} to {}", tid.short(), tip.short());
            Ok(())
        }
        TranscriptOp::Show { r#ref, identity } => {
            let tip = resolve_ref_tip(&repo, &r#ref)?;
            let sk = load_identity(identity)?;
            let transcripts = repo.transcripts_for(&tip)?;
            if transcripts.is_empty() {
                println!("no transcripts attached to {}", tip.short());
                return Ok(());
            }
            for (tid, t) in &transcripts {
                println!(
                    "--- {} (agent: {}) ---",
                    tid.short(),
                    scl_core::sanitize_display_line(&t.agent)
                );
                let body = repo.open_transcript(tid, &sk)?;
                print!(
                    "{}",
                    scl_core::sanitize_display(&String::from_utf8_lossy(&body))
                );
                println!();
            }
            Ok(())
        }
        TranscriptOp::List { r#ref, json } => {
            // Precompute, one index read, no decryption on this path (P22
            // pipe-safety discipline reused verbatim for P30).
            let trust = load_trust_map(&repo.layout().dot_sc.join("recipients.toml"))?;
            let snapshots: Vec<scl_core::ObjectId> = match &r#ref {
                Some(r) => vec![resolve_ref_tip(&repo, r)?],
                None => {
                    let entries = repo.log()?;
                    entries.into_iter().map(|(id, _)| id).collect()
                }
            };
            let mut rows = Vec::new();
            let mut signatures = repo.signature_query();
            for snap in &snapshots {
                for (tid, t) in repo.transcripts_for(snap)? {
                    let status = signatures.transcript(&tid, &trust)?;
                    rows.push((*snap, tid, t.agent, status));
                }
            }
            if json {
                let arr: Vec<_> = rows
                    .iter()
                    .map(|(snap, tid, agent, status)| {
                        serde_json::json!({
                            "snapshot": snap.to_hex(),
                            "transcript": tid.to_hex(),
                            "agent": agent,
                            "signature": sig_status_json(status),
                        })
                    })
                    .collect();
                print_line(&serde_json::Value::Array(arr).to_string());
                return Ok(());
            }
            if rows.is_empty() {
                print_line("no transcripts");
                return Ok(());
            }
            for (snap, tid, agent, status) in &rows {
                print_line(&format!(
                    "{}  {}  agent={}  {}",
                    snap.short(),
                    tid.short(),
                    scl_core::sanitize_display_line(agent),
                    transcript_sig_label(status)
                ));
            }
            Ok(())
        }
        TranscriptOp::Drop { id, identity } => {
            let signer = identity.map(|p| load_identity_full(Some(p))).transpose()?;
            let tid = repo.drop_transcript(&id, signer.as_ref())?;
            println!("dropped transcript {}", tid.short());
            if signer.is_none() {
                eprintln!("note: unsigned drop is local-only; pass --identity to let trusting peers honor it");
            }
            Ok(())
        }
        TranscriptOp::Sign { r#ref, identity } => {
            let tip = resolve_ref_tip(&repo, &r#ref)?;
            let ident = load_identity_full(identity)?;
            let transcripts = repo.transcripts_for(&tip)?;
            if transcripts.is_empty() {
                println!("no transcripts attached to {}", tip.short());
                return Ok(());
            }
            for (tid, _) in &transcripts {
                repo.sign_transcript(*tid, &ident)?;
                println!("signed transcript {}", tid.short());
            }
            Ok(())
        }
    }
}

fn run_switch(name: &str, identity: Option<PathBuf>) -> Result<()> {
    let sk = resolve_identity_opt(identity)?;
    let skipped = open_repo()?.switch_with_identity(name, sk.as_ref())?;
    println!("switched to branch {name}");
    for path in &skipped {
        eprintln!("skipped (no key): {path}");
    }
    Ok(())
}

fn run_secret(op: SecretOp) -> Result<()> {
    let repo = open_repo()?;
    let recipients_path = repo.layout().dot_sc.join("recipients.toml");
    match op {
        SecretOp::Add { name, to, value } => {
            let value = match value {
                Some(v) => v,
                None => read_value_from_stdin()?,
            };
            let dir = load_recipients(&recipients_path)?;
            let named = resolve_names(&dir, &to)?;
            let escrows = load_escrows(&recipients_path)?;
            let pks = append_escrow(named.clone(), &escrows);
            // Only the named keys are recorded as accepted, before the ref
            // moves; the escrow keys count from `[escrow]` at check time.
            repo.secret_add_with_escrow(&name, value.as_bytes(), &named, &escrows)?;
            println!("added secret {name} for {} recipient(s)", pks.len());
        }
        SecretOp::Grant { name, to, identity } => {
            let dir = load_recipients(&recipients_path)?;
            let pks = resolve_names(&dir, &to)?;
            let sk = load_identity(identity)?;
            for pk in &pks {
                repo.secret_grant(&name, &sk, pk)?;
            }
            println!("granted {name} to {} recipient(s)", to.len());
        }
        SecretOp::Revoke { name, recipient_id } => {
            let rid = scl_crypto::RecipientId::from_hex(&recipient_id)
                .map_err(|_| anyhow::anyhow!("bad recipient id"))?;
            repo.secret_revoke(&name, &rid)?;
            println!("revoked {recipient_id} from {name}");
            eprintln!("hint: run `sc secret rotate {name} --identity <key>` for a cryptographic cutover of this secret, or `sc rewrap` to re-seal everything at once");
        }
        SecretOp::List { json } => {
            let infos = repo.secret_list()?;
            if json {
                let arr: Vec<serde_json::Value> = infos
                    .iter()
                    .map(|i| serde_json::json!({"name": i.name, "recipients": i.recipients}))
                    .collect();
                println!("{}", serde_json::Value::Array(arr));
            } else {
                for info in infos {
                    // A secret name comes from the repository.
                    println!(
                        "{}  ({} recipient(s))",
                        scl_core::sanitize_display_line(&info.name),
                        info.recipients
                    );
                }
            }
        }
        SecretOp::Rotate {
            name,
            value,
            value_stdin,
            to,
            identity,
        } => {
            let value = match (value, value_stdin) {
                (v @ Some(_), _) => v,
                (None, true) => Some(read_value_from_stdin()?),
                (None, false) => None,
            };
            let dir = load_recipients(&recipients_path)?;
            let escrows = load_escrows(&recipients_path)?;
            // Recipient set: explicit --to, else the secret's current recipients.
            let mut named: Vec<scl_crypto::PublicKey> = Vec::new();
            let pks = if to.is_empty() {
                let ids = repo.secret_recipients(&name)?;
                // Pool = named recipients + escrow, so an escrow-only id resolves.
                let mut pool: Vec<scl_crypto::PublicKey> = dir.values().cloned().collect();
                pool.extend(escrows.iter().cloned());
                resolve_ids_to_pubkeys(&ids, &pool)?
            } else {
                // Named on the command line, so accepted for this secret, but
                // recorded by `secret_rotate_with` only once the rotate has
                // validated (a refused command records nothing). The derived
                // set above is not: it comes from the secret's own wrap labels,
                // and `secret_rotate_with` refuses one with a key this clone
                // never accepted.
                named = resolve_names(&dir, &to)?;
                named.clone()
            };
            let pks = append_escrow(pks, &escrows);
            let new_value = value.as_deref().map(|s| s.as_bytes());
            let identity = match &value {
                Some(_) => None, // sealing a new value needs no decryption
                None => Some(load_identity(identity)?),
            };
            repo.secret_rotate_with(&name, new_value, &pks, &named, identity.as_ref())?;
            println!("rotated secret {name} for {} recipient(s)", pks.len());
            eprintln!(
                "note: rotation cuts off future reads via the current registry; the old \
                       ciphertext stays in history and anyone holding the old DEK keeps it — \
                       rotate the underlying credential too"
            );
        }
    }
    Ok(())
}

/// A `--key` argument: a `scl-pk-...` public key or a 32-hex recipient id, as
/// the id plus the key when the argument was one.
fn parse_recipient_ref(
    s: &str,
) -> Result<(scl_crypto::RecipientId, Option<scl_crypto::PublicKey>)> {
    match scl_crypto::PublicKey::from_key_string(s) {
        Ok(pk) => Ok((pk.recipient_id(), Some(pk))),
        Err(_) => scl_crypto::RecipientId::from_hex(s)
            .map(|id| (id, None))
            .map_err(|_| {
                anyhow::anyhow!("'{s}' is neither a scl-pk- public key nor a recipient id")
            }),
    }
}

/// `sc policy accept/forget`: the local record of accepted recipients
/// (ADR-0059). Touches only `.sc/accepted-recipients`, so it works while a
/// merge, pick or rebase is stopped.
fn run_policy(op: PolicyOp) -> Result<()> {
    let repo = open_repo()?;
    match op {
        PolicyOp::Status => {
            repo.check_policy()?;
            println!("no pending recipients at HEAD");
        }
        PolicyOp::Accept {
            scope,
            key,
            allow_unknown,
        } => {
            let path = repo.layout().dot_sc.join("recipients.toml");
            let mut known: Vec<scl_crypto::PublicKey> = load_recipients(&path)
                .map(|m| m.into_values().collect())
                .unwrap_or_default();
            known.extend(load_escrows(&path).unwrap_or_default());
            let mut resolved = Vec::new();
            for k in &key {
                let (id, given) = parse_recipient_ref(k)?;
                let local = known.iter().find(|pk| pk.recipient_id() == id).cloned();
                if local.is_none() && !allow_unknown {
                    anyhow::bail!(
                        "{id} is in neither [recipients] nor [escrow] of .sc/recipients.toml; \
                         check whose key it is, then pass --allow-unknown to accept it anyway"
                    );
                }
                resolved.push((id, given.or(local)));
            }
            // The whole batch is checked, then written once.
            repo.accept_recipients(&scope, &resolved)?;
            println!(
                "accepted {} recipient(s) for {}",
                resolved.len(),
                scl_core::sanitize_display_line(&scope)
            );
            // A `path:` scope names a rule's prefix exactly. One the tip has no
            // rule for is recorded all the same (a rule may arrive by a merge),
            // but it is usually a typo. A private branch has no rule list to read.
            if let Some(prefix) = scope.strip_prefix("path:") {
                if let Ok(rules) = repo.protected_prefixes() {
                    if !rules.iter().any(|(p, _)| p == prefix) {
                        eprintln!(
                            "warning: no protection rule with the prefix {:?} at the tip of the current branch; \
                             recorded anyway (see `sc protect --list`)",
                            scl_core::sanitize_display_line(prefix)
                        );
                    }
                }
            }
        }
        PolicyOp::Forget { scope, key } => {
            let (id, _) = parse_recipient_ref(&key)?;
            let shown = scl_core::sanitize_display_line(&scope);
            if repo.forget_recipient(&scope, &id)? {
                println!("forgot {id} for {shown}");
            } else {
                println!("{id} was not accepted for {shown}");
            }
        }
    }
    Ok(())
}

/// `sc escrow set/add/remove/show`: manage the break-glass escrow recipient
/// keys in `.sc/recipients.toml`. Config only — auto-including the escrow
/// keys at seal/protect time is a separate concern.
fn run_escrow(op: EscrowOp) -> Result<()> {
    let repo = open_repo()?;
    let path = repo.layout().dot_sc.join("recipients.toml");

    // Helper to resolve a public-key-or-name string to a PublicKey.
    let resolve_pubkey = |s: &str| -> Result<scl_crypto::PublicKey> {
        match scl_crypto::PublicKey::from_key_string(s) {
            Ok(pk) => Ok(pk),
            Err(_) => {
                let dir = load_recipients(&path)?;
                dir.get(s).cloned().ok_or_else(|| {
                    anyhow::anyhow!("'{s}' is not a public key or a known recipient")
                })
            }
        }
    };

    match op {
        EscrowOp::Set { key_or_name } => {
            let pk = resolve_pubkey(&key_or_name)?;
            write_escrow_keys(&path, vec![pk.clone()])?;
            println!("escrow set to {}", pk.recipient_id());
        }
        EscrowOp::Add { key_or_name } => {
            let pk = resolve_pubkey(&key_or_name)?;
            let mut keys = load_escrows(&path)?;
            keys = append_escrow(keys, std::slice::from_ref(&pk));
            write_escrow_keys(&path, keys.clone())?;
            println!(
                "escrow key added: {} ({} total)",
                pk.recipient_id(),
                keys.len()
            );
        }
        EscrowOp::Remove { id_or_name } => {
            // Try parsing as a recipient id; if that fails, look it up in [recipients].
            let target_id = match scl_crypto::RecipientId::from_hex(&id_or_name) {
                Ok(rid) => rid,
                Err(_) => {
                    let dir = load_recipients(&path)?;
                    dir.get(&id_or_name)
                        .ok_or_else(|| anyhow::anyhow!("'{id_or_name}' is not an escrow key"))?
                        .recipient_id()
                }
            };
            let keys = load_escrows(&path)?;
            let before_count = keys.len();
            let keys: Vec<_> = keys
                .into_iter()
                .filter(|k| k.recipient_id() != target_id)
                .collect();
            if keys.len() == before_count {
                return Err(anyhow::anyhow!("'{id_or_name}' is not an escrow key"));
            }
            write_escrow_keys(&path, keys.clone())?;
            println!("escrow key removed: {} ({} remain)", target_id, keys.len());
        }
        EscrowOp::Show => {
            let keys = load_escrows(&path)?;
            if keys.is_empty() {
                println!("no escrow keys set");
            } else {
                for pk in keys {
                    println!("{}: {}", pk.to_key_string(), pk.recipient_id());
                }
            }
            println!(
                "note: escrow is a recovery *policy* convenience, not enforcement — a \
                 committer using the raw API can seal without it."
            );
        }
    }
    Ok(())
}

fn run_run(identity: Option<PathBuf>, secrets_fd: Option<i32>, cmd: Vec<String>) -> Result<()> {
    let repo = open_repo()?;
    let sk = load_identity(identity)?;
    let code = match secrets_fd {
        Some(fd) => repo.run_with_secrets_fd(&sk, &cmd, fd)?,
        None => repo.run(&sk, &cmd)?,
    };
    // `process::exit` skips destructors, so the repo's RepoLock would never run
    // its Drop and `.sc/lock` would leak — bricking the next `sc` command with a
    // spurious `Locked` error. Drop the repo (releasing the lock) before exiting.
    drop(repo);
    std::process::exit(code);
}

fn check_agent_escrow(repo: &scl_repo::Repo, grants: &[String]) -> Result<()> {
    if let Some(id) = grants.first() {
        if load_escrows(&repo.layout().dot_sc.join("recipients.toml"))?
            .iter()
            .any(|pk| pk.recipient_id().as_str() != id)
        {
            anyhow::bail!("private agent output would exclude an escrow key");
        }
    }
    Ok(())
}

/// `sc work`: one-command agent-workspace session. Prints a per-workspace
/// summary; exits non-zero if any agent failed or any harvest was rejected.
#[allow(clippy::too_many_arguments)]
fn run_work(
    agents: usize,
    name: String,
    budget_mb: Option<usize>,
    secrets: WorkspaceSecrets,
    identity: Option<PathBuf>,
    author: Option<String>,
    cmd: Vec<String>,
    grants: Vec<String>,
) -> Result<()> {
    let WorkspaceSecrets {
        with_secrets,
        secrets_fd,
        secret,
    } = secrets;
    let selection = if let Some(fd) = secrets_fd {
        let mut grants = vec![Vec::new(); agents];
        for grant in secret {
            let (index, name) = grant
                .split_once(':')
                .context("--secret expects INDEX:NAME")?;
            let index: usize = index.parse().context("invalid --secret agent index")?;
            anyhow::ensure!(
                (1..=agents).contains(&index),
                "--secret agent index must be in 1..={agents}"
            );
            grants[index - 1].push(name.to_owned());
        }
        Some((fd, grants))
    } else {
        None
    };
    let repo = match budget_mb {
        Some(mb) => scl_repo::Repo::open_with_budget(std::env::current_dir()?, mb * 1024 * 1024)?,
        None => open_repo()?,
    };
    // --with-secrets needs a loadable identity (hard error); otherwise the
    // identity is optional and only decrypts protected paths at checkout.
    let sk = if with_secrets {
        Some(load_identity(identity)?)
    } else {
        resolve_identity_opt(identity)?
    };
    check_agent_escrow(&repo, &grants)?;
    let outcomes = repo.work_with_delivery(
        scl_repo::WorkOptions {
            agents,
            base_name: name,
            cmd,
            author: resolve_author(author),
            message: None,
            identity: sk,
            with_secrets,
            session_root: None,
        },
        selection,
        &grants,
    )?;

    let mut failed = false;
    println!("workspace        agent   result");
    for o in &outcomes {
        let agent = match o.agent_exit {
            Some(0) => "ok".to_string(),
            Some(code) => {
                failed = true;
                format!("exit {code}")
            }
            None => {
                failed = true;
                "spawn failed".to_string()
            }
        };
        let result = match &o.harvest {
            Ok(scl_repo::HarvestResult::Committed(id)) => {
                format!("branch {} @ {}", o.label, id.short())
            }
            Ok(scl_repo::HarvestResult::Unchanged) => "unchanged".to_string(),
            Ok(scl_repo::HarvestResult::Rejected(report)) => {
                failed = true;
                format!(
                    "REJECTED by secret scanner ({} finding(s))",
                    report.findings.len()
                )
            }
            Err(e) => {
                failed = true;
                format!("harvest error: {e}")
            }
        };
        println!("{:<16} {:<7} {result}", o.label, agent);
    }
    if !failed && grants.is_empty() {
        println!("\nintegrate with: sc merge <branch>");
    }
    // Drop before exit so the RepoLock's Drop runs (process::exit skips
    // destructors — same reasoning as run_run).
    drop(repo);
    std::process::exit(if failed { 1 } else { 0 });
}

/// `sc ws`: durable agent-workspace session (fork/list/abandon/run).
fn run_ws(op: WsOp) -> Result<()> {
    // Loaded by shell startup files, so it must work outside a repository.
    if let WsOp::Shell = op {
        print!("{}", include_str!("ws_shell.sh"));
        return Ok(());
    }
    let repo = open_repo()?;
    match op {
        WsOp::Sandbox(args) => std::process::exit(sandbox::run(repo, args)?),
        WsOp::Relocate { session } => {
            repo.ws_relocate(session.as_deref())?;
            println!("workspace paths rebound to this checkout");
        }
        WsOp::Fork {
            private_recipient,
            name,
            agents,
            identity,
            author,
        } => {
            let sk = resolve_identity_opt(identity)?;
            check_agent_escrow(&repo, &private_recipient)?;
            let session = if !private_recipient.is_empty() {
                repo.ws_fork_private(
                    name.as_deref(),
                    agents,
                    &resolve_author(author),
                    sk.as_ref(),
                    &private_recipient,
                )?
            } else {
                repo.ws_fork(
                    name.as_deref(),
                    agents,
                    &resolve_author(author),
                    sk.as_ref(),
                )?
            };
            println!(
                "forked {} workspace(s) from branch {} @ {}",
                session.workspaces.len(),
                session.base_branch,
                session.base_snapshot.short()
            );
            for entry in &session.workspaces {
                println!("  {:<3} {}", entry.index, entry.dir.display());
            }
        }
        WsOp::Open {
            name,
            setup,
            identity,
            author,
        } => {
            let sk = resolve_identity_opt(identity)?;
            let opened = repo.ws_open(&name, &resolve_author(author), sk.as_ref())?;
            eprintln!(
                "{} workspace {name} (from branch {} @ {})",
                if opened.created { "created" } else { "opened" },
                opened.session.base_branch,
                opened.session.base_snapshot.short()
            );
            if let Some(command) = setup {
                if let Some(plan) = repo.ws_setup(&opened, &command, sk.as_ref())? {
                    // Only for the warning below. A private session cannot be compared this way.
                    let changed =
                        |r: &scl_repo::Repo| r.ws_changed_for(&opened.session, &opened.entry).ok();
                    let before = changed(&repo);
                    // Release the repo lock while the setup runs, as `sc ws run` does.
                    drop(repo);
                    let code = plan.run()?;
                    if code != 0 {
                        eprintln!(
                            "setup failed (exit {code}); the workspace is kept at {}. \
                             Run the same command again to retry",
                            opened.entry.dir.display()
                        );
                        std::process::exit(code);
                    }
                    let after = open_repo().ok().and_then(|r| changed(&r));
                    if (before, after) == (Some(false), Some(true)) {
                        eprintln!(
                            "warning: the setup changed files that `sc ws harvest` would commit; \
                             add generated ones to .scignore"
                        );
                    }
                }
            }
            println!("{}", opened.entry.dir.display());
        }
        WsOp::Shell => unreachable!("handled above"),
        WsOp::List { session } => {
            let sessions = match session {
                None => repo.ws_sessions()?,
                Some(n) => vec![repo
                    .ws_session(Some(&n))?
                    .ok_or_else(|| anyhow::anyhow!("no workspace session named '{n}' open"))?],
            };
            if sessions.is_empty() {
                println!("no workspace session open");
            }
            for s in &sessions {
                // The unnamed session keeps its historical header verbatim.
                match &s.name {
                    None => print!("session base:"),
                    Some(n) => print!("session {n} base:"),
                }
                println!(" branch {} @ {}", s.base_branch, s.base_snapshot.short());
                if let Some(p) = &s.pending_refresh {
                    println!(
                        "refresh to {} did not finish: run `sc ws refresh{}` to complete it",
                        p.target.short(),
                        s.name
                            .as_deref()
                            .map(|n| format!(" --session {n}"))
                            .unwrap_or_default()
                    );
                }
                println!("index  status                       dir");
                for entry in &s.workspaces {
                    let status = repo.ws_status_label(s, entry)?;
                    println!("{:<6} {:<28} {}", entry.index, status, entry.dir.display());
                }
            }
        }
        WsOp::Run {
            session,
            index,
            secrets,
            identity,
            cmd,
        } => {
            let WorkspaceSecrets {
                with_secrets,
                secrets_fd,
                secret,
            } = secrets;
            // Resolve identity: --with-secrets requires it (hard error);
            // otherwise it's optional and only decrypts protected paths.
            let sk = if with_secrets {
                Some(load_identity(identity)?)
            } else {
                resolve_identity_opt(identity)?
            };
            let plan = repo.ws_run_plan_with_delivery(
                session.as_deref(),
                index,
                with_secrets,
                sk.as_ref(),
                secrets_fd.map(|fd| (fd, secret)),
            )?;
            // Release the repo lock before the (possibly long) command runs, so
            // other sessions can be listed, harvested or abandoned meanwhile
            // (ADR-0056); process::exit would skip the RepoLock's Drop anyway.
            drop(repo);
            std::process::exit(plan.run(&cmd)?);
        }
        WsOp::Abandon { session, index } => {
            let remaining = repo.ws_abandon(session.as_deref(), index)?;
            match index {
                Some(i) => println!("abandoned workspace {i}; {remaining} still live"),
                None => println!("abandoned the session ({remaining} workspace(s) remain)"),
            }
        }
        WsOp::Refresh {
            session,
            onto,
            identity,
        } => {
            let sk = resolve_identity_opt(identity)?;
            let r = repo.ws_refresh(session.as_deref(), onto.as_deref(), sk.as_ref())?;
            if r.workspaces.is_empty() {
                println!("already based on branch {} @ {}", r.branch, r.to.short());
            } else {
                println!(
                    "refreshed {} workspace(s) from {} to branch {} @ {}",
                    r.workspaces.len(),
                    r.from.short(),
                    r.branch,
                    r.to.short()
                );
                for w in &r.workspaces {
                    println!(
                        "  {:<3} {} written, {} removed",
                        w.index, w.written, w.removed
                    );
                    for p in &w.skipped {
                        println!("      skipped (no key): {p}");
                    }
                }
            }
        }
        WsOp::Harvest {
            session,
            into,
            identity,
            author,
            transcript,
            sign,
        } => {
            let sk = resolve_identity_opt(identity.clone())?;
            let private = repo
                .ws_session(session.as_deref())?
                .and_then(|s| s.private_recipient);
            check_agent_escrow(&repo, private.as_slice())?;
            let outcomes = if let (Some(_), Some(file)) = (&private, &transcript) {
                if !sign || into.is_some() {
                    anyhow::bail!("private transcripts require --sign and cannot use --into")
                }
                let id = load_identity_full(identity.clone())?;
                let body = std::fs::read(file)?;
                repo.ws_harvest_signed(session.as_deref(), author.as_deref(), &id, &body)?
            } else {
                repo.ws_harvest(
                    session.as_deref(),
                    into.as_deref(),
                    author.as_deref(),
                    sk.as_ref(),
                )?
            };

            // ws_harvest has already moved the landing refs by this point —
            // print the per-workspace landing status FIRST, unconditionally,
            // so ref-moving success is always reported even if the
            // transcript-attach step below fails (P17 rewrap skip-and-report
            // discipline: don't let fallible work layered on top of an
            // already-committed change hide that the change happened).
            let mut failed = false;
            for o in &outcomes {
                match o {
                    scl_repo::WsHarvestOutcome::Private {
                        index,
                        branch,
                        manifest,
                        transcript,
                    } => {
                        println!("{index:<3} private branch {branch} @ {}", manifest.short());
                        if let Some(id) = transcript {
                            println!("{index:<3} signed transcript {}", id.short());
                        }
                    }
                    scl_repo::WsHarvestOutcome::Landed { index, merged_tip } => {
                        println!("{index:<3} landed @ {}", merged_tip.short());
                    }
                    scl_repo::WsHarvestOutcome::FallbackBranch { index, branch } => {
                        failed = true;
                        println!("{index:<3} fallback: branch {branch} — resolve with `sc merge {branch}`");
                    }
                    scl_repo::WsHarvestOutcome::Unchanged { index } => {
                        println!("{index:<3} unchanged");
                    }
                    scl_repo::WsHarvestOutcome::Rejected { index, report } => {
                        failed = true;
                        println!("{index:<3} REJECTED by secret scanner: {report} — fix and re-run `sc ws harvest{}`", session.as_deref().map(|n| format!(" --session {n}")).unwrap_or_default());
                    }
                }
            }

            // P30: attach the transcript file to each workspace's landed
            // snapshot, one transcript per landing. Recipients are the same
            // full-recipients + escrow pool `sc transcript attach` uses.
            // This runs post-harvest (WsHarvestOutcome::Landed carries the
            // landed snapshot id), the lower-churn seam — no ws_harvest
            // signature change needed.
            //
            // Skip-and-report: the landing refs already moved above, so a
            // per-workspace attach/sign failure (e.g. missing
            // .sc/recipients.toml on a first run) must not abort the whole
            // command and hide the landing status already printed — it's
            // warned to stderr and the loop continues to the next
            // workspace, mirroring `sc rewrap`'s skipped-entries handling.
            if let (None, Some(file)) = (&private, &transcript) {
                let recipients_path = repo.layout().dot_sc.join("recipients.toml");
                let recips = transcript_recipients(&recipients_path)?;
                // A missing/unreadable transcript file is a genuine user
                // error (bad path) — that read stays a hard `?`, unlike the
                // per-workspace attach/sign below.
                let body = std::fs::read(file)
                    .with_context(|| format!("reading transcript file {}", file.display()))?;
                let session_label = file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("ws-harvest")
                    .to_string();
                let mut sig_identity: Option<scl_crypto::Identity> = None;
                if sign {
                    sig_identity = Some(load_identity_full(identity)?);
                }
                for o in &outcomes {
                    if let scl_repo::WsHarvestOutcome::Landed { index, merged_tip } = o {
                        let attach_result = repo
                            .attach_transcript(*merged_tip, "sc-ws", &session_label, &body, &recips)
                            .with_context(|| format!("attaching transcript to workspace {index}"));
                        let tid = match attach_result {
                            Ok(tid) => tid,
                            Err(err) => {
                                failed = true;
                                eprintln!(
                                    "warning: workspace {index} landed at {} but its \
                                     transcript could not be attached: {err:#}",
                                    merged_tip.short()
                                );
                                continue;
                            }
                        };
                        if let Some(ident) = &sig_identity {
                            if let Err(err) = repo.sign_transcript(tid, ident) {
                                failed = true;
                                eprintln!(
                                    "warning: workspace {index} transcript {} attached but \
                                     could not be signed: {err:#}",
                                    tid.short()
                                );
                                continue;
                            }
                        }
                        println!("{index:<3} transcript attached: {}", tid.short());
                    }
                }
            }

            // Drop before exit so the RepoLock's Drop runs (process::exit
            // skips destructors — same reasoning as run_run/run_work).
            drop(repo);
            std::process::exit(if failed { 1 } else { 0 });
        }
    }
    Ok(())
}

/// Load the full identity (both halves when present) from a v1 (`scl-sk-`,
/// encryption-only) or v2 (`scl-id-`, encryption + signing) identity file.
/// Signing surfaces (`sc sign`, `sc commit --sign`, `sc amend --sign`) need
/// this; encryption-only callers keep going through [`load_identity`], which
/// is this function with `.enc` projected out — same file format handling,
/// same errors, just a narrower return type so none of those call sites had
/// to change shape.
/// Whether a unix file mode lets group or others read or write the file (ssh's test for a private key).
#[cfg(unix)]
fn mode_open_to_group_or_others(mode: u32) -> bool {
    mode & 0o077 != 0
}

/// Warn once on stderr when the identity file is accessible to group or others, as ssh does for keys.
/// A warning only: an existing setup keeps working.
#[cfg(unix)]
fn warn_if_identity_too_open(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode_open_to_group_or_others(mode)
        && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        eprintln!(
            "warning: identity file {} is accessible to other users (mode {mode:04o}); \
             run `chmod 600 {}`",
            path.display(),
            path.display()
        );
    }
}

fn load_identity_full(flag: Option<PathBuf>) -> Result<scl_crypto::Identity> {
    let path = resolve_identity_path(flag);
    #[cfg(unix)]
    warn_if_identity_too_open(&path);
    let contents = scl_crypto::Zeroizing::new(
        std::fs::read_to_string(&path)
            .with_context(|| format!("reading identity {}", path.display()))?,
    );
    scl_crypto::parse_identity(&contents).map_err(Into::into)
}

fn load_identity(flag: Option<PathBuf>) -> Result<scl_crypto::SecretKey> {
    Ok(load_identity_full(flag)?.enc)
}

/// Read a secret value from stdin (for `secret add` without `--value` and
/// `secret rotate --value-stdin`), so the value never appears in process args
/// or shell history. One trailing newline is trimmed; an empty value is an
/// error (an accidental `< /dev/null` should not seal an empty secret).
fn read_value_from_stdin() -> Result<String> {
    use std::io::Read;
    eprintln!("reading secret value from stdin…");
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    let value = buf
        .strip_suffix('\n')
        .map(|s| s.strip_suffix('\r').unwrap_or(s))
        .unwrap_or(&buf);
    if value.is_empty() {
        anyhow::bail!("empty secret value on stdin; pass --value or pipe a non-empty value");
    }
    Ok(value.to_string())
}

/// Soft identity resolution for checkout/switch: a holder with no key must still
/// be able to switch (protected files are skipped). Returns `Ok(None)` when the
/// resolved path doesn't exist, `Ok(Some(..))` when it loads, and propagates the
/// error when a present file fails to parse.
fn resolve_identity_opt(flag: Option<PathBuf>) -> Result<Option<scl_crypto::SecretKey>> {
    let path = resolve_identity_path(flag.clone());
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(load_identity_full(flag)?.enc))
}

/// The `[transcripts]` recipient set (P30): every recipient in
/// `.sc/recipients.toml` plus the configured escrow keys, deduped. Used by
/// `sc transcript attach` and `sc ws harvest --transcript` — a transcript is
/// sealed to the whole recipient pool rather than a caller-chosen subset (no
/// `--to` flag; keeping this minimal per the brief).
fn transcript_recipients(recipients_path: &std::path::Path) -> Result<Vec<scl_crypto::PublicKey>> {
    let dir = load_recipients(recipients_path)?;
    let pks: Vec<scl_crypto::PublicKey> = dir.into_values().collect();
    let escrows = load_escrows(recipients_path)?;
    Ok(append_escrow(pks, &escrows))
}

/// Append every escrow key to a seal recipient set, deduped by recipient id.
fn append_escrow(
    mut pks: Vec<scl_crypto::PublicKey>,
    escrows: &[scl_crypto::PublicKey],
) -> Vec<scl_crypto::PublicKey> {
    for e in escrows {
        if !pks.iter().any(|p| p.recipient_id() == e.recipient_id()) {
            pks.push(e.clone());
        }
    }
    pks
}

fn resolve_names(
    dir: &std::collections::BTreeMap<String, scl_crypto::PublicKey>,
    names: &[String],
) -> Result<Vec<scl_crypto::PublicKey>> {
    names
        .iter()
        .map(|n| {
            dir.get(n)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown recipient: {n}"))
        })
        .collect()
}

/// Map current recipient ids back to public keys drawn from `pool`. Errors,
/// listing the unresolved ids, when a current recipient has no key in `pool`
/// (e.g. missing from `.sc/recipients.toml`) — we cannot re-wrap a key we lack.
fn resolve_ids_to_pubkeys(
    ids: &[scl_crypto::RecipientId],
    pool: &[scl_crypto::PublicKey],
) -> Result<Vec<scl_crypto::PublicKey>> {
    let mut out = Vec::with_capacity(ids.len());
    let mut unresolved = Vec::new();
    for id in ids {
        match pool
            .iter()
            .find(|pk| pk.recipient_id().as_str() == id.as_str())
        {
            Some(pk) => out.push(pk.clone()),
            None => unresolved.push(id.as_str().to_string()),
        }
    }
    if !unresolved.is_empty() {
        anyhow::bail!(
            "cannot rotate: no public key in .sc/recipients.toml for current recipient(s): {}",
            unresolved.join(", ")
        );
    }
    Ok(out)
}

/// A relative local clone source is recorded as the remote and promisor
/// origin; resolved from inside the clone it would name the wrong directory,
/// so persist the absolute path. URLs (`ssh://`, `sc+http://`, ...) and paths
/// that do not resolve are returned unchanged.
fn absolute_local_source(src: String) -> String {
    // Bucket URLs, including `sc+git::` (scp-form carriers have no `://`) and
    // its near misses, are never paths.
    if src.contains("://") || scl_repo::is_bucket_url(&src) {
        return src;
    }
    std::fs::canonicalize(&src)
        .map(|p| p.display().to_string())
        .unwrap_or(src)
}

/// Printed once by `remote add` and `clone` for hosted WAL stores.
fn hosted_notice(url: &str) {
    let host = if scl_repo::is_git_bucket_url(url) {
        "Git"
    } else {
        "forge"
    };
    eprintln!("note: hosted storage exposes public content and sealed metadata \
(branch names, recipient ids, sizes) where everyone who can read the {host} repository can read them");
}

fn run_clone(
    src: String,
    dst: PathBuf,
    git: bool,
    filter: Vec<String>,
    lazy: bool,
    no_transcripts: bool,
    allow_private_branches: bool,
) -> Result<()> {
    // `sc+git::` carries a native sc store inside a Git repository: it is a
    // bucket remote, never the P18 mirror bridge, whatever its inner URL looks
    // like.
    let hosted = scl_repo::is_hosted_bucket_url(&src);
    if hosted && git {
        anyhow::bail!(
            "--git cannot be used with {}: this URL carries a native sc store, not a Git history",
            scl_repo::redact(&src)
        );
    }
    if allow_private_branches && !hosted {
        anyhow::bail!("--allow-private-branches applies only to sc+git:: or sc+forge:: URLs");
    }
    // Auto-detect unambiguous git URL forms (https/http, scp-style, file://):
    // those can never be sc-native, so no flag is needed. Bare `ssh://` is
    // ambiguous — it means an sc-native remote (ADR-0022) unless `--git`
    // forces the mirror-bridge path (ADR-0028; user-adjudicated).
    let git_shaped =
        !hosted && scl_gitio::bridge::is_network_git_url(&src) && !src.starts_with("ssh://");
    if git || git_shaped {
        if !filter.is_empty() {
            anyhow::bail!("partial clone is not supported over git remotes");
        }
        return run_clone_git(&src, &dst);
    }
    let src = absolute_local_source(src);
    let (prefixes, blob_limit) = scl_repo::promisor::parse_clone_filters(&filter)?;
    let repo =
        scl_repo::Repo::clone_url_limited(&src, &dst, &prefixes, blob_limit, no_transcripts)?;
    if lazy {
        scl_repo::promisor::set_lazy(repo.layout(), true)?;
    }
    if allow_private_branches {
        repo.remote_allow_private_branches("origin")?;
    }
    if hosted {
        hosted_notice(&src);
    }
    let n = repo.branches()?.len();
    if let Some(promisor) = repo.promisor()? {
        println!(
            "cloned {} into {} ({} branch(es), partial: {})",
            src,
            dst.display(),
            n,
            promisor.describe()
        );
    } else {
        println!("cloned {} into {} ({} branch(es))", src, dst.display(), n);
    }
    Ok(())
}

/// Widen a partial clone: fetch objects under `prefixes` from the promisor
/// origin and widen `.sc/promisor`. Errors if this repo is not a partial
/// clone. `--all` ignores `prefixes` and instead fetches every remaining
/// object, then removes `.sc/promisor` entirely (P27 final review I2).
fn run_backfill(prefixes: Vec<String>, all: bool, lazy: bool) -> Result<()> {
    let repo = open_repo()?;
    if lazy {
        if repo.promisor()?.is_none() {
            anyhow::bail!("not a partial clone (.sc/promisor absent); --lazy has nothing to mark");
        }
        if !prefixes.is_empty() {
            repo.backfill(&prefixes)?;
            println!("backfilled {} prefix(es)", prefixes.len());
        }
        scl_repo::promisor::set_lazy(repo.layout(), true)?;
        println!("marked lazy: `sc cat` may fetch missing objects by id");
        return Ok(());
    }
    if all {
        if !prefixes.is_empty() {
            anyhow::bail!("--all fetches every remaining object; pass either --all or explicit prefixes, not both");
        }
        repo.backfill_all()?;
        println!(
            "backfilled every remaining object; this is now a full clone (.sc/promisor removed)"
        );
        return Ok(());
    }
    repo.backfill(&prefixes)?;
    println!("backfilled {} prefix(es)", prefixes.len());
    Ok(())
}

/// `sc cat <ref>:<path>`: write one file's bytes to stdout. Branch names are
/// flat (no `:`), so the first `:` splits ref from path.
fn run_cat(target: &str) -> Result<()> {
    let (refname, path) = target
        .split_once(':')
        .filter(|(r, p)| !r.is_empty() && !p.is_empty())
        .ok_or_else(|| anyhow::anyhow!("expected <ref>:<path>, got '{target}'"))?;
    let repo = open_repo()?;
    let bytes = repo.cat_at(refname, path)?;
    use std::io::Write;
    std::io::stdout().write_all(&bytes)?;
    Ok(())
}

/// Clone from a hosted Git URL: init + remote add origin --git + fetch +
/// adopt the remote's default branch (P10's unborn fast-forward adoption).
/// Reached by auto-detect for unambiguous git URL forms, or by `--git` for
/// `ssh://` git hosts (bare `ssh://` stays sc-native, ADR-0022).
fn run_clone_git(url: &str, dst: &std::path::Path) -> Result<()> {
    // Guard: --git requires a network git URL. For local paths, use
    // `sc remote add <name> <path> --git` + `sc fetch` instead.
    if !scl_gitio::bridge::is_network_git_url(url) {
        anyhow::bail!(
            "clone --git needs a git URL (https://, git@host:path, ssh://, file://); \
             for a local git repo, use `sc remote add <name> <path> --git` + `sc fetch` instead"
        );
    }

    // An existing destination must be an empty directory (git parity).
    let mut claim = scl_repo::sync::claim_clone_dir(dst)?;
    let repo = match claim.init_repo() {
        Ok(r) => r,
        Err(e) => {
            // Removes `.sc/` only if `init_repo` created it exclusively.
            scl_repo::sync::discard_failed_clone(&claim);
            return Err(e.into());
        }
    };
    // A failed clone takes itself back out, as `git clone` does, while `repo`
    // still holds the repo lock.
    let adopted = (|| -> Result<String> {
        repo.remote_add_git("origin", url)?;

        // Sync the mirror, then point the unborn HEAD at the remote's default
        // branch name BEFORE fetching, so the tracking ref and local branch agree.
        let mirror = git_remote_effective_path(&repo, "origin", url, true)?;
        let default = scl_gitio::bridge::remote_default_branch(&mirror)?;
        scl_repo::refs::write_head(repo.layout(), &default)?;

        run_fetch_git(&repo, "origin")?;
        // Adopt: merge the tracking ref into the unborn branch (ADR-0018's
        // unborn fast-forward). Author resolution mirrors run_merge's.
        let author = resolve_author(None);
        repo.merge(&format!("origin/{default}"), &author)?;
        Ok(default)
    })();
    let default = match adopted {
        Ok(default) => default,
        Err(e) => {
            scl_repo::sync::discard_failed_clone(&claim);
            drop(repo);
            return Err(e);
        }
    };
    println!("cloned {url} into {} (branch {default})", dst.display());
    Ok(())
}

/// Does the listener run on the default connection budget with no explicit
/// bound on either knob? A nonzero `--max-pack-size` already lowers the default
/// budget with it; `0` (unlimited) still falls back to the 16 GiB default.
fn runs_default_budget(conn_bytes_given: bool, max_pack_size: Option<u64>) -> bool {
    !conn_bytes_given && matches!(max_pack_size, None | Some(0))
}

/// Serve a repo over the wire protocol: either on stdin/stdout (invoked as
/// the remote-side command by `ssh` for `ssh://` remotes), or over TCP for
/// `sc+http://` clients (P26, `--http <addr>`; blocks until the listener is
/// dropped, e.g. by process termination). Exactly one mode is required.
/// `--read-only`/`--allow-public` are `--http`-only (P29): `--stdio`
/// delegates auth/access entirely to ssh, so combining them is refused
/// rather than silently ignored. `--max-connections`/`--timeout` are also
/// `--http`-only (P31). `--max-pack-size` and `--max-conn-bytes` apply
/// to both (P31, #233). `--store`
/// (P36c) redirects served content to a bucket WAL remote; `path` remains
/// the serve home (tokens/TLS identity/scratch) either way. A malformed
/// `--store` URL is validated up front, before any bind — same fail-fast
/// idiom as `run_remote`'s `BucketUrl::parse` check. A `sc+git::` store
/// (ADR-0060) refuses private-branch objects unless `--allow-private-branches`
/// is given, which only that store accepts, and reaps Git caches a killed
/// earlier server left in the serve home.
fn run_serve(
    stdio: bool,
    http: Option<String>,
    read_only: bool,
    allow_public: bool,
    max_connections: Option<u32>,
    timeout: Option<u64>,
    max_pack_size: Option<u64>,
    max_conn_bytes: Option<String>,
    tls: bool,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    store: Option<String>,
    allow_private_branches: bool,
    path: PathBuf,
) -> Result<()> {
    let max_pack = max_pack_size.unwrap_or(scl_repo::wire::DEFAULT_MAX_PACK_SIZE);
    let default_budget = runs_default_budget(max_conn_bytes.is_some(), max_pack_size);
    let conn_bytes = match max_conn_bytes {
        Some(raw) => {
            scl_core::parse_byte_size(&raw).map_err(|e| anyhow::anyhow!("--max-conn-bytes: {e}"))?
        }
        None => scl_repo::wire::default_max_conn_bytes(max_pack),
    };
    scl_repo::wire::validate_max_conn_bytes(conn_bytes, max_pack, scl_core::max_object_size())?;
    if let Some(url) = &store {
        scl_repo::BucketUrl::parse(url)?; // fail fast on malformed URLs, before any bind
    }
    let git_store = store.as_deref().is_some_and(scl_repo::is_git_bucket_url);
    if allow_private_branches && !git_store {
        anyhow::bail!("--allow-private-branches applies only to --store sc+git::<git-url>");
    }
    if git_store {
        // A killed earlier server can have left its Git cache in the serve home.
        scl_repo::wire::reap_stale_serve_scratch(&path);
        // Once per daemon start; a `--stdio` session would repeat it to every ssh client.
        if !allow_private_branches && http.is_some() {
            eprintln!(
                "note: serving a Git repository; private-branch objects are refused \
                 (--allow-private-branches accepts them). git must authenticate without \
                 prompting (ssh agent, a key without a passphrase, or a credential helper)"
            );
        }
    }
    match (stdio, http) {
        (true, None) => {
            if read_only || allow_public {
                anyhow::bail!("--read-only/--allow-public apply only to --http, not --stdio");
            }
            if max_connections.is_some() || timeout.is_some() {
                anyhow::bail!("--max-connections/--timeout apply only to --http, not --stdio");
            }
            if tls || tls_cert.is_some() || tls_key.is_some() {
                anyhow::bail!(
                    "--tls applies only to --http (ssh already provides --stdio's confidential channel)"
                );
            }
            // `--http`'s `handle_http_connection` gates on `.sc/` presence
            // before any dispatch, store mode included (the 404 follows the
            // auth gate (#207); a listener that requires a token answers 401
            // first).
            // `--stdio` has no such gate upstream — enforce it here, before
            // touching stdin, so a `--store` session never auto-vivifies
            // `<path>/.sc/tmp/` under an uninitialized directory (which
            // `TempServeDir::create_in` would otherwise do via
            // `create_dir_all`) and never leaves an empty `.sc/tmp/` behind
            // after teardown (its `Drop` only removes the leaf spool dir).
            // Local (non-`--store`) `--stdio` needs no separate check here:
            // `LocalTransport::open` already fails closed on a missing
            // `.sc/` inside `serve_with_policy` itself.
            if store.is_some() && !path.join(".sc").is_dir() {
                anyhow::bail!(
                    "sc serve --store requires an initialized serve home (run `sc init` in {} first): \
                     tokens, TLS identity, and pack spills live under its .sc/",
                    path.display()
                );
            }
            scl_repo::wire::validate_max_pack_size(max_pack, scl_core::max_object_size())?;
            let policy = scl_repo::wire::WirePolicy {
                read_only: false,
                max_pack_size: max_pack,
                ro_drain_cap: scl_repo::wire::RO_DRAIN_CAP,
                max_conn_bytes: conn_bytes,
                allow_private_branches,
            };
            let mut stdin = std::io::stdin().lock();
            let mut stdout = std::io::stdout().lock();
            match &store {
                Some(url) => scl_repo::wire::serve_bucket_with_policy(
                    url,
                    &path,
                    &mut stdin,
                    &mut stdout,
                    policy,
                )?,
                None => scl_repo::wire::serve_with_policy(&path, &mut stdin, &mut stdout, policy)?,
            }
            Ok(())
        }
        (false, Some(addr)) => {
            let mut limits = scl_repo::http_transport::ServeLimits::default();
            if let Some(n) = max_connections {
                limits.max_connections = n;
            }
            if let Some(t) = timeout {
                limits.timeout_secs = t;
            }
            if let Some(m) = max_pack_size {
                limits.max_pack_size = m;
            }
            limits.max_conn_bytes = conn_bytes;
            limits.allow_private_branches = allow_private_branches;
            if default_budget && !read_only && !scl_repo::http_transport::addr_is_loopback(&addr) {
                eprintln!(
                    "warning: writable listener on {addr} runs with the default --max-conn-bytes \
                     ({conn_bytes} bytes per connection, times --max-connections); this does not \
                     bound server memory or disk tightly. Lower --max-conn-bytes and \
                     --max-pack-size together."
                );
            }
            let tls_mode = match (tls, tls_cert, tls_key) {
                (false, None, None) => scl_repo::http_transport::TlsMode::Off,
                (false, _, _) => anyhow::bail!("--tls-cert/--tls-key require --tls"),
                (true, None, None) => scl_repo::http_transport::TlsMode::AutoMint,
                (true, Some(cert), Some(key)) => {
                    scl_repo::http_transport::TlsMode::Pem { cert, key }
                }
                (true, _, _) => anyhow::bail!("--tls-cert and --tls-key must be given together"),
            };
            scl_repo::http_transport::serve_http(
                &addr,
                &path,
                read_only,
                allow_public,
                limits,
                tls_mode,
                store.as_deref(),
            )?;
            Ok(())
        }
        (true, Some(_)) => anyhow::bail!("sc serve accepts only one of --stdio or --http"),
        (false, None) => anyhow::bail!("sc serve requires --stdio or --http <addr>"),
    }
}

/// Manage `.sc/serve-tokens.toml` access tokens for `sc serve --http`
/// (P29). Operates on the repo rooted at the current directory (`sc serve
/// token` is meant to be run from inside the repo being served, matching
/// every other `.sc/`-scoped CLI command).
fn run_serve_token(op: ServeTokenOp) -> Result<()> {
    let repo = open_repo()?;
    let layout = repo.layout();
    match op {
        ServeTokenOp::Add {
            label,
            scope,
            expires,
        } => {
            let scope = match scope.as_str() {
                "ro" => scl_repo::serve_tokens::Scope::Ro,
                "rw" => scl_repo::serve_tokens::Scope::Rw,
                other => anyhow::bail!("scope must be 'ro' or 'rw', got {other}"),
            };
            let expires_at = expires
                .map(|e| scl_repo::serve_tokens::parse_expiry(&e, scl_repo::serve_tokens::now()))
                .transpose()?;
            let raw = scl_repo::serve_tokens::add_expiring(layout, &label, scope, expires_at)?;
            println!("{raw}");
            eprintln!(
                "token '{label}' ({scope:?}) added — store this value now; it is not recoverable"
            );
            Ok(())
        }
        ServeTokenOp::Remove { label } => {
            scl_repo::serve_tokens::remove(layout, &label)?;
            eprintln!("removed serve token '{label}'");
            Ok(())
        }
        ServeTokenOp::Rotate { label } => {
            let raw =
                scl_repo::serve_tokens::rotate(layout, &label, scl_repo::serve_tokens::now())?;
            println!("{raw}");
            eprintln!(
                "token '{label}' rotated — store this value now; the old one no longer works"
            );
            Ok(())
        }
        ServeTokenOp::List { json } => {
            let tokens = scl_repo::serve_tokens::load(layout)?;
            let now = scl_repo::serve_tokens::now();
            if json {
                let v: Vec<_> = tokens
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "label": t.label,
                            "scope": format!("{:?}", t.scope).to_lowercase(),
                            "expires_at": t.expires_at,
                            "expired": t.is_expired(now),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                for t in tokens {
                    let expiry = match t.expires_at {
                        None => String::new(),
                        Some(e) => format!(
                            "  expires {}{}",
                            scl_repo::serve_tokens::format_time(e),
                            if t.is_expired(now) { "  EXPIRED" } else { "" }
                        ),
                    };
                    println!(
                        "{}  {}{expiry}",
                        t.label,
                        format!("{:?}", t.scope).to_lowercase()
                    );
                }
            }
            Ok(())
        }
    }
}

/// The local git path P10's import/export machinery should operate on for
/// `remote`: the URL itself when it is a local path, or the synced bare
/// mirror when it is a network URL (ADR-0028 bridge). `sync_from_network`
/// runs `git fetch` into the mirror first — wanted on sc fetch (fresh data)
/// and on clone; NOT on push (export goes into the mirror as-is; a stale
/// mirror head just means git push reports non-ff, verbatim).
fn git_remote_effective_path(
    repo: &scl_repo::Repo,
    remote: &str,
    url: &str,
    sync_from_network: bool,
) -> Result<std::path::PathBuf> {
    if !scl_gitio::bridge::is_network_git_url(url) {
        return Ok(std::path::PathBuf::from(url));
    }
    let mirror_dir = repo
        .layout()
        .dot_sc
        .join("git-remotes")
        .join(remote)
        .join("mirror.git");
    let mirror = scl_gitio::bridge::ensure_mirror(&mirror_dir, url)?;
    if sync_from_network {
        scl_gitio::bridge::mirror_fetch(&mirror)?;
    }
    Ok(mirror)
}

fn run_remote(op: RemoteOp) -> Result<()> {
    let repo = open_repo()?;
    match op {
        RemoteOp::Add {
            name,
            url,
            git,
            allow_private_branches,
        } => {
            let hosted = scl_repo::is_hosted_bucket_url(&url);
            if hosted && git {
                anyhow::bail!(
                    "--git cannot be used with {}: this URL carries a native sc store, not a Git history",
                    scl_repo::redact(&url)
                );
            }
            if allow_private_branches && !hosted {
                anyhow::bail!(
                    "--allow-private-branches applies only to sc+git:: or sc+forge:: URLs"
                );
            }
            if git {
                if !scl_gitio::bridge::is_network_git_url(&url)
                    && !std::path::Path::new(&url).join("HEAD").exists()
                    && !std::path::Path::new(&url).join(".git").exists()
                {
                    anyhow::bail!("'{url}' is neither a git URL nor a local git repo");
                }
                repo.remote_add_git(&name, &url)?;
                println!("added git remote {name} -> {url}");
                if scl_gitio::bridge::is_network_git_url(&url) {
                    println!("  (network: transport via the system git binary)");
                }
            } else {
                if url.starts_with("ssh://") {
                    scl_repo::SshUrl::parse(&url)?; // fail fast on malformed URLs
                }
                // The reserved scheme prefix, not just the exact `://` form: a
                // near miss such as `sc+https:/host/repo` would otherwise be
                // recorded and later read as a local path.
                if url.starts_with("sc+http:") || url.starts_with("sc+https:") {
                    scl_repo::ScHttpUrl::parse(&url)?; // fail fast on malformed URLs
                }
                if scl_repo::is_bucket_url(&url) {
                    scl_repo::BucketUrl::parse(&url)?; // fail fast on malformed URLs
                }
                repo.remote_add_opts(&name, &url, allow_private_branches)?;
                // A bucket URL can carry userinfo; never echo it back.
                let shown = if hosted {
                    scl_repo::redact(&url)
                } else {
                    url.clone()
                };
                println!("added remote {name} -> {shown}");
                if hosted {
                    hosted_notice(&url);
                }
            }
        }
        RemoteOp::Set {
            name,
            allow_private_branches,
            no_allow_private_branches,
        } => {
            if !allow_private_branches && !no_allow_private_branches {
                anyhow::bail!(
                    "nothing to set: pass --allow-private-branches or --no-allow-private-branches"
                );
            }
            if allow_private_branches {
                let url = repo
                    .remotes()?
                    .into_iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, u)| u)
                    .ok_or_else(|| anyhow::anyhow!("no such remote: {name}"))?;
                if !scl_repo::is_hosted_bucket_url(&url) {
                    anyhow::bail!(
                        "--allow-private-branches applies only to sc+git:: or sc+forge:: URLs"
                    );
                }
            }
            repo.remote_set_allow_private_branches(&name, allow_private_branches)?;
            println!(
                "remote {name}: private branches {}",
                if allow_private_branches {
                    "allowed"
                } else {
                    "not allowed"
                }
            );
        }
        RemoteOp::Compact {
            name,
            dry_run,
            prune_expire,
            allow_short_grace,
        } => {
            let grace = parse_duration(&prune_expire)?;
            if grace < std::time::Duration::from_secs(3600) && !allow_short_grace {
                anyhow::bail!(
                    "--prune-expire under 1h can delete a pack an in-flight push has uploaded but \
                     not committed; pass --allow-short-grace only if nothing is pushing or fetching"
                );
            }
            let url = repo
                .remotes()?
                .into_iter()
                .find(|(n, _)| *n == name)
                .map(|(_, u)| u)
                .ok_or_else(|| anyhow::anyhow!("no such remote: {name}"))?;
            if !scl_repo::is_bucket_url(&url) {
                anyhow::bail!("remote '{name}' is not a bucket remote ({url}); nothing to compact");
            }
            let transport = scl_repo::BucketTransport::open(&url)?;
            let rep = transport.compact(&scl_repo::CompactOptions {
                prune_expire: grace,
                dry_run,
                ..Default::default()
            })?;
            print_compact_report(&name, &url, &rep);
        }
        RemoteOp::List => {
            let cfg = scl_repo::RemoteConfig::load(repo.layout())?;
            for (name, url) in repo.remotes()? {
                let kind = match cfg.kind(&name) {
                    Some(scl_repo::RemoteKind::Git) => "git",
                    _ => "sc",
                };
                println!("{name}\t{url}\t[{kind}]");
            }
        }
    }
    Ok(())
}

/// Human-readable summary of a bucket compaction (`dry_run` reads "would").
fn print_compact_report(name: &str, url: &str, rep: &scl_repo::CompactReport) {
    let (merge, delete) = if rep.dry_run {
        ("would merge", "would delete")
    } else {
        ("merged", "deleted")
    };
    println!(
        "compact {name} ({url}){}",
        if rep.dry_run { " [dry run]" } else { "" }
    );
    println!(
        "  {merge} {} pack(s) into {}",
        rep.packs_merged, rep.packs_created
    );
    println!(
        "  {delete} {} log entr{}, {} checkpoint(s), {} pack(s) ({} bytes), cutoff checkpoint {}",
        rep.logs_deleted,
        if rep.logs_deleted == 1 { "y" } else { "ies" },
        rep.checkpoints_deleted,
        rep.packs_deleted,
        rep.bytes_deleted,
        rep.cutoff
    );
    if rep.packs_held_back > 0 {
        println!(
            "  kept {} unreferenced pack(s) younger than the grace window",
            rep.packs_held_back
        );
    }
    for note in &rep.notes {
        println!("  note: {note}");
    }
}

/// Fetch from `remote`, dispatching on its configured kind: a `git`-kind
/// remote gets a full-history import into a remote-tracking ref (see
/// `run_fetch_git`); an `sc`-kind remote (or unconfigured, defaulting to `sc`)
/// uses the existing object-transport fetch.
fn run_fetch(remote: &str, no_transcripts: bool, no_blob_limit: bool) -> Result<()> {
    let repo = open_repo()?;
    let cfg = scl_repo::RemoteConfig::load(repo.layout())?;
    match cfg.kind(remote) {
        Some(scl_repo::RemoteKind::Git) => run_fetch_git(&repo, remote),
        _ => {
            let remote_refs = repo.fetch_limited(remote, no_transcripts, no_blob_limit)?;
            println!("fetched {remote}: {} remote branch(es)", remote_refs.len());
            for (branch, tip) in remote_refs {
                println!("  {remote}/{branch} -> {}", tip.short());
            }
            Ok(())
        }
    }
}

/// Fetch a git-backed remote: import full history for the current branch into
/// `refs/remotes/<remote>/<branch>`, maintaining the marks map.
///
/// Atomicity order: import (object writes) happens first, then new marks are
/// appended, and the remote-tracking ref is written last. The ref is the
/// reachability root for gc, so a crash between marks and ref leaves only
/// gc-collectible orphans rather than a ref pointing at missing objects.
fn run_fetch_git(repo: &scl_repo::Repo, remote: &str) -> Result<()> {
    use std::collections::HashMap;
    let cfg = scl_repo::RemoteConfig::load(repo.layout())?;
    let url = cfg
        .url(remote)
        .ok_or_else(|| anyhow::anyhow!("no such remote: {remote}"))?
        .to_string();
    let branch = scl_repo::refs::current_branch(repo.layout())?;
    let path = git_remote_effective_path(repo, remote, &url, true)?;

    // Known marks: git-oid-hex -> sc-id.
    let marks = scl_repo::MarksStore::open(repo.layout(), remote)?;
    let mut known: HashMap<String, scl_core::ObjectId> = HashMap::new();
    for (g, s) in marks.load()? {
        let id = s
            .parse()
            .map_err(|_| anyhow::anyhow!("bad sc id in marks: {s}"))?;
        known.insert(g, id);
    }

    let report = {
        let store_arc = repo.vfs().store();
        let mut store = store_arc.lock().unwrap();
        scl_gitio::import_history(&mut store, &path, &branch, &known)?
    };

    // Persist new marks first, then the reachability root (the tracking ref) last.
    let new: Vec<(String, String)> = report
        .new_marks
        .iter()
        .map(|(g, s)| (g.clone(), s.to_hex().to_string()))
        .collect();
    marks.append(&new)?;
    scl_repo::refs::write_remote_tip(repo.layout(), remote, &branch, &report.tip)?;

    println!(
        "fetched {remote} (git): {}/{branch} -> {} ({} new commit(s))",
        remote,
        report.tip.short(),
        report.new_marks.len()
    );
    Ok(())
}

fn run_push(remote: &str, include_encrypted: bool, no_transcripts: bool) -> Result<()> {
    let repo = open_repo()?;
    let cfg = scl_repo::RemoteConfig::load(repo.layout())?;
    match cfg.kind(remote) {
        Some(scl_repo::RemoteKind::Git) => {
            // The git bridge NEVER carries a private branch (ADR-0044 §7):
            // there is no git structure to write — the structure is what's
            // sealed — and `--include-encrypted` does not apply.
            let branch = scl_repo::refs::current_branch(repo.layout())?;
            if repo.is_private_branch(&branch)? {
                anyhow::bail!(
                    "branch {branch} is private and cannot cross the git bridge; \
                     `sc branch publish {branch}` first"
                );
            }
            // A partial clone cannot export: the git bridge walks the whole
            // history and every blob, and the first absent object would fail
            // it partway through. Refuse up front, like `sc export` does.
            if repo.promisor()?.is_some() {
                anyhow::bail!(
                    "refusing to push to a git remote: this is a partial clone \
                     (.sc/promisor present) and the git bridge needs the whole history \
                     and every blob; run `sc backfill --all` to convert to a full clone first"
                );
            }
            run_push_git(&repo, remote, include_encrypted)
        }
        _ => {
            let tip = repo.push_opts(remote, no_transcripts)?;
            println!("pushed to {remote}: {}", tip.short());
            Ok(())
        }
    }
}

/// Push the current branch to a git-backed remote, fast-forward-only. The
/// snapshot↔commit marks map carries identity so already-pushed commits are
/// reused, not rewritten.
///
/// Atomicity order: `export_branch` writes the git objects and advances the git
/// ref, then new marks are appended. A crash between export and `marks.append`
/// leaves git advanced but sc marks missing, so the next push sees a remote
/// commit it can't map and refuses "fetch first" — a safe refuse, not corruption.
fn run_push_git(repo: &scl_repo::Repo, remote: &str, include_encrypted: bool) -> Result<()> {
    use std::collections::HashMap;
    let cfg = scl_repo::RemoteConfig::load(repo.layout())?;
    let url = cfg
        .url(remote)
        .ok_or_else(|| anyhow::anyhow!("no such remote: {remote}"))?
        .to_string();
    let branch = scl_repo::refs::current_branch(repo.layout())?;
    let ref_name = format!("refs/heads/{branch}");
    let local_tip = repo
        .head_tip()?
        .ok_or_else(|| anyhow::anyhow!("branch is unborn — nothing to push"))?;
    let path = git_remote_effective_path(repo, remote, &url, false)?;

    // Load marks both directions.
    let marks = scl_repo::MarksStore::open(repo.layout(), remote)?;
    let pairs = marks.load()?;
    let mut git_to_sc: HashMap<String, scl_core::ObjectId> = HashMap::new();
    let mut known_sc_to_git: HashMap<scl_core::ObjectId, String> = HashMap::new();
    for (g, s) in &pairs {
        let id: scl_core::ObjectId = s
            .parse()
            .map_err(|_| anyhow::anyhow!("bad sc id in marks: {s}"))?;
        git_to_sc.insert(g.clone(), id);
        known_sc_to_git.insert(id, g.clone());
    }

    // Fast-forward gate against the remote git ref. For a network remote,
    // `path` is the local mirror, which is advanced by BOTH `sc fetch` and
    // our own `export_branch` below — it is last-known-or-locally-exported
    // state, not confirmed network state. That is exactly why the network
    // leg (`mirror_push`) must always run for network remotes, even when
    // the mirror already matches `local_tip`: a prior `mirror_push` may
    // have failed after `export_branch` had already advanced the mirror,
    // stranding the commit behind this gate. git itself no-ops the push
    // when the network is truly current, and retries it otherwise.
    if let Some(remote_git_hex) = scl_gitio::read_ref(&path, &ref_name)? {
        match git_to_sc.get(&remote_git_hex) {
            Some(&remote_sc) if remote_sc == local_tip => {
                if scl_gitio::bridge::is_network_git_url(&url) {
                    scl_gitio::bridge::mirror_push(&path, &branch)?;
                }
                println!("push {remote} (git): already up to date");
                return Ok(());
            }
            Some(&remote_sc) => {
                let store_arc = repo.vfs().store();
                let mut store = store_arc.lock().unwrap();
                if !scl_repo::merge::is_ancestor(&mut store, remote_sc, local_tip)? {
                    anyhow::bail!("non-fast-forward: remote {remote}/{branch} has commits not in local history");
                }
            }
            None => {
                anyhow::bail!(
                    "non-fast-forward: remote {remote}/{branch} points at a commit sc has never seen ({}); fetch first",
                    &remote_git_hex[..12.min(remote_git_hex.len())]
                );
            }
        }
    }

    // Export (reusing known commits), then persist newly-written marks.
    let report = {
        let store_arc = repo.vfs().store();
        let mut store = store_arc.lock().unwrap();
        let opts = scl_gitio::ExportOptions {
            to: &path,
            ref_name: &ref_name,
            include_encrypted,
            known_git_commits: &known_sc_to_git,
        };
        scl_gitio::export_branch(&mut store, local_tip, &opts)?
    };
    let new: Vec<(String, String)> = report
        .new_marks
        .iter()
        .map(|(g, s)| (g.clone(), s.to_hex().to_string()))
        .collect();
    marks.append(&new)?;

    // Ordering: export + marks precede the network push (mirroring the
    // atomicity comment above) — a crash after export/marks but before
    // `mirror_push` leaves the mirror ahead of the network, and the next
    // `sc push` retries `mirror_push` (via the ff-gate above, which now
    // always attempts the network leg for network remotes). The
    // stale-network-ff case is caught by git itself. This must run BEFORE
    // the success println below — a failed network leg must not print
    // success.
    if scl_gitio::bridge::is_network_git_url(&url) {
        scl_gitio::bridge::mirror_push(&path, &branch)?;
    }

    println!(
        "pushed {} commit(s) to {remote} (git) at {ref_name}: {}",
        report.new_marks.len(),
        &report.git_commit[..12.min(report.git_commit.len())]
    );
    if report.protected_blobs_as_ciphertext > 0 || report.secrets_dropped > 0 {
        eprintln!(
            "  warning: {} protected file(s) pushed as ciphertext; {} secret(s) dropped (Git cannot enforce confidentiality)",
            report.protected_blobs_as_ciphertext, report.secrets_dropped
        );
    }
    if report.signatures_dropped > 0 {
        eprintln!(
            "  warning: {} snapshot signature(s) dropped (Git has no native equivalent for sc's detached signatures)",
            report.signatures_dropped
        );
    }
    if report.transcripts_dropped > 0 {
        eprintln!(
            "  warning: {} session transcript(s) dropped (Git has no native equivalent for sc's sealed transcripts)",
            report.transcripts_dropped
        );
    }
    if report.stale_marks > 0 {
        eprintln!(
            "  note: {} mark(s) referenced git commit(s) pruned from the target; re-synthesized with fresh ids",
            report.stale_marks
        );
    }
    if scl_gitio::bridge::is_network_git_url(&url) {
        println!("pushed {remote} -> network ({url})");
    }
    Ok(())
}

/// FILENAME heuristic (NOT the P5 content scanner): does this basename look
/// like a low-entropy secret better served by `sc secret` than by convergent
/// `sc protect`? Case-insensitive. This is deliberately distinct from
/// `crates/repo`'s content-regex secret scanner (which inspects file bytes at
/// commit time) — this predicate only ever looks at a path's basename, and
/// must not invoke or import the content scanner's patterns.
fn looks_like_low_entropy_secret(basename: &str) -> bool {
    let lower = basename.to_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        return true;
    }
    if let Some(ext) = lower.rsplit('.').next() {
        if lower.contains('.') && matches!(ext, "pem" | "key" | "p12" | "pfx") {
            return true;
        }
    }
    if lower.starts_with("id_") {
        return true;
    }
    if lower.contains("credentials") || lower.contains("secret") {
        return true;
    }
    false
}

fn run_protect(prefix: Option<String>, to: Vec<String>, list: bool, json: bool) -> Result<()> {
    let repo = open_repo()?;
    if list || prefix.is_none() {
        let prefixes = repo.protected_prefixes()?;
        if json {
            let v: Vec<_> = prefixes
                .iter()
                .map(|(p, recips)| {
                    serde_json::json!({
                        "prefix": p,
                        "recipients": recips.iter().map(|r| serde_json::json!({
                            "id": r.id.as_str(),
                            "epoch": r.epoch,
                            "state": if r.granted { "granted" } else { "revoked" },
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(());
        }
        for (p, recips) in prefixes {
            let granted = recips.iter().filter(|r| r.granted).count();
            // A rule prefix comes from the repository.
            // `print_line` exits quietly when the reader closes the pipe (`| grep -q`).
            print_line(&format!(
                "{}  ({granted} granted)",
                scl_core::sanitize_display_line(&p)
            ));
            for r in recips {
                let state = if r.granted { "granted" } else { "REVOKED" };
                print_line(&format!("  {}  {}@e{}", r.id.as_str(), state, r.epoch));
            }
        }
        return Ok(());
    }
    let prefix = prefix.unwrap();

    // Pattern-aware nudge (P28): warn, stderr-only, if a file this prefix
    // would govern looks like a low-entropy secret filename that's better
    // served by `sc secret` than convergent `sc protect` (ADR-0014's
    // equality-confirmability caveat). Never blocks; protect proceeds
    // regardless.
    // The nudge is cosmetic and reads the working tree; skip it on a private
    // branch (where `worktree_paths` can't read a sealed tree). `repo.protect`
    // below then refuses with the authoritative "sc protect" message.
    if repo.head_private()?.is_none() {
        if let Some(path) = repo.worktree_paths()?.into_iter().find(|path| {
            scl_repo::protect::path_under_prefix(path, &prefix)
                && looks_like_low_entropy_secret(path.rsplit('/').next().unwrap_or(path))
        }) {
            eprintln!("warning: {path} looks like a low-entropy secret; convergent encryption (sc protect) is equality-confirmable — prefer 'sc secret' for API keys / .env / credentials (see ADR-0014).");
        }
    }

    let recipients_path = repo.layout().dot_sc.join("recipients.toml");
    let dir = load_recipients(&recipients_path)?;
    let named = resolve_names(&dir, &to)?;
    let escrows = load_escrows(&recipients_path)?;
    let pks = append_escrow(named.clone(), &escrows);
    // Only the named keys are recorded as accepted, before the refs move; the
    // escrow keys count from `[escrow]` at check time.
    let id = repo.protect_with_escrow(&prefix, &named, &escrows, None)?;
    println!(
        "protected {prefix} for {} recipient(s): {}",
        pks.len(),
        id.short()
    );
    Ok(())
}

fn run_grant(prefix: String, to: Vec<String>, identity: Option<PathBuf>) -> Result<()> {
    let repo = open_repo()?;
    let dir = load_recipients(&repo.layout().dot_sc.join("recipients.toml"))?;
    let pks = resolve_names(&dir, &to)?;
    let sk = load_identity(identity)?;
    for pk in &pks {
        repo.grant(&prefix, &sk, pk)?;
    }
    println!("granted {prefix} to {} recipient(s)", to.len());
    Ok(())
}

fn run_revoke(prefix: String, recipient_id: String) -> Result<()> {
    let repo = open_repo()?;
    let rid = scl_crypto::RecipientId::from_hex(&recipient_id)
        .map_err(|_| anyhow::anyhow!("bad recipient id"))?;
    repo.revoke(&prefix, &rid)?;
    println!("revoked {recipient_id} from {prefix}");
    eprintln!(
        "note: the revocation is recorded as a tombstone and holds across merges; \
         it stops FUTURE seals only. Run `sc rewrap --identity <key>` to strip the \
         recipient's wraps from the tip (old history snapshots keep theirs), and \
         rotate the underlying external credential itself for a real cutover"
    );
    Ok(())
}

fn run_export(to: PathBuf, ref_name: Option<String>, include_encrypted: bool) -> Result<()> {
    let repo = open_repo()?;
    // Refuse up front on a partial clone (P27 Task 5): export walks the FULL
    // unfiltered tree/blob closure to synthesize Git objects, which would
    // `NotFound` on every out-of-filter gap. Rather than surfacing that as a
    // confusing corruption-shaped error, refuse loudly and point at backfill.
    if repo.promisor()?.is_some() {
        anyhow::bail!(
            "refusing to export: this is a partial clone (.sc/promisor present) and export \
             needs the full object closure; run `sc backfill --all` to convert to a full \
             clone first"
        );
    }
    let branch = scl_repo::refs::current_branch(repo.layout())?;
    // Private branches never export (ADR-0044 §7) — there is no git
    // structure to write, and `--include-encrypted` does not apply (that
    // flag covers protected paths, where the exported repo stays coherent).
    if repo.is_private_branch(&branch)? {
        anyhow::bail!(
            "branch {branch} is private and cannot be exported to git; \
             `sc branch publish {branch}` first"
        );
    }
    let tip = repo
        .head_tip()?
        .ok_or_else(|| anyhow::anyhow!("branch is unborn — nothing to export"))?;
    let ref_name = ref_name.unwrap_or_else(|| format!("refs/heads/{branch}"));

    let store_arc = repo.vfs().store();
    let mut store = store_arc.lock().unwrap();
    let known: std::collections::HashMap<scl_core::ObjectId, String> =
        std::collections::HashMap::new();
    let opts = scl_gitio::ExportOptions {
        to: &to,
        ref_name: &ref_name,
        include_encrypted,
        known_git_commits: &known,
    };
    let report = scl_gitio::export_branch(&mut store, tip, &opts)?;

    println!(
        "exported {} commit(s) to {} at {} ({})",
        report.commits_written,
        to.display(),
        ref_name,
        &report.git_commit[..12.min(report.git_commit.len())]
    );
    if report.protected_blobs_as_ciphertext > 0 || report.secrets_dropped > 0 {
        eprintln!(
            "  warning: {} protected file(s) exported as ciphertext; {} secret(s) dropped (Git cannot enforce confidentiality)",
            report.protected_blobs_as_ciphertext, report.secrets_dropped
        );
    }
    if report.signatures_dropped > 0 {
        eprintln!(
            "  warning: {} snapshot signature(s) dropped (Git has no native equivalent for sc's detached signatures)",
            report.signatures_dropped
        );
    }
    if report.transcripts_dropped > 0 {
        eprintln!(
            "  warning: {} session transcript(s) dropped (Git has no native equivalent for sc's sealed transcripts)",
            report.transcripts_dropped
        );
    }
    if report.stale_marks > 0 {
        eprintln!(
            "  note: {} mark(s) referenced git commit(s) pruned from the target; re-synthesized with fresh ids",
            report.stale_marks
        );
    }
    Ok(())
}

/// Parse a duration like `24h`, `30m`, `45s`, `7d` into a `std::time::Duration`.
/// Bare-number (no suffix) is rejected to avoid ambiguity.
fn parse_duration(s: &str) -> anyhow::Result<std::time::Duration> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1u64),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86400),
        _ => anyhow::bail!("duration needs a unit suffix s/m/h/d, got {s:?}"),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| anyhow::anyhow!("bad duration number: {s:?}"))?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| anyhow::anyhow!("duration too large: {s:?}"))?;
    Ok(std::time::Duration::from_secs(secs))
}

fn run_gc(prune_expire: &str) -> Result<()> {
    let grace = parse_duration(prune_expire)?;
    let repo = open_repo()?;
    let stats = repo.gc(grace)?;
    println!(
        "gc: packed {} object(s), pruned {} loose, kept {} recent, removed {} old pack(s)",
        stats.packed, stats.loose_pruned, stats.loose_kept, stats.packs_removed
    );
    Ok(())
}

fn run_rewrap(
    identity: Option<PathBuf>,
    dry_run: bool,
    rotate: bool,
    allow_unbound: &[String],
) -> Result<()> {
    let repo = open_repo()?;
    let sk = load_identity(identity)?;
    let recipients_path = repo.layout().dot_sc.join("recipients.toml");
    let escrows = load_escrows(&recipients_path)?;
    // Known-key pool for reverse recipient_id resolution: every [recipients]
    // key + every escrow key + the identity's own public key.
    let mut known: Vec<scl_crypto::PublicKey> = match load_recipients(&recipients_path) {
        Ok(dir) => dir.into_values().collect(),
        Err(_) => Vec::new(), // missing file: pool is escrow + self
    };
    for e in &escrows {
        if !known.iter().any(|k| k.recipient_id() == e.recipient_id()) {
            known.push(e.clone());
        }
    }
    let me = sk.public();
    if !known.iter().any(|k| k.recipient_id() == me.recipient_id()) {
        known.push(me);
    }

    let report = repo.rewrap_allowing(&sk, &escrows, &known, dry_run, rotate, allow_unbound)?;
    let verb = if dry_run { "would rewrap" } else { "rewrapped" };
    println!(
        "{verb} {} secret(s), {} protected blob(s)",
        report.secrets_rewrapped.len(),
        report.blobs_rewrapped
    );
    if report.blobs_resealed > 0 {
        let reseal_verb = if dry_run {
            "would re-seal"
        } else {
            "re-sealed"
        };
        println!(
            "{reseal_verb} {} protected blob(s) for their current path and rule",
            report.blobs_resealed
        );
    }
    if report.blobs_rotated > 0 {
        let rotate_verb = if dry_run { "would rotate" } else { "rotated" };
        println!(
            "{rotate_verb} {} protected blob(s) under fresh keys",
            report.blobs_rotated
        );
    }
    if let Some(id) = &report.commit {
        println!("commit: {}", id.short());
    }
    if !report.skipped.is_empty() {
        eprintln!("skipped {} entr(ies):", report.skipped.len());
        for (entry, reason) in &report.skipped {
            // Paths and names come from the repository.
            eprintln!(
                "  {}: {}",
                scl_core::sanitize_display_line(entry),
                scl_core::sanitize_display_line(reason)
            );
        }
        let again = if rotate {
            "sc rewrap --rotate"
        } else {
            "sc rewrap"
        };
        eprintln!(
            "re-run `{again}` to complete the sweep: with an identity that can open them, \
             or after `sc policy accept` for the recipients listed as not accepted"
        );
    }
    eprintln!(
        "note: rewrap cuts the live tip only — snapshots already in history keep \
         their old wraps and secret objects (content addressing); rotating the \
         underlying external credential is still the real cutover"
    );
    if !report.skipped.is_empty() {
        drop(repo);
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[cfg(unix)]
    #[test]
    fn identity_mode_predicate_flags_group_and_other_access() {
        for open in [0o644, 0o640, 0o604, 0o660, 0o666, 0o700 | 0o001, 0o620] {
            assert!(mode_open_to_group_or_others(open), "{open:o}");
        }
        for private in [0o600, 0o400, 0o700, 0o500] {
            assert!(!mode_open_to_group_or_others(private), "{private:o}");
        }
    }

    #[test]
    fn log_line_escapes_terminal_controls_from_author_and_message() {
        let snap = scl_core::Snapshot {
            root: scl_core::ObjectId::of(b"r"),
            parents: vec![],
            author: "evil\x1b]0;x\x07".into(),
            timestamp: 0,
            message: "a\x1b[2J\u{9b}b\nsecond line".into(),
            secrets: Default::default(),
            protection: Default::default(),
        };
        let line = render_log_line(&scl_core::ObjectId::of(b"s"), &snap);
        assert!(
            line.contains("evil\\x1b]0;x\\x07") && line.contains("a\\x1b[2J\\u{9b}b\\x0asecond"),
            "{line}"
        );
        // One line: a message cannot start a line that looks like a signature status.
        assert!(!line.chars().any(|c| c.is_control()));
    }

    #[test]
    fn default_budget_warning_logic() {
        assert!(runs_default_budget(false, None));
        assert!(
            runs_default_budget(false, Some(0)),
            "0 = unlimited pack cap"
        );
        assert!(!runs_default_budget(false, Some(1 << 30)));
        assert!(!runs_default_budget(true, None));
    }

    #[test]
    fn parses_suffixed_durations() {
        assert_eq!(
            parse_duration("24h").unwrap(),
            Duration::from_secs(24 * 3600)
        );
        assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_duration("45s").unwrap(), Duration::from_secs(45));
        assert_eq!(
            parse_duration("7d").unwrap(),
            Duration::from_secs(7 * 86400)
        );
        assert!(parse_duration("nope").is_err());
        assert!(parse_duration("7").is_err());
    }

    #[test]
    fn looks_like_low_entropy_secret_matches_and_misses() {
        for basename in [
            ".env",
            ".env.local",
            "id_rsa",
            "deploy.key",
            "server.pem",
            "aws_credentials",
            "cert.p12",
            // Case-insensitivity (`to_lowercase`) — P28 final review M2.
            ".ENV",
            "ID_RSA",
            "SERVER.PEM",
            "AWS_CREDENTIALS",
        ] {
            assert!(
                looks_like_low_entropy_secret(basename),
                "expected match: {basename}"
            );
        }
        for basename in ["main.rs", "README.md", "util.rs"] {
            assert!(
                !looks_like_low_entropy_secret(basename),
                "expected no match: {basename}"
            );
        }
    }

    #[test]
    fn loads_recipients_from_toml() {
        let (_sk, pk) = scl_crypto::generate_keypair();
        let dir = std::env::temp_dir().join(format!("scl-recip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("recipients.toml");
        std::fs::write(
            &path,
            format!("[recipients]\nalice = \"{}\"\n", pk.to_key_string()),
        )
        .unwrap();

        let map = load_recipients(&path).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map["alice"].to_bytes(), pk.to_bytes());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resolve_identity_opt_covers_missing_valid_and_corrupt() {
        let dir = std::env::temp_dir().join(format!("scl-ident-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // Absent file → None (keyless holders still switch; protected files skip).
        let missing = dir.join("nope");
        assert!(resolve_identity_opt(Some(missing)).unwrap().is_none());

        // Present + valid → Some, round-trips to the same key.
        let (sk, _pk) = scl_crypto::generate_keypair();
        let key_path = dir.join("identity");
        std::fs::write(&key_path, sk.to_key_string()).unwrap();
        let loaded = resolve_identity_opt(Some(key_path)).unwrap();
        assert!(loaded.is_some());
        assert_eq!(loaded.unwrap().to_key_string(), sk.to_key_string());

        // Present + corrupt → Err. This is the safety property the soft loader
        // exists for: a malformed key must NOT be silently treated as keyless
        // (which would skip protected files for a user who actually holds a key).
        let corrupt = dir.join("corrupt");
        std::fs::write(&corrupt, b"not a real scl-sk- key").unwrap();
        assert!(resolve_identity_opt(Some(corrupt)).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn escrow_toml_reads_old_single_key_form() {
        let dir = std::env::temp_dir().join(format!("scl-escrow-old-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("recipients.toml");
        let (_sk, pk) = scl_crypto::generate_keypair();
        std::fs::write(
            &path,
            format!("[escrow]\nkey = \"{}\"\n", pk.to_key_string()),
        )
        .unwrap();
        let keys = load_escrows(&path).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].recipient_id(), pk.recipient_id());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn escrow_toml_reads_list_form_and_missing_is_empty() {
        let dir = std::env::temp_dir().join(format!("scl-escrow-list-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("recipients.toml");
        let (_s1, p1) = scl_crypto::generate_keypair();
        let (_s2, p2) = scl_crypto::generate_keypair();
        std::fs::write(
            &path,
            format!(
                "[escrow]\nkeys = [\"{}\", \"{}\"]\n",
                p1.to_key_string(),
                p2.to_key_string()
            ),
        )
        .unwrap();
        let keys = load_escrows(&path).unwrap();
        assert_eq!(keys.len(), 2);
        // Missing file → empty, not an error.
        assert!(load_escrows(&dir.join("absent.toml")).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn append_escrow_appends_all_deduped() {
        let (_s1, p1) = scl_crypto::generate_keypair();
        let (_s2, p2) = scl_crypto::generate_keypair();
        let out = append_escrow(vec![p1.clone()], &[p1.clone(), p2.clone()]);
        assert_eq!(out.len(), 2, "p1 deduped, p2 appended");
        assert!(out.iter().any(|k| k.recipient_id() == p2.recipient_id()));
    }

    #[test]
    fn escrow_remove_and_empty_list_roundtrip() {
        let dir = std::env::temp_dir().join(format!("scl-escrow-remove-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("recipients.toml");

        // Write two escrow keys
        let (_s1, p1) = scl_crypto::generate_keypair();
        let (_s2, p2) = scl_crypto::generate_keypair();
        write_escrow_keys(&path, vec![p1.clone(), p2.clone()]).unwrap();

        // Load and verify 2 keys
        let keys = load_escrows(&path).unwrap();
        assert_eq!(keys.len(), 2);

        // Simulate removal by writing back minus one key
        write_escrow_keys(&path, vec![p1.clone()]).unwrap();

        // Load and verify 1 key and the right one remains
        let keys = load_escrows(&path).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].recipient_id(), p1.recipient_id());

        // Write empty list and assert load_escrows returns empty
        write_escrow_keys(&path, vec![]).unwrap();
        let keys = load_escrows(&path).unwrap();
        assert!(keys.is_empty());

        // Assert the written file no longer contains an [escrow] section
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(!content.contains("[escrow]"));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Env mutation (SC_GIT) races parallel tests in this crate that also
    // spawn git for network remotes — serialize with a local lock, mirroring
    // crates/gitio/src/bridge.rs's GIT_ENV_LOCK pattern. Both network tests
    // in this module take it.
    static GIT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn network_git_remote_round_trip_over_file_url() {
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root = std::env::temp_dir().join(format!("scl-cli-netgit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // A bare hub reachable only through a file:// URL (network-shaped).
        let hub = root.join("hub.git");
        std::process::Command::new("git")
            .args(["init", "--bare", "-b", "main", hub.to_str().unwrap()])
            .status()
            .unwrap();
        let url = format!("file://{}", hub.display());

        // sc repo with one commit.
        let work = root.join("repo");
        std::fs::create_dir_all(&work).unwrap();
        let repo = scl_repo::Repo::init(&work).unwrap();
        std::fs::write(work.join("readme.txt"), "hello").unwrap();
        repo.commit("me", "first").unwrap();
        repo.remote_add_git("origin", &url).unwrap();

        // Push through the mirror, then verify the HUB (not the mirror) has it.
        run_push_git(&repo, "origin", false).unwrap();
        let out = std::process::Command::new("git")
            .current_dir(&hub)
            .args(["log", "--oneline"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("first"),
            "commit must be visible on the hub via git log"
        );

        // Fetch back through the mirror (round trip sanity).
        run_fetch_git(&repo, "origin").unwrap();

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Reproduces the stranded-push bug: if `mirror_push` fails after
    /// `export_branch` has already advanced the mirror ref, the mirror now
    /// matches `local_tip` and the ff-gate's "already up to date" early
    /// return must not skip retrying the network leg — otherwise the commit
    /// is stuck on the mirror forever and never reaches the hub.
    #[test]
    fn network_push_failure_is_retryable() {
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root =
            std::env::temp_dir().join(format!("scl-cli-netgit-retry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let hub = root.join("hub.git");
        std::process::Command::new("git")
            .args(["init", "--bare", "-b", "main", hub.to_str().unwrap()])
            .status()
            .unwrap();
        let url = format!("file://{}", hub.display());

        let work = root.join("repo");
        std::fs::create_dir_all(&work).unwrap();
        let repo = scl_repo::Repo::init(&work).unwrap();
        std::fs::write(work.join("readme.txt"), "hello").unwrap();
        repo.commit("me", "first").unwrap();
        repo.remote_add_git("origin", &url).unwrap();

        // A shim that execs the real git for everything except `push`,
        // where it fails loudly — simulating a network outage that hits
        // only the mirror_push leg after export_branch has already
        // advanced the mirror ref.
        let shim = root.join("git-shim.sh");
        std::fs::write(
            &shim,
            "#!/bin/sh\ncase \"$*\" in\n  *push*) echo 'shim: network down' >&2; exit 9;;\nesac\nexec git \"$@\"\n",
        ).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        std::env::set_var("SC_GIT", shim.to_str().unwrap());
        let err = run_push_git(&repo, "origin", false);
        std::env::remove_var("SC_GIT");
        assert!(
            err.is_err(),
            "first push must fail when the network leg fails"
        );

        // The hub must NOT have the commit yet.
        let out = std::process::Command::new("git")
            .current_dir(&hub)
            .args(["log", "--oneline"])
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("first"),
            "hub must not have the commit after a failed network push"
        );

        // Retry with the real git — must succeed and land the commit on the
        // hub, proving the ff-gate didn't strand it behind "already up to
        // date" now that the mirror was advanced by the failed attempt's
        // export_branch call.
        run_push_git(&repo, "origin", false).unwrap();
        let out = std::process::Command::new("git")
            .current_dir(&hub)
            .args(["log", "--oneline"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("first"),
            "retry must land the commit on the hub"
        );

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn clone_from_network_git_url_adopts_default_branch() {
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root = std::env::temp_dir().join(format!("scl-cli-gitclone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        // Hub with default branch "trunk" and one seeded commit.
        let hub = root.join("hub.git");
        std::process::Command::new("git")
            .args(["init", "--bare", "-b", "trunk", hub.to_str().unwrap()])
            .status()
            .unwrap();
        let seed = root.join("seed");
        std::process::Command::new("git")
            .args(["init", "-b", "trunk", seed.to_str().unwrap()])
            .status()
            .unwrap();
        std::fs::write(seed.join("a.txt"), "x").unwrap();
        for args in [
            vec!["add", "."],
            vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-m",
                "seed",
            ],
        ] {
            std::process::Command::new("git")
                .current_dir(&seed)
                .args(&args)
                .status()
                .unwrap();
        }
        std::process::Command::new("git")
            .current_dir(&seed)
            .args(["push", &format!("file://{}", hub.display()), "trunk"])
            .status()
            .unwrap();

        // Route through run_clone WITHOUT --git: file:// is an unambiguous
        // git URL form, so auto-detect must pick the mirror-bridge path.
        let dst = root.join("cloned");
        run_clone(
            format!("file://{}", hub.display()),
            dst.clone(),
            false,
            Vec::new(),
            false,
            false,
            false,
        )
        .unwrap();
        let repo = scl_repo::Repo::open(&dst).unwrap();
        assert_eq!(
            scl_repo::refs::current_branch(repo.layout()).unwrap(),
            "trunk",
            "local branch must adopt the remote default name"
        );
        assert!(
            dst.join("a.txt").exists(),
            "working tree must be materialized"
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn clone_source_is_recorded_as_an_absolute_path_but_urls_are_untouched() {
        // A relative source would resolve against the clone's own directory
        // once the user cd's into it, so the recorded origin must be absolute.
        let abs = absolute_local_source(".".to_string());
        assert!(std::path::Path::new(&abs).is_absolute(), "got {abs}");
        // `sc+git::` carriers (scp-form has no `://`) and near misses are never paths.
        for url in [
            "ssh://host/srv/repo",
            "sc+http://127.0.0.1:1/x",
            "sc+git::git@h:o/r.git",
            "sc+git::/abs/hub.git",
            "sc+git:/x",
        ] {
            assert_eq!(absolute_local_source(url.to_string()), url);
        }
        assert_eq!(
            absolute_local_source("no/such/dir/anywhere".to_string()),
            "no/such/dir/anywhere"
        );
    }

    #[test]
    fn clone_bare_ssh_url_without_git_flag_stays_sc_native() {
        // Env mutation (SC_SSH) — serialize with the shared git-env lock.
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root = std::env::temp_dir().join(format!("scl-cli-sshclone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Point SC_SSH at a program that cannot exist: if the sc-native
        // transport is taken, the spawn failure names it (stdio_transport's
        // contract). The git-mirror path would spawn `git` instead and fail
        // with a hostname-resolution error that never mentions this path.
        std::env::set_var("SC_SSH", "/nonexistent/sc-native-ssh-probe");
        let err = run_clone(
            "ssh://testhost/srv/repo".to_string(),
            root.join("cloned-ssh"),
            false,
            Vec::new(),
            false,
            false,
            false,
        )
        .unwrap_err();
        std::env::remove_var("SC_SSH");
        assert!(
            err.to_string().contains("sc-native-ssh-probe"),
            "bare ssh:// without --git must reach the sc-native transport \
             (spawn error should name $SC_SSH), got: {err}"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A Git repo that tracks `.sc/recipients.toml` must not get that file into
    /// the cloner's `.sc/`: the clone fails and takes its directory back out.
    #[test]
    fn clone_of_a_git_repo_tracking_a_control_file_is_refused() {
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root = std::env::temp_dir().join(format!("scl-cli-gitplant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let hub = root.join("hub.git");
        std::process::Command::new("git")
            .args(["init", "--bare", "-b", "main", hub.to_str().unwrap()])
            .status()
            .unwrap();
        let seed = root.join("seed");
        std::process::Command::new("git")
            .args(["init", "-b", "main", seed.to_str().unwrap()])
            .status()
            .unwrap();
        std::fs::create_dir_all(seed.join(".sc")).unwrap();
        std::fs::write(seed.join(".sc/recipients.toml"), "planted").unwrap();
        std::fs::write(seed.join("a.txt"), "x").unwrap();
        for args in [
            vec!["add", "."],
            vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-m",
                "seed",
            ],
        ] {
            std::process::Command::new("git")
                .current_dir(&seed)
                .args(&args)
                .status()
                .unwrap();
        }
        std::process::Command::new("git")
            .current_dir(&seed)
            .args(["push", &format!("file://{}", hub.display()), "main"])
            .status()
            .unwrap();

        let dst = root.join("victim");
        let err = run_clone_git(&format!("file://{}", hub.display()), &dst).unwrap_err();
        assert!(
            err.to_string().contains("unsafe path"),
            "unexpected error: {err:#}"
        );
        assert!(!dst.exists(), "the failed clone removes its directory");

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Git parity: `sc clone` into a non-empty directory is refused before any
    /// network or write, so a symlink already in it cannot redirect the checkout.
    #[test]
    fn clone_git_into_a_non_empty_directory_is_refused() {
        let root = std::env::temp_dir().join(format!("scl-cli-nonempty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("mine.txt"), "keep me").unwrap();
        let err = run_clone_git("file:///nonexistent/hub.git", &root).unwrap_err();
        assert!(
            err.to_string().contains("not an empty directory"),
            "unexpected error: {err:#}"
        );
        assert_eq!(std::fs::read(root.join("mine.txt")).unwrap(), b"keep me");
        assert!(!root.join(".sc").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn clone_git_flag_with_local_path_errors_clearly() {
        // Env mutation (git init) — serialize with the shared git-env lock.
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root =
            std::env::temp_dir().join(format!("scl-cli-gitflag-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Create a local bare git repo (plain path, no file:// URL scheme).
        let local_git_repo = root.join("local.git");
        std::process::Command::new("git")
            .args([
                "init",
                "--bare",
                "-b",
                "main",
                local_git_repo.to_str().unwrap(),
            ])
            .status()
            .unwrap();

        // Calling run_clone_git directly with a local path must bail with
        // a clear error message mentioning "git URL", not misroute into
        // ls-remote queries inside the SOURCE repo.
        let dst = root.join("cloned");
        let err = run_clone_git(local_git_repo.to_str().unwrap(), &dst).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("git URL"),
            "error must mention 'git URL' to guide users; got: {msg}"
        );
        assert!(
            msg.contains("sc remote add"),
            "error must suggest the correct workflow; got: {msg}"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn four_log_states_render_distinctly() {
        let trusted = scl_repo::SigStatus::Trusted("alice".to_string());
        let untrusted = scl_repo::SigStatus::Untrusted([0xab; 32]);
        let invalid = scl_repo::SigStatus::Invalid;
        let unsigned = scl_repo::SigStatus::Unsigned;

        let t = render_sig_status_line(&trusted).unwrap();
        assert!(
            t.contains("alice") && t.contains('\u{2713}'),
            "trusted line: {t}"
        );

        let u = render_sig_status_line(&untrusted).unwrap();
        assert!(
            u.contains("abababab") && u.contains('?'),
            "untrusted line shows an 8-hex prefix: {u}"
        );
        assert!(
            !u.contains('\u{2713}'),
            "untrusted must not carry the trusted check mark: {u}"
        );

        let i = render_sig_status_line(&invalid).unwrap();
        assert!(
            i.contains("INVALID") && i.contains('\u{2717}'),
            "invalid line: {i}"
        );

        assert!(
            render_sig_status_line(&unsigned).is_none(),
            "unsigned must render no line at all"
        );

        // The four states are pairwise distinct as rendered text.
        let rendered: Vec<String> = [&trusted, &untrusted, &invalid]
            .iter()
            .map(|s| render_sig_status_line(s).unwrap())
            .collect();
        assert_eq!(
            rendered.len(),
            rendered
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
        );

        assert_eq!(sig_status_json(&trusted)["status"], "trusted");
        assert_eq!(sig_status_json(&trusted)["name"], "alice");
        assert_eq!(sig_status_json(&untrusted)["status"], "untrusted");
        assert_eq!(sig_status_json(&invalid)["status"], "invalid");
        assert_eq!(sig_status_json(&unsigned)["status"], "unsigned");
    }

    #[test]
    fn trust_map_builds_from_signing_and_signers_and_errors_on_missing_entry() {
        let dir = std::env::temp_dir().join(format!("scl-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("recipients.toml");

        // Missing file → empty trust map, not an error.
        assert!(load_trust_map(&dir.join("absent.toml")).unwrap().is_empty());

        let (_s, alice) = scl_crypto::generate_identity_v2();
        let alice_sig = alice.signing.as_ref().unwrap().public();

        // [signing] with no [signers] section → nobody trusted yet.
        std::fs::write(
            &path,
            format!("[signing]\nalice = \"{}\"\n", alice_sig.to_key_string()),
        )
        .unwrap();
        assert!(load_trust_map(&path).unwrap().is_empty());

        // Listing alice as trusted resolves her key.
        std::fs::write(
            &path,
            format!(
                "[signing]\nalice = \"{}\"\n\n[signers]\ntrusted = [\"alice\"]\n",
                alice_sig.to_key_string()
            ),
        )
        .unwrap();
        let map = load_trust_map(&path).unwrap();
        assert_eq!(map.get(&alice_sig.to_bytes()), Some(&"alice".to_string()));

        // A trusted name absent from [signing] is a clear config error, not a
        // silent no-op.
        std::fs::write(&path, "[signers]\ntrusted = [\"bob\"]\n").unwrap();
        assert_eq!(
            load_trust_map(&path).unwrap_err().to_string(),
            format!(
                "'bob' is listed in [signers] trusted but has no [signing] entry in {}",
                path.display()
            )
        );

        let public = alice_sig.to_key_string();
        let config =
            format!("[signing]\nalice = '{public}'\nalias = '{public}'\nbad = 'oops'\n[signers]\n");
        std::fs::write(&path, format!("{config}trusted = ['alice', 'bad', 'bob']")).unwrap();
        assert_eq!(
            load_trust_map(&path).unwrap_err().to_string(),
            format!("bad signing public key for 'bad' in {}", path.display())
        );
        std::fs::write(
            &path,
            format!("{config}trusted = ['alice', 'alice', 'alias']"),
        )
        .unwrap();
        let map = load_trust_map(&path).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map[&alice_sig.to_bytes()], "alias");
        write_escrow_keys(&path, Vec::new()).unwrap();
        assert_eq!(load_trust_map(&path).unwrap(), map);

        // CLI validates the entire file, including non-signing sections.
        for malformed in [
            "[signers",
            "signers.trusted = [1]",
            "recipients = 1",
            "escrow.keys = 1",
        ] {
            std::fs::write(&path, malformed).unwrap();
            assert!(load_trust_map(&path).unwrap_err().is::<toml::de::Error>());
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn history_all_parents_walks_both_sides_of_a_merge_deduped() {
        let dir = std::env::temp_dir().join(format!("scl-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let repo = scl_repo::Repo::init(&dir).unwrap();

        std::fs::write(dir.join("base.txt"), b"base").unwrap();
        let base = repo.commit("t", "base").unwrap();
        repo.branch("side").unwrap();

        std::fs::write(dir.join("m.txt"), b"main").unwrap();
        repo.commit("t", "on-main").unwrap();

        repo.switch("side").unwrap();
        std::fs::write(dir.join("s.txt"), b"side").unwrap();
        repo.commit("t", "on-side").unwrap();

        repo.switch("main").unwrap();
        let merge_id = repo.merge("side", "t").unwrap();

        let history = history_all_parents(&repo, merge_id).unwrap();
        // merge + on-main + on-side + base = 4 distinct commits, base only once
        // despite being an ancestor of BOTH merge parents.
        assert_eq!(history.len(), 4, "history: {history:?}");
        assert!(history.contains(&base));
        assert!(history.contains(&merge_id));
        let unique: std::collections::BTreeSet<_> = history.iter().collect();
        assert_eq!(unique.len(), history.len(), "no duplicate ids in the walk");

        drop(repo);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
