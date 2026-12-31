//! `scl-repo` — the durable on-disk repository: `.sc/` layout, refs/HEAD,
//! named branches, a git-like working tree, and commit/secret orchestration.

#[cfg(test)]
mod abort_transitions;
pub mod accepted;
pub mod bucket_transport;
pub(crate) mod cache;
pub(crate) mod conflict_plaintext;
pub(crate) mod conflicts;
pub mod diff3;
pub mod error;
#[cfg(test)]
mod file_dir_collision;
pub mod fill;
pub mod gc;
pub mod git_marks;
pub mod http_transport;
pub mod ignore;
mod inspection;
pub mod layout;
pub mod lock;
pub mod merge;
pub mod merge_state;
pub(crate) mod merge_tree;
pub mod oplog;
#[cfg(test)]
mod partial_merge;
#[cfg(test)]
mod partial_replay;
#[cfg(test)]
mod partial_sessions;
#[cfg(test)]
mod partial_size;
#[cfg(test)]
mod partial_walks;
#[cfg(test)]
mod path_guard;
pub mod pick_state;
pub mod private;
#[cfg(test)]
mod private_abort;
mod private_pull;
#[cfg(test)]
mod private_sparse;
mod private_trust;
mod private_ws;
pub mod promisor;
pub mod protect;
pub mod protect_ops;
pub mod reachable;
pub mod rebase_state;
mod ref_guard;
pub mod refs;
pub mod remote;
pub mod replay;
pub mod repo;
pub mod rewrap;
pub mod scanner;
pub mod scanner_patterns;
pub mod secrets;
pub mod serve_tokens;
pub mod signatures;
pub mod sparse;
#[cfg(test)]
mod sparse_completion;
pub mod stdio_transport;
pub mod sync;
#[cfg(test)]
mod test_support;
pub mod textdiff;
pub mod tls_pins;
pub mod transcripts;
pub mod transport;
#[cfg(test)]
mod user_file_safety;
pub mod walfmt;
pub mod wire;
pub mod workspace;
pub mod worktree;
pub(crate) mod ws;
mod ws_refresh;

pub use scl_objio::{forge_api, redact};

pub use bucket_transport::{
    check_private_push_allowed, is_bucket_url, is_git_bucket_url, is_hosted_bucket_url,
    BucketScheme, BucketTransport, BucketUrl, CompactOptions, CompactReport,
};
pub use conflicts::{ActiveOp, ConflictKind, ConflictVersions, ResolveSide, Side};
pub use error::{Error, Result};
pub use gc::GcStats;
pub use git_marks::MarksStore;
pub use http_transport::ScHttpUrl;
pub use inspection::Inspection;
pub use oplog::{OpRecord, UndoOutcome};
pub use promisor::{PackFilter, Promisor, Scope};
pub use protect_ops::PrefixRecipient;
pub use remote::{RemoteConfig, RemoteKind};
pub use replay::{PickResult, RebaseResult};
pub use repo::{AbortReport, Repo, Status};
pub use rewrap::RewrapReport;
pub use scanner::ScanReport;
pub use secrets::SecretInfo;
pub use signatures::SigStatus;
pub use sparse::Sparse;
pub use stdio_transport::{open_transport, SshUrl, StdioTransport};
pub use workspace::{HarvestResult, WorkOptions, WorkspaceOutcome};
pub use worktree::Diff;
pub use ws::{
    PendingRefresh, PendingWs, WsEntry, WsHarvestOutcome, WsOpened, WsRunPlan, WsSession, WsSetup,
};
pub use ws_refresh::{WsRefresh, WsRefreshEntry};
