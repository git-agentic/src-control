use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use scl_core::{FileMode, Object, ObjectId, Snapshot, PROTECTED};
use scl_repo::signatures::{PublicTrustConfig, SignerError};
use scl_repo::{layout::Layout, refs, Inspection, SigStatus};
use serde::Serialize;

/// A display-safe error returned across the desktop read-model boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadModelError {
    /// Stable renderer-facing category.
    pub kind: String,
    /// Human-readable detail with no repository bytes or key material.
    pub message: String,
}

impl ReadModelError {
    fn new(kind: &str, message: impl Into<String>) -> Self {
        Self {
            kind: kind.to_string(),
            message: message.into(),
        }
    }
}

impl From<scl_repo::Error> for ReadModelError {
    fn from(error: scl_repo::Error) -> Self {
        let kind = match &error {
            scl_repo::Error::NotARepo => "not_a_repository",
            scl_repo::Error::UnsupportedProvenance => "unsupported_provenance",
            scl_repo::Error::InspectionBusy | scl_repo::Error::Locked(_) => "repository_busy",
            scl_repo::Error::CorruptObject(_)
            | scl_repo::Error::BadRef(_)
            | scl_repo::Error::Core(scl_core::Error::Malformed(_))
            | scl_repo::Error::Core(scl_core::Error::PackCorrupt(_))
            | scl_repo::Error::Core(scl_core::Error::BadPackIndex(_)) => "corrupt_repository",
            scl_repo::Error::Core(scl_core::Error::NotFound(_)) => "unavailable_object",
            _ => "repository_error",
        };
        let message = match kind {
            "not_a_repository" => "The selected directory is not a src-control repository.",
            "unsupported_provenance" => {
                "Signature migration or pending transcript decisions prevent accurate provenance."
            }
            "repository_busy" => {
                "The repository is busy. Retry after the current operation finishes."
            }
            "corrupt_repository" => "The repository contains invalid or corrupt native data.",
            "unavailable_object" => "A required object is unavailable in this repository.",
            _ => "The repository could not be read.",
        };
        Self::new(kind, message)
    }
}

impl std::fmt::Display for ReadModelError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for ReadModelError {}

/// Whether a ref resolves to ordinary public history or an opaque private
/// manifest that this keyless phase deliberately does not open.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceAccess {
    Public,
    PrivateOpaque,
}

/// Manifest metadata that is public by the private-branch threat model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpaqueMetadata {
    pub sealed_object_count: usize,
    pub recipient_count: usize,
    pub public_fork_point: String,
}

/// One local or remote-tracking repository reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceView {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub current: bool,
    pub tip: String,
    pub access: ReferenceAccess,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opaque: Option<OpaqueMetadata>,
}

/// Initial read model returned after a repository is selected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryOverview {
    pub root: String,
    pub name: String,
    pub current_branch: String,
    pub references: Vec<ReferenceView>,
}

/// Signature verification state for a snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SignatureView {
    Trusted { signer: String },
    Untrusted { signer: String },
    Invalid,
    Unsigned,
}

/// One node in a native snapshot DAG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotNode {
    pub id: String,
    pub author: String,
    pub timestamp: i64,
    pub message: String,
    pub parents: Vec<String>,
    pub is_merge: bool,
    pub signature: SignatureView,
    pub transcript_count: usize,
    pub secret_count: usize,
    pub labels: Vec<String>,
}

/// Public history selected from the ref rail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryView {
    pub reference: ReferenceView,
    pub snapshots: Vec<SnapshotNode>,
}

/// Renderer-safe content. The protected variant deliberately contains no byte
/// field, so ciphertext cannot be confused with source code by construction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ContentView {
    Text { text: String, size: usize },
    Binary { size: usize },
    TooLarge { size: usize },
    ProtectedLocked,
    Unavailable { reason: String },
}

/// Coarse content state used by the repository tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentState {
    PublicAvailable,
    ProtectedLocked,
    Unavailable,
}

/// One flattened public file entry for the renderer's replaceable tree view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeFileView {
    pub path: String,
    pub name: String,
    pub mode: u32,
    pub content_state: ContentState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<usize>,
}

/// Public file response for a single snapshot path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FileView {
    pub path: String,
    pub content: ContentView,
}

/// File-level first-parent change classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Protected,
}

/// One change with renderer-safe old/new content where available.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FileChangeView {
    pub path: String,
    pub kind: ChangeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<ContentView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<ContentView>,
}

/// A snapshot compared with its first parent (or the empty tree at the root).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonView {
    pub snapshot_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub changes: Vec<FileChangeView>,
}

/// Complete inspector read model for one reachable public snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnapshotDetails {
    pub snapshot: SnapshotNode,
    pub tree: Vec<TreeFileView>,
    pub comparison: ComparisonView,
}

/// A selected repository root. It retains only a path; every query opens and
/// releases the native repository handle so Phase 35 does not invent a second
/// long-lived locking model.
#[derive(Clone, Debug)]
pub struct DesktopRepository {
    root: PathBuf,
}

impl From<scl_core::Error> for ReadModelError {
    fn from(error: scl_core::Error) -> Self {
        scl_repo::Error::from(error).into()
    }
}

impl DesktopRepository {
    /// Validate and remember an existing native `.sc` repository.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReadModelError> {
        let root = Layout::discover(path)?
            .root
            .canonicalize()
            .map_err(|_error| {
                ReadModelError::new(
                    "repository_error",
                    "The repository path could not be resolved.",
                )
            })?;
        Inspection::query(&root, |_| Ok::<_, scl_repo::Error>(()))?;
        Ok(Self { root })
    }

    /// Canonical repository root retained in backend state.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// List local and remote-tracking refs without opening any private branch.
    pub fn overview(&self) -> Result<RepositoryOverview, ReadModelError> {
        Inspection::query(&self.root, |repo| {
            let current_branch = refs::current_branch(repo.layout())?;
            let references = collect_references(repo, &current_branch)?;
            let name = self
                .root
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| self.root.display().to_string());
            Ok(RepositoryOverview {
                root: self.root.display().to_string(),
                name,
                current_branch,
                references,
            })
        })
    }

    /// Walk all parents of a selected public ref, preserving merge topology.
    pub fn select_reference(&self, reference_id: &str) -> Result<HistoryView, ReadModelError> {
        Inspection::query(&self.root, |repo| {
            let current = refs::current_branch(repo.layout())?;
            let references = collect_references(repo, &current)?;
            let reference = references
                .iter()
                .find(|reference| reference.id == reference_id)
                .cloned()
                .ok_or_else(|| {
                    ReadModelError::new(
                        "invalid_selection",
                        "reference is not present in the selected repository",
                    )
                })?;
            if reference.access == ReferenceAccess::PrivateOpaque {
                return Ok(HistoryView {
                    reference,
                    snapshots: Vec::new(),
                });
            }

            let tip = reference.tip.parse::<ObjectId>().map_err(|_| {
                ReadModelError::new(
                    "corrupt_repository",
                    "selected reference has an invalid object id",
                )
            })?;
            let labels = labels_by_tip(&references);
            let trust = load_trust_map(repo.layout().dot_sc.join("recipients.toml").as_path())?;
            let transcript_index = repo.transcripts()?;
            let mut transcript_counts: HashMap<ObjectId, usize> = HashMap::new();
            for (snapshot, _) in transcript_index {
                *transcript_counts.entry(snapshot).or_default() += 1;
            }

            let mut snapshots = Vec::new();
            let mut stack = vec![tip];
            let mut seen = HashSet::new();
            while let Some(id) = stack.pop() {
                if !seen.insert(id) {
                    continue;
                }
                let snapshot = repo.snapshot(&id)?;
                for parent in snapshot.parents.iter().rev() {
                    stack.push(*parent);
                }
                snapshots.push(snapshot_node(
                    repo,
                    id,
                    snapshot,
                    transcript_counts.get(&id).copied().unwrap_or(0),
                    labels.get(&id).cloned().unwrap_or_default(),
                    &trust,
                )?);
            }
            Ok(HistoryView {
                reference,
                snapshots,
            })
        })
    }

    /// Metadata, public tree, and first-parent change summary for a reachable
    /// public snapshot.
    pub fn snapshot_details(&self, snapshot_id: &str) -> Result<SnapshotDetails, ReadModelError> {
        Inspection::query(&self.root, |repo| {
            let id = Self::reachable_snapshot(repo, snapshot_id)?;
            let snapshot = repo.snapshot(&id)?;
            let references = collect_references(repo, &refs::current_branch(repo.layout())?)?;
            let labels = labels_by_tip(&references).remove(&id).unwrap_or_default();
            let transcript_count = repo
                .transcripts()?
                .into_iter()
                .filter(|(attached, _)| *attached == id)
                .count();
            let trust = load_trust_map(repo.layout().dot_sc.join("recipients.toml").as_path())?;
            let node = snapshot_node(repo, id, snapshot.clone(), transcript_count, labels, &trust)?;
            let entries = repo.files(snapshot.root)?;
            let comparison = comparison_view(repo, id, &snapshot, &entries)?;
            let tree = tree_view(repo, entries);
            Ok(SnapshotDetails {
                snapshot: node,
                tree,
                comparison,
            })
        })
    }

    /// Read one public file. Protected entries return a lock state without
    /// loading their blob bytes from the store.
    pub fn read_file(&self, snapshot_id: &str, path: &str) -> Result<FileView, ReadModelError> {
        validate_relative_path(path)?;
        Inspection::query(&self.root, |repo| {
            let id = Self::reachable_snapshot(repo, snapshot_id)?;
            let snapshot = repo.snapshot(&id)?;
            let entry = repo.file(snapshot.root, path)?.ok_or_else(|| {
                ReadModelError::new(
                    "invalid_selection",
                    "file is not present in the selected snapshot",
                )
            })?;
            Ok(FileView {
                path: path.to_string(),
                content: content_view(repo, &entry)?,
            })
        })
    }

    /// Compare a reachable snapshot with its first parent.
    pub fn compare_first_parent(
        &self,
        snapshot_id: &str,
        path: &str,
    ) -> Result<FileChangeView, ReadModelError> {
        validate_relative_path(path)?;
        Inspection::query(&self.root, |repo| {
            let id = Self::reachable_snapshot(repo, snapshot_id)?;
            let snapshot = repo.snapshot(&id)?;
            let new = repo.file(snapshot.root, path)?;
            let old = match snapshot.parents.first() {
                Some(parent) => repo.file(repo.snapshot(parent)?.root, path)?,
                None => None,
            };
            if old == new {
                return Err(ReadModelError::new(
                    "invalid_selection",
                    "file is not changed from the snapshot's first parent",
                ));
            }
            file_change_view(repo, path, old.as_ref(), new.as_ref(), true)
        })
    }

    fn reachable_snapshot(
        repo: &Inspection,
        snapshot_id: &str,
    ) -> Result<ObjectId, ReadModelError> {
        let wanted = snapshot_id.parse::<ObjectId>().map_err(|_| {
            ReadModelError::new("invalid_selection", "snapshot id is not a native object id")
        })?;
        let current = refs::current_branch(repo.layout())?;
        let references = collect_references(repo, &current)?;
        let mut stack = Vec::new();
        for reference in references
            .iter()
            .filter(|reference| reference.access == ReferenceAccess::Public)
        {
            if let Ok(id) = reference.tip.parse::<ObjectId>() {
                stack.push(id);
            }
        }
        let mut seen = HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if id == wanted {
                return Ok(id);
            }
            stack.extend(repo.snapshot(&id)?.parents);
        }
        Err(ReadModelError::new(
            "invalid_selection",
            "snapshot is not reachable from a public reference in the selected repository",
        ))
    }
}

type FileEntry = (ObjectId, FileMode, u8);

fn content_view(repo: &Inspection, entry: &FileEntry) -> Result<ContentView, ReadModelError> {
    let (id, _, perms) = entry;
    if perms & PROTECTED != 0 {
        return Ok(ContentView::ProtectedLocked);
    }
    let size = match repo.blob_size(id) {
        Ok(size) => size,
        Err(scl_core::Error::NotFound(_)) => {
            return Ok(ContentView::Unavailable {
                reason: "This object is not available in the partial repository.".into(),
            });
        }
        Err(scl_core::Error::WrongKind(_, _)) => {
            return Err(ReadModelError::new(
                "corrupt_repository",
                format!("file object {id} is not a blob"),
            ));
        }
        Err(error) => return Err(error.into()),
    };
    const MAX_RENDER_BYTES: usize = 4 * 1024 * 1024;
    if size > MAX_RENDER_BYTES {
        return Ok(ContentView::TooLarge { size });
    }
    let object = repo.get(id);
    let bytes = match object {
        Ok(Object::Blob(bytes)) => bytes,
        Ok(_) => {
            return Err(ReadModelError::new(
                "corrupt_repository",
                format!("file object {id} is not a blob"),
            ))
        }
        Err(scl_core::Error::NotFound(_)) => {
            return Ok(ContentView::Unavailable {
                reason: "This object is not available in the partial repository.".into(),
            })
        }
        Err(error) => return Err(error.into()),
    };
    debug_assert_eq!(bytes.len(), size);
    if bytes.contains(&0) {
        return Ok(ContentView::Binary { size });
    }
    match String::from_utf8(bytes.to_vec()) {
        Ok(text) => Ok(ContentView::Text { text, size }),
        Err(_) => Ok(ContentView::Binary { size }),
    }
}

fn tree_view(repo: &Inspection, entries: BTreeMap<String, FileEntry>) -> Vec<TreeFileView> {
    entries
        .into_iter()
        .map(|(path, entry)| {
            // Tree enumeration is metadata-only. Public blob bytes are loaded
            // only after the user selects one file; protected bytes are never
            // loaded by this adapter.
            let content_state = if entry.2 & PROTECTED != 0 {
                ContentState::ProtectedLocked
            } else if !repo.contains(&entry.0) {
                ContentState::Unavailable
            } else {
                ContentState::PublicAvailable
            };
            let name = path
                .rsplit('/')
                .next()
                .expect("a tree file path always has a final component")
                .to_string();
            TreeFileView {
                path,
                name,
                mode: entry.1 .0,
                content_state,
                size: None,
            }
        })
        .collect()
}

fn comparison_view(
    repo: &Inspection,
    id: ObjectId,
    snapshot: &Snapshot,
    after: &BTreeMap<String, FileEntry>,
) -> Result<ComparisonView, ReadModelError> {
    let parent_id = snapshot.parents.first().copied();
    let mut comparison = ComparisonView {
        snapshot_id: id.to_hex(),
        parent_id: parent_id.map(|parent| parent.to_hex()),
        changes: Vec::new(),
    };
    let before = match parent_id {
        Some(parent) => {
            let root = repo.snapshot(&parent)?.root;
            if root == snapshot.root {
                return Ok(comparison);
            }
            repo.files(root)?
        }
        None => Default::default(),
    };
    let mut paths: std::collections::BTreeSet<&String> = before.keys().collect();
    paths.extend(after.keys());
    for path in paths {
        let old = before.get(path);
        let new = after.get(path);
        if old == new {
            continue;
        }
        comparison
            .changes
            .push(file_change_view(repo, path, old, new, false)?);
    }
    Ok(comparison)
}

fn file_change_view(
    repo: &Inspection,
    path: &str,
    old: Option<&FileEntry>,
    new: Option<&FileEntry>,
    include_content: bool,
) -> Result<FileChangeView, ReadModelError> {
    let protected = old.is_some_and(|entry| entry.2 & PROTECTED != 0)
        || new.is_some_and(|entry| entry.2 & PROTECTED != 0);
    let kind = if protected {
        ChangeKind::Protected
    } else {
        match (old, new) {
            (None, Some(_)) => ChangeKind::Added,
            (Some(_), None) => ChangeKind::Deleted,
            (Some(_), Some(_)) => ChangeKind::Modified,
            (None, None) => {
                return Err(ReadModelError::new(
                    "invalid_selection",
                    "file is absent from both sides of the comparison",
                ))
            }
        }
    };
    Ok(FileChangeView {
        path: path.to_string(),
        kind,
        before: if include_content {
            old.map(|entry| content_view(repo, entry)).transpose()?
        } else {
            None
        },
        after: if include_content {
            new.map(|entry| content_view(repo, entry)).transpose()?
        } else {
            None
        },
    })
}

fn validate_relative_path(path: &str) -> Result<(), ReadModelError> {
    if !path.contains('\\') && scl_core::check_tree_path(path, cfg!(windows)).is_ok() {
        Ok(())
    } else {
        Err(ReadModelError::new(
            "invalid_selection",
            "file path is not a canonical repository-relative path",
        ))
    }
}

fn collect_references(
    repo: &Inspection,
    current: &str,
) -> Result<Vec<ReferenceView>, ReadModelError> {
    let mut references = Vec::new();
    for (name, tip) in refs::list_heads(repo.layout())? {
        references.push(reference_view(
            repo,
            format!("local:{name}"),
            name.clone(),
            "local",
            name == current,
            tip,
        )?);
    }
    for (remote, branch, tip) in refs::list_remote_tips(repo.layout())? {
        let name = format!("{remote}/{branch}");
        references.push(reference_view(
            repo,
            format!("remote:{name}"),
            name,
            "remote",
            false,
            tip,
        )?);
    }
    references.sort_by(|left, right| {
        (left.kind.as_str() != "local", left.name.as_str())
            .cmp(&(right.kind.as_str() != "local", right.name.as_str()))
    });
    Ok(references)
}

fn reference_view(
    repo: &Inspection,
    id: String,
    name: String,
    kind: &str,
    current: bool,
    tip: ObjectId,
) -> Result<ReferenceView, ReadModelError> {
    let object = repo.get(&tip)?;
    let (access, opaque) = match object {
        Object::Manifest(manifest) => (
            ReferenceAccess::PrivateOpaque,
            Some(OpaqueMetadata {
                sealed_object_count: manifest.closure.len(),
                recipient_count: manifest.kek_wraps.len(),
                public_fork_point: manifest.base.to_hex(),
            }),
        ),
        Object::Snapshot(_) => (ReferenceAccess::Public, None),
        _ => {
            return Err(ReadModelError::new(
                "corrupt_repository",
                format!("reference {name} points to a non-snapshot object"),
            ))
        }
    };
    Ok(ReferenceView {
        id,
        name,
        kind: kind.to_string(),
        current,
        tip: tip.to_hex(),
        access,
        opaque,
    })
}

fn labels_by_tip(references: &[ReferenceView]) -> HashMap<ObjectId, Vec<String>> {
    let mut labels: HashMap<ObjectId, Vec<String>> = HashMap::new();
    for reference in references
        .iter()
        .filter(|reference| reference.access == ReferenceAccess::Public)
    {
        if let Ok(tip) = reference.tip.parse::<ObjectId>() {
            labels.entry(tip).or_default().push(reference.name.clone());
        }
    }
    labels
}

fn snapshot_node(
    repo: &Inspection,
    id: ObjectId,
    snapshot: Snapshot,
    transcript_count: usize,
    labels: Vec<String>,
    trust: &HashMap<[u8; 32], String>,
) -> Result<SnapshotNode, ReadModelError> {
    let signature = match repo.sig_status(&id, trust)? {
        SigStatus::Trusted(signer) => SignatureView::Trusted { signer },
        SigStatus::Untrusted(signer) => SignatureView::Untrusted {
            signer: signer.iter().map(|byte| format!("{byte:02x}")).collect(),
        },
        SigStatus::Invalid => SignatureView::Invalid,
        SigStatus::Unsigned => SignatureView::Unsigned,
    };
    Ok(SnapshotNode {
        id: id.to_hex(),
        author: snapshot.author,
        timestamp: snapshot.timestamp,
        message: snapshot.message,
        parents: snapshot.parents.iter().map(ObjectId::to_hex).collect(),
        is_merge: snapshot.parents.len() > 1,
        signature,
        transcript_count,
        secret_count: snapshot.secrets.len(),
        labels,
    })
}

/// Load only public signing keys and trust labels. The desktop adapter never
/// parses an identity file and therefore cannot introduce private-key bytes
/// into its process state or IPC responses.
fn load_trust_map(path: &Path) -> Result<HashMap<[u8; 32], String>, ReadModelError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(_error) => {
            return Err(ReadModelError::new(
                "repository_error",
                "The public signer configuration could not be read.",
            ));
        }
    };
    let config: PublicTrustConfig = toml::from_str(&text).map_err(|_error| {
        ReadModelError::new(
            "corrupt_repository",
            "The public signer configuration is invalid.",
        )
    })?;
    config
        .trusted_keys()
        .collect::<Result<_, _>>()
        .map_err(|error| {
            let message = match error {
                SignerError::Missing(name) => {
                    format!("trusted signer '{name}' has no public signing key")
                }
                SignerError::Invalid(name) => {
                    format!("trusted signer '{name}' has an invalid public signing key")
                }
            };
            ReadModelError::new("corrupt_repository", message)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "scl-desktop-{tag}-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[cfg(unix)]
    #[test]
    fn inspection_on_read_only_storage_leaves_every_entry_untouched() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        fn contents(path: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
            let mut entries = std::collections::BTreeMap::new();
            if path.is_dir() {
                entries.insert(path.to_owned(), Vec::new());
                for child in fs::read_dir(path).unwrap() {
                    entries.extend(contents(&child.unwrap().path()));
                }
            } else {
                entries.insert(path.to_owned(), fs::read(path).unwrap());
            }
            entries
        }

        let root = temp_root("readonly");
        let repo = scl_repo::Repo::init(&root).unwrap();
        fs::write(root.join("a"), "one").unwrap();
        repo.commit("Ada", "base").unwrap();
        fs::write(root.join("a"), "two").unwrap();
        let tip = repo.commit("Ada", "edit").unwrap();
        let (_, identity) = scl_crypto::generate_identity_v2();
        let sig = repo.sign_snapshot(tip, &identity).unwrap();
        let layout = repo.layout().clone();
        drop(repo);
        let id = tip.to_hex();
        for state in ["current", "legacy", "pending"] {
            if state == "legacy" {
                fs::remove_file(layout.signatures_path()).unwrap();
                fs::write(layout.signatures_legacy_path(), format!("{id} {sig}\n")).unwrap();
            } else if state == "pending" {
                let writer = scl_repo::Repo::open(&root).unwrap();
                let body = writer
                    .attach_transcript(tip, "agent", "session", b"sealed", &[identity.enc.public()])
                    .unwrap();
                writer
                    .drop_transcript(&body.to_hex(), Some(&identity))
                    .unwrap();
                // Model a signed drop received before its signer was trusted.
                let drops = fs::read_to_string(layout.transcript_drops_path()).unwrap();
                let tomb = drops.split_whitespace().nth(1).unwrap();
                fs::remove_file(layout.transcript_drops_path()).unwrap();
                fs::write(layout.transcript_pending_path(), format!("{tomb}\n")).unwrap();
                fs::write(layout.transcript_pending_trust_path(), "old 0").unwrap();
                let public = identity.signing.as_ref().unwrap().public().to_key_string();
                fs::write(
                    layout.dot_sc.join("recipients.toml"),
                    format!("[signing]\nada = \"{public}\"\n[signers]\ntrusted = [\"ada\"]\n"),
                )
                .unwrap();
            }
            let before = contents(&root);
            for path in before.keys() {
                fs::set_permissions(
                    path,
                    fs::Permissions::from_mode(if path.is_dir() { 0o555 } else { 0o444 }),
                )
                .unwrap();
            }
            let desktop = DesktopRepository::open(&root).unwrap();
            assert_eq!(desktop.overview().unwrap().references[0].tip, id);
            let history = desktop.select_reference("local:main");
            let details = desktop.snapshot_details(&id);
            if state == "current" {
                assert!(matches!(
                    history.unwrap().snapshots[0].signature,
                    SignatureView::Untrusted { .. }
                ));
                assert_eq!(details.unwrap().snapshot.id, id);
            } else {
                assert_eq!(history.unwrap_err().kind, "unsupported_provenance");
                assert_eq!(details.unwrap_err().kind, "unsupported_provenance");
            }
            desktop.read_file(&id, "a").unwrap();
            desktop.compare_first_parent(&id, "a").unwrap();
            assert_eq!(contents(&root), before);
            for path in before.keys() {
                fs::set_permissions(
                    path,
                    fs::Permissions::from_mode(if path.is_dir() { 0o755 } else { 0o644 }),
                )
                .unwrap();
            }
            // A writable mount must not turn browsing into maintenance either.
            if state != "current" {
                assert_eq!(
                    desktop.select_reference("local:main").unwrap_err().kind,
                    "unsupported_provenance"
                );
                assert_eq!(contents(&root), before);
            }
        }
        drop(scl_repo::Repo::open(&root).unwrap());
        assert!(!layout.transcript_pending_path().exists());
        assert!(layout.transcript_drops_path().exists());
        fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn inspection_rechecks_public_reachability_after_a_writer_moves_the_tip() {
        let root = temp_root("moved");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("a"), "base").unwrap();
        let base = repo.commit("Ada", "base").unwrap();
        std::fs::write(root.join("a"), "edit").unwrap();
        let id = repo.commit("Ada", "edit").unwrap().to_hex();
        drop(repo);
        let desktop = DesktopRepository::open(&root).unwrap();
        desktop.select_reference("local:main").unwrap();
        let writer = scl_repo::Repo::open(&root).unwrap();
        assert_eq!(desktop.overview().unwrap_err().kind, "repository_busy");
        refs::write_branch_tip(writer.layout(), "main", &base).unwrap();
        drop(writer);
        assert_eq!(
            desktop.snapshot_details(&id).unwrap_err().kind,
            "invalid_selection"
        );
        assert_eq!(
            desktop.read_file(&id, "a").unwrap_err().kind,
            "invalid_selection"
        );
        assert_eq!(
            desktop.compare_first_parent(&id, "a").unwrap_err().kind,
            "invalid_selection"
        );
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn native_repository_opens_and_exposes_snapshot_metadata() {
        let root = temp_root("tracer");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("README.md"), "native model\n").unwrap();
        let tip = repo
            .commit("Ada <ada@example.com>", "first snapshot")
            .unwrap();
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        let overview = desktop.overview().unwrap();
        assert_eq!(overview.current_branch, "main");
        assert_eq!(overview.references.len(), 1);
        assert_eq!(overview.references[0].tip, tip.to_hex());

        let history = desktop.select_reference("local:main").unwrap();
        let node = &history.snapshots[0];
        assert_eq!(node.id, tip.to_hex());
        assert_eq!(node.author, "Ada <ada@example.com>");
        assert_eq!(node.message, "first snapshot");
        assert!(!node.is_merge);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn public_trust_configuration_names_a_verified_snapshot_signer() {
        let root = temp_root("trusted-signature");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("README.md"), "signed native model\n").unwrap();
        let tip = repo.commit("Ada", "signed snapshot").unwrap();
        let (_, identity) = scl_crypto::generate_identity_v2();
        let public = identity.signing.as_ref().unwrap().public().to_key_string();
        repo.sign_snapshot(tip, &identity).unwrap();
        let path = repo.layout().dot_sc.join("recipients.toml");
        drop(identity);
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        assert!(matches!(
            desktop.select_reference("local:main").unwrap().snapshots[0].signature,
            SignatureView::Untrusted { .. }
        ));
        // Only signer sections matter here. The last trusted alias wins.
        let config = format!(
            "recipients = 1\n[signing]\nalias = '{public}'\nada = '{public}'\nbad = 'oops'\n[signers]\n"
        );
        std::fs::write(
            &path,
            format!("{config}trusted = ['alias', 'alias', 'ada']"),
        )
        .unwrap();
        let history = desktop.select_reference("local:main").unwrap();
        assert_eq!(
            history.snapshots[0].signature,
            SignatureView::Trusted {
                signer: "ada".into()
            }
        );

        for (trusted, message) in [
            (
                "['ada', 'unknown', 'bad']",
                "trusted signer 'unknown' has no public signing key",
            ),
            (
                "['ada', 'bad']",
                "trusted signer 'bad' has an invalid public signing key",
            ),
            ("['ada', 1]", "The public signer configuration is invalid."),
        ] {
            std::fs::write(&path, format!("{config}trusted = {trusted}")).unwrap();
            assert_eq!(
                desktop.select_reference("local:main").unwrap_err(),
                ReadModelError::new("corrupt_repository", message)
            );
        }
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn remote_tracking_branches_and_binary_files_are_read_honestly() {
        let root = temp_root("remote-binary");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("image.bin"), [0_u8, 1, 2, 3]).unwrap();
        let tip = repo.commit("Ada", "binary snapshot").unwrap();
        scl_repo::refs::write_remote_tip(repo.layout(), "origin", "main", &tip).unwrap();
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        let overview = desktop.overview().unwrap();
        assert!(overview.references.iter().any(|reference| {
            reference.id == "remote:origin/main" && reference.kind == "remote"
        }));
        assert_eq!(
            desktop
                .read_file(&tip.to_hex(), "image.bin")
                .unwrap()
                .content,
            ContentView::Binary { size: 4 }
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn merge_history_walks_both_native_parents() {
        let root = temp_root("merge-dag");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("base.txt"), "base\n").unwrap();
        repo.commit("Ada", "base").unwrap();
        repo.branch("feature").unwrap();
        repo.switch("feature").unwrap();
        std::fs::write(root.join("feature.txt"), "feature\n").unwrap();
        let feature = repo.commit("Ada", "feature").unwrap();
        repo.switch("main").unwrap();
        std::fs::write(root.join("main.txt"), "main\n").unwrap();
        let main = repo.commit("Grace", "main").unwrap();
        let merge = repo.merge("feature", "Ada").unwrap();
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        let history = desktop.select_reference("local:main").unwrap();
        let merge_node = history
            .snapshots
            .iter()
            .find(|snapshot| snapshot.id == merge.to_hex())
            .unwrap();
        assert!(merge_node.is_merge);
        assert_eq!(merge_node.parents, vec![main.to_hex(), feature.to_hex()]);
        assert!(history
            .snapshots
            .iter()
            .any(|node| node.id == main.to_hex()));
        assert!(history
            .snapshots
            .iter()
            .any(|node| node.id == feature.to_hex()));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn invalid_repository_and_traversal_are_typed_errors() {
        let empty = temp_root("not-a-repo");
        assert_eq!(
            DesktopRepository::open(&empty).unwrap_err().kind,
            "not_a_repository"
        );
        std::fs::remove_dir_all(empty).unwrap();

        let root = temp_root("traversal");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("public.txt"), "public\n").unwrap();
        let tip = repo.commit("Ada", "safe path").unwrap();
        drop(repo);
        let desktop = DesktopRepository::open(&root).unwrap();
        assert_eq!(
            desktop
                .read_file(&tip.to_hex(), "../public.txt")
                .unwrap_err()
                .kind,
            "invalid_selection"
        );
        for path in [".sc", "nested/.sc/index", "a\\b"] {
            assert_eq!(
                desktop.read_file(&tip.to_hex(), path).unwrap_err().kind,
                "invalid_selection"
            );
        }
        let nul_error = desktop
            .read_file(&tip.to_hex(), "public\0.txt")
            .unwrap_err();
        assert_eq!(nul_error.kind, "invalid_selection");
        assert_eq!(
            nul_error.message,
            "file path is not a canonical repository-relative path"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unchanged_root_keeps_parent_without_reopening_the_tree() {
        let root = temp_root("same-root");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("file"), "same").unwrap();
        let parent = repo.commit("Ada", "base").unwrap();
        let tip = repo.commit("Ada", "metadata only").unwrap();
        drop(repo);
        let (snapshot, entries) = Inspection::query(&root, |repo| {
            let snapshot = repo.snapshot(&tip)?;
            let entries = repo.files(snapshot.root)?;
            Ok::<_, ReadModelError>((snapshot, entries))
        })
        .unwrap();
        // Make a second traversal observable after materializing the current tree.
        let repo = scl_repo::Repo::open(&root).unwrap();
        repo.store().lock().unwrap().delete(&snapshot.root).unwrap();
        drop(repo);
        let summary = Inspection::query(&root, |repo| {
            comparison_view(repo, tip, &snapshot, &entries)
        })
        .unwrap();
        assert_eq!(summary.parent_id, Some(parent.to_hex()));
        assert!(summary.changes.is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn file_and_diff_skip_unrelated_tree_gaps_but_report_selected_gaps() {
        let root = temp_root("tree-gap");
        let repo = scl_repo::Repo::init(&root).unwrap();
        for dir in ["selected", "missing"] {
            std::fs::create_dir(root.join(dir)).unwrap();
            std::fs::write(root.join(dir).join("file"), dir).unwrap();
        }
        repo.commit("Ada", "base").unwrap();
        std::fs::write(root.join("selected/file"), "new").unwrap();
        let tip = repo.commit("Ada", "edit").unwrap();
        {
            let store = repo.store();
            let mut store = store.lock().unwrap();
            let snapshot = store.get_snapshot(&tip).unwrap();
            let tree = store.get_tree(&snapshot.root).unwrap();
            store.delete(&tree.get("missing").unwrap().id).unwrap();
        }
        drop(repo);
        let desktop = DesktopRepository::open(&root).unwrap();
        let id = tip.to_hex();
        let file = desktop.read_file(&id, "selected/file").unwrap();
        let diff = desktop.compare_first_parent(&id, "selected/file").unwrap();
        assert_eq!(diff.kind, ChangeKind::Modified);
        assert_eq!(diff.after, Some(file.content));
        assert_eq!(
            desktop.read_file(&id, "selected").unwrap_err().kind,
            "invalid_selection"
        );
        assert_eq!(
            desktop.read_file(&id, "missing/file").unwrap_err().kind,
            "unavailable_object"
        );
        assert_eq!(
            desktop
                .compare_first_parent(&id, "missing/file")
                .unwrap_err()
                .kind,
            "unavailable_object"
        );
        assert_eq!(
            desktop.snapshot_details(&id).unwrap_err().kind,
            "unavailable_object"
        );
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn mode_only_change_matches_the_details_summary() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_root("mode-only");
        let repo = scl_repo::Repo::init(&root).unwrap();
        let path = root.join("script");
        std::fs::write(&path, "same").unwrap();
        repo.commit("Ada", "base").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let id = repo.commit("Ada", "executable").unwrap().to_hex();
        drop(repo);
        let desktop = DesktopRepository::open(&root).unwrap();
        let details = desktop.snapshot_details(&id).unwrap();
        assert_eq!(details.tree[0].mode, FileMode::EXEC.0);
        let diff = desktop.compare_first_parent(&id, "script").unwrap();
        assert_eq!(diff.kind, ChangeKind::Modified);
        assert_eq!(details.comparison.changes[0].kind, diff.kind);
        assert_eq!(diff.before, diff.after);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn unavailable_partial_clone_blob_is_visible_before_selection() {
        let root = temp_root("partial-tree-state");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("missing.txt"), "promised elsewhere\n").unwrap();
        let tip = repo.commit("Ada", "partial content").unwrap();
        let snapshot = repo.store().lock().unwrap().get_snapshot(&tip).unwrap();
        let blob = scl_repo::worktree::tree_file_entries_with_perms(
            &mut repo.store().lock().unwrap(),
            snapshot.root,
        )
        .unwrap()["missing.txt"]
            .0;
        repo.store().lock().unwrap().delete(&blob).unwrap();
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        let details = desktop.snapshot_details(&tip.to_hex()).unwrap();
        assert_eq!(
            details
                .tree
                .iter()
                .find(|file| file.path == "missing.txt")
                .unwrap()
                .content_state,
            ContentState::Unavailable
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn oversized_text_is_not_sent_to_the_renderer_or_diff_surface() {
        let root = temp_root("oversized-render-content");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("large.txt"), "small\n").unwrap();
        repo.commit("Ada", "small file").unwrap();
        let oversized = vec![b'a'; 4 * 1024 * 1024 + 1];
        std::fs::write(root.join("large.txt"), &oversized).unwrap();
        let tip = repo.commit("Ada", "large file").unwrap();
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        assert_eq!(
            desktop
                .read_file(&tip.to_hex(), "large.txt")
                .unwrap()
                .content,
            ContentView::TooLarge {
                size: oversized.len()
            }
        );
        assert_eq!(
            desktop
                .compare_first_parent(&tip.to_hex(), "large.txt")
                .unwrap()
                .after,
            Some(ContentView::TooLarge {
                size: oversized.len()
            })
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malformed_public_trust_configuration_is_not_silently_untrusted() {
        let root = temp_root("malformed-trust");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("README.md"), "native model\n").unwrap();
        repo.commit("Ada", "snapshot").unwrap();
        std::fs::write(repo.layout().dot_sc.join("recipients.toml"), "[signers\n").unwrap();
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        let error = desktop.select_reference("local:main").unwrap_err();
        assert_eq!(error.kind, "corrupt_repository");
        assert!(error.message.contains("public signer configuration"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn public_files_render_but_protected_ciphertext_never_crosses_the_read_model() {
        let root = temp_root("content");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("public.txt"), "before\n").unwrap();
        std::fs::write(root.join("locked.txt"), "plaintext marker\n").unwrap();
        let first = repo.commit("Ada", "public files").unwrap();
        std::fs::write(root.join("public.txt"), "after\n").unwrap();
        let (_secret, public) = scl_crypto::generate_keypair();
        let tip = repo.protect("locked.txt", &[public], None).unwrap();
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        let details = desktop.snapshot_details(&tip.to_hex()).unwrap();
        assert!(details
            .tree
            .iter()
            .any(|file| file.path == "locked.txt"
                && file.content_state == ContentState::ProtectedLocked));

        let public = desktop.read_file(&tip.to_hex(), "public.txt").unwrap();
        assert_eq!(
            public.content,
            ContentView::Text {
                text: "after\n".into(),
                size: 6
            }
        );
        let locked = desktop.read_file(&tip.to_hex(), "locked.txt").unwrap();
        assert_eq!(locked.content, ContentView::ProtectedLocked);

        let comparison = desktop.snapshot_details(&tip.to_hex()).unwrap().comparison;
        assert!(comparison
            .changes
            .iter()
            .any(|change| { change.path == "locked.txt" && change.kind == ChangeKind::Protected }));
        // The first parent still held an ordinary public version, so it may be
        // shown as `before`; the protected `after` side has no byte field.
        let protected_change = desktop
            .compare_first_parent(&tip.to_hex(), "locked.txt")
            .unwrap();
        assert_eq!(protected_change.after, Some(ContentView::ProtectedLocked));
        assert_ne!(first, tip);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_branch_stops_at_opaque_manifest_metadata() {
        let root = temp_root("private");
        let repo = scl_repo::Repo::init(&root).unwrap();
        std::fs::write(root.join("public.txt"), "base\n").unwrap();
        repo.commit("Ada", "base").unwrap();
        let (secret, public) = scl_crypto::generate_keypair();
        repo.branch_private("embargo", &secret, &[public], &[])
            .unwrap();
        drop(repo);

        let desktop = DesktopRepository::open(&root).unwrap();
        let overview = desktop.overview().unwrap();
        let private = overview
            .references
            .iter()
            .find(|reference| reference.name == "embargo")
            .unwrap();
        assert_eq!(private.access, ReferenceAccess::PrivateOpaque);
        assert!(private.opaque.is_some());
        let history = desktop.select_reference(&private.id).unwrap();
        assert!(history.snapshots.is_empty());

        std::fs::remove_dir_all(root).unwrap();
    }
}
