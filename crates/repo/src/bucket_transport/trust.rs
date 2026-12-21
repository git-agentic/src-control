//! Client-owned native forge policy and authenticated ref continuity (ADR-0070).
use super::{
    BTreeMap, Bucket, BucketTransport, Error, Fetched, Manifest, ObjectId, Result, WalView,
};
use crate::lock::AdvisoryLock;
use scl_crypto::{signing, SigPublicKey, Zeroizing};
use std::{cell::Cell, fs, path::PathBuf};

type Refs = BTreeMap<String, ObjectId>;

pub(super) struct Trust {
    repo: String,
    path: PathBuf,
    keys: Vec<SigPublicKey>,
    bound: bool,
    pin: Cell<Option<ObjectId>>,
    lock: Option<AdvisoryLock>,
}

fn invalid(reason: &str) -> Error {
    Error::Wal(format!(
        "forge trust: {reason}. Check sc forge-trust and compare pins independently"
    ))
}

fn parse_pin(value: &str) -> Result<Option<ObjectId>> {
    match value {
        "empty" => Ok(None),
        s if scl_core::native::digest(s) && s != "0".repeat(64) => Ok(Some(s.parse()?)),
        _ => Err(invalid("expected a full lowercase attestation ID")),
    }
}

fn label(pin: Option<ObjectId>) -> String {
    pin.map_or_else(|| "empty".into(), |id| id.to_hex())
}

/// Print the local pin, enroll an independently supplied anchor, or confirm a restore.
pub fn forge_trust(pin: Option<&str>, signers: &[String], recover: Option<&str>) -> Result<String> {
    let mut t = Trust::configured(pin.is_some())?;
    let Some(value) = pin else {
        if !signers.is_empty() {
            return Err(invalid("--signer requires --pin or --rotate-from"));
        }
        if t.keys.is_empty() {
            return Err(invalid("not enrolled"));
        }
        return Ok(label(t.pin.get()));
    };
    let target = parse_pin(value)?;
    if t.keys.is_empty() {
        if signers.is_empty() || recover.is_some() {
            return Err(invalid("enrollment requires --signer"));
        }
        t.keys = publishers(signers)?;
        if let Some(id) = target {
            let bucket = scl_objio::ForgeBucket::open(&t.repo)?;
            t.bound = record(&bucket, id)?.len() == 192;
        }
    } else if !signers.is_empty()
        || recover != Some(label(t.pin.get()).as_str())
        || target.is_none()
    {
        return Err(invalid(
            "already enrolled. Restore requires --recover-from CURRENT --pin BACKUP",
        ));
    }
    t.pin.set(target);
    t.exact_install()?;
    Ok(label(target))
}

fn publishers(signers: &[String]) -> Result<Vec<SigPublicKey>> {
    let mut keys = Vec::new();
    for signer in signers {
        let key = SigPublicKey::from_key_string(signer)?;
        if keys
            .iter()
            .any(|k: &SigPublicKey| k.to_bytes() == key.to_bytes())
        {
            return Err(invalid("duplicate publisher"));
        }
        keys.push(key);
    }
    if keys.is_empty() {
        return Err(invalid("at least one publisher required"));
    }
    Ok(keys)
}

fn policy(keys: &[SigPublicKey]) -> [u8; 32] {
    let mut ids: Vec<_> = keys.iter().map(SigPublicKey::to_bytes).collect();
    ids.sort_unstable();
    *blake3::hash(&ids.concat()).as_bytes()
}

fn record(bucket: &dyn Bucket, id: ObjectId) -> Result<Vec<u8>> {
    let Fetched::New { bytes, .. } = bucket.get(&format!("attest/{}", id.to_hex()), None)? else {
        return Err(invalid("missing signed update"));
    };
    if !matches!(bytes.len(), 160 | 192) || ObjectId::of(&bytes) != id {
        return Err(invalid("corrupt signed update"));
    }
    Ok(bytes)
}

/// Public data exchanged over an independently authenticated channel.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBundle {
    /// Exact configured forge URL.
    pub repository: String,
    /// Full signed checkpoint ID.
    pub pin: String,
    /// Complete set of authorized signing keys.
    pub publishers: Vec<String>,
}

/// Verified remote head and the unchanged local checkpoint.
#[derive(serde::Serialize)]
pub struct TrustStatus {
    /// Local settings, including the empty pin before first publication.
    pub local: TrustBundle,
    /// Verified remote pin or "empty".
    pub remote: String,
}

impl Trust {
    fn bundle(&self) -> TrustBundle {
        TrustBundle {
            repository: self.repo.clone(),
            pin: label(self.pin.get()),
            publishers: self.keys.iter().map(|k| k.to_key_string()).collect(),
        }
    }
}

impl TrustBundle {
    fn display(&self) -> String {
        let mut out = format!("repository {}\nlocal {}", self.repository, self.pin);
        for key in &self.publishers {
            out.push_str(&format!("\npublisher {key}"));
        }
        out
    }
}

/// Inspect local policy and check the remote without accepting new history.
pub fn trust_status() -> Result<TrustStatus> {
    let t = Trust::configured(false)?;
    if t.keys.is_empty() {
        return Err(invalid("not enrolled"));
    }
    let local = t.bundle();
    let checked = (|| -> Result<String> {
        let transport = t.remote()?;
        let view = transport.view.borrow();
        if let Some(v) = view.as_ref() {
            t.verify(transport.bucket.as_ref(), &v.manifest, &v.refs)
                .map_err(|e| {
                    Error::Wal(format!(
                        "unverified remote {}: {e}",
                        label(v.manifest.attestation)
                    ))
                })?;
            Ok(label(v.manifest.attestation))
        } else {
            t.check_empty()?;
            Ok("empty".into())
        }
    })()
    .map_err(|e| Error::Wal(format!("{}\nverification failed: {e}", local.display())))?;
    Ok(TrustStatus {
        local,
        remote: checked,
    })
}

/// Render the human-readable trust report.
pub fn forge_trust_status() -> Result<String> {
    let status = trust_status()?;
    let verified = if status.remote == "empty" {
        ""
    } else {
        "verified "
    };
    Ok(format!(
        "{}\nremote {verified}{}",
        status.local.display(),
        status.remote
    ))
}

/// Check both pins against the same verified head. Neither pin needs to be newer.
pub fn compare_trust(peer: &TrustBundle) -> Result<String> {
    let t = Trust::configured(false)?;
    let pin = peer.check(&t.repo)?;
    if policy(&publishers(&peer.publishers)?) != policy(&t.keys) {
        return Err(invalid(
            "publisher policies differ, confirm each rotation independently",
        ));
    }
    let transport = t.remote()?;
    let view = transport.view.borrow();
    let v = view
        .as_ref()
        .ok_or_else(|| invalid("missing pinned manifest"))?;
    let bucket = transport.bucket.as_ref();
    t.verify(bucket, &v.manifest, &v.refs)?;
    let local = t.pin.replace(Some(pin));
    if local != Some(pin) {
        t.verify(bucket, &v.manifest, &v.refs)?;
    }
    Ok(format!(
        "local {}\npeer {}\ncommon verified head {}",
        label(local),
        peer.pin,
        label(v.manifest.attestation)
    ))
}

impl TrustBundle {
    fn check(&self, repo: &str) -> Result<ObjectId> {
        if self.repository != repo {
            return Err(invalid("wrong repository in bundle"));
        }
        parse_pin(&self.pin)?.ok_or_else(|| invalid("expected nonempty bundle pin"))
    }
}

/// Adopt independently confirmed checkpoints in order, committing only after
/// the complete path from the previous local pin to the live head verifies.
pub fn import_trust(bundles: &[TrustBundle]) -> Result<String> {
    let mut t = Trust::configured(true)?;
    if bundles.is_empty() || (!t.keys.is_empty() && t.pin.get().is_none()) {
        return Err(invalid("expected a fresh profile or a nonempty local pin"));
    }
    let targets = bundles
        .iter()
        .map(|b| b.check(&t.repo))
        .collect::<Result<Vec<_>>>()?;
    let transport = t.remote()?;
    let bucket = transport.bucket.as_ref();
    for (bundle, target) in bundles.iter().zip(targets) {
        let keys = publishers(&bundle.publishers)?;
        if t.keys.is_empty() {
            t.bound = record(bucket, target)?.len() == 192;
        } else if policy(&keys) == policy(&t.keys) {
            t.verify_chain(bucket, target, None)?;
        } else {
            // The first update with a new policy must be a rotation. Ordinary
            // pushes before it still need verification under the old policy.
            let update = record(bucket, target)?;
            let parent = ObjectId::from_bytes(update[..32].try_into().unwrap());
            t.verify_chain(bucket, parent, Some(update[32..64].try_into().unwrap()))
                .map_err(|e| Error::Wal(format!("expected the next rotation checkpoint: {e}")))?;
            t.bound = true;
        }
        t.keys = keys;
        t.pin.set(Some(target));
    }
    let view = transport.view.borrow();
    let v = view
        .as_ref()
        .ok_or_else(|| invalid("missing pinned manifest"))?;
    t.verify(bucket, &v.manifest, &v.refs)?;
    t.save(t.pin.get())?;
    Ok(label(t.pin.get()))
}

/// Publish a replacement policy or explicitly accept a peer's pinned transition.
pub fn rotate_publishers(from: &str, pin: Option<&str>, signers: &[String]) -> Result<String> {
    let mut t = Trust::configured(false)?;
    let old = t
        .pin
        .get()
        .filter(|id| id.to_hex() == from)
        .ok_or_else(|| invalid("rotation requires the current nonempty local pin"))?;
    let keys = publishers(signers)?;
    if policy(&keys) == policy(&t.keys) {
        return Err(invalid("publisher set unchanged"));
    }
    let transport = t.remote()?;
    let bucket = transport.bucket.as_ref();
    let view = transport.view.borrow();
    let v = view
        .as_ref()
        .ok_or_else(|| invalid("missing pinned manifest"))?;
    let previous = t.verified_record(bucket, old, false)?;
    t.keys = keys;
    t.bound = true;
    let next = if let Some(value) = pin {
        let target = parse_pin(value)?.ok_or_else(|| invalid("expected rotation pin"))?;
        let update = t.verified_record(bucket, target, false)?;
        if update[..32] != old.as_bytes()[..] || update[32..64] != previous[32..64] {
            return Err(invalid(
                "rotation must preserve the previous branch tips and parent",
            ));
        }
        t.pin.set(Some(target));
        t.verify(bucket, &v.manifest, &v.refs)?;
        target
    } else {
        let state = state(&v.manifest.head_branch, &v.refs);
        if v.manifest.attestation != Some(old) || previous[32..64] != state {
            return Err(invalid("remote changed before rotation"));
        }
        let id = t.publish(bucket, state)?;
        let mut manifest = v.manifest.clone();
        manifest.attestation = Some(id);
        if bucket
            .put_if_tag("manifest", &manifest.encode(), Some(&v.tag))
            .map_err(|e| Error::Wal(format!(
                "rotation outcome unknown, candidate pin {}. Compare pins independently before adopting with --pin. {e}",
                id.to_hex()
            )))?
            .is_none()
        {
            return Err(invalid("remote changed during rotation"));
        }
        id
    };
    t.save(Some(next)).map_err(|e| Error::Wal(format!(
        "rotation {} verified but saving the local policy failed: {e}. Compare pins before retrying",
        next.to_hex()
    )))?;
    Ok(next.to_hex())
}

impl Trust {
    fn configured(enrolling: bool) -> Result<Self> {
        let repo = std::env::var("SC_FORGE_REPO").map_err(|_| invalid("set SC_FORGE_REPO"))?;
        scl_objio::forge_api(&repo)?;
        Self::open(&repo, enrolling)
    }

    fn remote(&self) -> Result<BucketTransport> {
        BucketTransport::build(Box::new(scl_objio::ForgeBucket::open(&self.repo)?), false)
    }

    pub(super) fn open(repo: &str, enrolling: bool) -> Result<Self> {
        let dir = crate::tls_pins::default_known_hosts_path()?.with_file_name("forge-trust");
        if !dir.is_absolute() {
            return Err(invalid("use an absolute config directory"));
        }
        let mut t = Self {
            repo: repo.into(),
            path: dir.join(ObjectId::of(repo.as_bytes()).to_hex()),
            keys: vec![],
            bound: false,
            pin: Cell::new(None),
            lock: None,
        };
        if !enrolling && !t.path.try_exists()? {
            return Ok(t);
        }
        t.lock = Some(t.acquire_lock()?);
        if t.path.try_exists()? {
            let text = fs::read_to_string(&t.path)?;
            let mut lines = text.lines();
            if lines.next() != Some(repo) {
                return Err(invalid("wrong repository in policy"));
            }
            let value = lines.next().unwrap_or_default();
            t.bound = value.starts_with("v2 ");
            t.pin
                .set(parse_pin(value.strip_prefix("v2 ").unwrap_or(value))?);
            for line in lines {
                t.keys.push(SigPublicKey::from_key_string(line)?);
            }
            if t.keys.is_empty() {
                return Err(invalid("missing publisher keys"));
            }
        }
        Ok(t)
    }

    fn acquire_lock(&self) -> Result<AdvisoryLock> {
        fs::create_dir_all(self.path.parent().unwrap())?;
        let file = fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.path.with_extension("lock"))?;
        file.try_lock()
            .map_err(|e| Error::Wal(format!("forge trust lock unavailable, retry later: {e}")))?;
        Ok(AdvisoryLock(file))
    }

    // An unsigned transport may have opened before local enrollment began.
    pub(super) fn guard_first_publish(&self) -> Result<Option<AdvisoryLock>> {
        use std::io::ErrorKind;
        if self.lock.is_some() {
            return Ok(None);
        }
        let guard = match self.acquire_lock() {
            Ok(lock) => Some(lock),
            // A read-only profile cannot start enrollment or create the lock.
            Err(Error::Io(e))
                if matches!(
                    e.kind(),
                    ErrorKind::ReadOnlyFilesystem | ErrorKind::PermissionDenied
                ) && !self.path.with_extension("lock").try_exists()? =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        if self.path.try_exists()? {
            return Err(invalid("enrollment changed during push, retry"));
        }
        Ok(guard)
    }

    fn exact_install(self) -> Result<()> {
        let transport = self.remote()?;
        match transport.view.borrow().as_ref() {
            None => self.check_empty()?,
            Some(v) if v.manifest.attestation == self.pin.get() && self.pin.get().is_some() => {
                self.check(transport.bucket.as_ref(), &v.manifest, &v.refs)?
            }
            _ => return Err(invalid("remote does not match the requested pin")),
        }
        self.save(self.pin.get())
    }

    fn save(&self, pin: Option<ObjectId>) -> Result<()> {
        let version = if self.bound { "v2 " } else { "" };
        let mut text = format!("{}\n{version}{}\n", self.repo, label(pin));
        for key in &self.keys {
            text.push_str(&key.to_key_string());
            text.push('\n');
        }
        scl_core::fsutil::atomic_write_durable_owner_only(&self.path, text.as_bytes())?;
        self.pin.set(pin);
        Ok(())
    }

    pub(super) fn advance(&self, id: ObjectId) -> Result<()> {
        if self.pin.get() == Some(id) {
            return Ok(());
        }
        self.save(Some(id))
    }

    pub(super) fn check_push(&self) -> Result<()> {
        if self.keys.is_empty() && std::env::var_os("SC_FORGE_SIGNING_IDENTITY").is_some() {
            return Err(invalid("signing requested without enrollment"));
        }
        Ok(())
    }

    pub(super) fn check_empty(&self) -> Result<()> {
        if self.pin.get().is_some() {
            return Err(invalid("missing pinned manifest"));
        }
        Ok(())
    }

    pub(super) fn check(
        &self,
        bucket: &dyn Bucket,
        manifest: &Manifest,
        refs: &Refs,
    ) -> Result<()> {
        self.verify(bucket, manifest, refs)?;
        if let Some(head) = manifest.attestation {
            self.advance(head)?;
        }
        Ok(())
    }

    fn verified_record(
        &self,
        bucket: &dyn Bucket,
        id: ObjectId,
        ancestor: bool,
    ) -> Result<Vec<u8>> {
        let bytes = record(bucket, id)?;
        if self.bound != (bytes.len() == 192)
            || (self.bound && bytes[96..128] != policy(&self.keys))
        {
            return Err(invalid(if ancestor {
                "rollback or divergent history across publisher policies"
            } else {
                "publisher policy changed, confirm rotation independently"
            }));
        }
        let key = self
            .keys
            .iter()
            .find(|k| k.to_bytes() == bytes[64..96])
            .ok_or_else(|| invalid("unknown publisher"))?;
        let (fields, sig) = bytes.split_at(bytes.len() - 64);
        let verify = if self.bound {
            signing::verify_forge_policy
        } else {
            signing::verify_forge
        };
        if !verify(key, &self.digest(fields), sig.try_into().unwrap()) {
            return Err(invalid("invalid publisher signature"));
        }
        Ok(bytes)
    }

    fn verify(&self, bucket: &dyn Bucket, manifest: &Manifest, refs: &Refs) -> Result<()> {
        let Some(head) = manifest.attestation else {
            if self.keys.is_empty() {
                return Ok(());
            }
            return Err(invalid("unsigned manifest on enrolled repository"));
        };
        self.verify_chain(bucket, head, Some(state(&manifest.head_branch, refs)))
    }

    fn verify_chain(
        &self,
        bucket: &dyn Bucket,
        head: ObjectId,
        expected: Option<[u8; 32]>,
    ) -> Result<()> {
        let Some(pin) = self.pin.get() else {
            return Err(invalid(
                "signed repository requires an independently supplied pin and publisher keys",
            ));
        };
        let mut id = head;
        for _ in 0..4096 {
            let bytes = self.verified_record(bucket, id, id != head)?;
            if id == head && expected.is_some_and(|tips| bytes[32..64] != tips) {
                return Err(invalid("branch tips differ from signed update"));
            }
            if id == pin {
                return Ok(());
            }
            let prev: [u8; 32] = bytes[..32].try_into().unwrap();
            if prev == [0; 32] {
                return Err(invalid("rollback or divergent history"));
            }
            id = ObjectId::from_bytes(prev);
        }
        Err(invalid(
            "over 4096 updates, obtain an independently verified recent pin",
        ))
    }

    fn digest(&self, fields: &[u8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(self.repo.as_bytes()).update(fields);
        *h.finalize().as_bytes()
    }

    pub(super) fn sign(
        &self,
        bucket: &dyn Bucket,
        view: Option<&WalView>,
        head: &str,
        updates: &[super::RefUpdate],
    ) -> Result<Option<ObjectId>> {
        self.check_push()?;
        if self.keys.is_empty() {
            return Ok(None);
        }
        let mut refs = view.map(|v| v.refs.clone()).unwrap_or_default();
        for update in updates {
            refs.insert(update.branch.clone(), update.new);
        }
        Ok(Some(self.publish(bucket, state(head, &refs))?))
    }

    fn publish(&self, bucket: &dyn Bucket, tips: [u8; 32]) -> Result<ObjectId> {
        let path = std::env::var_os("SC_FORGE_SIGNING_IDENTITY")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| {
                invalid("set SC_FORGE_SIGNING_IDENTITY to an absolute v2 identity path")
            })?;
        let text = Zeroizing::new(fs::read_to_string(path)?);
        let key = scl_crypto::parse_identity(&text)?
            .signing
            .ok_or_else(|| invalid("v2 signing identity required"))?;
        let public = key.public().to_bytes();
        if !self.keys.iter().any(|k| k.to_bytes() == public) {
            return Err(invalid("unauthorized publisher"));
        }
        let mut bytes = Vec::with_capacity(192);
        bytes.extend(self.pin.get().map_or([0; 32], |p| *p.as_bytes()));
        bytes.extend(tips);
        bytes.extend(public);
        if self.bound {
            bytes.extend(policy(&self.keys));
            bytes.extend(signing::sign_forge_policy(&key, &self.digest(&bytes)));
        } else {
            bytes.extend(signing::sign_forge(&key, &self.digest(&bytes)));
        }
        let id = ObjectId::of(&bytes);
        let name = format!("attest/{}", id.to_hex());
        if !bucket.put_new(&name, &bytes)?
            && !matches!(bucket.get(&name, None)?, Fetched::New { bytes: old, .. } if old == bytes)
        {
            return Err(invalid("conflicting signed update"));
        }
        Ok(id)
    }
}

fn state(head: &str, refs: &Refs) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&(head.len() as u64).to_le_bytes())
        .update(head.as_bytes());
    for (name, id) in refs {
        h.update(&(name.len() as u64).to_le_bytes())
            .update(name.as_bytes())
            .update(id.as_bytes());
    }
    *h.finalize().as_bytes()
}
