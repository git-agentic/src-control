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
    let repo = std::env::var("SC_FORGE_REPO").map_err(|_| invalid("set SC_FORGE_REPO"))?;
    scl_objio::forge_api(&repo)?;
    let mut t = Trust::open(&repo, pin.is_some())?;
    let Some(value) = pin else {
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
        for key in signers {
            t.keys.push(SigPublicKey::from_key_string(key)?);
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
    t.exact_install(&repo)?;
    Ok(label(target))
}

impl Trust {
    pub(super) fn open(repo: &str, enrolling: bool) -> Result<Self> {
        let dir = crate::tls_pins::default_known_hosts_path()?.with_file_name("forge-trust");
        if !dir.is_absolute() {
            return Err(invalid("use an absolute config directory"));
        }
        let mut t = Self {
            repo: repo.into(),
            path: dir.join(ObjectId::of(repo.as_bytes()).to_hex()),
            keys: vec![],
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
            t.pin.set(parse_pin(lines.next().unwrap_or_default())?);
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

    fn exact_install(self, repo: &str) -> Result<()> {
        let bucket = scl_objio::ForgeBucket::open(repo)?;
        let transport = BucketTransport::build(Box::new(bucket), false)?;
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
        let mut text = format!("{}\n{}\n", self.repo, label(pin));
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
        let Some(head) = manifest.attestation else {
            if self.keys.is_empty() {
                return Ok(());
            }
            return Err(invalid("unsigned manifest on enrolled repository"));
        };
        let Some(pin) = self.pin.get() else {
            return Err(invalid(
                "signed repository requires an independently supplied pin and publisher keys",
            ));
        };
        let mut id = head;
        for _ in 0..4096 {
            let Fetched::New { bytes, .. } =
                bucket.get(&format!("attest/{}", id.to_hex()), None)?
            else {
                return Err(invalid("missing signed update"));
            };
            if bytes.len() != 160 || ObjectId::of(&bytes) != id {
                return Err(invalid("corrupt signed update"));
            }
            let key = self
                .keys
                .iter()
                .find(|k| k.to_bytes() == bytes[64..96])
                .ok_or_else(|| invalid("unknown publisher"))?;
            if !signing::verify_forge(
                key,
                &self.digest(&bytes[..96]),
                bytes[96..].try_into().unwrap(),
            ) {
                return Err(invalid("invalid publisher signature"));
            }
            if id == head && bytes[32..64] != state(&manifest.head_branch, refs) {
                return Err(invalid("branch tips differ from signed update"));
            }
            if id == pin {
                return self.advance(head);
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
        branch: &str,
        tip: ObjectId,
    ) -> Result<Option<ObjectId>> {
        self.check_push()?;
        if self.keys.is_empty() {
            return Ok(None);
        }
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
        let mut refs = view.map(|v| v.refs.clone()).unwrap_or_default();
        refs.insert(branch.into(), tip);
        let mut bytes = Vec::with_capacity(160);
        bytes.extend(self.pin.get().map_or([0; 32], |p| *p.as_bytes()));
        bytes.extend(state(head, &refs));
        bytes.extend(public);
        bytes.extend(signing::sign_forge(&key, &self.digest(&bytes)));
        let id = ObjectId::of(&bytes);
        let name = format!("attest/{}", id.to_hex());
        if !bucket.put_new(&name, &bytes)?
            && !matches!(bucket.get(&name, None)?, Fetched::New { bytes: old, .. } if old == bytes)
        {
            return Err(invalid("conflicting signed update"));
        }
        Ok(Some(id))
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
