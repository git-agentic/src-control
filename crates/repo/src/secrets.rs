//! Committed-secrets operations on a persistent repo. Each op produces a new
//! snapshot carrying the updated registry onto the current branch.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::process::Command;
use std::sync::{Arc, Mutex};

use scl_core::{Object, ObjectId, Store};
use scl_crypto::{PublicKey, RecipientId, SecretKey};

use crate::error::{Error, Result};
use crate::repo::Repo;

/// One entry for `secret list`: name and how many recipients can read it.
#[derive(Debug, PartialEq, Eq)]
pub struct SecretInfo {
    pub name: String,
    pub recipients: usize,
}

impl Repo {
    /// The Arc-wrapped object store (raw object access for tests/CLI).
    pub fn store(&self) -> Arc<Mutex<Store>> {
        self.vfs_handle().store()
    }

    /// Return the Arc-wrapped store (avoids borrow-of-temporary issues).
    pub(crate) fn store_arc(&self) -> Arc<Mutex<Store>> {
        self.store()
    }

    /// The current tip's secret registry (empty if unborn).
    pub(crate) fn registry(&self) -> Result<BTreeMap<String, ObjectId>> {
        match self.head_tip()? {
            Some(t) => {
                let arc = self.store_arc();
                let secrets = arc.lock().unwrap().get_snapshot(&t)?.secrets;
                Ok(secrets)
            }
            None => Ok(BTreeMap::new()),
        }
    }

    /// Commit a changed registry, keeping the tip's file tree. Logs one oplog
    /// record (`oplog_desc`) for the branch advance — the current branch is
    /// unchanged, only its tip moves.
    fn commit_registry(
        &self,
        registry: BTreeMap<String, ObjectId>,
        author: &str,
        message: &str,
        oplog_desc: &str,
    ) -> Result<ObjectId> {
        let head = crate::refs::current_branch(self.layout())?;
        let before = crate::refs::read_branch_tip(self.layout(), &head)?;
        let tip = self.head_tip()?;
        let (root, protection) = match tip {
            Some(t) => {
                let arc = self.store_arc();
                let snap = arc.lock().unwrap().get_snapshot(&t)?;
                (snap.root, snap.protection)
            }
            None => (
                self.vfs_handle().write_tree(&[])?,
                scl_core::Protection::default(),
            ),
        };
        let id = self.commit_snapshot(
            root,
            tip.into_iter().collect(),
            registry,
            protection,
            author,
            message,
        )?;
        crate::oplog::record(
            self.layout(),
            oplog_desc,
            &head,
            &head,
            &[(head.clone(), before, Some(id))],
        )?;
        Ok(id)
    }

    /// Seal `value` to `recipients` and register it under `name`. Every key in
    /// `recipients` counts as named by the caller (see
    /// [`Repo::secret_add_with_escrow`]).
    pub fn secret_add(
        &self,
        name: &str,
        value: &[u8],
        recipients: &[PublicKey],
    ) -> Result<ObjectId> {
        self.secret_add_with_escrow(name, value, recipients, &[])
    }

    /// [`Repo::secret_add`] with the keys the user `named` apart from the
    /// `escrows` a command appends. Both can read the secret; only `named` is
    /// recorded as accepted, and it is recorded before the ref moves.
    pub fn secret_add_with_escrow(
        &self,
        name: &str,
        value: &[u8],
        named: &[PublicKey],
        escrows: &[PublicKey],
    ) -> Result<ObjectId> {
        self.refuse_on_private("sc secret add")?;
        // P19-I1: policy ops that move the branch tip via `commit_registry`
        // had no in-progress guard of their own, letting them silently
        // discard a stopped merge/pick/rebase's pending resolution. Same
        // guard trio as `commit`/`rewrap` (P21).
        if crate::merge_state::in_progress(self.layout()) {
            return Err(Error::MergeInProgress);
        }
        if crate::pick_state::in_progress(self.layout()) {
            return Err(Error::PickInProgress);
        }
        if crate::rebase_state::in_progress(self.layout()) {
            return Err(Error::RebaseInProgress);
        }
        check_secret_name(name)?;
        let recipients = append_dedup(named.to_vec(), escrows);
        require_recipients(&recipients)?;
        // The caller named these keys, so they are accepted for this secret
        // (the escrow keys a command appends are not recorded). Recorded before
        // the ref moves, so a failed write leaves nothing landed.
        self.accept_keys(&crate::accepted::secret_scope(name), named)?;
        let secret = scl_crypto::seal(name, value, &recipients);
        let id = {
            let arc = self.store_arc();
            let i = arc.lock().unwrap().put(Object::Secret(secret))?;
            i
        };
        let mut reg = self.registry()?;
        reg.insert(name.to_string(), id);
        self.commit_registry(
            reg,
            "secret",
            &format!("add secret {name}"),
            &format!("secret add {name}"),
        )
    }

    /// Grant `new` access to `name` by re-wrapping the DEK with `authorized`.
    pub fn secret_grant(
        &self,
        name: &str,
        authorized: &SecretKey,
        new: &PublicKey,
    ) -> Result<ObjectId> {
        self.refuse_on_private("sc secret grant")?;
        // P21: `secret_grant` also moves the branch tip via `commit_registry`
        // (confirmed by inspection per the P21 brief) — same guard trio as
        // `secret_add`/`secret_rotate`.
        if crate::merge_state::in_progress(self.layout()) {
            return Err(Error::MergeInProgress);
        }
        if crate::pick_state::in_progress(self.layout()) {
            return Err(Error::PickInProgress);
        }
        if crate::rebase_state::in_progress(self.layout()) {
            return Err(Error::RebaseInProgress);
        }
        let mut reg = self.registry()?;
        let sid = *reg
            .get(name)
            .ok_or_else(|| Error::NoSuchSecret(name.to_string()))?;
        let secret = {
            let arc = self.store_arc();
            let obj = arc.lock().unwrap().get(&sid)?;
            match obj {
                Object::Secret(s) => s,
                _ => return Err(Error::NoSuchSecret(format!("{name} is not a secret"))),
            }
        };
        // The AEAD binds the sealed name. Two names the repository controls
        // (the registry key and the one in the secret's metadata) can be made
        // to agree, so also open the secret with the identity: it opens only if
        // it was really sealed under that name. Refuse before recording or
        // wrapping anything, as rotate and rewrap do.
        if secret.name != name {
            return Err(Error::InvalidArgument(format!(
                "registry entry {name} points at a secret sealed as {:?}; \
                 rotate it with --value instead",
                secret.name
            )));
        }
        match scl_crypto::open(&secret, authorized) {
            Ok(_) => {}
            Err(scl_crypto::Error::Decrypt) => {
                return Err(Error::InvalidArgument(format!(
                    "registry entry {name} does not open under that name (it was sealed \
                     under another name, or is corrupt); rotate it with --value instead"
                )))
            }
            Err(e) => return Err(e.into()),
        }
        let regranted = scl_crypto::rewrap_for(&secret, authorized, new)?;
        // The identity is authorized and the secret is sound: only now is the
        // named key recorded, before the ref moves.
        self.accept_keys(
            &crate::accepted::secret_scope(name),
            std::slice::from_ref(new),
        )?;
        let new_id = {
            let arc = self.store_arc();
            let i = arc.lock().unwrap().put(Object::Secret(regranted))?;
            i
        };
        reg.insert(name.to_string(), new_id);
        self.commit_registry(
            reg,
            "secret",
            &format!("grant {name}"),
            &format!("secret grant {name}"),
        )
    }

    /// Revoke a recipient from `name` (metadata-only re-wrap).
    pub fn secret_revoke(&self, name: &str, recipient: &RecipientId) -> Result<ObjectId> {
        self.refuse_on_private("sc secret revoke")?;
        // P21: `secret_revoke` also moves the branch tip via `commit_registry`
        // (confirmed by inspection per the P21 brief) — same guard trio as
        // `secret_add`/`secret_rotate`.
        if crate::merge_state::in_progress(self.layout()) {
            return Err(Error::MergeInProgress);
        }
        if crate::pick_state::in_progress(self.layout()) {
            return Err(Error::PickInProgress);
        }
        if crate::rebase_state::in_progress(self.layout()) {
            return Err(Error::RebaseInProgress);
        }
        let mut reg = self.registry()?;
        let sid = *reg
            .get(name)
            .ok_or_else(|| Error::NoSuchSecret(name.to_string()))?;
        let secret = {
            let arc = self.store_arc();
            let obj = arc.lock().unwrap().get(&sid)?;
            match obj {
                Object::Secret(s) => s,
                _ => return Err(Error::NoSuchSecret(format!("{name} is not a secret"))),
            }
        };
        let revoked = scl_crypto::revoke(&secret, recipient);
        // Same footgun as sealing to an empty set: a secret with zero wrapped
        // keys is permanently unreadable. Rotate (choosing new recipients) is
        // the operation that changes who can read; revoke can't empty the set.
        if revoked.wrapped_keys.is_empty() {
            return Err(Error::InvalidArgument(format!(
                "revoking the last recipient would leave {name} readable by nobody; \
                 use `secret rotate --to <names>` to change the recipient set instead"
            )));
        }
        // Drop the local approval before the ref moves (see `Repo::revoke`).
        self.forget_recipient(&crate::accepted::secret_scope(name), recipient)?;
        let new_id = {
            let arc = self.store_arc();
            let i = arc.lock().unwrap().put(Object::Secret(revoked))?;
            i
        };
        reg.insert(name.to_string(), new_id);
        self.commit_registry(
            reg,
            "secret",
            &format!("revoke from {name}"),
            &format!("secret revoke {name}"),
        )
    }

    /// Rotate a secret's value under a **fresh DEK**, re-sealing for `recipients`.
    /// With `new_value = Some(..)`, that plaintext is sealed (no identity needed).
    /// With `new_value = None`, the current value is recovered with `identity`
    /// (which must be a current recipient) and re-sealed unchanged. Either way the
    /// stored ciphertext changes, so a party holding the *old* DEK cannot read the
    /// new object. NOTE: the old object stays reachable from history — rotation
    /// cuts off future registry reads, it does not erase the old ciphertext.
    pub fn secret_rotate(
        &self,
        name: &str,
        new_value: Option<&[u8]>,
        recipients: &[PublicKey],
        identity: Option<&SecretKey>,
    ) -> Result<ObjectId> {
        self.secret_rotate_with(name, new_value, recipients, &[], identity)
    }

    /// [`Repo::secret_rotate`] for a recipient set the user partly `named` on
    /// the command line. The named keys count as accepted for this call only,
    /// and are recorded once the secret has been found, opened (or the value
    /// supplied) and the set checked, just before the ref moves. A refused
    /// command records nothing.
    pub fn secret_rotate_with(
        &self,
        name: &str,
        new_value: Option<&[u8]>,
        recipients: &[PublicKey],
        named: &[PublicKey],
        identity: Option<&SecretKey>,
    ) -> Result<ObjectId> {
        self.refuse_on_private("sc secret rotate")?;
        // P21: same in-progress guard as `secret_add` — see its comment.
        if crate::merge_state::in_progress(self.layout()) {
            return Err(Error::MergeInProgress);
        }
        if crate::pick_state::in_progress(self.layout()) {
            return Err(Error::PickInProgress);
        }
        if crate::rebase_state::in_progress(self.layout()) {
            return Err(Error::RebaseInProgress);
        }
        require_recipients(recipients)?;
        // The set may come from the secret's own wrap labels (repository
        // data), so every key must be accepted for it (ADR-0059): by the record,
        // by escrow, or by being named in this very call.
        let scope = crate::accepted::secret_scope(name);
        self.accepted()?
            .with_named(&scope, named)
            .require(&scope, recipients)?;
        let mut reg = self.registry()?;
        let sid = *reg
            .get(name)
            .ok_or_else(|| Error::NoSuchSecret(name.to_string()))?;

        // Resolve the plaintext to seal: the supplied new value, or the current
        // value recovered with an authorized identity.
        let recovered;
        let plaintext: &[u8] = match new_value {
            Some(v) => v,
            None => {
                let id = identity.ok_or_else(|| {
                    Error::InvalidArgument(
                        "rotate requires --value or an authorizing --identity".into(),
                    )
                })?;
                let secret = {
                    let arc = self.store_arc();
                    let obj = arc.lock().unwrap().get(&sid)?;
                    match obj {
                        Object::Secret(s) => s,
                        _ => return Err(Error::NoSuchSecret(format!("{name} is not a secret"))),
                    }
                };
                // Re-sealing under the registry key would launder a relabeled
                // entry into a validly sealed one.
                if secret.name != name {
                    return Err(Error::InvalidArgument(format!(
                        "registry entry {name} points at a secret sealed as {:?}; \
                         rotate it with --value instead",
                        secret.name
                    )));
                }
                recovered = scl_crypto::open(&secret, id)?;
                &recovered[..]
            }
        };

        self.accept_keys(&scope, named)?;
        let sealed = scl_crypto::seal(name, plaintext, recipients);
        let new_id = {
            let arc = self.store_arc();
            let i = arc.lock().unwrap().put(Object::Secret(sealed))?;
            i
        };
        reg.insert(name.to_string(), new_id);
        self.commit_registry(
            reg,
            "secret",
            &format!("rotate {name}"),
            &format!("secret rotate {name}"),
        )
    }

    /// The current recipient ids for `name` (so callers can resolve the existing
    /// recipient set back to public keys). Errors if `name` is not a secret.
    pub fn secret_recipients(&self, name: &str) -> Result<Vec<RecipientId>> {
        let reg = self.registry()?;
        let sid = *reg
            .get(name)
            .ok_or_else(|| Error::NoSuchSecret(name.to_string()))?;
        let arc = self.store_arc();
        let obj = arc.lock().unwrap().get(&sid)?;
        match obj {
            Object::Secret(s) => Ok(s
                .wrapped_keys
                .iter()
                .map(|w| RecipientId::from_hex(&w.recipient_id))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| Error::InvalidArgument("corrupt recipient id in secret".into()))?),
            _ => Err(Error::NoSuchSecret(format!("{name} is not a secret"))),
        }
    }

    /// List secrets at HEAD with recipient counts.
    pub fn secret_list(&self) -> Result<Vec<SecretInfo>> {
        self.refuse_on_private("sc secret list")?;
        let reg = self.registry()?;
        let mut out = Vec::new();
        for (name, id) in reg {
            let arc = self.store_arc();
            let obj = arc.lock().unwrap().get(&id)?;
            if let Object::Secret(s) = obj {
                out.push(SecretInfo {
                    name,
                    recipients: s.wrapped_keys.len(),
                });
            }
        }
        Ok(out)
    }

    /// Decrypt every registered secret with `identity` into `(name, value)`
    /// env pairs. `strict: true` errors on the first secret the identity
    /// cannot open (workspace preflight — fail before any agent runs);
    /// `strict: false` warns and skips (`sc run` behavior).
    pub(crate) fn secret_env(
        &self,
        identity: &SecretKey,
        strict: bool,
    ) -> Result<Vec<(String, OsString)>> {
        let mut envs: Vec<(String, OsString)> = Vec::new();
        for (name, plaintext) in self.secret_values(identity, strict)? {
            // The `OsString` produced below is the unavoidable hand-off:
            // injecting a secret into a child's environment is an
            // authorized LOCAL PROCESS context, NOT strong isolation — the
            // decrypted secret is observable by same-user processes, crash
            // dumps, and shell wrappers through the child environment. That
            // copy is fundamentally un-zeroizable (the kernel owns it once
            // the child is spawned) and is the accepted boundary, not a
            // defect. `sc run --secrets-fd` avoids it (ADR-0052).
            #[cfg(unix)]
            let val = {
                use std::os::unix::ffi::OsStrExt;
                std::ffi::OsStr::from_bytes(&plaintext).to_os_string()
            };
            #[cfg(not(unix))]
            let val = OsString::from(
                std::str::from_utf8(&plaintext)
                    .map_err(|_| Error::InvalidArgument(format!("secret {name} not UTF-8")))?,
            );
            envs.push((name, val));
        }
        Ok(envs)
    }

    /// The decrypted values behind [`Repo::secret_env`], still in zeroizing
    /// buffers: the one place registered secrets are opened for a process.
    /// Same `strict` contract.
    pub(crate) fn secret_values(
        &self,
        identity: &SecretKey,
        strict: bool,
    ) -> Result<Vec<(String, scl_crypto::Zeroizing<Vec<u8>>)>> {
        self.open_selected(identity, strict, None, &self.registry()?)
    }

    fn open_selected(
        &self,
        identity: &SecretKey,
        strict: bool,
        selected: Option<&std::collections::BTreeSet<&str>>,
        registry: &BTreeMap<String, ObjectId>,
    ) -> Result<Vec<(String, scl_crypto::Zeroizing<Vec<u8>>)>> {
        // The registry is repository data any writer can edit, so nothing is
        // decrypted until every entry has been vetted. An entry whose name may
        // not be injected (planted, or registered by an older CLI that took any
        // name) is skipped with a warning and never opened, so one bad entry
        // does not block `sc run`; one that points at a secret sealed under a
        // different name refuses the whole run.
        let mut entries = Vec::new();
        for (name, &id) in registry {
            let obj = {
                let arc = self.store_arc();
                let o = arc.lock().unwrap().get(&id)?;
                o
            };
            let secret = match obj {
                Object::Secret(s) => s,
                _ => continue,
            };
            // The AEAD binds `secret.name`; without this check a value sealed
            // as `B` could be served under the registry key `A`.
            if &secret.name != name {
                return Err(Error::InvalidArgument(format!(
                    "registry entry {name:?} points at a secret sealed as {:?}; refusing to run",
                    secret.name
                )));
            }
            // Checked after the binding, so a relabeled entry refuses even
            // when its key is one that would be skipped.
            if check_secret_name(name).is_err() {
                eprintln!("warning: secret name {name:?} is not allowed; skipping");
                continue;
            }
            if selected.is_none_or(|names| names.contains(name.as_str())) {
                entries.push((name.clone(), secret));
            }
        }
        let mut out = Vec::new();
        for (name, secret) in entries {
            match scl_crypto::open(&secret, identity) {
                // Pin the type explicitly: if `scl_crypto::open` ever stops
                // returning `Zeroizing<Vec<u8>>`, this line fails to compile.
                Ok(plaintext) => {
                    let plaintext: scl_crypto::Zeroizing<Vec<u8>> = plaintext;
                    out.push((name, plaintext));
                }
                Err(scl_crypto::Error::NotARecipient) if strict => {
                    return Err(Error::InvalidArgument(format!(
                        "identity is not a recipient of secret {name}"
                    )));
                }
                Err(scl_crypto::Error::NotARecipient) => {
                    eprintln!("warning: not authorized for secret {name}; skipping");
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    }

    /// Decrypt all secrets the `identity` can read, inject into the environment,
    /// and run `cmd`. Secrets the identity cannot read are skipped with a
    /// stderr warning; a corrupt/tampered secret is a hard error. Returns the
    /// child's exit code.
    pub fn run(&self, identity: &SecretKey, cmd: &[String]) -> Result<i32> {
        self.refuse_on_private("sc run")?;
        let envs = self.secret_env(identity, false)?;
        let (exe, args) = cmd
            .split_first()
            .ok_or_else(|| Error::InvalidArgument("empty command".into()))?;
        let mut command = Command::new(exe);
        command.args(args);
        for (k, v) in &envs {
            command.env(k, v);
        }
        let status = command.status()?;
        Ok(status.code().unwrap_or(1))
    }

    /// Like [`Repo::run`], but the secrets never enter the child's
    /// environment: they are written to a pipe whose read end the child
    /// inherits as file descriptor `fd` (ADR-0052). The payload is
    /// NUL-terminated `NAME=VALUE` records, the shape of
    /// `/proc/<pid>/environ`; the child reads to EOF. The values therefore do
    /// not show up in `/proc/<pid>/environ`, are not inherited by every
    /// descendant through the environment, and the parent's copy stays in a
    /// zeroizing buffer. `SC_SECRETS_FD` (not a secret) tells the child which
    /// descriptor to read. This is still an authorized local-process context,
    /// not isolation: a same-user process can read the child's fd table, and
    /// the child decides what happens to what it read.
    ///
    /// A payload larger than the pipe buffer (64 KiB on Linux) is delivered only
    /// while the command is running: once it exits the writer stops, so a
    /// command that backgrounds its consumer must read before it exits (a
    /// smaller payload already sits whole in the pipe and survives).
    ///
    /// `fd` must be between 3 and 1023; a secret whose value holds a NUL byte is
    /// refused (it could not be framed, and could not be an environment
    /// value either). Unix only.
    #[cfg(unix)]
    pub fn run_with_secrets_fd(
        &self,
        identity: &SecretKey,
        cmd: &[String],
        fd: i32,
    ) -> Result<i32> {
        self.refuse_on_private("sc run")?;
        check_fd(fd)?;
        let (exe, args) = cmd
            .split_first()
            .ok_or_else(|| Error::InvalidArgument("empty command".into()))?;
        let values = self.secret_values(identity, false)?;
        let names = Arc::new(values.iter().map(|(name, _)| name.clone()).collect());
        let delivery = Delivery::framed(fd, names, values.iter().collect())?;
        let status = delivery.spawn(Command::new(exe).args(args))?.wait()?;
        Ok(status.code().unwrap_or(1))
    }

    /// `--secrets-fd` needs POSIX file descriptors.
    #[cfg(not(unix))]
    pub fn run_with_secrets_fd(&self, _: &SecretKey, _: &[String], _: i32) -> Result<i32> {
        Err(Error::InvalidArgument(
            "--secrets-fd is only available on unix".into(),
        ))
    }

    /// Prepare all agents before the first spawn. An unassigned agent gets EOF.
    pub(crate) fn workspace_delivery(
        &self,
        identity: Option<&SecretKey>,
        enabled: bool,
        agents: usize,
        selection: Option<(i32, Vec<Vec<String>>)>,
        private: Option<&crate::private::PrivateCtx>,
    ) -> Result<Vec<Delivery>> {
        let Some((fd, selections)) = selection else {
            if enabled && private.is_some() {
                return Err(Error::PrivateUnsupported(
                    "private workspaces require --secrets-fd and explicit --secret grants".into(),
                ));
            }
            let env = if enabled {
                self.secret_env(identity.ok_or_else(missing_identity)?, true)?
            } else {
                Vec::new()
            };
            let env = Arc::new(env);
            return Ok((0..agents)
                .map(|_| Delivery::Env(Arc::clone(&env)))
                .collect());
        };
        check_fd(fd)?;
        if !enabled || selections.len() != agents || selections.iter().all(Vec::is_empty) {
            return Err(Error::InvalidArgument(
                "--secrets-fd requires --with-secrets and explicit --secret selection".into(),
            ));
        }
        let selected = selections.iter().flatten().map(String::as_str).collect();
        let registry = match private {
            Some(ctx) => self.agent_snapshot(ctx)?.secrets,
            None => self.registry()?,
        };
        let values = self.open_selected(
            identity.ok_or_else(missing_identity)?,
            true,
            Some(&selected),
            &registry,
        )?;
        for name in selected {
            if !values.iter().any(|(n, _)| n == name) {
                return Err(Error::InvalidArgument(format!(
                    "unknown or disallowed secret {name:?}"
                )));
            }
        }
        // Scrub inherited copies even on agents excluded from a grant.
        let names = Arc::new(
            registry
                .into_keys()
                .filter(|n| check_secret_name(n).is_ok())
                .collect(),
        );
        selections
            .into_iter()
            .map(|grant| {
                let records = values.iter().filter(|(n, _)| grant.contains(n)).collect();
                Delivery::framed(fd, Arc::clone(&names), records)
            })
            .collect()
    }
}

fn missing_identity() -> Error {
    Error::InvalidArgument("--with-secrets requires an identity".into())
}

fn check_fd(fd: i32) -> Result<()> {
    if !cfg!(unix) {
        return Err(Error::InvalidArgument(
            "--secrets-fd is only available on unix".into(),
        ));
    }
    if !(3..=1023).contains(&fd) {
        return Err(Error::InvalidArgument(format!(
            "--secrets-fd must be between 3 and 1023 (0, 1 and 2 are stdin, stdout and stderr), got {fd}"
        )));
    }
    Ok(())
}

pub(crate) enum Delivery {
    Env(Arc<Vec<(String, OsString)>>),
    Fd(i32, Arc<Vec<String>>, scl_crypto::Zeroizing<Vec<u8>>),
}

impl Delivery {
    fn framed(
        fd: i32,
        names: Arc<Vec<String>>,
        values: Vec<&(String, scl_crypto::Zeroizing<Vec<u8>>)>,
    ) -> Result<Self> {
        // Names are framed as `NAME=`: an empty one, or one holding `=` or NUL,
        // would corrupt the record or forge another.
        if let Some((name, _)) = values
            .iter()
            .find(|(n, _)| n.is_empty() || n.bytes().any(|b| b == b'=' || b == 0))
        {
            return Err(Error::InvalidArgument(format!(
                "secret name {name:?} cannot be framed for --secrets-fd (empty, or it holds '=' or NUL)"
            )));
        }
        if let Some((name, _)) = values.iter().find(|(_, v)| v.contains(&0)) {
            return Err(Error::InvalidArgument(format!(
                "secret {name} holds a NUL byte and cannot be framed for --secrets-fd"
            )));
        }
        // One allocation of the exact size: a Vec that grows moves, and the
        // freed old buffer would keep plaintext that `Zeroizing` never wipes.
        let total: usize = values.iter().map(|(n, v)| n.len() + 1 + v.len() + 1).sum();
        let mut payload: scl_crypto::Zeroizing<Vec<u8>> =
            scl_crypto::Zeroizing::new(Vec::with_capacity(total));
        for (name, value) in &values {
            payload.extend_from_slice(name.as_bytes());
            payload.push(b'=');
            payload.extend_from_slice(value);
            payload.push(0);
        }
        Ok(Self::Fd(fd, names, payload))
    }

    pub(crate) fn spawn(self, command: &mut Command) -> Result<Running> {
        match self {
            Self::Env(env) => {
                for (name, value) in env.iter() {
                    command.env(name, value);
                }
                Ok(Running {
                    child: command.spawn()?,
                    #[cfg(unix)]
                    feeder: None,
                })
            }
            Self::Fd(fd, names, payload) => {
                #[cfg(unix)]
                {
                    spawn_fd(command, fd, &names, payload)
                }
                #[cfg(not(unix))]
                {
                    let _ = (fd, names, payload);
                    Err(Error::InvalidArgument(
                        "--secrets-fd is only available on unix".into(),
                    ))
                }
            }
        }
    }
}

pub(crate) struct Running {
    child: std::process::Child,
    #[cfg(unix)]
    feeder: Option<(
        Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    )>,
}

impl Running {
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn wait(mut self) -> std::io::Result<std::process::ExitStatus> {
        let status = self.child.wait();
        #[cfg(unix)]
        if let Some((done, feeder)) = self.feeder {
            done.store(true, std::sync::atomic::Ordering::Release);
            let _ = feeder.join();
        }
        status
    }
}

#[cfg(unix)]
fn spawn_fd(
    command: &mut Command,
    fd: i32,
    names: &[String],
    payload: scl_crypto::Zeroizing<Vec<u8>>,
) -> Result<Running> {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;

    // `fd` may be a descriptor `std` would pick for its own exec-error pipe
    // while it spawns, which the pre_exec dup2 below would then clobber.
    // Hold `fd` open (close-on-exec) across the spawn when it is free; when
    // it is already taken the probe lands higher and nothing needs holding.
    // Reserve before allocating the pipe so an earlier agent's feeder cannot
    // own this number and close it during a later spawn.
    let _reserved = reserve_fd(fd);
    let (reader, writer) = std::io::pipe()?;
    let reader: OwnedFd = reader.into();
    let raw = reader.as_raw_fd();
    set_nonblocking(&writer)?;
    for name in names {
        command.env_remove(name);
    }
    command.env("SC_SECRETS_FD", fd.to_string());
    // SAFETY: the closure only calls dup2 and fcntl, both async-signal-safe.
    // The pipe's read end is close-on-exec, so it needs to land on `fd`
    // (dup2 clears the flag on the copy) or have the flag cleared where it
    // already is; the write end is close-on-exec and never reaches the child.
    unsafe {
        command.pre_exec(move || {
            if raw == fd {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(raw, fd) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    // Only the child holds a read end now; a child that exits unread
    // breaks the pipe and ends the writer instead of blocking it.
    drop(reader);
    drop(_reserved);
    // The write end is non-blocking and fed by its own thread, so a payload
    // larger than the pipe buffer cannot block the parent before the child
    // has read it, and the thread stops once the child is gone even if a
    // grandchild still holds the read end open (it is joined below, so the
    // zeroizing buffer is wiped before this returns).
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread_done = std::sync::Arc::clone(&done);
    let spawned = std::thread::Builder::new()
        .name("sc-secrets-fd".into())
        .spawn(move || feed_pipe(writer, payload, &thread_done));
    let feeder = match spawned {
        Ok(h) => h,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Io(e));
        }
    };
    Ok(Running {
        child,
        feeder: Some((done, feeder)),
    })
}

/// Hold descriptor `fd` open (close-on-exec) if it is free: a probe at the
/// lowest free descriptor at or above `fd` lands exactly on `fd` only when
/// nothing else has it. The held descriptor is closed when dropped.
#[cfg(unix)]
fn reserve_fd(fd: i32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: opens /dev/null read-only and wraps the new descriptors, each
    // owned exactly once.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if null < 0 {
            return None;
        }
        let null = OwnedFd::from_raw_fd(null);
        if std::os::fd::AsRawFd::as_raw_fd(&null) == fd {
            return Some(null);
        }
        let probe = libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(&null),
            libc::F_DUPFD_CLOEXEC,
            fd,
        );
        if probe < 0 {
            return None;
        }
        let probe = OwnedFd::from_raw_fd(probe);
        (std::os::fd::AsRawFd::as_raw_fd(&probe) == fd).then_some(probe)
    }
}

/// Make the pipe's write end non-blocking (its own open file description, so
/// the child's read end is unaffected).
#[cfg(unix)]
fn set_nonblocking(w: &std::io::PipeWriter) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: fcntl on a descriptor this PipeWriter owns.
    unsafe {
        let fl = libc::fcntl(w.as_raw_fd(), libc::F_GETFL);
        if fl < 0 || libc::fcntl(w.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Write `payload` to the non-blocking pipe until it is all in, the reader is
/// gone, or `done` is set (the child exited): then the buffer is wiped on drop.
#[cfg(unix)]
fn feed_pipe(
    mut w: std::io::PipeWriter,
    payload: scl_crypto::Zeroizing<Vec<u8>>,
    done: &std::sync::atomic::AtomicBool,
) {
    use std::io::Write;
    let mut off = 0;
    while off < payload.len() {
        match w.write(&payload[off..]) {
            Ok(0) => return,
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if done.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return, // the reader is gone (EPIPE)
        }
    }
}

/// Variables that change how a process loads code, which program runs, or where
/// a tool reads its config or trust roots; a secret may not be registered or
/// injected under one of these names. A deny list cannot be complete: the
/// registry itself is still unauthenticated repository data
/// (docs/THREAT-MODEL.md). Compared in uppercase (see [`check_secret_name`]).
const DENIED_NAMES: &[&str] = &[
    // Shell and program lookup.
    "PATH",
    "PATHEXT",
    "IFS",
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "CDPATH",
    "SHELL",
    "COMSPEC",
    "PSMODULEPATH",
    // User directories and what the user's tools launch.
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TMPDIR",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "BROWSER",
    "VIMINIT",
    "EXINIT",
    // Dynamic loader and libc.
    "LD",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "NLSPATH",
    // Interpreters.
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PYTHONUSERBASE",
    "PYTEST_ADDOPTS",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "BUNDLE_GEMFILE",
    "GEMRC",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
    // Compilers and build tools.
    "RUSTC",
    "RUSTDOC",
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "RUSTC_WRAPPER",
    "CC",
    "CXX",
    "AR",
    "GOFLAGS",
    "GOPROXY",
    "GOENV",
    "GOTOOLCHAIN",
    "GONOSUMDB",
    "GOPRIVATE",
    "MAKEFLAGS",
    "MFLAGS",
    "MAKEFILES",
    "GNUMAKEFLAGS",
    "CONFIG_SITE",
    // Git, ssh and other programs a tool spawns.
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "RSYNC_RSH",
    "TAR_OPTIONS",
    "PSQLRC",
    "MYSQL_HOME",
    // Network and trust: where a tool connects and whom it trusts.
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "AWS_CA_BUNDLE",
    // Cloud and container tooling config.
    "KUBECONFIG",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "DOCKER_CONFIG",
    "DOCKER_HOST",
    "TF_CLI_CONFIG_FILE",
];

/// Prefixes denied for the same reason, plus `SC_` (sc's own knobs, such as
/// `SC_SSH` and `SC_GIT`).
const DENIED_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "MALLOC_",
    "GIT_",
    "SC_",
    "BASH_",
    "PYTHON",
    "PERL",
    "RUBY",
    "NODE_",
    "LESS",
    "CARGO_",
    "RUSTC_",
    "JAVA_",
    "NPM_CONFIG_",
    "XDG_",
    "OPENSSL_",
    "DOTNET_",
    "CORECLR_",
    "COR_",
    "GEM_",
    "LUA_",
    "PIP_",
    "UV_",
    "YARN_",
];

/// Names a denied prefix would catch but that are ordinary credentials, not
/// loader or interpreter knobs.
const ALLOWED_EXCEPTIONS: &[&str] = &[
    "NODE_AUTH_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "YARN_NPM_AUTH_TOKEN",
    "GEM_HOST_API_KEY",
    "RUBYGEMS_API_KEY",
];

/// Suffixes that name a program or options a tool runs (`GIT_PAGER`,
/// `SVN_EDITOR`, `MAVEN_OPTS`, `SUDO_ASKPASS`, ...).
const DENIED_SUFFIXES: &[&str] = &["PAGER", "EDITOR", "_OPTS", "ASKPASS"];

/// The one secret-name rule: `[A-Za-z_][A-Za-z0-9_]*`, and not a variable that
/// changes how the child loads code or which program it runs. Applied when a
/// secret is added and again at injection, because the registry is repository
/// data a writer can edit without any key (THREAT-MODEL, committed secrets).
/// Every deny check compares the uppercased name on every platform: some tools
/// read their variables case-insensitively (`npm_config_*`, `http_proxy`).
pub(crate) fn check_secret_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let shape_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    let key = name.to_ascii_uppercase();
    if !shape_ok
        || DENIED_NAMES.contains(&key.as_str())
        || (DENIED_PREFIXES.iter().any(|p| key.starts_with(p))
            && !ALLOWED_EXCEPTIONS.contains(&key.as_str()))
        || DENIED_SUFFIXES.iter().any(|s| key.ends_with(s))
    {
        return Err(Error::InvalidArgument(format!(
            "secret name {name:?} is not allowed: use [A-Za-z_][A-Za-z0-9_]* and not a \
             variable that changes how a process loads code or which program runs, in any \
             letter case (PATH, LD_*, DYLD_*, GIT_*, NODE_*, PYTHON*, *_OPTS, *PAGER, \
             *EDITOR, SC_*, proxy and CA-bundle variables, ...)"
        )));
    }
    Ok(())
}

/// Refuse an empty recipient set on every seal/wrap path (`secret_add`,
/// `secret_rotate`, `protect`): sealing to nobody silently mints a value that
/// can never be decrypted — always a caller mistake, never intent.
pub(crate) fn require_recipients(recipients: &[PublicKey]) -> Result<()> {
    if recipients.is_empty() {
        return Err(Error::InvalidArgument(
            "recipient set is empty; sealing to zero recipients would make the value \
             permanently unreadable"
                .into(),
        ));
    }
    Ok(())
}

/// Append `extra` onto `base`, deduping by `recipient_id` (base wins on
/// collision). The same dedupe-append loop `append_escrow` does CLI-side,
/// shared here so `rewrap` composes it instead of re-implementing it.
pub(crate) fn append_dedup(mut base: Vec<PublicKey>, extra: &[PublicKey]) -> Vec<PublicKey> {
    for pk in extra {
        if !base.iter().any(|t| t.recipient_id() == pk.recipient_id()) {
            base.push(pk.clone());
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::Repo;

    fn tmp_root(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("scl-repo-sec-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn sealing_to_zero_recipients_is_an_error() {
        // An empty recipient set would silently mint a value nobody can ever
        // decrypt. Guard every seal/wrap path: add, rotate, and protect.
        let root = tmp_root("norecip");
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();

        assert!(
            matches!(
                repo.secret_add("K", b"v", &[]),
                Err(Error::InvalidArgument(_))
            ),
            "secret_add must reject an empty recipient set"
        );

        repo.secret_add("K", b"v", std::slice::from_ref(&alice_pk))
            .unwrap();
        assert!(
            matches!(
                repo.secret_rotate("K", Some(b"v2"), &[], Some(&alice_sk)),
                Err(Error::InvalidArgument(_))
            ),
            "secret_rotate must reject an empty recipient set"
        );

        assert!(
            matches!(
                repo.protect("secret/", &[], None),
                Err(Error::InvalidArgument(_))
            ),
            "protect must reject an empty recipient set"
        );

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn revoking_the_last_recipient_is_an_error() {
        // Dropping the last wrapped key would leave a value sealed to nobody —
        // the same unreadable-value footgun as sealing to an empty set.
        let root = tmp_root("lastrevoke");
        let (_alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_bob_sk, bob_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();

        // Secret surface: two recipients — revoking one is fine, the last is not.
        repo.secret_add("K", b"v", &[alice_pk.clone(), bob_pk.clone()])
            .unwrap();
        repo.secret_revoke("K", &bob_pk.recipient_id()).unwrap();
        assert!(
            matches!(
                repo.secret_revoke("K", &alice_pk.recipient_id()),
                Err(Error::InvalidArgument(_))
            ),
            "revoking the last secret recipient must fail"
        );
        // The secret is still readable metadata-wise (registry unchanged).
        assert_eq!(repo.secret_list().unwrap()[0].recipients, 1);

        // Path-protection surface: same rule.
        repo.protect("vault/", std::slice::from_ref(&alice_pk), None)
            .unwrap();
        assert!(
            matches!(
                repo.revoke("vault/", &alice_pk.recipient_id()),
                Err(Error::InvalidArgument(_))
            ),
            "revoking the last path recipient must fail"
        );

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn secret_persists_across_reopen_and_run_injects() {
        let root = tmp_root("persist");
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        {
            let repo = Repo::init(&root).unwrap();
            repo.secret_add(
                "DB_URL",
                b"postgres://secret",
                std::slice::from_ref(&alice_pk),
            )
            .unwrap();
        } // dropped: store + lock released, secret only on disk now
        let repo2 = Repo::open(&root).unwrap();
        let list = repo2.secret_list().unwrap();
        assert_eq!(
            list,
            vec![SecretInfo {
                name: "DB_URL".into(),
                recipients: 1
            }]
        );
        // run injects it into a child that echoes the value back via exit-code check
        let code = repo2
            .run(
                &alice_sk,
                &[
                    "sh".into(),
                    "-c".into(),
                    "test \"$DB_URL\" = postgres://secret".into(),
                ],
            )
            .unwrap();
        assert_eq!(code, 0, "child saw the decrypted DB_URL");
        drop(repo2);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rotate_new_value_reseals_and_recipients_read_it() {
        let root = tmp_root("rot-newval");
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        let s0 = repo
            .secret_add("DB_URL", b"v0", std::slice::from_ref(&alice_pk))
            .unwrap();
        let reg0 = repo.registry().unwrap();
        let id0 = reg0["DB_URL"];

        repo.secret_rotate("DB_URL", Some(b"v1"), std::slice::from_ref(&alice_pk), None)
            .unwrap();
        let reg1 = repo.registry().unwrap();
        let id1 = reg1["DB_URL"];
        assert_ne!(
            id0, id1,
            "rotation must repoint the registry to a new object"
        );

        let obj0 = repo.store().lock().unwrap().get(&id0).unwrap();
        let obj1 = repo.store().lock().unwrap().get(&id1).unwrap();
        let (sec0, sec1) = match (obj0, obj1) {
            (scl_core::Object::Secret(a), scl_core::Object::Secret(b)) => (a, b),
            _ => panic!("expected secrets"),
        };
        assert_ne!(
            sec0.ciphertext, sec1.ciphertext,
            "value was re-sealed under a fresh DEK"
        );
        assert_eq!(&*scl_crypto::open(&sec1, &alice_sk).unwrap(), b"v1");
        let _ = s0;
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rotate_same_value_needs_identity_and_gets_fresh_ciphertext() {
        let root = tmp_root("rot-sameval");
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("DB_URL", b"keepme", std::slice::from_ref(&alice_pk))
            .unwrap();
        let id0 = repo.registry().unwrap()["DB_URL"];

        // No value, no identity → error.
        assert!(repo
            .secret_rotate("DB_URL", None, std::slice::from_ref(&alice_pk), None)
            .is_err());

        repo.secret_rotate(
            "DB_URL",
            None,
            std::slice::from_ref(&alice_pk),
            Some(&alice_sk),
        )
        .unwrap();
        let id1 = repo.registry().unwrap()["DB_URL"];
        let obj0 = repo.store().lock().unwrap().get(&id0).unwrap();
        let obj1 = repo.store().lock().unwrap().get(&id1).unwrap();
        let (sec0, sec1) = match (obj0, obj1) {
            (scl_core::Object::Secret(a), scl_core::Object::Secret(b)) => (a, b),
            _ => panic!("expected secrets"),
        };
        assert_ne!(
            sec0.ciphertext, sec1.ciphertext,
            "same value, fresh DEK → different ciphertext"
        );
        assert_eq!(&*scl_crypto::open(&sec1, &alice_sk).unwrap(), b"keepme");
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn revoke_is_metadata_only_rotate_is_the_cutover() {
        // The headline property: revoke drops the wrapped key but NOT the value;
        // rotate re-seals so the ciphertext itself changes.
        let root = tmp_root("cutover");
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (bob_sk, bob_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("DB_URL", b"V", &[alice_pk.clone(), bob_pk.clone()])
            .unwrap();
        let id0 = repo.registry().unwrap()["DB_URL"];
        let sec0 = match repo.store().lock().unwrap().get(&id0).unwrap() {
            scl_core::Object::Secret(s) => s,
            _ => panic!(),
        };
        assert_eq!(
            &*scl_crypto::open(&sec0, &bob_sk).unwrap(),
            b"V",
            "bob could read pre-revoke"
        );

        // Revoke Bob: metadata-only. Bob loses his wrapped key, but the value is unchanged.
        repo.secret_revoke("DB_URL", &bob_pk.recipient_id())
            .unwrap();
        let id1 = repo.registry().unwrap()["DB_URL"];
        let sec1 = match repo.store().lock().unwrap().get(&id1).unwrap() {
            scl_core::Object::Secret(s) => s,
            _ => panic!(),
        };
        assert_eq!(
            sec1.ciphertext, sec0.ciphertext,
            "revoke did NOT rotate the value"
        );
        assert!(
            scl_crypto::open(&sec1, &bob_sk).is_err(),
            "bob's wrapped key was dropped"
        );

        // Rotate (same value, alice authorizes): the ciphertext is now fresh.
        repo.secret_rotate(
            "DB_URL",
            None,
            std::slice::from_ref(&alice_pk),
            Some(&alice_sk),
        )
        .unwrap();
        let id2 = repo.registry().unwrap()["DB_URL"];
        let sec2 = match repo.store().lock().unwrap().get(&id2).unwrap() {
            scl_core::Object::Secret(s) => s,
            _ => panic!(),
        };
        assert_ne!(
            sec2.ciphertext, sec1.ciphertext,
            "rotate re-sealed under a fresh DEK"
        );
        assert_eq!(
            &*scl_crypto::open(&sec2, &alice_sk).unwrap(),
            b"V",
            "alice still reads new object"
        );
        assert!(
            scl_crypto::open(&sec2, &bob_sk).is_err(),
            "bob is not a recipient of the rotated object"
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn secret_recipients_lists_current_ids() {
        let root = tmp_root("recips");
        let (_a_sk, a_pk) = scl_crypto::generate_keypair();
        let (_b_sk, b_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("K", b"v", &[a_pk.clone(), b_pk.clone()])
            .unwrap();
        let mut got = repo.secret_recipients("K").unwrap();
        got.sort_by(|x, y| x.as_str().cmp(y.as_str()));
        let mut want = vec![a_pk.recipient_id(), b_pk.recipient_id()];
        want.sort_by(|x, y| x.as_str().cmp(y.as_str()));
        assert_eq!(got, want);
        assert!(repo.secret_recipients("nope").is_err());
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn unauthorized_identity_is_skipped_not_failed() {
        let root = tmp_root("unauth");
        let (_alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (mallory_sk, _mallory_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("DB_URL", b"v", &[alice_pk]).unwrap();
        // mallory can't read it; run should still succeed (skip + warn), env unset
        let code = repo
            .run(
                &mallory_sk,
                &["sh".into(), "-c".into(), "test -z \"$DB_URL\"".into()],
            )
            .unwrap();
        assert_eq!(code, 0, "DB_URL was not injected for unauthorized identity");
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn descriptor_preflight_requires_authority_only_for_requested_secrets() {
        let root = tmp_root("fd-grants");
        let (sk, pk) = scl_crypto::generate_keypair();
        let (_, other) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("MINE", b"mine", &[pk]).unwrap();
        repo.secret_add("THEIRS", b"theirs", &[other]).unwrap();
        let prepare = |name: &str| {
            repo.workspace_delivery(Some(&sk), true, 1, Some((3, vec![vec![name.into()]])), None)
        };
        assert!(prepare("MINE").is_ok());
        assert!(
            matches!(prepare("THEIRS"), Err(Error::InvalidArgument(e)) if e.contains("not a recipient"))
        );
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn secret_env_strict_rejects_non_recipient() {
        let root = tmp_root("env-strict");
        let (_alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (mallory_sk, _mallory_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("DB_URL", b"v", &[alice_pk]).unwrap();

        let err = repo.secret_env(&mallory_sk, true).unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));

        // lenient mode skips instead of erroring.
        let envs = repo.secret_env(&mallory_sk, false).unwrap();
        assert!(envs.is_empty());

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn secret_env_decrypts_for_recipient() {
        let root = tmp_root("env-ok");
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("DB_URL", b"v", &[alice_pk]).unwrap();

        let envs = repo.secret_env(&alice_sk, true).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].0, "DB_URL");
        assert_eq!(envs[0].1, std::ffi::OsString::from("v"));

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn secret_env_plaintext_is_zeroizing() {
        // Compile-time pin: if `scl_crypto::open` ever stops returning
        // `Zeroizing<Vec<u8>>`, this coercion fails to compile — locking in
        // that the decrypted plaintext stays zeroized up to the unavoidable
        // `OsString` hand-off documented in `secret_env`.
        let _pin: fn(
            &scl_core::Secret,
            &scl_crypto::SecretKey,
        ) -> scl_crypto::Result<scl_crypto::Zeroizing<Vec<u8>>> = scl_crypto::open;

        // Behavior unchanged: the round trip through `secret_env` still
        // produces the correct plaintext value in the (name, OsString) pair.
        let root = tmp_root("env-zeroizing");
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("DB_URL", b"postgres://secret", &[alice_pk])
            .unwrap();

        let envs = repo.secret_env(&alice_sk, false).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].0, "DB_URL");
        assert_eq!(envs[0].1, std::ffi::OsString::from("postgres://secret"));

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Plant `name -> secret sealed as `sealed_as`` in the registry the way a
    /// writer without any key can: through the store, bypassing `secret_add`.
    fn plant(repo: &Repo, name: &str, sealed_as: &str, value: &[u8], pk: &PublicKey) {
        let secret = scl_crypto::seal(sealed_as, value, std::slice::from_ref(pk));
        let id = repo
            .store()
            .lock()
            .unwrap()
            .put(Object::Secret(secret))
            .unwrap();
        let mut reg = repo.registry().unwrap();
        reg.insert(name.to_string(), id);
        repo.commit_registry(reg, "mallory", "plant", "plant")
            .unwrap();
    }

    #[test]
    fn secret_add_enforces_the_name_rule() {
        let root = tmp_root("name-rule");
        let (_sk, pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        for bad in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PATH",
            "NODE_OPTIONS",
            "GIT_CONFIG_COUNT",
            "SC_GIT",
            "GIT_PAGER",
            "GLIBC_TUNABLES",
            "PYTHONWARNINGS",
            "MALLOC_CONF",
            "SVN_EDITOR",
            // Case-insensitive: tools read these in any case.
            "npm_config_script_shell",
            "http_proxy",
            "ld_preload",
            "Path",
            "node_options",
            // Newer families.
            "RUSTC",
            "CC",
            "LD",
            "KUBECONFIG",
            "HTTPS_PROXY",
            "XDG_CONFIG_HOME",
            "OPENSSL_CONF",
            "PIP_INDEX_URL",
            "UV_INDEX_URL",
            "YARN_RC_FILENAME",
            "MAVEN_OPTS",
            "SUDO_ASKPASS",
            "a-b",
            "1X",
            "",
            "A=B",
        ] {
            assert!(
                matches!(
                    repo.secret_add(bad, b"v", std::slice::from_ref(&pk)),
                    Err(Error::InvalidArgument(_))
                ),
                "{bad:?} must be refused"
            );
        }
        assert!(repo.registry().unwrap().is_empty());
        repo.secret_add("DATABASE_URL", b"v", std::slice::from_ref(&pk))
            .unwrap();
        repo.secret_add("_x9", b"v", std::slice::from_ref(&pk))
            .unwrap();
        repo.secret_add("NODE_AUTH_TOKEN", b"v", std::slice::from_ref(&pk))
            .unwrap();
        for ok in [
            "GITHUB_TOKEN",
            "YARN_NPM_AUTH_TOKEN",
            "GEM_HOST_API_KEY",
            "RUBYGEMS_API_KEY",
            "CARGO_REGISTRY_TOKEN",
        ] {
            repo.secret_add(ok, b"v", std::slice::from_ref(&pk))
                .unwrap();
        }
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn injection_skips_a_planted_or_legacy_bad_name_and_never_opens_it() {
        let root = tmp_root("planted");
        let (sk, pk) = scl_crypto::generate_keypair();
        let (_other_sk, other_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        repo.secret_add("DB_URL", b"v", std::slice::from_ref(&pk))
            .unwrap();
        // Sealed to someone else: strict mode would fail with "not a
        // recipient" if injection tried to open any of these.
        for bad in ["LD_PRELOAD", "npm_config_script_shell", "db-pass"] {
            plant(&repo, bad, bad, b"/tmp/evil", &other_pk);
        }

        for strict in [true, false] {
            let values = repo.secret_values(&sk, strict).unwrap();
            let names: Vec<&str> = values.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, ["DB_URL"], "strict={strict}");
        }
        let marker = root.join("child-ran");
        let cmd = [
            "sh".to_string(),
            "-c".to_string(),
            format!(
                "test -z \"$LD_PRELOAD\" && test -z \"$npm_config_script_shell\" \
                 && test \"$DB_URL\" = v && touch {}",
                marker.display()
            ),
        ];
        assert_eq!(repo.run(&sk, &cmd).unwrap(), 0);
        assert!(marker.exists(), "the child ran with only the good secret");
        #[cfg(unix)]
        {
            // fd mode: the payload on fd 3 holds exactly the one good record.
            let fd_cmd = [
                "sh".to_string(),
                "-c".to_string(),
                "out=$(tr '\\0' '\\n' <&3); test \"$out\" = DB_URL=v".to_string(),
            ];
            assert_eq!(repo.run_with_secrets_fd(&sk, &fd_cmd, 3).unwrap(), 0);
        }
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rotate_without_value_refuses_a_relabeled_entry() {
        let root = tmp_root("rot-relabel");
        let (sk, pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        plant(&repo, "A", "B", b"value-of-b", &pk);
        repo.accept_keys("secret:A", std::slice::from_ref(&pk))
            .unwrap();
        let err = repo
            .secret_rotate("A", None, std::slice::from_ref(&pk), Some(&sk))
            .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
        // The entry is untouched, so injection still refuses it.
        assert!(repo.secret_values(&sk, false).is_err());
        // An explicit value is the repair path: sealed afresh under "A".
        repo.secret_rotate("A", Some(b"fresh"), std::slice::from_ref(&pk), None)
            .unwrap();
        let values = repo.secret_values(&sk, false).unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(&values[0].1[..], b"fresh");
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn injection_refuses_a_registry_key_that_differs_from_the_sealed_name() {
        let root = tmp_root("relabel");
        let (sk, pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        plant(&repo, "A", "B", b"value-of-b", &pk);
        let err = repo.secret_values(&sk, false).unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
        assert!(err.to_string().contains('A'), "{err}");
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();

        // A relabel under a key that would be skipped still refuses.
        let root = tmp_root("relabel-denied");
        let repo = Repo::init(&root).unwrap();
        plant(&repo, "LD_PRELOAD", "DB_URL", b"x", &pk);
        assert!(matches!(
            repo.secret_values(&sk, false),
            Err(Error::InvalidArgument(_))
        ));
        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn secret_add_grant_revoke_rotate_append_oplog_records() {
        let root = tmp_root("oplog-secret");
        let (alice_sk, alice_pk) = scl_crypto::generate_keypair();
        let (_bob_sk, bob_pk) = scl_crypto::generate_keypair();
        let repo = Repo::init(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        repo.commit("me", "base").unwrap();

        // secret add: moves the current branch's tip.
        let head = crate::refs::current_branch(repo.layout()).unwrap();
        let before_add = crate::refs::read_branch_tip(repo.layout(), &head).unwrap();
        let id_add = repo.secret_add("DB_URL", b"v1", &[alice_pk]).unwrap();
        let rec = crate::oplog::last(repo.layout()).unwrap().unwrap();
        assert_eq!(rec.desc, "secret add DB_URL");
        assert_eq!(rec.head_before, head);
        assert_eq!(rec.head_after, head);
        assert_eq!(rec.refs, vec![(head.clone(), before_add, Some(id_add))]);

        // secret grant.
        let recipient = alice_sk.public().recipient_id();
        let id_grant = repo.secret_grant("DB_URL", &alice_sk, &bob_pk).unwrap();
        let rec = crate::oplog::last(repo.layout()).unwrap().unwrap();
        assert_eq!(rec.desc, "secret grant DB_URL");
        assert_eq!(rec.refs, vec![(head.clone(), Some(id_add), Some(id_grant))]);

        // secret revoke.
        let id_revoke = repo.secret_revoke("DB_URL", &recipient).unwrap();
        let rec = crate::oplog::last(repo.layout()).unwrap().unwrap();
        assert_eq!(rec.desc, "secret revoke DB_URL");
        assert_eq!(
            rec.refs,
            vec![(head.clone(), Some(id_grant), Some(id_revoke))]
        );

        // secret rotate.
        let id_rotate = repo
            .secret_rotate("DB_URL", Some(b"v2"), &[bob_pk], None)
            .unwrap();
        let rec = crate::oplog::last(repo.layout()).unwrap().unwrap();
        assert_eq!(rec.desc, "secret rotate DB_URL");
        assert_eq!(
            rec.refs,
            vec![(head.clone(), Some(id_revoke), Some(id_rotate))]
        );

        drop(repo);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
