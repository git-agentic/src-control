//! Signed private pull journals. The forge sees ordinary encrypted manifests.
use super::{BucketTransport, RefUpdate, Transport};
use crate::{
    error::{Error, Result},
    remote::{RemoteConfig, RemoteKind},
    repo::Repo,
};
use scl_core::{Object, ObjectId};
use scl_crypto::{signing, Identity, PublicKey, SigPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const PREFIX: &str = "sc-pr-";
const LIMIT: usize = 256;

fn invalid(reason: &str) -> Error {
    Error::InvalidArgument(format!("private pull: {reason}"))
}
fn require(ok: bool, reason: &str) -> Result<()> {
    if !ok {
        return Err(invalid(reason));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    encryption: String,
    signing: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    repository: String,
    author: Member,
    reviewer: Member,
    // Pin the check in Open so older journals remain verifiable across policy changes.
    #[serde(default, skip_serializing)]
    check: Option<PrivateCheck>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCheck {
    pub image: String,
    pub command: Vec<String>,
    pub seconds: u32,
}

pub struct CheckOutput {
    pub archive: ObjectId,
    pub exit: i32,
    pub output: Vec<u8>,
}

const LOG_BYTES: usize = 8192;

type Runner<'a> = dyn Fn(&std::path::Path, &PrivateCheck) -> Result<CheckOutput> + 'a;

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Role {
    Author,
    Reviewer,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Open {
        source: String,
        target: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        check: Option<PrivateCheck>,
    },
    CheckStarted,
    Check {
        tree: String,
        archive: String,
        exit: i32,
        output_hex: String,
        truncated: bool,
    },
    Update,
    Comment {
        text: String,
    },
    Verdict {
        verdict: String,
    },
    Close,
    Merge {
        result: String,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    role: Role,
    integrated: Option<String>,
    source_tip: String,
    target_tip: String,
    action: Action,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    event: Event,
    signature: String,
}

fn digest(policy: &Policy, id: &str, prev: Option<ObjectId>, event: &Event) -> ObjectId {
    ObjectId::of(
        &serde_json::to_vec(&(policy, id, prev.map(|p| p.to_hex()), event))
            .expect("serializable event"),
    )
}

struct Pull {
    events: Vec<Event>,
    state: &'static str,
    verdict: Option<String>,
}
impl Pull {
    fn names(&self) -> (&str, &str, &str) {
        let Action::Open {
            source,
            target,
            title,
            ..
        } = &self.events[0].action
        else {
            unreachable!()
        };
        (source, target, title)
    }
    fn policy(&self) -> Option<&PrivateCheck> {
        match &self.events.first()?.action {
            Action::Open { check, .. } => check.as_ref(),
            _ => None,
        }
    }

    fn check(&self) -> Option<(&'static str, Option<&str>)> {
        self.policy()?;
        for event in self.events.iter().rev() {
            match &event.action {
                Action::Update => break,
                Action::CheckStarted => return Some(("pending", None)),
                Action::Check { tree, exit, .. } => {
                    return Some(if *exit == 0 {
                        ("passed", Some(tree))
                    } else {
                        ("failed", None)
                    })
                }
                _ => {}
            }
        }
        Some(("required", None))
    }

    fn checked_tree(&self) -> Result<Option<ObjectId>> {
        match self.check() {
            None => Ok(None),
            Some((_, Some(tree))) => Ok(Some(parse(tree)?)),
            _ => Err(invalid("passing check required")),
        }
    }

    fn integrated(&self) -> Result<Option<ObjectId>> {
        self.events
            .last()
            .and_then(|e| e.integrated.as_deref())
            .map(parse)
            .transpose()
    }
    fn tips(&self) -> Result<(ObjectId, ObjectId)> {
        let last = self
            .events
            .last()
            .ok_or_else(|| invalid("missing opening event"))?;
        Ok((parse(&last.source_tip)?, parse(&last.target_tip)?))
    }
    // Apply the same transition rules before signing and when replaying a peer.
    fn apply(&mut self, event: Event) -> Result<()> {
        require(
            self.state == "open" && self.events.len() < LIMIT,
            "closed or full journal",
        )?;
        let author = event.role == Role::Author;
        let old = self.events.last();
        let same = old.is_some_and(|e| {
            e.source_tip == event.source_tip
                && e.target_tip == event.target_tip
                && e.integrated == event.integrated
        });
        let valid = |s: &str| !s.is_empty() && s.len() <= 1024;
        match &event.action {
            Action::Open {
                source,
                target,
                title,
                check,
            } => {
                if let Some(c) = check {
                    let pinned = c.image.split_once("@sha256:").is_some_and(|(name, d)| {
                        !name.is_empty()
                            && !name.starts_with('-')
                            && d.len() == 64
                            && d.bytes().all(|b| b.is_ascii_hexdigit())
                    });
                    require(
                        pinned
                            && (1..=600).contains(&c.seconds)
                            && c.command.first().is_some_and(|cmd| !cmd.is_empty())
                            && !c.command.iter().any(|s| s.contains('\0'))
                            && serde_json::to_vec(c).is_ok_and(|v| v.len() <= 8192),
                        "invalid check policy",
                    )?;
                }
                require(
                    author && old.is_none() && source != target && valid(title),
                    "invalid opening event",
                )?;
                for name in [source, target] {
                    crate::refs::validate_branch_name(name)?;
                    require(!name.starts_with(PREFIX), "reserved journal name")?;
                }
            }
            Action::CheckStarted => {
                require(
                    !author && same && self.policy().is_some() && self.events.len() + 2 < LIMIT,
                    "configured reviewer check and space for result required",
                )?;
            }
            Action::Check {
                tree,
                archive,
                exit,
                output_hex,
                ..
            } => {
                require(
                    !author && same && matches!(old.map(|e| &e.action), Some(Action::CheckStarted)),
                    "expected reviewer check after start",
                )?;
                parse(tree)?;
                parse(archive)?;
                require(
                    (0..=255).contains(exit)
                        && !matches!(exit, 126 | 127)
                        && output_hex.len() <= 2 * LOG_BYTES
                        && hex::decode(output_hex).is_ok(),
                    "invalid check result",
                )?;
            }
            Action::Update => {
                require(
                    author && old.is_some() && !same,
                    "author must select changed tips",
                )?;
                self.verdict = None;
            }
            Action::Close => {
                require(author && same, "only author can close")?;
                self.state = "closed";
            }
            Action::Comment { text } => require(same && valid(text), "invalid comment")?,
            Action::Verdict { verdict } => {
                require(
                    !author && same && matches!(verdict.as_str(), "approve" | "request_changes"),
                    "expected reviewer verdict",
                )?;
                self.verdict = Some(verdict.clone());
            }
            Action::Merge { result } => {
                require(
                    author && same && self.verdict.as_deref() == Some("approve"),
                    "author and current approval required",
                )?;
                self.checked_tree()?;
                parse(result)?;
                self.state = "merged";
            }
        }
        require(
            self.events.len() + 1 < LIMIT || self.state != "open",
            "last slot reserved for closing",
        )?;
        parse(&event.source_tip)?;
        parse(&event.target_tip)?;
        self.events.push(event);
        Ok(())
    }

    fn stale(&self, refs: &BTreeMap<String, ObjectId>) -> Result<bool> {
        let (source, target, _) = self.names();
        let (a, b) = self.tips()?;
        Ok(self.state == "open" && (refs.get(source) != Some(&a) || refs.get(target) != Some(&b)))
    }
    fn summary(
        &self,
        id: &str,
        revision: ObjectId,
        refs: &BTreeMap<String, ObjectId>,
    ) -> Result<Value> {
        let (source, target, title) = self.names();
        let (a, b) = self.tips()?;
        let stale = self.stale(refs)?;
        Ok(
            json!({"id":id,"revision":revision.to_hex(),"state":self.state,"stale":stale,
            "source":source,"target":target,"title":title,"integrated":self.integrated()?.map(|id|id.to_hex()),"source_tip":a.to_hex(),"target_tip":b.to_hex(),
            "check":self.check().map(|(state,_)|if stale{"stale"}else{state}),
            "verdict":if stale {None} else {self.verdict.as_ref()}}),
        )
    }
}

fn parse(s: &str) -> Result<ObjectId> {
    s.parse().map_err(|_| invalid("invalid object id"))
}

struct Session<'a> {
    repo: &'a Repo,
    policy: Policy,
    identity: &'a Identity,
    role: Role,
    readers: [PublicKey; 2],
    signers: [SigPublicKey; 2],
    transport: BucketTransport,
    refs: BTreeMap<String, ObjectId>,
    tag: String,
}

impl Repo {
    /// Local CLI/MCP entry point. The policy must come from the operator.
    pub fn private_review_tool(
        &self,
        identity: &Identity,
        policy: &[u8],
        name: &str,
        args: &Value,
        runner: &Runner<'_>,
    ) -> Result<Value> {
        self.guard_states()?;
        self.refuse_on_partial("private pulls")?;
        let policy: Policy =
            serde_json::from_slice(policy).map_err(|_| invalid("invalid review policy"))?;
        let cfg = RemoteConfig::load(self.layout())?;
        let url = format!("sc+forge::{}", policy.repository);
        require(
            std::env::var("SC_FORGE_REPO").as_deref() == Ok(policy.repository.as_str())
                && cfg.url("origin") == Some(&url)
                && cfg.kind("origin") == Some(RemoteKind::Sc)
                && cfg.allow_private_branches("origin"),
            "pin the native origin and allow private branches",
        )?;
        let readers = [
            PublicKey::from_key_string(&policy.author.encryption)?,
            PublicKey::from_key_string(&policy.reviewer.encryption)?,
        ];
        let signers = [
            SigPublicKey::from_key_string(&policy.author.signing)?,
            SigPublicKey::from_key_string(&policy.reviewer.signing)?,
        ];
        require(
            readers[0].recipient_id() != readers[1].recipient_id() && signers[0] != signers[1],
            "distinct author and reviewer required",
        )?;
        let key = identity
            .signing
            .as_ref()
            .ok_or_else(|| invalid("v2 identity required"))?;
        let role = if key.public() == signers[0] {
            Role::Author
        } else {
            Role::Reviewer
        };
        require(
            key.public() == signers[role as usize]
                && identity.enc.public().to_key_string() == readers[role as usize].to_key_string(),
            "identity outside policy",
        )?;
        let transport = BucketTransport::open(&url)?;
        transport.refresh()?;
        let (refs, tag) = {
            let view = transport.view.borrow();
            let v = view
                .as_ref()
                .filter(|v| v.manifest.attestation.is_some() && !v.tag.is_empty())
                .ok_or_else(|| invalid("signed native repository required"))?;
            (v.refs.clone(), v.tag.clone())
        };
        {
            let arc = self.vfs().store();
            let mut store = arc.lock().unwrap();
            let haves = crate::sync::local_have_tips(self.layout(), &store)?;
            crate::sync::transfer_objects_opts(
                self.layout(),
                &transport,
                &mut store,
                &refs.values().copied().collect::<Vec<_>>(),
                &haves,
                None,
                true,
            )?;
        }
        Session {
            repo: self,
            identity,
            policy,
            role,
            readers,
            signers,
            transport,
            refs,
            tag,
        }
        .run(name, args, runner)
    }
}

impl Session<'_> {
    fn open(&self, id: ObjectId) -> Result<crate::private::PrivateCtx> {
        let m = self
            .repo
            .manifest_at(&id)?
            .ok_or_else(|| invalid("private manifest required"))?;
        self.repo
            .open_private("private pull", id, m, Some(&self.identity.enc))
    }

    fn load(&self, id: &str, mut cursor: Option<ObjectId>) -> Result<Pull> {
        let mut events = Vec::new();
        while let Some(mid) = cursor {
            require(events.len() < LIMIT, "journal too long")?;
            let ctx = self.open(mid)?;
            cursor = ctx.manifest.prev;
            let bytes = self.repo.read_bundle(ctx)?;
            require(bytes.len() <= 32768, "oversized event")?;
            let Signed { event, signature } =
                serde_json::from_slice(&bytes).map_err(|_| invalid("malformed event"))?;
            let mut sig = [0; 64];
            hex::decode_to_slice(signature, &mut sig).map_err(|_| invalid("bad signature"))?;
            require(
                signing::verify_pull(
                    &self.signers[event.role as usize],
                    digest(&self.policy, id, cursor, &event).as_bytes(),
                    &sig,
                ),
                "event signature or policy mismatch",
            )?;
            events.push(event);
        }
        let mut pull = Pull {
            events: Vec::new(),
            state: "open",
            verdict: None,
        };
        for event in events.into_iter().rev() {
            pull.apply(event)?;
        }
        Ok(pull)
    }

    // Squashes retain only the target parent. Find the newest verified
    // integration still on both histories, then pin it in the opening/update.
    fn last_integration(&self, source: ObjectId, target: ObjectId) -> Result<Option<ObjectId>> {
        let mut landed = BTreeMap::new();
        for (id, &mid) in self.refs.iter().filter(|(k, _)| k.starts_with(PREFIX)) {
            let Ok(p) = self.load(id, Some(mid)) else {
                continue;
            };
            if let Some(Event {
                action: Action::Merge { result },
                ..
            }) = p.events.last()
            {
                landed.insert(parse(result)?, p.tips()?);
            }
        }
        let mut cursor = Some(target);
        while let Some(tip) = cursor {
            if landed.is_empty() {
                break;
            }
            let m = self
                .repo
                .manifest_at(&tip)?
                .ok_or_else(|| invalid("private target required"))?;
            if let Some((prior, parent)) = landed.remove(&tip) {
                if m.prev == Some(parent)
                    && crate::merge::is_ancestor(
                        &mut self.repo.vfs().store().lock().unwrap(),
                        prior,
                        source,
                    )?
                {
                    return Ok(Some(prior));
                }
            }
            cursor = m.prev;
        }
        Ok(None)
    }

    fn checked_base(&self, p: &Pull) -> Result<Option<ObjectId>> {
        let (a, b) = p.tips()?;
        let base = p.integrated()?;
        require(
            base == self.last_integration(a, b)?,
            "integrated source does not match signed history",
        )?;
        Ok(base)
    }

    fn run(mut self, name: &str, args: &Value, runner: &Runner<'_>) -> Result<Value> {
        if name == "private_pulls" {
            let mut list = Vec::new();
            for (id, &mid) in self.refs.iter().filter(|(k, _)| k.starts_with(PREFIX)) {
                // A repository can carry journals for other review pairs.
                if let Ok(p) = self.load(id, Some(mid)) {
                    list.push(p.summary(id, mid, &self.refs)?);
                }
            }
            return Ok(Value::Array(list));
        }
        let field = |key: &str| args[key].as_str().ok_or_else(|| invalid("missing field"));
        let id = if name == "private_open" {
            format!("{PREFIX}{}", scl_crypto::random_hex(16))
        } else {
            field("id")?.to_owned()
        };
        require(
            id.strip_prefix(PREFIX)
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "invalid journal id",
        )?;
        let prev = self.refs.get(&id).copied();
        require(
            prev.is_none() == (name == "private_open"),
            "journal missing or already exists",
        )?;
        let mut p = self.load(&id, prev)?;
        let diff = |a, b, integrated| {
            self.repo
                .private_pull_diff(a, b, integrated, &self.identity.enc, &self.readers)
        };
        if let Some(mid) = prev {
            if name == "private_pull" {
                let mut out = p.summary(&id, mid, &self.refs)?;
                let (a, b) = p.tips()?;
                out["diff"] = json!(diff(a, b, self.checked_base(&p)?)?);
                out["events"] = json!(p.events);
                return Ok(out);
            }
            require(
                name == "private_close" || p.policy() == self.policy.check.as_ref(),
                "check policy changed, open a new pull",
            )?;
            require(
                field("revision")? == mid.to_hex() && p.state == "open",
                "revision changed or pull closed",
            )?;
            require(
                matches!(name, "private_update" | "private_close") || !p.stale(&self.refs)?,
                "stale tips, update first",
            )?;
        }
        let tip = |branch: &str| {
            self.refs
                .get(branch)
                .copied()
                .ok_or_else(|| invalid("unknown branch"))
        };
        let (source, target) = match name {
            "private_open" => (tip(field("source")?)?, tip(field("target")?)?),
            "private_update" => {
                let (a, b, _) = p.names();
                (tip(a)?, tip(b)?)
            }
            _ => p.tips()?,
        };
        let integrated = if matches!(name, "private_open" | "private_update") {
            self.last_integration(source, target)?
        } else if matches!(name, "private_verdict" | "private_merge" | "private_check") {
            self.checked_base(&p)?
        } else {
            p.integrated()?
        };
        let mut merge = None;
        let action = match name {
            "private_open" => Action::Open {
                source: field("source")?.into(),
                target: field("target")?.into(),
                title: field("title")?.into(),
                check: self.policy.check.clone(),
            },
            "private_check" => Action::CheckStarted,
            "private_update" => Action::Update,
            "private_comment" => Action::Comment {
                text: field("text")?.into(),
            },
            "private_verdict" => Action::Verdict {
                verdict: field("verdict")?.into(),
            },
            "private_close" => Action::Close,
            "private_merge" => {
                require(
                    self.role == Role::Author && p.verdict.as_deref() == Some("approve"),
                    "author and current approval required",
                )?;
                let checked = p.checked_tree()?;
                let new = self.repo.private_pull_merge(
                    source,
                    target,
                    integrated,
                    &self.identity.enc,
                    &self.readers,
                )?;
                if let Some(tree) = checked {
                    require(
                        self.repo.agent_snapshot(&self.open(new)?)?.root == tree,
                        "squash differs from checked tree",
                    )?;
                }
                merge = Some(RefUpdate {
                    branch: p.names().1.into(),
                    old: Some(target),
                    new,
                });
                Action::Merge {
                    result: new.to_hex(),
                }
            }
            _ => return Err(invalid("unknown tool")),
        };
        let event = |action| Event {
            role: self.role,
            integrated: integrated.map(|id| id.to_hex()),
            source_tip: source.to_hex(),
            target_tip: target.to_hex(),
            action,
        };
        p.apply(event(action))?;
        if matches!(name, "private_open" | "private_update" | "private_verdict") {
            diff(source, target, integrated)?;
        }
        let mut mid = self.append(&id, prev, &p, merge)?;
        if name == "private_check" {
            // Publish pending first. An interruption must never leave an older pass green.
            self.refs.insert(id.clone(), mid);
            {
                let view = self.transport.view.borrow();
                let current = view
                    .as_ref()
                    .filter(|v| v.refs == self.refs)
                    .ok_or_else(|| invalid("refs changed during check"))?;
                self.tag = current.tag.clone();
            }
            let spec = p.policy().ok_or_else(|| invalid("check required"))?;
            let (dir, _cleanup) = crate::workspace::private_scratch()?;
            let tree = self.repo.checkout_pull(
                source,
                target,
                integrated,
                &self.identity.enc,
                &self.readers,
                &dir,
            )?;
            let result = runner(&dir, spec)?;
            let output = &result.output;
            p.apply(event(Action::Check {
                tree: tree.to_hex(),
                archive: result.archive.to_hex(),
                exit: result.exit,
                output_hex: hex::encode(&output[..output.len().min(LOG_BYTES)]),
                truncated: output.len() > LOG_BYTES,
            }))?;
            mid = self.append(&id, Some(mid), &p, None)?;
        }
        p.summary(&id, mid, &self.refs)
    }

    fn append(
        &self,
        id: &str,
        prev: Option<ObjectId>,
        p: &Pull,
        merge: Option<RefUpdate>,
    ) -> Result<ObjectId> {
        let (_, target) = p.tips()?;
        let event = p.events.last().unwrap();
        let sig = signing::sign_pull(
            self.identity.signing.as_ref().unwrap(),
            digest(&self.policy, id, prev, event).as_bytes(),
        );
        let bytes = serde_json::to_vec(&json!({"event":event,"signature":hex::encode(sig)}))
            .map_err(|_| invalid("cannot serialize event"))?;
        let mid = self
            .repo
            .seal_bundle(&self.open(target)?, prev, &self.readers, bytes)?;
        self.publish(id, prev, mid, merge)?;
        Ok(mid)
    }

    fn publish(
        &self,
        id: &str,
        prev: Option<ObjectId>,
        mid: ObjectId,
        merge: Option<RefUpdate>,
    ) -> Result<()> {
        let mut ids = Vec::new();
        for m in std::iter::once(mid).chain(merge.iter().map(|u| u.new)) {
            let manifest = self
                .repo
                .manifest_at(&m)?
                .ok_or_else(|| invalid("expected encrypted manifest"))?;
            ids.push(m);
            let view = self.transport.view.borrow();
            let arc = self.repo.vfs().store();
            let mut store = arc.lock().unwrap();
            for oid in manifest.closure {
                if !view.as_ref().is_some_and(|v| v.index.contains_key(&oid)) {
                    require(
                        matches!(store.get(&oid)?, Object::Sealed(_)),
                        "unsealed payload",
                    )?;
                    ids.push(oid);
                }
            }
        }
        let pack = crate::transport::write_ids_to_temp_pack(
            self.repo.layout(),
            &mut self.repo.vfs().store().lock().unwrap(),
            &ids,
        )?;
        self.transport
            .put_pack(&mut std::fs::File::open(pack.path())?)?;
        self.transport
            .commit_refs(id, &mid, prev.as_ref(), Some(&self.tag), merge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_rerun_invalidates_even_an_approved_pass() {
        let mut p = Pull {
            events: vec![],
            state: "open",
            verdict: None,
        };
        let event = |role, action| Event {
            role,
            action,
            source_tip: ObjectId::of(b"source").to_hex(),
            target_tip: ObjectId::of(b"target").to_hex(),
            integrated: None,
        };
        let spec = PrivateCheck {
            image: format!("test@sha256:{}", "a".repeat(64)),
            command: vec!["true".into()],
            seconds: 30,
        };
        p.apply(event(
            Role::Author,
            Action::Open {
                source: "a".into(),
                target: "b".into(),
                title: "test".into(),
                check: Some(spec),
            },
        ))
        .unwrap();
        let tree = ObjectId::of(b"tree");
        let pass = || {
            event(
                Role::Reviewer,
                Action::Check {
                    tree: tree.to_hex(),
                    archive: ObjectId::of(b"archive").to_hex(),
                    exit: 0,
                    output_hex: String::new(),
                    truncated: false,
                },
            )
        };
        assert!(p.apply(pass()).is_err());
        p.apply(event(Role::Reviewer, Action::CheckStarted))
            .unwrap();
        p.apply(pass()).unwrap();
        p.apply(event(
            Role::Reviewer,
            Action::Verdict {
                verdict: "approve".into(),
            },
        ))
        .unwrap();
        assert_eq!(p.checked_tree().unwrap(), Some(tree));
        p.apply(event(Role::Reviewer, Action::CheckStarted))
            .unwrap();
        assert_eq!(p.check(), Some(("pending", None)));
        assert!(p
            .apply(event(
                Role::Author,
                Action::Merge {
                    result: tree.to_hex()
                }
            ))
            .is_err());
    }
}
