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
// All members can decrypt the pull, so keep the sealed audience small.
const MEMBERS: usize = 16;
// Bounds repeated claims for one reviewed pair. A new pair starts over.
const WORKER_STARTS: usize = 10;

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
    // Signatures cover this struct. Omit absent fields so older journals still verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reviewer: Option<Member>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reviewers: Vec<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approvals: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    workers: Vec<Member>,
    // Pin the check in Open so older journals remain verifiable across policy changes.
    #[serde(default, skip_serializing)]
    check: Option<PrivateCheck>,
}

/// A participant's role and position in that role's list. Only list entries
/// carry a position, which keeps single reviewer events unchanged.
type Seat = (Role, Option<usize>);

impl Policy {
    /// Names what event signatures cover, for this clone's record of seen pulls.
    fn key(&self) -> String {
        ObjectId::of(&serde_json::to_vec(self).expect("serializable policy")).to_hex()
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        let p: Policy =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid review policy"))?;
        require(
            p.reviewer.is_some() == p.reviewers.is_empty()
                && p.reviewer.is_some() == p.approvals.is_none(),
            "set either reviewer, or reviewers with approvals",
        )?;
        require(
            p.reviewer.is_some() || (1..=p.reviewers.len()).contains(&p.required()),
            "approvals must be between 1 and the number of reviewers",
        )?;
        require(
            p.workers.is_empty() || p.check.is_some(),
            "workers need a check",
        )?;
        require(p.members().len() <= MEMBERS, "too many members")?;
        Ok(p)
    }

    fn required(&self) -> usize {
        self.approvals.unwrap_or(1)
    }

    fn members(&self) -> Vec<(Seat, &Member)> {
        let mut out = vec![((Role::Author, None), &self.author)];
        out.extend(self.reviewer.iter().map(|m| ((Role::Reviewer, None), m)));
        for (role, list) in [
            (Role::Reviewer, &self.reviewers),
            (Role::Worker, &self.workers),
        ] {
            out.extend(list.iter().enumerate().map(|(i, m)| ((role, Some(i)), m)));
        }
        out
    }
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
    Worker,
}
#[derive(Clone, Serialize, Deserialize)]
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
        // Position of the worker's own start. One key can run several processes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start: Option<usize>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<usize>,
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
    // Latest verdict per reviewer for the current pair.
    verdicts: Vec<Option<String>>,
    required: usize,
    workers: bool,
    starts: usize,
}
impl Pull {
    fn new(policy: &Policy) -> Self {
        Pull {
            events: Vec::new(),
            state: "open",
            verdicts: vec![None; policy.reviewers.len().max(1)],
            required: policy.required(),
            workers: !policy.workers.is_empty(),
            starts: 0,
        }
    }

    // One open objection outweighs any number of approvals.
    fn verdict(&self) -> Option<&'static str> {
        let count = |v| {
            self.verdicts
                .iter()
                .filter(|x| x.as_deref() == Some(v))
                .count()
        };
        if count("request_changes") > 0 {
            Some("request_changes")
        } else {
            (count("approve") >= self.required).then_some("approve")
        }
    }

    fn mergeable(&self) -> Result<Option<ObjectId>> {
        require(
            self.verdict() == Some("approve"),
            "enough current approvals and no change request required",
        )?;
        self.checked_tree()
    }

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

    /// Position of the start still waiting for a result.
    fn pending_start(&self) -> Option<usize> {
        let i = self
            .events
            .iter()
            .rposition(|e| !matches!(e.action, Action::Comment { .. } | Action::Verdict { .. }))?;
        matches!(self.events[i].action, Action::CheckStarted).then_some(i)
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
        let reviewer = event.role == Role::Reviewer;
        let checker = if self.workers {
            Role::Worker
        } else {
            Role::Reviewer
        };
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
                    !self.workers || check.is_some(),
                    "workers need a pinned check",
                )?;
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
                    event.role == checker
                        && same
                        && self.policy().is_some()
                        && self.events.len() + 2 < LIMIT,
                    "configured checker and space for result required",
                )?;
                require(
                    !self.workers || self.starts < WORKER_STARTS,
                    "too many check attempts for these tips",
                )?;
                self.starts += 1;
            }
            Action::Check {
                tree,
                archive,
                exit,
                output_hex,
                start: claimed,
                ..
            } => {
                // Discussion may continue while a worker runs. Journals without
                // workers keep the stricter order that earlier clients enforce.
                let start = self.pending_start();
                require(
                    same && start.is_some_and(|i| {
                        let e = &self.events[i];
                        (e.role, e.member) == (event.role, event.member)
                            && if self.workers {
                                *claimed == start
                            } else {
                                claimed.is_none() && i + 1 == self.events.len()
                            }
                    }),
                    "expected a result from whoever started the check",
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
                self.verdicts.fill(None);
                self.starts = 0;
            }
            Action::Close => {
                require(author && same, "only author can close")?;
                self.state = "closed";
            }
            Action::Comment { text } => require(
                (author || reviewer) && same && valid(text),
                "invalid comment",
            )?,
            Action::Verdict { verdict } => {
                require(
                    reviewer && same && matches!(verdict.as_str(), "approve" | "request_changes"),
                    "expected reviewer verdict",
                )?;
                *self
                    .verdicts
                    .get_mut(event.member.unwrap_or(0))
                    .ok_or_else(|| invalid("unknown reviewer"))? = Some(verdict.clone());
            }
            Action::Merge { result } => {
                require(author && same, "only author can merge")?;
                self.mergeable()?;
                parse(result)?;
                self.state = "merged";
            }
        }
        // Discussion must not take the slot a running worker needs.
        let discussing = matches!(
            event.action,
            Action::Comment { .. } | Action::Verdict { .. }
        );
        let reserved =
            1 + usize::from(self.workers && discussing && self.pending_start().is_some());
        require(
            self.events.len() + reserved < LIMIT || self.state != "open",
            "last slots reserved for a check result and closing",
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
            "check_start":self.pending_start(),
            "verdict":if stale {None} else {self.verdict()},
            "approvals_required":self.required,
            "verdicts":if stale {vec![None; self.verdicts.len()]} else {self.verdicts.clone()}}),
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
    seat: Seat,
    readers: Vec<PublicKey>,
    signers: Vec<(Seat, SigPublicKey)>,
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
        let policy = Policy::parse(policy)?;
        let cfg = RemoteConfig::load(self.layout())?;
        let url = format!("sc+forge::{}", policy.repository);
        require(
            std::env::var("SC_FORGE_REPO").as_deref() == Ok(policy.repository.as_str())
                && cfg.url("origin") == Some(&url)
                && cfg.kind("origin") == Some(RemoteKind::Sc)
                && cfg.allow_private_branches("origin"),
            "pin the native origin and allow private branches",
        )?;
        let mut readers = Vec::new();
        let mut signers = Vec::new();
        for (seat, member) in policy.members() {
            let enc = PublicKey::from_key_string(&member.encryption)?;
            let sig = SigPublicKey::from_key_string(&member.signing)?;
            // A repeated key would let one person count twice.
            require(
                readers
                    .iter()
                    .all(|r: &PublicKey| r.recipient_id() != enc.recipient_id())
                    && signers.iter().all(|(_, s)| *s != sig),
                "distinct members required",
            )?;
            readers.push(enc);
            signers.push((seat, sig));
        }
        let key = identity
            .signing
            .as_ref()
            .ok_or_else(|| invalid("v2 identity required"))?;
        let at = signers
            .iter()
            .position(|(_, s)| *s == key.public())
            .filter(|&i| identity.enc.public().to_key_string() == readers[i].to_key_string())
            .ok_or_else(|| invalid("identity outside policy"))?;
        let seat = signers[at].0;
        let transport = BucketTransport::open(&url)?;
        let mut session = Session {
            repo: self,
            identity,
            policy,
            seat,
            readers,
            signers,
            transport,
            refs: BTreeMap::new(),
            tag: String::new(),
        };
        session.sync()?;
        session.run(name, args, runner)
    }
}

impl Session<'_> {
    /// Adopt the current signed refs and fetch what they name.
    fn sync(&mut self) -> Result<()> {
        self.transport.refresh()?;
        {
            let view = self.transport.view.borrow();
            let v = view
                .as_ref()
                .filter(|v| v.manifest.attestation.is_some() && !v.tag.is_empty())
                .ok_or_else(|| invalid("signed native repository required"))?;
            self.refs = v.refs.clone();
            self.tag = v.tag.clone();
        }
        self.repo
            .check_pulls_present(&self.policy.key(), &self.refs)?;
        let arc = self.repo.vfs().store();
        let mut store = arc.lock().unwrap();
        let haves = crate::sync::local_have_tips(self.repo.layout(), &store)?;
        crate::sync::transfer_objects_opts(
            self.repo.layout(),
            &self.transport,
            &mut store,
            &self.refs.values().copied().collect::<Vec<_>>(),
            &haves,
            None,
            true,
        )?;
        Ok(())
    }

    fn open(&self, id: ObjectId) -> Result<crate::private::PrivateCtx> {
        let m = self
            .repo
            .manifest_at(&id)?
            .ok_or_else(|| invalid("private manifest required"))?;
        self.repo
            .open_vouched("private pull", id, m, Some(&self.identity.enc))
    }

    /// Load one of many journals. A repository can carry journals for other
    /// members, which do not verify here. One this clone has verified before must.
    fn try_load(&self, id: &str, head: ObjectId) -> Result<Option<Pull>> {
        let known = self.repo.check_pull_head(&self.policy.key(), id, head)?;
        match self.load(id, Some(head)) {
            Ok(p) => Ok(Some(p)),
            Err(e) if known => Err(e),
            Err(_) => Ok(None),
        }
    }

    fn load(&self, id: &str, head: Option<ObjectId>) -> Result<Pull> {
        if let Some(head) = head {
            self.repo.check_pull_head(&self.policy.key(), id, head)?;
        }
        let mut cursor = head;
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
            let (_, signer) = self
                .signers
                .iter()
                .find(|(seat, _)| *seat == (event.role, event.member))
                .ok_or_else(|| invalid("unknown member"))?;
            require(
                signing::verify_pull(
                    signer,
                    digest(&self.policy, id, cursor, &event).as_bytes(),
                    &sig,
                ),
                "event signature or policy mismatch",
            )?;
            events.push(event);
        }
        let mut pull = Pull::new(&self.policy);
        for event in events.into_iter().rev() {
            pull.apply(event)?;
        }
        if let Some(head) = head {
            self.repo.set_pull_head(&self.policy.key(), id, head)?;
        }
        Ok(pull)
    }

    // Squashes retain only the target parent. Find the newest verified
    // integration still on both histories, then pin it in the opening/update.
    fn last_integration(&self, source: ObjectId, target: ObjectId) -> Result<Option<ObjectId>> {
        let mut landed = BTreeMap::new();
        for (id, &mid) in self.refs.iter().filter(|(k, _)| k.starts_with(PREFIX)) {
            let Some(p) = self.try_load(id, mid)? else {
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
        if matches!(name, "private_pulls" | "private_report") {
            let mut list = Vec::new();
            for (id, &mid) in self.refs.iter().filter(|(k, _)| k.starts_with(PREFIX)) {
                if let Some(p) = self.try_load(id, mid)? {
                    if name == "private_pulls" {
                        list.push(p.summary(id, mid, &self.refs)?);
                    } else if p.state == "open" {
                        list.push(self.detail(id, mid, &p)?);
                    }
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
                let out = self.detail(&id, mid, &p)?;
                // One pull has nothing else to show, so report its failure directly.
                let (a, b) = p.tips()?;
                if out["diff"].is_null() {
                    diff(a, b, self.checked_base(&p)?)?;
                }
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
                require(self.seat.0 == Role::Author, "only author can merge")?;
                let checked = p.mergeable()?;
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
        let (role, member) = self.seat;
        let event = |action| Event {
            role,
            member,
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
            // Pending is already published. An interruption cannot leave an older pass green.
            (mid, p) = self
                .finish_check(&id, p, integrated, &event, runner)
                .map_err(|e| {
                    Error::Unconfirmed(format!("check started but did not complete: {e}"))
                })?;
        }
        p.summary(&id, mid, &self.refs)
    }

    /// Run the pinned check for the start just published and record its result.
    fn finish_check(
        &mut self,
        id: &str,
        mut p: Pull,
        integrated: Option<ObjectId>,
        event: &dyn Fn(Action) -> Event,
        runner: &Runner<'_>,
    ) -> Result<(ObjectId, Pull)> {
        let (source, target) = p.tips()?;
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
        let check = Action::Check {
            tree: tree.to_hex(),
            archive: result.archive.to_hex(),
            exit: result.exit,
            output_hex: hex::encode(&output[..output.len().min(LOG_BYTES)]),
            truncated: output.len() > LOG_BYTES,
            start: p.workers.then_some(p.events.len() - 1),
        };
        // Others can push or review during a long run. Record the result on
        // the current journal, where replay decides whether it still applies.
        let mut tries = 0;
        loop {
            self.sync()?;
            let head = self.refs.get(id).copied();
            p = self.load(id, head)?;
            require(!p.stale(&self.refs)?, "tips changed during check")?;
            p.apply(event(check.clone()))?;
            let tag = self.tag.clone();
            match self.append(id, head, &p, None) {
                Ok(mid) => return Ok((mid, p)),
                Err(Error::Unconfirmed(e)) => return Err(Error::Unconfirmed(e)),
                // A newer manifest means another publication came first.
                Err(_) if tries < 5 && self.tag != tag => tries += 1,
                Err(e) => return Err(e),
            }
        }
    }

    // A pull that no longer merges must not hide the others in a report.
    fn detail(&self, id: &str, mid: ObjectId, p: &Pull) -> Result<Value> {
        let mut out = p.summary(id, mid, &self.refs)?;
        let (a, b) = p.tips()?;
        let diff = self.checked_base(p).and_then(|base| {
            self.repo
                .private_pull_diff(a, b, base, &self.identity.enc, &self.readers)
        });
        match diff {
            Ok(text) => out["diff"] = json!(text),
            Err(e) => out["diff_error"] = json!(e.to_string()),
        }
        out["events"] = json!(p.events);
        Ok(out)
    }

    fn append(
        &mut self,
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
        let Err(e) = self.publish(id, prev, mid, merge) else {
            self.repo.set_pull_head(&self.policy.key(), id, mid)?;
            return Ok(mid);
        };
        // A write can land after its reply is lost. Look before reporting failure.
        let unsure = |e| Error::Unconfirmed(format!("inspect the pull before retrying: {e}"));
        let tag = self.tag.clone();
        if self.sync().is_err() {
            return Err(unsure(e));
        }
        let mut cursor = self.refs.get(id).copied();
        while cursor != prev {
            let Some(at) = cursor else { break };
            if at == mid {
                return Ok(mid);
            }
            cursor = self.repo.manifest_at(&at)?.and_then(|m| m.prev);
        }
        // The write names the manifest it replaces. Only a newer one rules it out.
        Err(if tag == self.tag { unsure(e) } else { e })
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

    fn member(name: &str) -> Value {
        json!({"encryption": format!("{name}-enc"), "signing": format!("{name}-sig")})
    }

    fn policy(fields: Value) -> Result<Policy> {
        let mut p = json!({"repository": "https://example.test/a/b", "author": member("a"),
            "check": {"image": format!("test@sha256:{}", "a".repeat(64)),
                      "command": ["true"], "seconds": 30}});
        for (k, v) in fields.as_object().unwrap() {
            p[k] = v.clone();
        }
        Policy::parse(&serde_json::to_vec(&p).unwrap())
    }

    fn event((role, member): Seat, action: Action) -> Event {
        Event {
            role,
            member,
            action,
            source_tip: ObjectId::of(b"source").to_hex(),
            target_tip: ObjectId::of(b"target").to_hex(),
            integrated: None,
        }
    }

    fn opened(fields: Value) -> Pull {
        let policy = policy(fields).unwrap();
        let mut p = Pull::new(&policy);
        p.apply(event(
            (Role::Author, None),
            Action::Open {
                source: "a".into(),
                target: "b".into(),
                title: "test".into(),
                check: policy.check,
            },
        ))
        .unwrap();
        p
    }

    fn passed() -> Action {
        Action::Check {
            tree: ObjectId::of(b"tree").to_hex(),
            archive: ObjectId::of(b"archive").to_hex(),
            exit: 0,
            output_hex: String::new(),
            truncated: false,
            start: None,
        }
    }

    fn passed_from(start: usize) -> Action {
        let mut action = passed();
        if let Action::Check { start: s, .. } = &mut action {
            *s = Some(start);
        }
        action
    }

    fn verdict(v: &str) -> Action {
        Action::Verdict { verdict: v.into() }
    }

    fn merge() -> Action {
        Action::Merge {
            result: ObjectId::of(b"tree").to_hex(),
        }
    }

    // Journals signed by v0.12 and v0.13 must keep verifying.
    #[test]
    fn single_reviewer_signatures_keep_their_original_encoding() {
        let p = policy(json!({"reviewer": member("r")})).unwrap();
        let e = event((Role::Reviewer, None), verdict("approve"));
        let tips = (ObjectId::of(b"source"), ObjectId::of(b"target"));
        assert_eq!(
            serde_json::to_string(&(&p, "id", None::<String>, &e)).unwrap(),
            format!(
                concat!(
                    r#"[{{"repository":"https://example.test/a/b","#,
                    r#""author":{{"encryption":"a-enc","signing":"a-sig"}},"#,
                    r#""reviewer":{{"encryption":"r-enc","signing":"r-sig"}}}},"id",null,"#,
                    r#"{{"role":"reviewer","integrated":null,"source_tip":"{}","#,
                    r#""target_tip":"{}","action":{{"verdict":{{"verdict":"approve"}}}}}}]"#
                ),
                tips.0.to_hex(),
                tips.1.to_hex()
            )
        );
    }

    #[test]
    fn policy_shapes_and_thresholds_are_strict() {
        let two = json!([member("r"), member("s")]);
        for bad in [
            json!({}),
            json!({"reviewers": two}),
            json!({"reviewers": two, "approvals": 0}),
            json!({"reviewers": two, "approvals": 3}),
            json!({"reviewer": member("r"), "approvals": 1}),
            json!({"reviewer": member("r"), "reviewers": two, "approvals": 1}),
            json!({"reviewer": member("r"), "workers": [member("w")], "check": null}),
            json!({"reviewers": vec![member("r"); MEMBERS], "approvals": 1}),
        ] {
            assert!(policy(bad.clone()).is_err(), "{bad}");
        }
        let a = policy(json!({"reviewers": two, "approvals": 1})).unwrap();
        let b = policy(json!({"reviewers": two, "approvals": 2})).unwrap();
        let e = event((Role::Author, None), Action::Close);
        assert_ne!(digest(&a, "id", None, &e), digest(&b, "id", None, &e));
    }

    #[test]
    fn quorum_counts_each_reviewer_once_and_one_objection_blocks() {
        let reviewers = json!([member("r"), member("s"), member("t")]);
        let mut p = opened(json!({"reviewers": reviewers, "approvals": 2, "check": null}));
        let mut vote = |i, v| {
            p.apply(event((Role::Reviewer, Some(i)), verdict(v)))
                .unwrap();
            p.verdict()
        };
        assert_eq!(vote(0, "approve"), None);
        assert_eq!(vote(0, "approve"), None);
        assert_eq!(vote(1, "request_changes"), Some("request_changes"));
        assert_eq!(vote(2, "approve"), Some("request_changes"));
        assert!(p.apply(event((Role::Author, None), merge())).is_err());
        assert!(p
            .apply(event((Role::Reviewer, Some(3)), verdict("approve")))
            .is_err());
        p.apply(event((Role::Reviewer, Some(1)), verdict("approve")))
            .unwrap();
        assert!(p.apply(event((Role::Reviewer, Some(1)), merge())).is_err());
        p.apply(event((Role::Author, None), merge())).unwrap();
        assert_eq!(p.state, "merged");
    }

    #[test]
    fn workers_only_run_checks_and_only_finish_their_own() {
        let mut p = opened(json!({"reviewer": member("r"),
            "workers": [member("w"), member("x")]}));
        let (w, x) = ((Role::Worker, Some(0)), (Role::Worker, Some(1)));
        let reviewer = (Role::Reviewer, None);
        for action in [
            verdict("approve"),
            Action::Comment { text: "hi".into() },
            Action::Close,
            merge(),
        ] {
            assert!(p.apply(event(w, action)).is_err());
        }
        assert!(p.apply(event(reviewer, Action::CheckStarted)).is_err());
        p.apply(event(w, Action::CheckStarted)).unwrap();
        assert!(p.apply(event(x, passed_from(1))).is_err());
        assert!(p.apply(event(reviewer, passed_from(1))).is_err());
        assert!(p.apply(event(w, passed())).is_err());
        // Another worker takes over an abandoned claim. The first result is then late.
        p.apply(event(x, Action::CheckStarted)).unwrap();
        assert!(p.apply(event(w, passed_from(1))).is_err());
        // The same key in a second process is still a different claim.
        p.apply(event(x, Action::CheckStarted)).unwrap();
        assert!(p.apply(event(x, passed_from(2))).is_err());
        // Approval during the run neither loses the result nor substitutes for it.
        p.apply(event(reviewer, verdict("approve"))).unwrap();
        assert_eq!(p.check(), Some(("pending", None)));
        assert!(p.apply(event((Role::Author, None), merge())).is_err());
        p.apply(event(x, passed_from(3))).unwrap();
        assert!(p.mergeable().is_ok());
        assert!(p.apply(event(x, passed_from(3))).is_err());
        for _ in 3..WORKER_STARTS {
            p.apply(event(w, Action::CheckStarted)).unwrap();
        }
        assert!(p.apply(event(w, Action::CheckStarted)).is_err());
        assert!(p.apply(event((Role::Author, None), merge())).is_err());
        let mut update = event((Role::Author, None), Action::Update);
        update.source_tip = ObjectId::of(b"next").to_hex();
        p.apply(update).unwrap();
        assert_eq!((p.verdict(), p.starts), (None, 0));
    }

    #[test]
    fn discussion_leaves_room_for_a_running_result_and_closing() {
        let fields = json!({"reviewer": member("r"), "workers": [member("w")]});
        let worker = (Role::Worker, Some(0));
        let mut p = opened(fields.clone());
        p.apply(event(worker, Action::CheckStarted)).unwrap();
        let note = || event((Role::Author, None), Action::Comment { text: "x".into() });
        while p.apply(note()).is_ok() {}
        p.apply(event(worker, passed_from(1))).unwrap();
        p.apply(event((Role::Author, None), Action::Close)).unwrap();
        assert_eq!(p.events.len(), LIMIT);

        let unpinned = Action::Open {
            source: "a".into(),
            target: "b".into(),
            title: "t".into(),
            check: None,
        };
        let mut p = Pull::new(&policy(fields).unwrap());
        assert!(p.apply(event((Role::Author, None), unpinned)).is_err());
    }

    #[test]
    fn any_exit_but_zero_fails_the_check_and_blocks_the_merge() {
        for code in [1, 2, 17, 255] {
            let mut p = opened(json!({"reviewer": member("r")}));
            let mut result = passed();
            if let Action::Check { exit, .. } = &mut result {
                *exit = code;
            }
            for action in [Action::CheckStarted, result, verdict("approve")] {
                p.apply(event((Role::Reviewer, None), action)).unwrap();
            }
            assert_eq!(p.check(), Some(("failed", None)), "exit {code}");
            assert!(p.apply(event((Role::Author, None), merge())).is_err());
        }
    }

    #[test]
    fn interrupted_rerun_invalidates_even_an_approved_pass() {
        let mut p = opened(json!({"reviewer": member("r")}));
        let event = |role, action| event((role, None), action);
        let tree = ObjectId::of(b"tree");
        let pass = || event(Role::Reviewer, passed());
        assert!(p.apply(pass()).is_err());
        p.apply(event(Role::Reviewer, Action::CheckStarted))
            .unwrap();
        p.apply(event(Role::Reviewer, verdict("approve"))).unwrap();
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
