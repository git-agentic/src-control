//! A small model of merging one pull request under a signed check (ADR-0080), and optionally a person's
//! signed approval (ADR-0081): everything that can
//! happen between two steps of `merges.rs`, tried in every order within the limits below.
//!
//! The model is only as good as its rules. `real_forge_agrees` in `e2e_merge.rs` runs its schedules
//! against the real server, and every [`Bug`] shows that breaking a rule is noticed.
//!
//! Left out: Git errors and timeouts, so also a Git process that still holds the base when recovery
//! looks, rule changes during a merge, and other pull requests.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// Rounds of one merge request, as in `merges.rs`.
const ATTEMPTS: u8 = 3;

/// One commit on the base branch. A merge has its own number, because a retry makes a new commit,
/// and the version of the head it brought in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Commit {
    Start,
    Other(u8),
    Merge(u8, u8),
}

/// The base branch is its history, so equal histories are the same commit.
pub type Base = Vec<Commit>;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Head {
    pub version: u8,
    /// The base history this head already contains.
    pub contains: Base,
}

/// What the signer says about merging `head` into `base`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Signed {
    pub head: Head,
    pub base: Base,
    pub right_tree: bool,
    pub pass: bool,
    pub issued: u8,
}

/// What the approver says about merging `head` into `base`. The forge keeps only their newest word.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Verdict {
    pub head: Head,
    pub base: Base,
    pub right_tree: bool,
    pub approve: bool,
    /// The key's own count of its signatures.
    pub count: u8,
}

/// Where the forge is with the merge request.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum At {
    Idle,
    /// About to read the pull request and both tips.
    Start(u8),
    Read(u8, Head, Base),
    /// Passed the gates and wrote the journal row for this merge commit.
    Ready(u8, Head, Base, u8),
    /// The ref transaction did not go through. Next the forge looks why.
    Failed(u8, Head),
    /// The base moved to the merge commit.
    Published(u8),
    /// The marker that says so exists.
    Marked(u8),
    /// The database says so too. The marker is still there.
    Recorded,
    Crashed,
}

/// One rule of the forge, broken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bug {
    SignedGateOnlyFirstRound,
    OutdatedGateOnlyFirstRound,
    FailureCounts,
    WrongTreeCounts,
    OldResultReturns,
    SameSecondReplaces,
    BaseNotCompared,
    HeadNotCompared,
    JournalKeepsFirstMerge,
    RecoveryAlwaysAborts,
    MergedBeforePublish,
    MergedPullMergesAgain,
    RestartKeepsStrayMarker,
    ApprovalOnlyFirstRound,
    RejectionCounts,
    ApprovalOfAnotherTree,
    ApprovalOfAnotherBase,
    OldApprovalReturns,
    PusherApproves,
}

/// The rules a branch can have on top of the signed check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rules {
    /// `block_on_outdated_branch`.
    pub outdated: bool,
    /// `sc_approvals`, with one approver.
    pub approval: bool,
}

const PLAIN: Rules = Rules {
    outdated: false,
    approval: false,
};
const CURRENT: Rules = Rules {
    outdated: true,
    approval: false,
};
const APPROVED: Rules = Rules {
    outdated: false,
    approval: true,
};

/// Each broken rule, the settings it shows under, and what the search must report.
pub const BUGS: [(Bug, Rules, &str); 19] = [
    (Bug::SignedGateOnlyFirstRound, PLAIN, UNSIGNED),
    (Bug::OutdatedGateOnlyFirstRound, CURRENT, OUTDATED),
    (Bug::FailureCounts, PLAIN, UNSIGNED),
    (Bug::WrongTreeCounts, PLAIN, UNSIGNED),
    (Bug::OldResultReturns, PLAIN, UNSIGNED),
    (Bug::SameSecondReplaces, PLAIN, UNSIGNED),
    (Bug::BaseNotCompared, PLAIN, LOST),
    (Bug::HeadNotCompared, PLAIN, STALE),
    (Bug::JournalKeepsFirstMerge, PLAIN, JOURNAL),
    (Bug::RecoveryAlwaysAborts, PLAIN, JOURNAL),
    (Bug::MergedBeforePublish, PLAIN, JOURNAL),
    (Bug::MergedPullMergesAgain, PLAIN, TWICE),
    (Bug::RestartKeepsStrayMarker, PLAIN, LEFT),
    (Bug::ApprovalOnlyFirstRound, APPROVED, UNAPPROVED),
    (Bug::RejectionCounts, APPROVED, UNAPPROVED),
    (Bug::ApprovalOfAnotherTree, APPROVED, UNAPPROVED),
    (Bug::ApprovalOfAnotherBase, APPROVED, UNAPPROVED),
    (Bug::OldApprovalReturns, APPROVED, UNAPPROVED),
    (Bug::PusherApproves, APPROVED, UNAPPROVED),
];

const UNSIGNED: &str = "landed a merge its signer had not passed";
const UNAPPROVED: &str = "landed a merge its approver had not approved";
const OUTDATED: &str = "landed an outdated head";
const LOST: &str = "lost another writer's commit";
const STALE: &str = "landed a commit the head branch had left";
const TWICE: &str = "landed a pull request that was already merged";
const LEFT: &str = "left a journal row or a marker behind";
const JOURNAL: &str = "the pull request and the base branch disagree";

/// How a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Answer {
    Merged,
    Refused,
    HeadChanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Forge {
    pub base: Base,
    pub head: Head,
    rules: Rules,
    /// Accepted results: the newest per head and base.
    results: BTreeMap<(Head, Base), (bool, bool, u8)>,
    /// Signed and possibly never delivered. Anyone who saw one can send it again.
    sent: BTreeSet<Signed>,
    /// The approver's newest accepted word.
    verdict: Option<Verdict>,
    /// Signed by the approver and possibly never delivered.
    spoken: BTreeSet<Verdict>,
    at: At,
    journal: Option<u8>,
    marker: Option<u8>,
    merged: Option<u8>,
    /// What really happened, kept apart from what the forge believes.
    delivered: BTreeMap<(Head, Base), (bool, bool, u8)>,
    /// Whether the signer's newest word on this very merge was a pass when the gate looked.
    passed_at_gate: bool,
    /// The newest word of the approver that arrived.
    said: Option<Verdict>,
    /// The approver put a commit on the head branch.
    pushed_by_approver: bool,
    approved_at_gate: bool,
    landed: BTreeSet<u8>,
    // How much of each has been used.
    commits: u8,
    base_moves: u8,
    head_moves: u8,
    requests: u8,
    crashes: u8,
}

impl Forge {
    pub fn new(rules: Rules) -> Forge {
        let base = vec![Commit::Start];
        Forge {
            head: Head {
                version: 0,
                contains: base.clone(),
            },
            base,
            rules,
            results: BTreeMap::new(),
            sent: BTreeSet::new(),
            verdict: None,
            spoken: BTreeSet::new(),
            at: At::Idle,
            journal: None,
            marker: None,
            merged: None,
            delivered: BTreeMap::new(),
            passed_at_gate: false,
            said: None,
            pushed_by_approver: false,
            approved_at_gate: false,
            landed: BTreeSet::new(),
            commits: 0,
            base_moves: 0,
            head_moves: 0,
            requests: 0,
            crashes: 0,
        }
    }

    /// The forge takes a result only if it is newer than the one it has.
    pub fn deliver(&mut self, s: &Signed, bug: Option<Bug>) {
        let key = (s.head.clone(), s.base.clone());
        let value = (s.right_tree, s.pass, s.issued);
        let newer = match self.results.get(&key) {
            None => true,
            Some((.., old)) if bug == Some(Bug::OldResultReturns) => s.issued != *old,
            Some((.., old)) if bug == Some(Bug::SameSecondReplaces) => s.issued >= *old,
            Some((.., old)) => s.issued > *old,
        };
        if newer {
            self.results.insert(key.clone(), value);
        }
        if self
            .delivered
            .get(&key)
            .is_none_or(|(.., old)| s.issued > *old)
        {
            self.delivered.insert(key, value);
        }
    }

    /// The forge takes a verdict only if it is newer than the one it has, whatever that was about.
    pub fn hear(&mut self, v: &Verdict, bug: Option<Bug>) {
        let newer = |old: &Option<Verdict>| old.as_ref().is_none_or(|o| v.count > o.count);
        if newer(&self.verdict) || bug == Some(Bug::OldApprovalReturns) {
            self.verdict = Some(v.clone());
        }
        if newer(&self.said) {
            self.said = Some(v.clone());
        }
    }

    pub fn other_commit(&mut self) {
        self.base_moves += 1;
        self.base.push(Commit::Other(self.base_moves));
    }

    pub fn push_head(&mut self) {
        self.head_moves += 1;
        self.head.version = self.head_moves;
    }

    pub fn request(&mut self) {
        self.requests += 1;
        self.at = At::Start(0);
    }

    /// The forge's next step. `Some` when the request got its answer.
    pub fn step(&mut self, bug: Option<Bug>) -> Result<Option<Answer>, &'static str> {
        let is = |b: Bug| bug == Some(b);
        match self.at.clone() {
            At::Idle | At::Crashed => Ok(None),
            At::Start(round) => {
                if self.merged.is_some() && !is(Bug::MergedPullMergesAgain) {
                    return Ok(self.end(Answer::Refused, bug));
                }
                // The base already has this head.
                let old = |c: &Commit| matches!(c, Commit::Merge(_, v) if *v >= self.head.version);
                if self.base.iter().any(old) {
                    return Ok(self.end(Answer::Refused, bug));
                }
                self.at = At::Read(round, self.head.clone(), self.base.clone());
                Ok(None)
            }
            At::Read(round, head, base) => {
                let current = head.contains.starts_with(&base);
                let gate =
                    self.rules.outdated && !(is(Bug::OutdatedGateOnlyFirstRound) && round > 0);
                if gate && !current {
                    return Ok(self.end(Answer::Refused, bug));
                }
                let ok = match self.results.get(&(head.clone(), base.clone())) {
                    Some((tree, pass, _)) => {
                        (*tree || is(Bug::WrongTreeCounts)) && (*pass || is(Bug::FailureCounts))
                    }
                    None => false,
                };
                let skipped = is(Bug::SignedGateOnlyFirstRound) && round > 0;
                if !ok && !skipped {
                    return Ok(self.end(Answer::Refused, bug));
                }
                let said = self.delivered.get(&(head.clone(), base.clone()));
                self.passed_at_gate = matches!(said, Some((true, true, _)));
                if self.rules.approval {
                    let covers = self.verdict.as_ref().is_some_and(|v| {
                        v.head == head
                            && (v.base == base || is(Bug::ApprovalOfAnotherBase))
                            && (v.right_tree || is(Bug::ApprovalOfAnotherTree))
                            && (v.approve || is(Bug::RejectionCounts))
                    });
                    let ok = covers && (!self.pushed_by_approver || is(Bug::PusherApproves));
                    let skipped = is(Bug::ApprovalOnlyFirstRound) && round > 0;
                    if !ok && !skipped {
                        return Ok(self.end(Answer::Refused, bug));
                    }
                    self.approved_at_gate = !self.pushed_by_approver
                        && self.said.as_ref().is_some_and(|v| {
                            v.head == head && v.base == base && v.right_tree && v.approve
                        });
                }
                self.commits += 1;
                if self.journal.is_none() || !is(Bug::JournalKeepsFirstMerge) {
                    self.journal = Some(self.commits);
                }
                if is(Bug::MergedBeforePublish) {
                    self.merged = self.journal;
                }
                self.at = At::Ready(round, head, base, self.commits);
                Ok(None)
            }
            At::Ready(round, head, base, id) => {
                let head_moved = head != self.head && !is(Bug::HeadNotCompared);
                if !head_moved && (base == self.base || is(Bug::BaseNotCompared)) {
                    if base != self.base {
                        return Err(LOST);
                    }
                    if head != self.head {
                        return Err(STALE);
                    }
                    if self.rules.outdated && !head.contains.starts_with(&base) {
                        return Err(OUTDATED);
                    }
                    if !self.passed_at_gate {
                        return Err(UNSIGNED);
                    }
                    if self.rules.approval && !self.approved_at_gate {
                        return Err(UNAPPROVED);
                    }
                    if self.merged.is_some() && !is(Bug::MergedBeforePublish) {
                        return Err(TWICE);
                    }
                    self.base.push(Commit::Merge(id, head.version));
                    self.landed.insert(id);
                    self.at = At::Published(id);
                    return Ok(None);
                }
                self.at = At::Failed(round, head);
                Ok(None)
            }
            At::Failed(round, head) => {
                if head != self.head {
                    return Ok(self.end(Answer::HeadChanged, bug));
                }
                if round + 1 == ATTEMPTS {
                    return Ok(self.end(Answer::Refused, bug));
                }
                self.at = At::Start(round + 1);
                Ok(None)
            }
            At::Published(id) => {
                self.marker = Some(id);
                self.at = At::Marked(id);
                Ok(None)
            }
            At::Marked(id) => {
                self.merged = Some(id);
                self.journal = None;
                self.at = At::Recorded;
                Ok(None)
            }
            At::Recorded => {
                self.marker = None;
                self.at = At::Idle;
                Ok(Some(Answer::Merged))
            }
        }
    }

    fn end(&mut self, answer: Answer, bug: Option<Bug>) -> Option<Answer> {
        self.settle(bug);
        Some(answer)
    }

    /// What a request that did not land, and a restart, do with a journal row.
    fn settle(&mut self, bug: Option<Bug>) {
        let stray = self.journal.is_none();
        if let Some(id) = self.journal.take() {
            let landed = self.marker == Some(id) || self.has(id);
            if landed && bug != Some(Bug::RecoveryAlwaysAborts) {
                self.merged = Some(id);
            }
        }
        // Also a marker without a journal row: a crash can fall between the two.
        if !(stray && bug == Some(Bug::RestartKeepsStrayMarker)) {
            self.marker = None;
        }
        self.at = At::Idle;
    }

    fn has(&self, id: u8) -> bool {
        self.base
            .iter()
            .any(|c| matches!(c, Commit::Merge(i, _) if *i == id))
    }

    /// Everything that can happen next, by name.
    fn next(&self, bug: Option<Bug>) -> Vec<(&'static str, Result<Forge, &'static str>)> {
        let mut out = Vec::new();
        // With an approver there is one request and no crash: recovery asks nobody for an approval, and
        // the searches without one try it.
        let (requests, crashes) = if self.rules.approval { (1, 0) } else { (2, 1) };
        // No request is left that anything could still disturb.
        if self.at == At::Idle && self.requests == requests {
            return out;
        }
        let mut add = |name, change: &dyn Fn(&mut Forge) -> Result<(), &'static str>| {
            let mut f = self.clone();
            let done = change(&mut f).and_then(|()| f.check());
            out.push((name, done.map(|()| f)));
        };
        if self.at == At::Crashed {
            add("restart", &|f| {
                f.settle(bug);
                Ok(())
            });
            return out;
        }
        if self.at == At::Idle {
            add("request a merge", &|f| {
                f.request();
                Ok(())
            });
        } else {
            add("the forge goes on", &|f| f.step(bug).map(|_| ()));
            if self.crashes < crashes {
                add("crash", &|f| {
                    f.crashes += 1;
                    f.at = At::Crashed;
                    Ok(())
                });
            }
        }
        // Two disturbances by others, in any mix.
        let quiet = self.base_moves + self.head_moves < 2;
        if quiet {
            add("another writer adds to the base", &|f| {
                f.other_commit();
                Ok(())
            });
            if self.base.len() > 1 {
                add("another writer rewinds the base", &|f| {
                    f.base_moves += 1;
                    f.base.pop();
                    Ok(())
                });
            }
        }
        if quiet {
            add("the head gets a commit", &|f| {
                f.push_head();
                Ok(())
            });
            if self.rules.approval {
                add("the approver pushes to the head", &|f| {
                    f.push_head();
                    f.pushed_by_approver = true;
                    Ok(())
                });
            }
            if !self.head.contains.starts_with(&self.base) {
                add("the head takes in the base", &|f| {
                    f.push_head();
                    f.head.contains = f.base.clone();
                    Ok(())
                });
            }
        }
        // The signer checks what it sees now. Its clock can stand still between two results. With an
        // approver in the game it only ever passes and arrives at once, or there would be too much to try.
        if self.sent.len() < 2 {
            let last = self.sent.iter().map(|s| s.issued).max();
            let times = match last {
                None => vec![1],
                Some(l) if self.rules.approval => vec![l + 1],
                Some(l) => vec![l, l + 1],
            };
            let all = [
                ("sign a pass", true, true),
                ("sign a failure", true, false),
                ("sign another tree", false, true),
            ];
            let kinds = if self.rules.approval { &all[..1] } else { &all };
            for issued in times {
                for &(name, right_tree, pass) in kinds {
                    add(name, &|f| {
                        let signed = Signed {
                            head: f.head.clone(),
                            base: f.base.clone(),
                            right_tree,
                            pass,
                            issued,
                        };
                        if f.rules.approval {
                            f.deliver(&signed, bug);
                        }
                        f.sent.insert(signed);
                        Ok(())
                    });
                }
            }
        }
        for s in self.sent.iter().filter(|_| !self.rules.approval) {
            add("deliver a result", &|f| {
                f.deliver(s, bug);
                Ok(())
            });
        }
        if self.rules.approval && self.spoken.len() < 2 {
            let last = self.spoken.iter().map(|v| v.count).max();
            {
                let count = last.unwrap_or(0) + 1;
                for (name, right_tree, approve) in [
                    ("approve", true, true),
                    ("reject", true, false),
                    ("approve another tree", false, true),
                ] {
                    add(name, &|f| {
                        f.spoken.insert(Verdict {
                            head: f.head.clone(),
                            base: f.base.clone(),
                            right_tree,
                            approve,
                            count,
                        });
                        Ok(())
                    });
                }
            }
        }
        for v in &self.spoken {
            add("deliver a verdict", &|f| {
                f.hear(v, bug);
                Ok(())
            });
        }
        out
    }

    /// Holds after every step. The rules for a landing itself are checked where it happens.
    fn check(&self) -> Result<(), &'static str> {
        if self.at != At::Idle {
            return Ok(());
        }
        if self.journal.is_some() || self.marker.is_some() {
            return Err(LEFT);
        }
        let on_base = |id: &u8| self.has(*id);
        let agrees = match self.merged {
            Some(id) => self.landed.contains(&id),
            None => !self.landed.iter().any(on_base),
        };
        if agrees && self.landed.iter().filter(|id| on_base(id)).count() <= 1 {
            Ok(())
        } else {
            Err(JOURNAL)
        }
    }
}

/// What a full search saw, or the first broken rule with the shortest way to it.
pub struct Seen {
    pub states: usize,
    pub names: BTreeSet<&'static str>,
    pub merged: usize,
    pub recovered: usize,
}

/// Try everything that can happen to one merge request under `rules`.
pub fn explore(rules: Rules, bug: Option<Bug>) -> Result<Seen, (&'static str, Vec<&'static str>)> {
    // Every state once, with the state and the event it was first reached by.
    let mut known: HashSet<Forge> = HashSet::new();
    let mut from: Vec<(usize, &'static str)> = Vec::new();
    let mut todo = VecDeque::new();
    known.insert(Forge::new(rules));
    todo.push_back((0, Forge::new(rules)));
    from.push((usize::MAX, ""));
    let mut seen = Seen {
        states: 0,
        names: BTreeSet::new(),
        merged: 0,
        recovered: 0,
    };
    while let Some((at, f)) = todo.pop_front() {
        for (name, next) in f.next(bug) {
            seen.names.insert(name);
            match next {
                Ok(n) => {
                    if f.merged.is_none() && n.merged.is_some() {
                        seen.merged += 1;
                        seen.recovered += usize::from(name == "restart");
                    }
                    if known.insert(n.clone()) {
                        todo.push_back((from.len(), n));
                        from.push((at, name));
                    }
                }
                Err(rule) => {
                    let (mut path, mut at) = (vec![name], at);
                    while from[at].0 != usize::MAX {
                        path.push(from[at].1);
                        at = from[at].0;
                    }
                    path.reverse();
                    return Err((rule, path));
                }
            }
        }
    }
    seen.states = known.len();
    Ok(seen)
}

/// What another writer does right before the forge moves the base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Move {
    /// The base gets a commit.
    Forward,
    /// That commit goes away again.
    Back,
    /// The head branch gets a commit.
    Head,
}

/// One merge request from start to answer, with one of `moves` before each attempt to move the base.
/// `None` when the request ends before all of them happened.
pub fn run(forge: &mut Forge, moves: &[Move]) -> Option<Answer> {
    let mut moves = moves.iter();
    forge.request();
    loop {
        if matches!(forge.at, At::Ready(..)) {
            match moves.next() {
                Some(Move::Forward) => forge.base.push(Commit::Other(1)),
                Some(Move::Back) => drop(forge.base.pop()),
                Some(Move::Head) => forge.push_head(),
                None => {}
            }
        }
        forge.check().unwrap();
        if let Some(answer) = forge.step(None).unwrap() {
            return moves.next().is_none().then_some(answer);
        }
    }
}
