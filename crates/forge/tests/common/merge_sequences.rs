//! Generated sequences of events around the merge gates, run against the real server.
//!
//! `merge_model.rs` tries every order of events for one merge request, in a model. This goes the
//! other way: fewer orders, but on the server itself, with two pull requests that compete for one
//! base, rules that change between requests, and Git that stops answering in the middle of a merge.
//! [`Case`] keeps a small account of what must be true and compares it with the server after every
//! event. A failing sequence is shrunk, and then belongs in [`COUNTEREXAMPLES`].
//!
//! Left out: rule changes during a merge, merge conflicts, and a Git process that still holds the
//! base when recovery looks.

use super::merge_model::Move;
use super::*;
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestCaseError, TestError, TestRunner};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

type Oid = String;
type Checked = Result<(), TestCaseError>;
/// A merge commit, the base it was built on and the head it brought in.
type Landed = [Oid; 3];

/// When Git stops answering during a merge: at the first attempt to move the base that nothing
/// disturbs. It answers again after the request, as after a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dies {
    /// Right before the base would move.
    BeforeBase,
    /// The base has moved, but the forge never hears about it.
    AfterBase,
    /// Right after the marker that says the merge landed.
    AfterMarker,
}

/// One event. `pull` is 0 or 1. An event that cannot happen does nothing, so that any part of a
/// sequence is a sequence too.
#[derive(Clone, Copy, Debug)]
pub enum Op {
    /// The head branch gets a commit.
    Push {
        pull: usize,
    },
    /// The head branch takes in the base, by a merge or a rebase.
    Update {
        pull: usize,
        rebase: bool,
    },
    /// Another writer adds the next commit to the base.
    BaseForward,
    /// Another writer takes the newest commit off the base.
    BaseBack,
    /// An ordinary commit status.
    Status {
        pull: usize,
        pass: bool,
    },
    /// A signed result for the base as it is, or as it will be after the next [`Op::BaseForward`].
    Sign {
        pull: usize,
        next_base: bool,
        right_tree: bool,
        pass: bool,
        /// Issued later than every result before it, or in the same second as the last one.
        later: bool,
    },
    /// Someone sends an earlier signed result again.
    Replay {
        which: usize,
    },
    Rules {
        status: bool,
        outdated: bool,
        signed: bool,
    },
    Close {
        pull: usize,
    },
    Reopen {
        pull: usize,
    },
    /// A new pull request from the same branch, once the last one is merged.
    Open {
        pull: usize,
    },
    /// A merge request. Each move happens right before one attempt to move the base.
    Merge {
        pull: usize,
        moves: [Option<Move>; 3],
        dies: Option<Dies>,
    },
    /// Anyone looks at a pull request.
    Read {
        pull: usize,
    },
    /// What the server does at startup.
    Restart,
}

/// Sequences that once failed, on the server or with a planted defect. Never remove one.
#[rustfmt::skip] // one event per line, as a failure prints them
pub const COUNTEREXAMPLES: &[(&str, &[Op])] = {
    use Dies::*;
    use Move::*;
    use Op::*;
    &[
        ("a landed merge was given up once another commit followed it", &[
            Sign { pull: 0, next_base: false, right_tree: true, pass: true, later: true },
            Merge { pull: 0, moves: [None, None, None], dies: Some(AfterBase) },
            BaseForward,
            Merge { pull: 0, moves: [None, None, None], dies: None },
        ]),
        ("a merge was given up although Git could not be asked", &[
            Sign { pull: 0, next_base: false, right_tree: true, pass: true, later: true },
            Merge { pull: 0, moves: [None, None, None], dies: Some(AfterBase) },
        ]),
        ("the last attempt landed, and a forge that could not know said it had not", &[
            Rules { status: false, outdated: false, signed: false },
            Merge { pull: 0, moves: [Some(Forward), Some(Forward), None], dies: Some(AfterBase) },
        ]),
        ("a crash after a retry recovered the merge commit of the first attempt", &[
            Sign { pull: 0, next_base: false, right_tree: true, pass: true, later: true },
            Sign { pull: 0, next_base: true, right_tree: true, pass: true, later: true },
            Merge { pull: 0, moves: [Some(Forward), None, None], dies: Some(AfterBase) },
            Close { pull: 0 },
        ]),
        ("a start of the server left the marker of a finished merge", &[
            Sign { pull: 0, next_base: false, right_tree: true, pass: true, later: true },
            Merge { pull: 0, moves: [None, None, None], dies: Some(AfterMarker) },
            Restart,
        ]),
        ("a head that the base already had was merged again", &[
            Sign { pull: 0, next_base: false, right_tree: true, pass: true, later: true },
            Merge { pull: 0, moves: [None, None, None], dies: None },
            Open { pull: 0 },
            Merge { pull: 0, moves: [None, None, None], dies: None },
        ]),
        ("a passing status stood in for the signed check", &[
            Rules { status: true, outdated: false, signed: true },
            Status { pull: 0, pass: true },
            Merge { pull: 0, moves: [None, None, None], dies: None },
        ]),
        ("the third attempt did not need a signature", &[
            Sign { pull: 0, next_base: false, right_tree: true, pass: true, later: true },
            Sign { pull: 0, next_base: true, right_tree: true, pass: true, later: true },
            Merge { pull: 0, moves: [Some(Forward), Some(Forward), None], dies: None },
        ]),
    ]
};

fn merge_of(pull: usize) -> impl Strategy<Value = Op> {
    let a_move = prop_oneof![
        4 => Just(Move::Forward),
        1 => Just(Move::Back),
        1 => Just(Move::Head),
    ];
    let moves = prop::array::uniform3(prop::option::weighted(0.5, a_move));
    let dies = prop_oneof![
        1 => Just(Dies::BeforeBase),
        3 => Just(Dies::AfterBase),
        1 => Just(Dies::AfterMarker),
    ];
    (moves, prop::option::weighted(0.4, dies)).prop_map(move |(moves, dies)| Op::Merge {
        pull,
        moves,
        dies,
    })
}

fn rules() -> impl Strategy<Value = Op> {
    (any::<bool>(), any::<bool>(), prop::bool::weighted(0.8)).prop_map(
        |(status, outdated, signed)| Op::Rules {
            status,
            outdated,
            signed,
        },
    )
}

/// A merge request that often has what it needs: random events alone rarely sign the right result
/// at the right time.
fn prepared_merge() -> impl Strategy<Value = Vec<Op>> {
    (0..2usize).prop_flat_map(|pull| {
        let maybe = |p, op| prop::option::weighted(p, Just(op));
        let good = || prop::bool::weighted(0.9);
        let sign = move |next_base| {
            (good(), good()).prop_map(move |(right_tree, pass)| Op::Sign {
                pull,
                next_base,
                right_tree,
                pass,
                later: true,
            })
        };
        let take_in = Op::Update {
            pull,
            rebase: false,
        };
        let status = good().prop_map(move |pass| Op::Status { pull, pass });
        let before = (
            maybe(0.9, Op::Open { pull }),
            maybe(0.5, Op::Push { pull }),
            maybe(0.3, take_in),
            prop::option::weighted(0.3, rules()),
            prop::option::weighted(0.8, status),
            prop::option::weighted(0.9, sign(false)),
            prop::option::weighted(0.7, sign(true)),
        );
        // Before anyone looks at what the merge left.
        let after = prop_oneof![3 => Just(Op::BaseBack), 2 => Just(Op::BaseForward)];
        (before, merge_of(pull), prop::option::weighted(0.4, after)).prop_map(
            |((a, b, c, d, e, f, g), merge, after)| {
                let all = [a, b, c, d, e, f, g, Some(merge), after];
                all.into_iter().flatten().collect()
            },
        )
    })
}

fn op() -> impl Strategy<Value = Op> {
    let pull = 0..2usize;
    let mostly = || prop::bool::weighted(0.8);
    prop_oneof![
        2 => pull.clone().prop_map(|pull| Op::Push { pull }),
        3 => (pull.clone(), any::<bool>()).prop_map(|(pull, rebase)| Op::Update { pull, rebase }),
        2 => Just(Op::BaseForward),
        2 => Just(Op::BaseBack),
        3 => (pull.clone(), mostly()).prop_map(|(pull, pass)| Op::Status { pull, pass }),
        7 => (pull.clone(), prop::bool::weighted(0.3), mostly(), mostly(), mostly()).prop_map(
            |(pull, next_base, right_tree, pass, later)| Op::Sign {
                pull, next_base, right_tree, pass, later,
            }
        ),
        2 => (0..8usize).prop_map(|which| Op::Replay { which }),
        1 => rules(),
        2 => pull.clone().prop_map(|pull| Op::Close { pull }),
        1 => pull.clone().prop_map(|pull| Op::Reopen { pull }),
        2 => pull.clone().prop_map(|pull| Op::Open { pull }),
        3 => pull.clone().prop_flat_map(merge_of),
        1 => pull.prop_map(|pull| Op::Read { pull }),
        1 => Just(Op::Restart),
    ]
}

fn sequence() -> impl Strategy<Value = Vec<Op>> {
    let part = prop_oneof![
        2 => op().prop_map(|op| vec![op]),
        1 => prepared_merge(),
    ];
    prop::collection::vec(part, 1..18).prop_map(|parts| parts.concat())
}

#[derive(Clone, Debug, PartialEq)]
enum State {
    Open,
    Closed,
    Merged(Landed),
}

struct Pull {
    number: i64,
    branch: String,
    head: Oid,
    state: State,
}

/// The forge was cut off during a merge and has not looked at it since.
struct Unsettled {
    pull: usize,
    /// Set if the base did move.
    landed: Option<Landed>,
}

struct Sent {
    body: Value,
    key: (Oid, Oid),
    result: (bool, bool, i64),
}

/// What a merge request must do.
enum Expect {
    Refuse(u16, &'static str),
    /// No answer was possible. The base did not move.
    CutOff,
    /// The base moves from `base` to a merge with `head`.
    Land {
        base: Oid,
        head: Oid,
        dies: Option<Dies>,
    },
}

/// One server with one repository, used for many sequences.
struct World {
    w: W,
    racer: Racer,
    signer: Signer,
    dev: String,
    policy: String,
    start: Oid,
    cases: Cell<usize>,
    /// What the sequences reached, so that a generator that stops reaching something is noticed.
    seen: RefCell<BTreeMap<&'static str, usize>>,
}

impl World {
    fn new() -> World {
        let policy = "1".repeat(64);
        let racer = Racer::new();
        let (w, signer, dev) = signed_world(with_server(racer.server()), &policy);
        let start = w.tip("main");
        World {
            w,
            racer,
            signer,
            dev,
            policy,
            start,
            cases: Cell::new(0),
            seen: RefCell::default(),
        }
    }

    /// The server's own startup repair of this repository.
    fn restart(&self) {
        let w = &self.w;
        let conn = scl_forge::db::connect(&w.s.dir).unwrap();
        let dir = w.s.dir.join("repos").join(format!("{}.git", w.id));
        scl_forge::pulls::reconcile_repo(&conn, &w.s.runner, &dir, w.id, 1_700_000_000).unwrap();
    }

    /// Remove what a failed sequence left, without the code under test: a failure that leaks into
    /// the next sequence cannot be shrunk.
    fn clean(&self) {
        let w = &self.w;
        w.git(&["update-ref", "refs/heads/main", self.start.as_str()]);
        let markers = ["for-each-ref", "--format=%(refname)", "refs/forge/merge"];
        for marker in w.git(&markers).lines() {
            w.git(&["update-ref", "-d", marker]);
        }
        let conn = scl_forge::db::connect(&w.s.dir).unwrap();
        let sql = "UPDATE merge_intents SET state = 'aborted' WHERE state = 'pending'";
        conn.execute(sql, []).unwrap();
    }

    fn run(&self, ops: &[Op]) -> Checked {
        self.cases.set(self.cases.get() + 1);
        self.clean();
        let mut case = Case::new(self)?;
        for (i, op) in ops.iter().enumerate() {
            case.step(*op)
                .and_then(|()| case.check())
                .map_err(|e| TestCaseError::fail(format!("event {i}, {op:?}: {e}")))?;
        }
        Ok(())
    }
}

struct Case<'a> {
    world: &'a World,
    commits: usize,
    /// The base branch: its commits since the start, newest last.
    main: Vec<Oid>,
    /// What [`Op::BaseForward`] makes of a base. Always the same commit, so that a base can return.
    next: BTreeMap<Oid, Oid>,
    /// Every commit with everything it contains, itself included.
    contains: BTreeMap<Oid, BTreeSet<Oid>>,
    pulls: Vec<Pull>,
    /// Merged pull requests that a later one from the same branch replaced.
    done: Vec<(i64, State)>,
    status_rule: bool,
    outdated_rule: bool,
    signed_rule: bool,
    statuses: BTreeMap<Oid, bool>,
    /// The newest accepted result per head and base: right tree, pass, issued.
    results: BTreeMap<(Oid, Oid), (bool, bool, i64)>,
    sent: Vec<Sent>,
    clock: i64,
    unsettled: Option<Unsettled>,
    /// Markers of finished merges that nobody could remove yet.
    stray_markers: usize,
}

impl<'a> Case<'a> {
    fn new(world: &'a World) -> Result<Case<'a>, TestCaseError> {
        let start = world.start.clone();
        let mut c = Case {
            world,
            commits: 0,
            main: vec![start.clone()],
            next: BTreeMap::new(),
            contains: BTreeMap::from([(start.clone(), BTreeSet::from([start.clone()]))]),
            pulls: Vec::new(),
            done: Vec::new(),
            status_rule: false,
            outdated_rule: false,
            signed_rule: true,
            statuses: BTreeMap::new(),
            results: BTreeMap::new(),
            sent: Vec::new(),
            clock: 1,
            unsettled: None,
            stray_markers: 0,
        };
        c.rules(false, false, true)?;
        for pull in 0..2 {
            let branch = format!("c{}-{pull}", world.cases.get());
            let head = c.commit_on(&start);
            c.set_branch(&branch, &head);
            let number = world.w.open(&branch, "main");
            c.pulls.push(Pull {
                number,
                branch,
                head,
                state: State::Open,
            });
        }
        c.check()?;
        Ok(c)
    }

    fn w(&self) -> &'a W {
        &self.world.w
    }

    fn saw(&self, what: &'static str) {
        *self.world.seen.borrow_mut().entry(what).or_insert(0) += 1;
    }

    fn tip(&self) -> Oid {
        self.main.last().unwrap().clone()
    }

    fn has(&self, commit: &Oid, other: &Oid) -> bool {
        self.contains[commit].contains(other)
    }

    fn unique(&mut self) -> String {
        self.commits += 1;
        format!("c{}-{}", self.world.cases.get(), self.commits)
    }

    fn know(&mut self, commit: &Oid, parents: &[&Oid]) {
        let mut all: BTreeSet<Oid> = parents
            .iter()
            .flat_map(|p| self.contains[*p].iter().cloned())
            .collect();
        all.insert(commit.clone());
        self.contains.insert(commit.clone(), all);
    }

    /// A commit on `parent` with one new file, on no branch yet.
    fn commit_on(&mut self, parent: &Oid) -> Oid {
        let name = self.unique();
        let n = name.len();
        let script = format!(
            "commit refs/scratch\nmark :1\ncommitter T <t@example.invalid> 1700000000 +0000\n\
             data {n}\n{name}\nfrom {parent}\nM 100644 inline {name}\ndata {n}\n{name}\n\nget-mark :1\n"
        );
        let args = ["fast-import", "--quiet", "--force"];
        let w = self.w();
        let oid = w.s.git(w.id, &args, Some(script.as_bytes()));
        self.know(&oid, &[parent]);
        oid
    }

    fn next_base(&mut self, base: &Oid) -> Oid {
        if let Some(next) = self.next.get(base) {
            return next.clone();
        }
        let next = self.commit_on(base);
        self.next.insert(base.clone(), next.clone());
        next
    }

    fn set_branch(&self, branch: &str, to: &Oid) {
        self.w()
            .git(&["update-ref", &format!("refs/heads/{branch}"), to]);
    }

    fn merge_tree(&self, base: &Oid, head: &Oid) -> String {
        self.w().git(&["merge-tree", "--write-tree", base, head])
    }

    fn rules(&mut self, status: bool, outdated: bool, signed: bool) -> Checked {
        let pin = json!({"context": "ci", "signer": self.world.signer.key(),
            "policy": self.world.policy});
        let body = json!({
            "enable_status_check": status,
            "status_check_contexts": ["build"],
            "block_on_outdated_branch": outdated,
            "sc_signed_checks": if signed { json!([pin]) } else { json!([]) },
        });
        let r = self
            .w()
            .api("PATCH", "/branch_protections/main", Some(body));
        prop_assert_eq!(r.status, 200, "{}", r.msg());
        (self.status_rule, self.outdated_rule, self.signed_rule) = (status, outdated, signed);
        Ok(())
    }

    fn send(&mut self, which: usize) -> Checked {
        let Some(Sent { body, key, result }) = self.sent.get(which) else {
            return Ok(());
        };
        let r = self
            .w()
            .as_(&self.world.dev, "POST", "/sc/checks", Some(body.clone()));
        let newer = self.results.get(key).is_none_or(|old| result.2 > old.2);
        let want = match (self.signed_rule, newer) {
            (false, _) => 422,
            (true, false) => 409,
            (true, true) => 201,
        };
        prop_assert_eq!(r.status, want, "{}", r.msg());
        if want == 201 {
            self.results.insert(key.clone(), *result);
        } else if want == 409 {
            self.saw("an old result was refused");
        }
        Ok(())
    }

    /// What the forge must find out about a merge it was cut off from: the base tells. Whether it
    /// had landed.
    fn settle(&mut self) -> bool {
        let Some(u) = self.unsettled.take() else {
            return false;
        };
        match u.landed {
            Some(merge) if self.has(&self.tip(), &merge[0]) => {
                self.pulls[u.pull].state = State::Merged(merge);
                self.saw("recovered a merge that had landed");
                return true;
            }
            Some(_) => self.saw("gave up a merge that was taken off the base"),
            None => self.saw("gave up a merge that had not landed"),
        }
        false
    }

    fn step(&mut self, op: Op) -> Checked {
        match op {
            Op::Push { pull } => {
                let head = self.pulls[pull].head.clone();
                let new = self.commit_on(&head);
                self.set_branch(&self.pulls[pull].branch, &new);
                self.pulls[pull].head = new;
            }
            Op::Update { pull, rebase } => {
                let (base, head) = (self.tip(), self.pulls[pull].head.clone());
                let tree = self.merge_tree(&base, &head);
                let mut args = vec!["commit-tree", &tree, "-p", &base];
                let mut parents = vec![&base];
                if !rebase {
                    args.extend(["-p", &head]);
                    parents.push(&head);
                }
                let name = self.unique();
                let w = self.w();
                let new = w.s.git(w.id, &args, Some(name.as_bytes()));
                self.know(&new, &parents);
                self.set_branch(&self.pulls[pull].branch, &new);
                self.pulls[pull].head = new;
            }
            Op::BaseForward => {
                let next = self.next_base(&self.tip());
                self.set_branch("main", &next);
                self.main.push(next);
            }
            Op::BaseBack => {
                if self.main.len() > 1 {
                    self.main.pop();
                    self.set_branch("main", &self.tip());
                }
            }
            Op::Status { pull, pass } => {
                let head = self.pulls[pull].head.clone();
                let state = if pass { "success" } else { "failure" };
                let body = json!({"state": state, "context": "build"});
                let path = format!("/statuses/{head}");
                let r = self.w().api("POST", &path, Some(body));
                prop_assert_eq!(r.status, 201, "{}", r.msg());
                self.statuses.insert(head, pass);
            }
            Op::Sign {
                pull,
                next_base,
                right_tree,
                pass,
                later,
            } => {
                let mut base = self.tip();
                if next_base {
                    base = self.next_base(&base);
                }
                let head = self.pulls[pull].head.clone();
                let tree = if right_tree {
                    self.merge_tree(&base, &head)
                } else {
                    "0".repeat(40)
                };
                self.clock += i64::from(later);
                let state = if pass { "success" } else { "failure" };
                let result = json!({"head": head, "base": base, "tree": tree, "context": "ci",
                    "policy": self.world.policy, "state": state, "issued": self.clock});
                self.sent.push(Sent {
                    body: self.world.signer.sign(REPO, &result),
                    key: (head, base),
                    result: (right_tree, pass, self.clock),
                });
                self.send(self.sent.len() - 1)?;
            }
            Op::Replay { which } => self.send(which)?,
            Op::Rules {
                status,
                outdated,
                signed,
            } => self.rules(status, outdated, signed)?,
            Op::Close { pull } | Op::Reopen { pull } => {
                let close = matches!(op, Op::Close { .. });
                self.settle();
                let body = json!({"state": if close { "closed" } else { "open" }});
                let path = format!("/pulls/{}", self.pulls[pull].number);
                let r = self.w().api("PATCH", &path, Some(body));
                let merged = matches!(self.pulls[pull].state, State::Merged(_));
                prop_assert_eq!(r.status, if merged { 422 } else { 201 }, "{}", r.msg());
                if !merged {
                    self.pulls[pull].state = if close { State::Closed } else { State::Open };
                }
            }
            Op::Open { pull } => {
                if matches!(self.pulls[pull].state, State::Merged(_)) {
                    self.settle();
                    let number = self.w().open(&self.pulls[pull].branch, "main");
                    let p = &mut self.pulls[pull];
                    let old = std::mem::replace(&mut p.state, State::Open);
                    self.done.push((p.number, old));
                    p.number = number;
                }
            }
            Op::Merge { pull, moves, dies } => self.merge(pull, moves, dies)?,
            Op::Read { pull } => {
                self.settle();
                let path = format!("/pulls/{}", self.pulls[pull].number);
                let r = self.w().api("GET", &path, None);
                prop_assert_eq!(r.status, 200, "{}", r.msg());
                let merged = matches!(self.pulls[pull].state, State::Merged(_));
                prop_assert_eq!(&r.json()["merged"], &json!(merged));
            }
            Op::Restart => {
                self.settle();
                self.stray_markers = 0;
                self.world.restart();
            }
        }
        Ok(())
    }

    /// The rules for one round of a merge request, in the order the forge names them.
    fn refusal(&self, head: &Oid, base: &Oid) -> Option<(u16, &'static str)> {
        if self.has(base, head) {
            return Some((405, "Please try again later"));
        }
        if self.status_rule && self.statuses.get(head) != Some(&true) {
            return Some((405, "Not all required status checks successful"));
        }
        if self.outdated_rule && !self.has(head, base) {
            return Some((405, "The head branch is behind the base branch"));
        }
        if self.signed_rule {
            return match self.results.get(&(head.clone(), base.clone())) {
                None => Some((405, "has no result from its signer")),
                Some((false, ..)) => Some((405, "was signed for another tree")),
                Some((true, false, _)) => Some((405, "did not succeed")),
                Some((true, true, _)) => None,
            };
        }
        None
    }

    /// Work out what the request must do. The moves that happen are taken from `moves`.
    fn expect(
        &mut self,
        pull: usize,
        moves: &mut std::collections::VecDeque<(Move, Oid)>,
        dies: Option<Dies>,
    ) -> Expect {
        // Recovering a merge writes a marker too, and then that is when Git stops.
        let dead = self.settle() && dies == Some(Dies::AfterMarker);
        self.stray_markers += usize::from(dead);
        match self.pulls[pull].state {
            State::Merged(_) => return Expect::Refuse(405, "The PR is already merged"),
            State::Closed => return Expect::Refuse(404, ""),
            State::Open if dead => return Expect::CutOff,
            State::Open => {}
        }
        for _ in 0..3 {
            let (base, head) = (self.tip(), self.pulls[pull].head.clone());
            if let Some((status, why)) = self.refusal(&head, &base) {
                return Expect::Refuse(status, why);
            }
            match moves.pop_front() {
                Some((Move::Forward, to)) => self.main.push(to),
                Some((Move::Back, _)) => drop(self.main.pop()),
                Some((Move::Head, to)) => self.pulls[pull].head = to,
                None => {}
            }
            if base == self.tip() && head == self.pulls[pull].head {
                if dies == Some(Dies::BeforeBase) {
                    self.unsettled = Some(Unsettled { pull, landed: None });
                    return Expect::CutOff;
                }
                return Expect::Land { base, head, dies };
            }
            if head != self.pulls[pull].head {
                return Expect::Refuse(409, "head out of date");
            }
        }
        Expect::Refuse(405, "Please try again later")
    }

    fn merge(&mut self, pull: usize, moves: [Option<Move>; 3], dies: Option<Dies>) -> Checked {
        // Prepare the moves for Git, as if all of them happened.
        let file = |name: &str| self.world.racer.0.join(format!("racer.{name}"));
        let (mut main, mut head) = (self.main.clone(), self.pulls[pull].head.clone());
        let branch = self.pulls[pull].branch.clone();
        let mut prepared = std::collections::VecDeque::new();
        let mut files = Vec::new();
        for m in moves.into_iter().map_while(|m| m) {
            let base = main.last().unwrap().clone();
            let (name, new, old) = match m {
                Move::Forward => {
                    let next = self.next_base(&base);
                    main.push(next.clone());
                    ("main", next, base)
                }
                Move::Back => {
                    if main.len() == 1 {
                        break;
                    }
                    main.pop();
                    ("main", main.last().unwrap().clone(), base)
                }
                Move::Head => {
                    let new = self.commit_on(&head);
                    let old = std::mem::replace(&mut head, new.clone());
                    (branch.as_str(), new, old)
                }
            };
            files.push(file(&(files.len() + 1).to_string()));
            std::fs::write(files.last().unwrap(), format!("{name} {new} {old}\n")).unwrap();
            prepared.push_back((m, new));
        }
        let dying = dies.map(|d| {
            file(match d {
                Dies::BeforeBase => "before-base",
                Dies::AfterBase => "after-base",
                Dies::AfterMarker => "after-marker",
            })
        });
        if let Some(f) = &dying {
            std::fs::write(f, "").unwrap();
        }

        let number = self.pulls[pull].number;
        let r = self.w().merge(number, json!({"Do": "merge"}));
        let happened = files
            .iter()
            .filter(|f| std::fs::read_to_string(f).unwrap().is_empty())
            .count();
        for f in files.iter().chain(&dying).chain([&file("dead")]) {
            let _ = std::fs::remove_file(f);
        }

        let planned = prepared.len();
        let expect = self.expect(pull, &mut prepared, dies);
        prop_assert_eq!(
            happened,
            planned - prepared.len(),
            "moves, got {}",
            r.status
        );
        match expect {
            Expect::Refuse(status, why) => {
                self.saw(if why.is_empty() { "closed" } else { why });
                let msg = if r.raw.is_empty() {
                    String::new()
                } else {
                    r.msg()
                };
                prop_assert!(
                    r.status == status && msg.contains(why),
                    "wanted {status} {why:?}, got {} {msg:?}",
                    r.status
                );
            }
            Expect::CutOff => {
                prop_assert!(r.status >= 500, "answered {} without Git", r.status);
            }
            Expect::Land { base, head, dies } => {
                let merge = self.w().tip("main");
                let show = ["show", "-s", "--format=%P %T", &merge];
                let tree = self.merge_tree(&base, &head);
                prop_assert_eq!(
                    self.w().git(&show),
                    format!("{base} {head} {tree}"),
                    "what landed, answer {}",
                    r.status
                );
                self.know(&merge, &[&base, &head]);
                self.main.push(merge.clone());
                let merge = [merge, base, head];
                if dies == Some(Dies::AfterBase) {
                    prop_assert!(r.status >= 500, "answered {} without Git", r.status);
                    let landed = Some(merge);
                    self.unsettled = Some(Unsettled { pull, landed });
                } else {
                    prop_assert_eq!(r.status, 200, "{}", r.msg());
                    self.pulls[pull].state = State::Merged(merge);
                    self.stray_markers += usize::from(dies.is_some());
                    self.saw(if happened > 0 {
                        "merged on a retry"
                    } else {
                        "merged"
                    });
                }
            }
        }
        Ok(())
    }

    /// The server's branches, pull requests and journal, straight from its files: asking the server
    /// could make it tidy up first.
    fn check(&self) -> Checked {
        let w = self.w();
        let refs = w.git(&[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/heads",
            "refs/forge/merge",
        ]);
        let has = |branch: &str, oid: &Oid| {
            let want = format!("refs/heads/{branch} {oid}");
            refs.lines().any(|l| l == want)
        };
        prop_assert!(has("main", &self.tip()), "the base is not where it must be");
        for p in &self.pulls {
            prop_assert!(has(&p.branch, &p.head), "the forge moved a head branch");
        }
        let markers = refs
            .lines()
            .filter(|l| l.starts_with("refs/forge/"))
            .count();
        prop_assert_eq!(markers, self.stray_markers, "markers");

        let conn = scl_forge::db::connect(&w.s.dir).unwrap();
        prop_assert_eq!(
            scl_forge::merges::has_pending(&conn, w.id),
            self.unsettled.is_some(),
            "an unsettled merge in the journal"
        );
        let sql = "SELECT state, merge_commit_sha, base_sha, final_head_sha FROM pulls \
                   WHERE repo_id = ?1 AND number = ?2";
        let mut find = conn.prepare(sql).unwrap();
        let now = self.pulls.iter().map(|p| (p.number, &p.state));
        for (number, want) in now.chain(self.done.iter().map(|(n, s)| (*n, s))) {
            let got = find
                .query_row([w.id, number], |r| {
                    Ok(match r.get::<_, String>(0)?.as_str() {
                        "open" => State::Open,
                        "closed" => State::Closed,
                        _ => State::Merged([r.get(1)?, r.get(2)?, r.get(3)?]),
                    })
                })
                .unwrap();
            prop_assert_eq!(&got, want, "pull request {}", number);
        }
        Ok(())
    }
}

/// Everything the generated sequences must reach. Without this they could pass by doing nothing.
const REACHED: [&str; 15] = [
    "merged",
    "merged on a retry",
    "recovered a merge that had landed",
    "gave up a merge that was taken off the base",
    "gave up a merge that had not landed",
    "an old result was refused",
    "closed",
    "The PR is already merged",
    "Please try again later",
    "Not all required status checks successful",
    "The head branch is behind the base branch",
    "has no result from its signer",
    "was signed for another tree",
    "did not succeed",
    "head out of date",
];

/// The same sequences in every run, so that a pull request fails only for what it changed. The
/// nightly run sets `PROPTEST_RNG_SEED` and `PROPTEST_CASES` to try others.
pub fn generated() {
    const WORKERS: u32 = 4;
    let mut config = ProptestConfig {
        failure_persistence: None,
        max_shrink_iters: 10_000,
        max_shrink_time: 120_000,
        ..ProptestConfig::default()
    };
    let seed = match config.rng_seed {
        RngSeed::Fixed(seed) => seed,
        RngSeed::Random => 1,
    };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = 60;
    }
    config.cases = config.cases.div_ceil(WORKERS);
    let (config, mut seen) = (&config, BTreeMap::new());
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|i| {
                scope.spawn(move || {
                    let mut config = config.clone();
                    config.rng_seed = RngSeed::Fixed(seed.wrapping_add(u64::from(i) << 32));
                    let world = World::new();
                    match TestRunner::new(config).run(&sequence(), |ops| world.run(&ops)) {
                        Ok(()) => world.seen.take(),
                        Err(TestError::Fail(why, ops)) => {
                            panic!("{why}\nAdd this to COUNTEREXAMPLES:\n    (\"...\", &{ops:?}),")
                        }
                        Err(e) => panic!("{e}"),
                    }
                })
            })
            .collect();
        for worker in workers {
            let found = worker
                .join()
                .unwrap_or_else(|e| std::panic::resume_unwind(e));
            for (what, n) in found {
                *seen.entry(what).or_insert(0) += n;
            }
        }
    });
    eprintln!("seed {seed}: {seen:#?}");
    for what in REACHED {
        assert!(
            seen.contains_key(what),
            "no sequence reached {what:?}: {seen:?}"
        );
    }
}

pub fn replay_counterexamples() {
    let world = World::new();
    for (what, ops) in COUNTEREXAMPLES {
        world.run(ops).unwrap_or_else(|e| panic!("{what}: {e}"));
    }
}
