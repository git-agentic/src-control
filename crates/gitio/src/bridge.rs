//! System-git mirror bridge (P18, ADR-0028): the spawned `git` binary is
//! TRANSPORT ONLY — it moves bytes between a local bare mirror and the
//! network. The one exception is [`fetch_candidate`], which must merge exactly
//! as `sc-forge` does. All object translation stays in-process (import/export in this
//! crate). Auth is entirely git's (ssh-agent, credential helpers); its
//! stderr passes through so failures read like git's own.

use anyhow::Context;
use std::path::{Path, PathBuf};
use std::process::Command;

/// True for URL forms that need the network bridge: https/http, scp-style
/// (`git@host:path`), ssh://, and file:// (bridged too, so tests and demos
/// drive the real transport code hermetically). Everything else is a local
/// path handled by the existing P10 direct machinery.
pub fn is_network_git_url(url: &str) -> bool {
    if url.starts_with("https://")
        || url.starts_with("http://")
        || url.starts_with("ssh://")
        || url.starts_with("file://")
    {
        return true;
    }
    // scp-style: user@host:path — an '@' and a ':' before any '/'.
    matches!(
        (url.find('@'), url.find(':'), url.find('/')),
        (Some(a), Some(c), slash) if a < c && slash.is_none_or(|s| c < s)
    )
}

fn git_command(dir: &Path, args: &[&str]) -> (String, Command) {
    let prog = std::env::var("SC_GIT").unwrap_or_else(|_| "git".to_string());
    let mut cmd = Command::new(&prog);
    cmd.current_dir(dir).args(args);
    (prog, cmd)
}

fn spawn_error(prog: &str, e: std::io::Error) -> anyhow::Error {
    match e.kind() {
        std::io::ErrorKind::NotFound => anyhow::anyhow!(
            "'{prog}' not found — network Git remotes require the git binary on PATH \
             (or set SC_GIT to point at one)"
        ),
        _ => anyhow::anyhow!("spawning '{prog}': {e}"),
    }
}

fn exit_error(prog: &str, args: &[&str], status: std::process::ExitStatus) -> anyhow::Error {
    anyhow::anyhow!(
        "{prog} {} failed (exit {})",
        args.join(" "),
        status.code().unwrap_or(-1)
    )
}

/// Spawn git with stderr inherited (auth prompts/errors reach the user
/// verbatim). Non-zero exit or a missing binary become clear errors.
fn run_git(dir: &Path, args: &[&str]) -> anyhow::Result<()> {
    let (prog, mut cmd) = git_command(dir, args);
    let status = cmd
        .stdout(std::process::Stdio::null())
        .status()
        .map_err(|e| spawn_error(&prog, e))?;
    if !status.success() {
        return Err(exit_error(&prog, args, status));
    }
    Ok(())
}

/// As `run_git`, but captures stdout (for rev-parse / ls-remote parsing).
fn run_git_capture(dir: &Path, args: &[&str]) -> anyhow::Result<String> {
    let (prog, cmd) = git_command(dir, args);
    capture(&prog, cmd, args)
}

fn capture(prog: &str, mut cmd: Command, args: &[&str]) -> anyhow::Result<String> {
    let out = cmd.output().map_err(|e| spawn_error(prog, e))?;
    if !out.status.success() {
        std::io::Write::write_all(&mut std::io::stderr(), &out.stderr).ok();
        return Err(exit_error(prog, args, out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Create (or open) the bare mirror for `url`, (re-)pinning its `origin`.
/// Idempotent; deleting the dir is always safe (next call recreates it).
pub fn ensure_mirror(mirror_dir: &Path, url: &str) -> anyhow::Result<PathBuf> {
    if !mirror_dir.join("HEAD").exists() {
        std::fs::create_dir_all(mirror_dir)?;
        run_git(mirror_dir, &["init", "--bare", "--quiet", "."])?;
        run_git(mirror_dir, &["remote", "add", "origin", url])?;
    } else {
        run_git(mirror_dir, &["remote", "set-url", "origin", url])?;
    }
    Ok(mirror_dir.to_path_buf())
}

/// Sync the mirror's heads from the network. The `+` refspec force-updates:
/// mirror heads are cache (a post-push mirror head that the remote later
/// rejected self-heals here), and `--prune` drops deleted branches.
pub fn mirror_fetch(mirror: &Path) -> anyhow::Result<()> {
    run_git(
        mirror,
        &[
            "fetch",
            "--prune",
            "--quiet",
            "origin",
            "+refs/heads/*:refs/heads/*",
        ],
    )
}

/// Push one branch of the mirror up to the network remote. Non-ff rejections
/// come back as git's own error text.
pub fn mirror_push(mirror: &Path, branch: &str) -> anyhow::Result<()> {
    let spec = format!("refs/heads/{branch}:refs/heads/{branch}");
    run_git(mirror, &["push", "--quiet", "origin", &spec])
}

/// The remote's default branch (`HEAD` symref), e.g. "main".
pub fn remote_default_branch(mirror: &Path) -> anyhow::Result<String> {
    let out = run_git_capture(mirror, &["ls-remote", "--symref", "origin", "HEAD"])?;
    // First line: "ref: refs/heads/<name>\tHEAD"
    out.lines()
        .find_map(|l| l.strip_prefix("ref: refs/heads/"))
        .and_then(|rest| rest.split_whitespace().next())
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("could not determine the remote's default branch (ls-remote --symref gave no HEAD symref)"))
}

/// The branch names `sc-forge` allows (its `refname.rs`, which this crate cannot link). Git's messages
/// print a name as it is, so one with control characters must not get that far.
fn valid_branch(name: &str) -> bool {
    name.len() <= 255
        && name != "@"
        && !name.starts_with('-')
        && !name.chars().any(char::is_control)
        && gix::validate::reference::branch_name(format!("refs/heads/{name}").as_str().into())
            .is_ok()
}

/// The merge a pull request would make: both branch tips and the tree Git builds from them.
pub struct Candidate {
    pub base: String,
    pub head: String,
    pub tree: String,
}

/// Fetch two branches into a new bare repository at the existing empty directory `dir` and merge
/// them there, the way `sc-forge` does. What the branches hold is hostile, so Git gets an
/// environment and configuration made here and nothing from the caller's. Only the fetch sees the token.
pub fn fetch_candidate(
    dir: &Path,
    url: &str,
    token: &str,
    base: &str,
    head: &str,
) -> anyhow::Result<Candidate> {
    for name in [base, head] {
        anyhow::ensure!(
            valid_branch(name),
            "the forge named the invalid branch {name:?}"
        );
    }
    let scheme = url.split("://").next().unwrap_or_default();
    let allow = format!("protocol.{scheme}.allow");
    let header = format!("Authorization: token {token}");
    let git = |args: &[&str], secret: &[(&str, &str)]| -> anyhow::Result<String> {
        let (prog, mut cmd) = git_command(dir, args);
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("LC_ALL", "C")
            .env("GIT_DIR", dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_TERMINAL_PROMPT", "0");
        let config = [
            ("core.hooksPath", "/dev/null"),
            ("maintenance.auto", "false"),
            ("fetch.fsckObjects", "true"),
            ("http.followRedirects", "false"),
            ("http.lowSpeedLimit", "1"),
            ("http.lowSpeedTime", "60"),
            ("protocol.allow", "never"),
            (&allow, "always"),
        ];
        let config = config.iter().chain(secret);
        cmd.env("GIT_CONFIG_COUNT", config.clone().count().to_string());
        for (i, (key, value)) in config.enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{i}"), key)
                .env(format!("GIT_CONFIG_VALUE_{i}"), value);
        }
        capture(&prog, cmd, args)
    };
    git(&["init", "--bare", "--quiet", "--template="], &[])?;
    let refspecs = [
        format!("+refs/heads/{base}:refs/sc/base"),
        format!("+refs/heads/{head}:refs/sc/head"),
    ];
    git(
        &[
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            url,
            &refspecs[0],
            &refspecs[1],
        ],
        &[("http.extraHeader", &header)],
    )?;
    // shortcut: neither total size nor time is bounded here, so the host limits both. Add a watchdog
    // like `objio::GitBucket`'s when one signer serves forges it does not trust.
    let tips = git(&["rev-parse", "refs/sc/base", "refs/sc/head"], &[])?;
    let (base, head) = tips.trim().split_once('\n').context("expected two tips")?;
    let tree = git(
        &[
            "merge-tree",
            "--write-tree",
            "--no-messages",
            "--end-of-options",
            base,
            head,
        ],
        &[],
    )
    .context("the branches do not merge cleanly")?;
    Ok(Candidate {
        base: base.into(),
        head: head.into(),
        tree: tree.trim().into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    static GIT_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn tmp(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("scl-bridge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn classifies_network_git_urls() {
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        for u in [
            "https://github.com/org/repo.git",
            "http://host/repo.git",
            "git@github.com:org/repo.git",
            "ssh://git@github.com/org/repo.git",
        ] {
            assert!(is_network_git_url(u), "{u} must classify as network");
        }
        for u in [
            "/abs/path/repo.git",
            "../rel/repo.git",
            "repo.git",
            "C:repo",
        ] {
            assert!(!is_network_git_url(u), "{u} must classify as local");
        }
        // file:// is handled by the bridge (real-git transport) so demos/tests
        // exercise the genuine code path without a network.
        assert!(is_network_git_url("file:///tmp/hub.git"));
    }

    #[test]
    fn ensure_mirror_creates_bare_repo_pinned_to_url() {
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root = tmp("ensure");
        // A real local bare repo as the "network" origin, via file://.
        let hub = root.join("hub.git");
        run_git(
            std::path::Path::new("."),
            // `-b main` pins the hub's default branch regardless of the
            // machine's `init.defaultBranch`. Without it, a runner defaulting
            // to `master` (CI's ubuntu image does) leaves the hub's HEAD
            // dangling once only `main` is pushed, so `ls-remote --symref
            // HEAD` shows no symref and `remote_default_branch` fails — a
            // CI-only flake masked on dev machines configured to `main`.
            &["init", "--bare", "-b", "main", hub.to_str().unwrap()],
        )
        .unwrap();
        let url = format!("file://{}", hub.display());

        let mirror_dir = root.join("mirror.git");
        let mirror = ensure_mirror(&mirror_dir, &url).unwrap();
        assert!(mirror.join("HEAD").exists(), "must be a bare git repo");
        // Idempotent + re-pins the URL.
        let mirror2 = ensure_mirror(&mirror_dir, &url).unwrap();
        assert_eq!(mirror, mirror2);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fetch_and_push_round_trip_through_mirror() {
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root = tmp("roundtrip");
        let hub = root.join("hub.git");
        run_git(
            std::path::Path::new("."),
            // `-b main` pins the hub's default branch regardless of the
            // machine's `init.defaultBranch`. Without it, a runner defaulting
            // to `master` (CI's ubuntu image does) leaves the hub's HEAD
            // dangling once only `main` is pushed, so `ls-remote --symref
            // HEAD` shows no symref and `remote_default_branch` fails — a
            // CI-only flake masked on dev machines configured to `main`.
            &["init", "--bare", "-b", "main", hub.to_str().unwrap()],
        )
        .unwrap();
        // Seed the hub with one commit via a scratch worktree.
        let seed = root.join("seed");
        run_git(
            std::path::Path::new("."),
            &["init", "-b", "main", seed.to_str().unwrap()],
        )
        .unwrap();
        std::fs::write(seed.join("a.txt"), "hello").unwrap();
        run_git(&seed, &["add", "."]).unwrap();
        run_git(
            &seed,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-m",
                "seed",
            ],
        )
        .unwrap();
        run_git(
            &seed,
            &["push", &format!("file://{}", hub.display()), "main"],
        )
        .unwrap();

        let url = format!("file://{}", hub.display());
        let mirror = ensure_mirror(&root.join("mirror.git"), &url).unwrap();
        mirror_fetch(&mirror).unwrap();
        // The mirror now has the hub's head.
        let out = run_git_capture(&mirror, &["rev-parse", "refs/heads/main"]).unwrap();
        assert_eq!(out.trim().len(), 40, "mirror must have refs/heads/main");
        assert_eq!(remote_default_branch(&mirror).unwrap(), "main");

        // Write a second commit into the MIRROR's head (simulating P10 export),
        // push it up, and see it on the hub.
        let seed2 = root.join("seed2");
        // `-b main` checks out the mirror's `main` explicitly. The mirror
        // (created by production `ensure_mirror`, deliberately not pinned)
        // keeps a HEAD following the machine default, so a plain clone under
        // a `master`-defaulting runner would land seed2 on an unborn
        // `master` and the `push origin main` below would have no `main` to
        // push — the same CI-only class as the hub `-b main` above.
        run_git(
            std::path::Path::new("."),
            &[
                "clone",
                "-b",
                "main",
                mirror.to_str().unwrap(),
                seed2.to_str().unwrap(),
            ],
        )
        .unwrap();
        std::fs::write(seed2.join("b.txt"), "world").unwrap();
        run_git(&seed2, &["add", "."]).unwrap();
        run_git(
            &seed2,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-m",
                "two",
            ],
        )
        .unwrap();
        run_git(&seed2, &["push", "origin", "main"]).unwrap();
        mirror_push(&mirror, "main").unwrap();
        let hub_tip = run_git_capture(&hub, &["rev-parse", "refs/heads/main"]).unwrap();
        let mirror_tip = run_git_capture(&mirror, &["rev-parse", "refs/heads/main"]).unwrap();
        assert_eq!(
            hub_tip, mirror_tip,
            "push must land the mirror head on the hub"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_branch_names_the_forge_allows_reach_git() {
        for ok in ["main", "feat/x", "release-1.2", "ünï", "x_y", "lower/HEAD"] {
            assert!(valid_branch(ok), "{ok}");
        }
        for bad in [
            "",
            "-x",
            "/a",
            "a/",
            "a//b",
            "a..b",
            "main~1",
            "main^",
            "HEAD:path",
            "a b",
            "a\tb",
            "a\nb",
            "a\0b",
            "a?b",
            "a*b",
            "a[b",
            "a\\b",
            "a@{u}",
            "@",
            "HEAD",
            ".hidden",
            "a/.hidden",
            "x.lock",
            "a/x.lock",
            "a.",
            "a\x1b[31m",
            "a\u{9b}31m",
        ] {
            assert!(!valid_branch(bad), "{bad:?}");
        }
        assert!(valid_branch(&"x".repeat(255)) && !valid_branch(&"x".repeat(256)));
        let none = Path::new("/nonexistent");
        for (base, head) in [("main", "a\x1b[31m"), ("a\x1b[31m", "main")] {
            let error = fetch_candidate(none, "https://host.invalid/o/r.git", "t", base, head)
                .err()
                .unwrap()
                .to_string();
            assert!(
                error.contains("invalid branch") && !error.contains('\x1b'),
                "{error:?}"
            );
        }
    }

    /// The signer's Git follows nothing but its arguments, and only the named server gets the token.
    #[cfg(unix)]
    #[test]
    fn a_candidate_fetch_ignores_the_user_and_follows_nothing() {
        use std::io::{Read, Write};
        use std::os::unix::fs::PermissionsExt;
        // The run below that has the hostile environment. Other tests must not see it.
        if let (Ok(url), Ok(dir)) = (std::env::var("SC_TEST_URL"), std::env::var("SC_TEST_DIR")) {
            let got = fetch_candidate(Path::new(&dir), &url, "sesame", "main", "side");
            println!("fetched {}", got.unwrap().head);
            return;
        }
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root = tmp("candidate");
        let here = Path::new(".");
        let hub = |name: &str| {
            let work = root.join(format!("{name}-work"));
            run_git(here, &["init", "-q", "-b", "main", work.to_str().unwrap()]).unwrap();
            for (branch, file) in [("main", "a"), ("side", name)] {
                run_git(&work, &["checkout", "-q", "-B", branch]).unwrap();
                std::fs::write(work.join(file), name).unwrap();
                run_git(&work, &["add", "-A"]).unwrap();
                let who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
                let commit = ["commit", "-q", "-m", name];
                run_git(&work, &[&who[..], &commit[..]].concat()).unwrap();
            }
            let tip = run_git_capture(&work, &["rev-parse", "side"]).unwrap();
            (
                format!("file://{}", work.display()),
                tip.trim().to_string(),
                work,
            )
        };
        let (url, head, work) = hub("real");
        let (other, _, _) = hub("other");
        let fetch = |name: &str, url: &str, head: &str| {
            let dir = root.join(name);
            std::fs::create_dir(&dir).unwrap();
            fetch_candidate(&dir, url, "sesame", "main", head)
        };

        // A user's configuration that swaps the repository and runs a program, and a Git variable.
        let (home, hooks) = (root.join("home"), root.join("hooks"));
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir(&hooks).unwrap();
        let (ran, trace) = (root.join("hook-ran"), root.join("trace"));
        let hook = hooks.join("reference-transaction");
        std::fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = format!(
            "[core]\n\thooksPath = {}\n[url \"{other}\"]\n\tinsteadOf = {url}\n",
            hooks.display()
        );
        std::fs::write(home.join(".gitconfig"), config).unwrap();
        let dir = root.join("user");
        std::fs::create_dir(&dir).unwrap();
        let name = "bridge::tests::a_candidate_fetch_ignores_the_user_and_follows_nothing";
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env("HOME", &home)
            .env("GIT_TRACE", &trace)
            .env("SC_TEST_URL", &url)
            .env("SC_TEST_DIR", &dir)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(&format!("fetched {head}")), "{out:?}");
        assert!(!ran.exists() && !trace.exists());

        // Only the scheme of the URL is allowed, so a bare path is no way around it.
        assert!(fetch("path", work.to_str().unwrap(), "side").is_err());

        // An object Git's own check refuses: the time has a leading zero.
        let tree = run_git_capture(&work, &["rev-parse", "side^{tree}"]).unwrap();
        let broken = root.join("broken");
        let who = "t <t@example.invalid> 0123456789 +0000";
        let parent = run_git_capture(&work, &["rev-parse", "main"]).unwrap();
        let text = format!("tree {tree}parent {parent}author {who}\ncommitter {who}\n\nbroken\n");
        std::fs::write(&broken, text).unwrap();
        let object = ["hash-object", "-t", "commit", "-w", "--literally"];
        let id = run_git_capture(&work, &[&object[..], &[broken.to_str().unwrap()]].concat());
        run_git(
            &work,
            &["update-ref", "refs/heads/broken", id.unwrap().trim()],
        )
        .unwrap();
        let error = fetch("broken-fetch", &url, "broken").err().unwrap();
        assert!(error.to_string().contains(" fetch "), "{error}");

        // A server that redirects: it was given the token, the place it names must not be.
        let (front, back) = (
            std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
            std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        );
        let front_url = format!("http://{}/o/r.git", front.local_addr().unwrap());
        let target = format!("http://{}/o/r.git", back.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut c, _) = front.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") && c.read(&mut byte).unwrap() == 1 {
                request.push(byte[0]);
            }
            let to = format!("{target}/info/refs?service=git-upload-pack");
            write!(c, "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            String::from_utf8(request).unwrap()
        });
        // Answer and close, so that a fetch that does follow ends at once.
        back.set_nonblocking(true).unwrap();
        let (done, stop) = std::sync::mpsc::channel::<()>();
        let listener = std::thread::spawn(move || loop {
            if back.accept().is_ok() {
                return true;
            }
            let wait = std::time::Duration::from_millis(5);
            if stop.recv_timeout(wait) != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                return back.accept().is_ok();
            }
        });
        assert!(fetch("redirect", &front_url, "side").is_err());
        drop(done);
        let request = server.join().unwrap().to_lowercase();
        assert!(request.contains("authorization: token sesame"), "{request}");
        assert!(!listener.join().unwrap(), "the redirect was followed");
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }

    // The shim is a /bin/sh script made executable with a mode bit: unix only.
    #[cfg(unix)]
    #[test]
    fn sc_git_override_and_missing_binary_error() {
        let _g = GIT_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let root = tmp("scgit");
        // A shim that always fails with a recognizable message.
        let shim = root.join("git-shim.sh");
        std::fs::write(&shim, "#!/bin/sh\necho 'shim: refusing' >&2\nexit 7\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();

        // SAFETY-of-test: env is process-global; keep the mutation scoped and
        // restore. (Mirror the SC_SSH test idiom in crates/repo — check
        // sync.rs/wire tests for the exact pattern used there and reuse it.)
        std::env::set_var("SC_GIT", shim.to_str().unwrap());
        let args = &["ls-remote", "origin"];
        let expected = format!("{} ls-remote origin failed (exit 7)", shim.display());
        assert_eq!(run_git(&root, args).unwrap_err().to_string(), expected);
        assert_eq!(
            run_git_capture(&root, args).unwrap_err().to_string(),
            expected
        );

        std::env::set_var("SC_GIT", root.join("no-such-binary").to_str().unwrap());
        let msg = run_git(&root, args).unwrap_err().to_string();
        assert!(msg.contains("not found") && msg.contains("SC_GIT"), "{msg}");
        assert_eq!(run_git_capture(&root, args).unwrap_err().to_string(), msg);
        std::env::remove_var("SC_GIT");
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!root.exists());
    }
}
