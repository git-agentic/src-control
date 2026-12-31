//! Named, concurrently open `sc ws` sessions through the real binary
//! (ADR-0056): addressing by `--session`, independent harvests with first-wins
//! ordering, and `sc ws run` not holding the repo lock while its command runs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SC: &str = env!("CARGO_BIN_EXE_sc");

fn sc(dir: &Path, args: &[&str]) -> Output {
    Command::new(SC)
        .args(args)
        .current_dir(dir)
        .env_remove("SC_AUTHOR")
        .output()
        .expect("sc runs")
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let out = sc(dir, args);
    assert!(
        out.status.success(),
        "sc {args:?} failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The checkout dir of the single workspace `sc ws fork` printed.
fn forked_dir(fork_out: &str) -> PathBuf {
    let line = fork_out.lines().nth(1).expect("one workspace line");
    PathBuf::from(line.split_whitespace().nth(1).expect("dir column"))
}

fn setup(tag: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("scl-cli-ws-sessions-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    ok(&root, &["init"]);
    std::fs::write(root.join("shared.txt"), "base\n").unwrap();
    ok(&root, &["commit", "-m", "base", "--author", "t"]);
    root
}

#[test]
fn two_named_sessions_fork_list_run_and_harvest_independently() {
    let root = setup("two");
    let a = forked_dir(&ok(&root, &["ws", "fork", "--agents", "1", "--name", "a"]));
    let b = forked_dir(&ok(&root, &["ws", "fork", "--agents", "1", "--name", "b"]));
    assert!(a.ends_with(".sc/ws-a/1") && b.ends_with(".sc/ws-b/1"));

    // A second session of the same name is refused; the first is untouched.
    let dup = sc(&root, &["ws", "fork", "--name", "a"]);
    assert!(!dup.status.success());
    assert!(String::from_utf8_lossy(&dup.stderr).contains("session 'a' is already open"));

    // `list` shows every session, or just the one asked for.
    let list = ok(&root, &["ws", "list"]);
    assert!(
        list.contains("session a base:") && list.contains("session b base:"),
        "{list}"
    );
    let only_b = ok(&root, &["ws", "list", "--session", "b"]);
    assert!(
        only_b.contains("session b base:") && !only_b.contains("session a"),
        "{only_b}"
    );

    // With no unnamed session, the default does not guess.
    let guess = sc(&root, &["ws", "harvest"]);
    assert!(!guess.status.success());
    let err = String::from_utf8_lossy(&guess.stderr);
    assert!(
        err.contains("open: a, b") && err.contains("--session"),
        "{err}"
    );

    // Run labels the workspace with the session name.
    let label = ok(
        &root,
        &[
            "ws",
            "run",
            "--session",
            "a",
            "1",
            "--",
            "sh",
            "-c",
            "printf %s \"$SC_WORKSPACE\"",
        ],
    );
    assert_eq!(label, "a-1");

    // Both edit the same file: the first harvest wins, the second falls back.
    std::fs::write(a.join("shared.txt"), "from a\n").unwrap();
    std::fs::write(b.join("shared.txt"), "from b\n").unwrap();
    let first = ok(&root, &["ws", "harvest", "--session", "b", "--author", "t"]);
    assert!(first.contains("landed"), "{first}");
    let second = sc(&root, &["ws", "harvest", "--session", "a", "--author", "t"]);
    assert_eq!(second.status.code(), Some(1));
    let second = String::from_utf8_lossy(&second.stdout);
    assert!(second.contains("fallback: branch a-1"), "{second}");
    assert_eq!(
        std::fs::read_to_string(root.join("shared.txt")).unwrap(),
        "from b\n"
    );

    assert!(!root.join(".sc/ws-a").exists() && !root.join(".sc/ws-b").exists());
    assert!(ok(&root, &["ws", "list"]).contains("no workspace session open"));
    std::fs::remove_dir_all(&root).unwrap();
}

/// While one session's command runs, the repo is free: another `sc` can list,
/// harvest or abandon the other session. (Before ADR-0056 the run held the
/// single-writer lock for the child's whole life and these failed with `Locked`.)
#[test]
fn a_running_session_does_not_block_the_others() {
    let root = setup("run");
    ok(&root, &["ws", "fork", "--agents", "1", "--name", "a"]);
    let b = forked_dir(&ok(&root, &["ws", "fork", "--agents", "1", "--name", "b"]));
    std::fs::write(b.join("from-b.txt"), "b\n").unwrap();

    let inside = |args: &[&str]| -> Vec<String> {
        ["ws", "run", "--session", "a", "1", "--", SC]
            .iter()
            .chain(args)
            .map(|s| s.to_string())
            .collect()
    };
    // The child is `sc` itself, run from inside a's workspace dir.
    for args in [
        &["ws", "list", "--session", "b"][..],
        &["ws", "harvest", "--session", "b", "--author", "t"][..],
    ] {
        let argv = inside(args);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let out = ok(&root, &argv);
        if args[1] == "list" {
            assert!(out.contains("session b base:"), "{out}");
        }
    }
    assert!(
        root.join("from-b.txt").exists(),
        "b landed while a was running"
    );

    // Once its command has finished, a is abandoned like any session.
    ok(&root, &["ws", "abandon", "--session", "a"]);
    assert!(!root.join(".sc/ws-a").exists());
    std::fs::remove_dir_all(&root).unwrap();
}

/// `sc ws refresh` through the binary: a workspace with an uncommitted edit
/// moves onto the host's newer tip, `ws list` shows the new base, a conflict
/// refuses with a non-zero exit and changes nothing, and a running command makes
/// it refuse too.
#[test]
fn refresh_keeps_a_workspace_edit_and_refuses_a_conflict() {
    let root = setup("refresh");
    let a = forked_dir(&ok(&root, &["ws", "fork", "--agents", "1", "--name", "a"]));
    std::fs::write(a.join("mine.txt"), "mine\n").unwrap();
    std::fs::write(root.join("host.txt"), "host\n").unwrap();
    ok(&root, &["commit", "-m", "host", "--author", "t"]);

    let out = ok(&root, &["ws", "refresh", "--session", "a"]);
    assert!(out.contains("refreshed 1 workspace(s)"), "{out}");
    assert!(out.contains("1 written, 0 removed"), "{out}");
    assert_eq!(
        std::fs::read_to_string(a.join("host.txt")).unwrap(),
        "host\n"
    );
    assert_eq!(
        std::fs::read_to_string(a.join("mine.txt")).unwrap(),
        "mine\n"
    );
    let list = ok(&root, &["ws", "list", "--session", "a"]);
    let head = ok(&root, &["log"]);
    let short = list
        .split('@')
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(
        head.contains(short),
        "list shows the new base {short}: {list}\n{head}"
    );
    assert!(ok(&root, &["ws", "refresh", "--session", "a"]).contains("already based on"));

    // A conflict with the host refuses, exits non-zero and writes nothing.
    std::fs::write(a.join("shared.txt"), "from ws\n").unwrap();
    std::fs::write(root.join("shared.txt"), "from host\n").unwrap();
    ok(&root, &["commit", "-m", "host 2", "--author", "t"]);
    let before = ok(&root, &["ws", "list", "--session", "a"]);
    let bad = sc(&root, &["ws", "refresh", "--session", "a"]);
    assert!(!bad.status.success());
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        err.contains("nothing was changed") && err.contains("shared.txt"),
        "{err}"
    );
    assert_eq!(ok(&root, &["ws", "list", "--session", "a"]), before);
    assert_eq!(
        std::fs::read_to_string(a.join("shared.txt")).unwrap(),
        "from ws\n"
    );

    // The unrefreshed workspace still harvests: its edit conflicts, so it falls back.
    let h = sc(&root, &["ws", "harvest", "--session", "a", "--author", "t"]);
    assert_eq!(h.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&h.stdout).contains("fallback: branch a-1"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
#[cfg(unix)]
fn copied_checkout_never_uses_source_workspaces() {
    let source = setup("source");
    let copy = source.with_extension("copy");
    let dir = forked_dir(&ok(
        &source,
        &["ws", "fork", "--agents", "1", "--name", "team"],
    ));
    std::fs::write(dir.join("edit"), "source").unwrap();
    assert!(Command::new("cp")
        .arg("-R")
        .arg(&source)
        .arg(&copy)
        .status()
        .unwrap()
        .success());
    let local = copy.join(".sc/ws-team/1");
    std::fs::write(local.join("edit"), "copy").unwrap();
    for op in ["abandon", "run", "list", "refresh", "harvest"] {
        let mut args = vec!["ws", op, "--session", "team"];
        match op {
            "abandon" => args.push("1"),
            "run" => args.extend(["1", "--", "touch", "ran"]),
            _ => {}
        }
        let out = sc(&copy, &args);
        assert!(!out.status.success(), "{args:?} followed the old path");
        assert!(String::from_utf8_lossy(&out.stderr).contains("ws relocate"));
    }
    let diagnosis = sc(&copy, &["doctor"]);
    assert!(!diagnosis.status.success());
    assert!(String::from_utf8_lossy(&diagnosis.stderr).contains("ws relocate --session team"));
    let relocate = ["ws", "relocate", "--session", "team"];
    let saved = local.with_file_name("saved");
    std::fs::rename(&local, &saved).unwrap();
    assert!(!sc(&copy, &relocate).status.success());
    std::os::unix::fs::symlink(&dir, &local).unwrap();
    assert!(!sc(&copy, &relocate).status.success());
    std::fs::remove_file(&local).unwrap();
    std::fs::rename(saved, &local).unwrap();
    ok(&copy, &relocate);
    ok(&copy, &["doctor"]);
    ok(&copy, &["ws", "harvest", "--session", "team"]);
    assert_eq!(std::fs::read_to_string(copy.join("edit")).unwrap(), "copy");
    assert_eq!(std::fs::read_to_string(dir.join("edit")).unwrap(), "source");
    assert!(!dir.join("ran").exists());
    for path in [copy, source] {
        std::fs::remove_dir_all(&path).unwrap();
        assert!(!path.exists());
    }
}

#[test]
#[cfg(unix)]
fn failed_public_harvest_survives_without_replaying_successes() {
    use std::os::unix::fs::PermissionsExt;
    let root = setup("recover");
    assert!(Command::new("git")
        .current_dir(&root)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    let out = sc(&root, &["work", "--agents", "2", "--", "sh", "-c",
        "test -s ../running-1 && ! git rev-parse --git-dir || exit 4; if test \"$SC_WORKSPACE\" = work-1; then echo AKIAIOSFODNN7EXAMPLE > draft; exit 3; else echo done > good; fi"]);
    assert!(!out.status.success());
    let doctor = ok(&root, &["doctor"]);
    let name = doctor.split_once("--session ").unwrap().1.trim();
    assert!(name.starts_with("recover-"));
    let session = root.join(format!(".sc/ws-{name}"));
    assert_eq!(session.metadata().unwrap().permissions().mode() & 0o077, 0);
    assert!(!session.join("2").exists());
    assert!(!root.join(".sc/refs/heads/work-1").exists());
    assert!(root.join(".sc/refs/heads/work-2").exists());
    assert!(!sc(&root, &["ws", "harvest", "--session", name])
        .status
        .success());
    ok(
        &root,
        &[
            "ws",
            "run",
            "--session",
            name,
            "1",
            "--",
            "sh",
            "-c",
            "! git rev-parse --git-dir",
        ],
    );
    let draft = session.join("1/draft");
    assert_eq!(
        std::fs::read_to_string(&draft).unwrap(),
        "AKIAIOSFODNN7EXAMPLE\n"
    );
    std::fs::write(draft, "fixed").unwrap();
    ok(&root, &["ws", "harvest", "--session", name]);
    assert_eq!(
        std::fs::read_to_string(root.join("draft")).unwrap(),
        "fixed"
    );
    assert!(!session.exists());
    std::fs::remove_dir_all(&root).unwrap();
    assert!(!root.exists());
}

#[test]
#[cfg(unix)]
fn moved_unnamed_session_refuses_busy_or_linked_state() {
    let source = setup("moved");
    ok(&source, &["ws", "fork", "--agents", "1"]);
    let root = source.with_extension("moved");
    std::fs::rename(&source, &root).unwrap();
    let session = root.join(".sc/ws");
    let saved = root.join(".sc/saved");
    std::fs::rename(&session, &saved).unwrap();
    std::os::unix::fs::symlink(&saved, &session).unwrap();
    let relocate = ["ws", "relocate"];
    assert!(!sc(&root, &relocate).status.success());
    std::fs::remove_file(&session).unwrap();
    std::fs::rename(saved, &session).unwrap();
    let manifest = session.join("session.toml");
    let before = std::fs::read(&manifest).unwrap();
    let marker = session.join("running-1");
    std::fs::write(&marker, std::process::id().to_string()).unwrap();
    assert!(!sc(&root, &relocate).status.success());
    assert_eq!(std::fs::read(&manifest).unwrap(), before);
    std::fs::remove_file(marker).unwrap();
    ok(&root, &relocate);
    ok(&root, &["ws", "abandon"]);
    assert!(!session.exists());
    std::fs::remove_dir_all(&root).unwrap();
    assert!(!root.exists());
}

#[test]
fn abandon_missing_checkout_keeps_sibling_usable() {
    let root = setup("missing");
    ok(&root, &["ws", "fork", "--agents", "2"]);
    std::fs::remove_dir_all(root.join(".sc/ws/1")).unwrap();
    assert!(!sc(&root, &["ws", "harvest"]).status.success());
    ok(&root, &["ws", "abandon", "1"]);
    ok(&root, &["ws", "list"]);
    assert!(root.join(".sc/ws/2/shared.txt").exists());
    std::fs::create_dir(root.join(".sc/ws/1")).unwrap();
    ok(&root, &["ws", "abandon", "1"]);
    assert!(root.join(".sc/ws/1").exists());
    let marker = root.join(".sc/ws/running-2");
    std::fs::write(&marker, "launching").unwrap();
    assert!(!sc(&root, &["ws", "abandon"]).status.success());
    std::fs::remove_file(marker).unwrap();
    ok(&root, &["ws", "abandon"]);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn ambiguous_git_ceiling_refuses_before_execution() {
    let root = setup("bad:ceiling");
    assert!(!sc(&root, &["work", "--agents", "1", "--", "true"])
        .status
        .success());
    std::fs::remove_dir_all(root).unwrap();
}

/// `sc ws open` creates a workspace once, finds it again with its edits, and prints only the path.
#[test]
fn open_creates_a_named_workspace_once_and_prints_only_its_path() {
    let root = setup("open");
    let first = sc(&root, &["ws", "open", "fix"]);
    assert!(first.status.success(), "{first:?}");
    let dir = PathBuf::from(String::from_utf8(first.stdout).unwrap().trim_end());
    assert!(dir.ends_with(".sc/ws-fix/1") && dir.join("shared.txt").is_file());
    assert!(String::from_utf8_lossy(&first.stderr).contains("created workspace fix"));

    std::fs::write(dir.join("shared.txt"), "edited\n").unwrap();
    // Also from inside a workspace.
    let again = sc(&dir, &["ws", "open", "fix"]);
    assert_eq!(
        String::from_utf8(again.stdout).unwrap(),
        format!("{}\n", dir.display())
    );
    assert!(String::from_utf8_lossy(&again.stderr).contains("opened workspace fix"));
    assert_eq!(
        std::fs::read_to_string(dir.join("shared.txt")).unwrap(),
        "edited\n"
    );
    assert!(ok(
        &root,
        &["ws", "harvest", "--session", "fix", "--author", "t"]
    )
    .contains("landed"));

    // A name that does not lead to exactly one checkout is refused.
    ok(&root, &["ws", "fork", "--agents", "2", "--name", "pair"]);
    let lost = PathBuf::from(ok(&root, &["ws", "open", "lost"]).trim_end());
    std::fs::remove_dir_all(lost).unwrap();
    for (name, why) in [
        ("pair", "exactly one live workspace"),
        ("lost", "missing or unsafe workspace"),
        ("../up", "invalid session name"),
    ] {
        let out = sc(&root, &["ws", "open", name]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && out.stdout.is_empty(), "{name}");
        assert!(err.contains(why), "{name}: {err}");
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[cfg(unix)]
#[test]
fn open_runs_setup_until_it_succeeds_once() {
    let root = setup("open-setup");
    std::fs::write(root.join(".scignore"), "deps\nruns\n").unwrap();
    ok(&root, &["commit", "-m", "ignore", "--author", "t"]);
    let open = |setup: &str| {
        let out = sc(&root, &["ws", "open", "fix", "--setup", setup]);
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    let runs = || std::fs::read_to_string(root.join(".sc/ws-fix/1/runs")).unwrap();

    // The first attempt fails: its exit code comes back, no path is printed, the workspace stays.
    // The lock is free meanwhile, so the setup itself can call `sc`.
    let setup = format!(
        "echo \"$SC_WORKSPACE\" >> runs; echo loud; '{SC}' ws list; mkdir deps || exit 0; exit 7"
    );
    let (code, stdout, stderr) = open(&setup);
    assert_eq!((code, stdout.as_str()), (Some(7), ""), "{stderr}");
    assert!(stderr.contains("loud"), "{stderr}");
    assert!(stderr.contains("session fix base:"), "{stderr}");
    assert!(stderr.contains("setup failed (exit 7)"), "{stderr}");

    // The second succeeds, and the third has nothing left to do.
    let (code, stdout, stderr) = open(&setup);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.ends_with(".sc/ws-fix/1\n"), "{stdout}");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(!stderr.contains("warning"), "{stderr}");
    assert_eq!(open(&setup).0, Some(0));
    assert_eq!(runs(), "fix-1\nfix-1\n");

    // The workspace counts as busy until the success is on record.
    let seen = root.join("seen");
    let watch = format!(
        "(while [ -e ../running-1 ]; do :; done; read id < ../setup-1; echo \"$id\" > '{0}.tmp'; mv '{0}.tmp' '{0}') \
         > /dev/null 2>&1 &",
        seen.display()
    );
    let done = root.join(".sc/ws-fix/setup-1");
    let before = std::fs::read_to_string(&done).unwrap();
    assert_eq!(open(&watch).0, Some(0));
    for _ in 0..2000 {
        if seen.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let after = std::fs::read_to_string(&done).unwrap();
    assert_ne!(after, before);
    assert_eq!(std::fs::read_to_string(&seen).unwrap().trim(), after);

    // Another command does run, and files a harvest would take are pointed out.
    let (code, _, stderr) = open("echo x > generated");
    assert_eq!(code, Some(0));
    assert!(
        stderr.contains("add generated ones to .scignore"),
        "{stderr}"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

/// `scgo` from `sc ws shell` changes the directory only when the open worked, and completes names.
#[cfg(unix)]
#[test]
fn shell_function_goes_to_the_workspace_and_completes_names() {
    let root = setup("shell");
    let bin = Path::new(SC).parent().unwrap().display();
    let checks = "set -e; eval \"$(sc ws shell)\"; scgo one; pwd; scgo two; pwd; here=$PWD
        if scgo ../up; then exit 9; fi; [ \"$PWD\" = \"$here\" ]
        scgo two --setup 'echo tool --help > asked'; [ -e asked ]
        if (sc() { echo /gone; }; command() { \"$@\"; }; scgo two) 2>/dev/null; then exit 8; fi
        scgo --help | grep -q Usage; _scgo_names | sort | tr '\\n' ' '";
    // A name is data: completing one that looks like a command does not run it.
    let complete = "COMP_WORDS=(scgo o); COMP_CWORD=1; _scgo; echo \"${COMPREPLY[*]}\"
        _scgo_names() { echo 'o$(touch${IFS}ran)'; }; _scgo; echo \"${COMPREPLY[*]}\"
        [ ! -e ran ]";
    let mut ran = 0;
    for (shell, args, script) in [
        (
            "bash",
            &["--norc", "-c"][..],
            format!("{checks}; {complete}"),
        ),
        ("zsh", &["-f", "-c"][..], format!("{checks}; echo one")),
    ] {
        let out = Command::new(shell)
            .args(args)
            .arg(format!("PATH='{bin}':$PATH; {script}"))
            .current_dir(&root)
            .output();
        let Ok(out) = out else {
            eprintln!("{shell} not installed; skipping");
            continue;
        };
        ran += 1;
        let text = String::from_utf8_lossy(&out.stdout);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{shell}: {text}{err}");
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].ends_with(".sc/ws-one/1"), "{shell}: {text}");
        assert!(lines[1].ends_with(".sc/ws-two/1"), "{shell}: {text}");
        assert_eq!(lines[2], "one two one", "{shell}: {text}");
    }
    assert!(ran > 0, "neither bash nor zsh is installed");
    std::fs::remove_dir_all(&root).unwrap();
}
