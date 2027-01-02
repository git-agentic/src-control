//! The workspace dependency rules from CLAUDE.md, checked against `cargo metadata`.
use std::collections::BTreeSet;
use std::process::Command;

/// Every allowed dependency between workspace crates. A new edge is a design decision:
/// change CLAUDE.md ("Workspace layout & dependency rule") and this list together.
const EDGES: &[(&str, &[&str])] = &[
    ("scl-core", &[]),
    ("scl-tlsio", &[]),
    ("scl-objio", &[]),
    ("scl-vfs", &["scl-core"]),
    ("scl-crypto", &["scl-core"]),
    ("scl-gitio", &["scl-core"]),
    (
        "scl-repo",
        &[
            "scl-core",
            "scl-crypto",
            "scl-objio",
            "scl-tlsio",
            "scl-vfs",
        ],
    ),
    (
        "scl-cli",
        &["scl-core", "scl-crypto", "scl-gitio", "scl-repo", "scl-vfs"],
    ),
    // scl-crypto only seeds test repositories, see `DEV_ONLY`.
    ("scl-desktop", &["scl-core", "scl-crypto", "scl-repo"]),
    ("scl-forge", &["scl-core", "scl-crypto"]),
];

/// Allowed for tests but not in the shipped crate: the desktop app stays keyless.
const DEV_ONLY: &[(&str, &str)] = &[("scl-desktop", "scl-crypto")];

/// Libraries that only one workspace crate may use.
const OWNERS: &[(&str, &str)] = &[
    ("gix", "scl-gitio"),
    ("rustls", "scl-tlsio"),
    ("rcgen", "scl-tlsio"),
    ("aws-sdk-s3", "scl-objio"),
    ("rusqlite", "scl-forge"),
    ("hyper", "scl-forge"),
    ("hyper-util", "scl-forge"),
    ("windows-sys", "scl-core"),
    ("argon2", "scl-crypto"),
    ("chacha20poly1305", "scl-crypto"),
    ("ed25519-dalek", "scl-crypto"),
    ("hkdf", "scl-crypto"),
    ("p256", "scl-crypto"),
    ("sha2", "scl-crypto"),
    ("x25519-dalek", "scl-crypto"),
];

/// One line per broken rule for `(crate, dependency, is a dev-dependency)`.
fn violations<'a>(deps: impl IntoIterator<Item = (&'a str, &'a str, bool)>) -> Vec<String> {
    let mut found = Vec::new();
    for (krate, dep, dev) in deps {
        match EDGES.iter().find(|(k, _)| *k == krate) {
            None => found.push(format!("{krate} has no dependency rule")),
            Some((_, allowed)) if dep.starts_with("scl-") && !allowed.contains(&dep) => {
                found.push(format!("{krate} must not depend on {dep}"));
            }
            Some(_) if !dev && DEV_ONLY.contains(&(krate, dep)) => {
                found.push(format!("{krate} may use {dep} in tests only"));
            }
            Some(_) => {}
        }
        if let Some((_, owner)) = OWNERS.iter().find(|(lib, _)| *lib == dep) {
            if *owner != krate {
                found.push(format!("only {owner} may use {dep}, not {krate}"));
            }
        }
    }
    found
}

#[test]
fn workspace_follows_the_dependency_rules() {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--offline", "--format-version=1"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let packages = meta["packages"].as_array().unwrap();
    let names: BTreeSet<_> = packages
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    let ruled: BTreeSet<_> = EDGES.iter().map(|(k, _)| *k).collect();
    assert_eq!(names, ruled, "every workspace crate needs a rule");
    let deps = packages.iter().flat_map(|p| {
        p["dependencies"].as_array().unwrap().iter().map(|d| {
            (
                p["name"].as_str().unwrap(),
                d["name"].as_str().unwrap(),
                d["kind"] == "dev",
            )
        })
    });
    assert_eq!(violations(deps), Vec::<String>::new());
}

/// A key in software that passes for a security key belongs in tests only.
#[test]
fn no_shipped_crate_can_make_approvals() {
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--offline", "--format-version=1"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut tests = 0;
    for p in meta["packages"].as_array().unwrap() {
        assert!(p["features"]["default"].is_null(), "{}", p["name"]);
        for d in p["dependencies"].as_array().unwrap() {
            let features = d["features"].as_array().unwrap();
            if features.iter().any(|f| f == "software-approver") {
                assert_eq!(d["kind"], "dev", "{} ships software-approver", p["name"]);
                tests += 1;
            }
        }
    }
    assert_eq!(tests, 1, "only the forge's tests need it");
}

#[test]
fn broken_layouts_are_reported() {
    for bad in [
        ("scl-core", "scl-crypto", false),
        ("scl-repo", "scl-gitio", false),
        ("scl-gitio", "scl-repo", true),
        ("scl-objio", "scl-core", false),
        ("scl-forge", "scl-repo", false),
        ("scl-desktop", "scl-crypto", false),
        ("scl-repo", "gix", false),
        ("scl-repo", "hyper", false),
        ("scl-cli", "ed25519-dalek", true),
        ("scl-new", "serde", false),
    ] {
        assert_eq!(violations([bad]).len(), 1, "{bad:?}");
    }
    let fine = [
        ("scl-desktop", "scl-crypto", true),
        ("scl-gitio", "gix", false),
        ("scl-repo", "serde", false),
    ];
    assert!(violations(fine).is_empty());
}
