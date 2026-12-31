//! A client that stops reading a large response. Its own test binary, because the
//! archive slots are shared by the whole process.
#![cfg(unix)]

mod common;
use common::*;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::{Duration, Instant};

/// Ask for `path` and read only the status line, leaving the rest unread.
fn ask(s: &Srv, auth: &str, path: &str) -> (TcpStream, u16) {
    let mut c = TcpStream::connect(s.addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    write!(
        c,
        "GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: {auth}\r\n\r\n"
    )
    .unwrap();
    let mut head = [0; 12];
    c.read_exact(&mut head).unwrap();
    (c, String::from_utf8_lossy(&head[9..]).parse().unwrap())
}

#[test]
fn an_unread_archive_keeps_its_slot_and_ends_at_the_write_deadline() {
    let s = Srv::start_with(scl_forge::server::Limits {
        // Well above the time four archives take on a busy machine, or the first slot is free
        // again before the fifth request.
        write_timeout: Duration::from_secs(10),
        ..Default::default()
    });
    let auth = token(&s.admin);
    let r = s.post("/api/v1/user/repos", &auth, json!({"name": "big"}));
    assert_eq!(r.status, 201, "{}", r.msg());
    let dir = std::env::temp_dir().join(format!("scl-forge-stall-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut noise = vec![0; 24 << 20];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut noise)
        .unwrap();
    std::fs::write(dir.join("noise"), noise).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(&dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "noise"]);
    git(&[
        "-c",
        &format!("http.extraHeader=Authorization: {auth}"),
        "push",
        "-q",
        &format!("{}/siteadmin/big.git", s.base),
        "main",
    ]);

    // Git compresses a zip itself. The server's own gzip is slow in an unoptimised build.
    let path = "/api/v1/repos/siteadmin/big/archive/main.zip";
    let parked: Vec<_> = std::thread::scope(|t| {
        let asks: Vec<_> = (0..4).map(|_| t.spawn(|| ask(&s, &auth, path))).collect();
        asks.into_iter().map(|a| a.join().unwrap()).collect()
    });
    assert!(parked.iter().all(|(_, status)| *status == 200));
    assert_eq!(
        ask(&s, &auth, path).1,
        503,
        "unread archives keep their slot"
    );

    // Nobody reads and nobody hangs up. The server has to end these itself.
    let start = Instant::now();
    while ask(&s, &auth, path).1 != 200 {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "slots stay taken"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    drop(parked);
    std::fs::remove_dir_all(&dir).unwrap();
}
