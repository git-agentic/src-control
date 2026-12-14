//! Keep this test in its own binary. A parallel test can fork and retain the
//! lock until exec, even after this test drops its file descriptor.
#![cfg(unix)]

use scl_forge::lifecycle::DirLock;

#[test]
fn a_second_process_cannot_share_the_data_directory() {
    let dir = std::env::temp_dir().join(format!("scl-forge-dirlock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let first = DirLock::acquire(&dir).unwrap();
    // flock is per open file description, so a second open in this process conflicts too
    assert!(DirLock::acquire(&dir).is_err());
    drop(first);
    assert!(DirLock::acquire(&dir).is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(!dir.exists());
}
