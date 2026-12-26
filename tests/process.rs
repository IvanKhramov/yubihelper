//! The agent as a process: what the operating system lets others do to it.
#![cfg(target_os = "linux")]

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// Stops the agent however the test ends.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn agent_memory_is_closed_to_core_files_and_to_other_processes() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "").unwrap();
    let socket = dir.path().join("agent.sock");
    let agent = Running(
        Command::new(env!("CARGO_BIN_EXE_yubihelper"))
            .arg("--config")
            .arg(&config)
            .args(["agent", "-D", "--socket"])
            .arg(&socket)
            .spawn()
            .expect("the agent starts"),
    );
    let started = Instant::now();
    while !socket.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the agent did not start listening"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = agent.0.id();

    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core: Vec<&str> = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .expect("the core file limit is listed")
        .split_whitespace()
        .collect();
    assert_eq!(core[..2], ["0", "0"], "soft and hard core file limits");

    // This test is the parent of the agent, which is whom the kernel would
    // let read its memory, were the agent an ordinary process.
    let memory = std::fs::File::open(format!("/proc/{pid}/mem"));
    assert_eq!(
        memory.err().map(|e| e.kind()),
        Some(ErrorKind::PermissionDenied)
    );
    // The files of a process that is not dumpable belong to root.
    assert_eq!(
        std::fs::metadata(format!("/proc/{pid}/mem")).unwrap().uid(),
        0
    );
}
