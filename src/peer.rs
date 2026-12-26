//! Who is on the other end of an agent connection.

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// How many ancestors of the client are reported.
const MAX_DEPTH: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    pub cmdline: Vec<String>,
}

impl Process {
    /// Command line, or the process name when the command line is not readable.
    pub fn display(&self) -> String {
        if self.cmdline.is_empty() {
            self.name.clone()
        } else {
            self.cmdline.join(" ")
        }
    }
}

/// A process as it stays the same over time: the pid alone gets reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessId {
    pub pid: u32,
    /// Start time in seconds since the epoch.
    pub started: u64,
}

struct Seen {
    id: ProcessId,
    cmdline: Vec<String>,
    parent: Option<u32>,
}

fn look_up(pid: u32) -> Option<Seen> {
    let mut system = System::new().ok()?;
    let pid = Pid::from_u32(pid);
    let kind = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, kind);
    let process = system.process(pid)?;
    Some(Seen {
        id: ProcessId {
            pid: pid.as_u32(),
            started: process.start_time(),
        },
        cmdline: process
            .cmd()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect(),
        parent: process.parent().map(Pid::as_u32),
    })
}

/// Identifies a running process.
pub fn identify(pid: u32) -> Option<ProcessId> {
    look_up(pid).map(|seen| seen.id)
}

/// Identifies the parent of `pid`, if both exist.
#[cfg(windows)]
pub fn parent_of(pid: u32) -> Option<ProcessId> {
    identify(look_up(pid)?.parent?)
}

/// The program that ran the helper `pid`.
///
/// `ssh` runs the commands of its configuration as `$SHELL -c <command>`
/// (or `cmd.exe /c <command>` on Windows). The shell may replace itself with
/// the command or stay as its parent; in the second case the program asked
/// about is one step further up.
pub fn invoker(pid: u32) -> Option<ProcessId> {
    let parent = look_up(look_up(pid)?.parent?)?;
    let is_wrapper = matches!(
        parent.cmdline.as_slice(),
        [_, flag, _] if flag == "-c" || flag.eq_ignore_ascii_case("/c")
    );
    match (is_wrapper, parent.parent) {
        (true, Some(above)) => identify(above),
        _ => Some(parent.id),
    }
}

/// The client process followed by its ancestors, nearest first.
///
/// The session manager and init are left out: they say nothing about who
/// started the request.
pub fn process_chain(pid: u32) -> Vec<Process> {
    let Ok(mut system) = System::new() else {
        return Vec::new();
    };
    let kind = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    let mut chain = Vec::new();
    let mut next = Some(Pid::from_u32(pid));
    while let Some(pid) = next.take() {
        if pid.as_u32() <= 1 || chain.len() > MAX_DEPTH {
            break;
        }
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, kind);
        let Some(process) = system.process(pid) else {
            break;
        };
        let name = process.name().to_string_lossy().into_owned();
        if !chain.is_empty() && is_session_root(&name) {
            break;
        }
        chain.push(Process {
            pid: pid.as_u32(),
            name,
            cmdline: process
                .cmd()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
        });
        next = process.parent();
    }
    chain
}

fn is_session_root(name: &str) -> bool {
    name.starts_with("systemd")
        || name.eq_ignore_ascii_case("services.exe")
        || name.eq_ignore_ascii_case("wininit.exe")
        || name.eq_ignore_ascii_case("System")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_is_found() {
        let chain = process_chain(std::process::id());
        let me = chain.first().expect("own process is visible");
        assert_eq!(me.pid, std::process::id());
        assert!(!me.cmdline.is_empty());
        assert!(chain.len() <= MAX_DEPTH + 1);
    }

    #[cfg(unix)]
    #[test]
    fn helper_run_directly_or_through_a_shell_has_the_same_invoker() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let me = identify(std::process::id()).expect("own process is visible");

        let mut direct = Command::new("sleep").arg("5").spawn().unwrap();
        assert_eq!(invoker(direct.id()), Some(me));
        direct.kill().unwrap();
        direct.wait().unwrap();

        // The shell stays as the parent of `sleep` and reports its pid.
        let mut shell = Command::new("sh")
            .args(["-c", "sleep 5 & echo $!; wait"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(shell.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let helper: u32 = line.trim().parse().expect("the pid of sleep");
        assert_eq!(invoker(helper), Some(me));
        let _ = Command::new("kill").arg(helper.to_string()).status();
        shell.wait().unwrap();
    }

    #[test]
    fn missing_process_has_no_identity() {
        assert_eq!(identify(u32::MAX - 1), None);
        assert_eq!(invoker(u32::MAX - 1), None);
    }

    #[test]
    fn missing_process_gives_an_empty_chain() {
        assert!(process_chain(u32::MAX - 1).is_empty());
    }
}
