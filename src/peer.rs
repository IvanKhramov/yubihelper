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
        if !chain.is_empty() && name.starts_with("systemd") {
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

    #[test]
    fn missing_process_gives_an_empty_chain() {
        assert!(process_chain(u32::MAX - 1).is_empty());
    }
}
