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

/// Direction of a Git-over-SSH operation inferred from the local client command.
///
/// Advisory only: safe to use for denying repetitive background reads, never
/// for authorizing signatures without a physical touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitOp {
    Fetch,
    Push,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitRequest {
    pub op: GitOp,
    pub repo: String,
    /// Calling application above `git` and `ssh` (lowercased executable name, e.g. `t3`, `code`).
    pub caller: Option<String>,
}

/// Extracts Git repository and read/write direction from a process chain.
///
/// If the `ssh` command says `git-upload-pack` (read) but the parent `git`
/// command says `push` (write), classifies it conservatively as `Push`.
pub fn git_request(chain: &[Process]) -> Option<GitRequest> {
    let ssh = chain.first()?;
    let cmd = ssh.display();
    let (mut op, repo) = if let Some((_, rest)) = cmd.split_once("git-receive-pack ") {
        (GitOp::Push, extract_git_repo(rest)?)
    } else if let Some((_, rest)) = cmd.split_once("git-upload-pack ") {
        (GitOp::Fetch, extract_git_repo(rest)?)
    } else {
        return None;
    };

    // Cross-check the parent `git` command for any write subcommand.
    for parent in chain.iter().skip(1) {
        let base = basename(&parent.name);
        if base.eq_ignore_ascii_case("git") || base.eq_ignore_ascii_case("git.exe") {
            if let Some(sub) = git_subcommand(&parent.cmdline)
                && sub.eq_ignore_ascii_case("push")
            {
                op = GitOp::Push;
            }
            break;
        }
    }

    let caller = chain
        .iter()
        .skip(1)
        .map(|p| basename(&p.name))
        .find(|name| {
            !name.is_empty()
                && !name.eq_ignore_ascii_case("git")
                && !name.eq_ignore_ascii_case("git.exe")
                && !name.eq_ignore_ascii_case("ssh")
                && !name.eq_ignore_ascii_case("ssh.exe")
                && !name.eq_ignore_ascii_case("sh")
                && !name.eq_ignore_ascii_case("wslservice.exe")
        })
        .map(str::to_ascii_lowercase);

    Some(GitRequest { op, repo, caller })
}

fn extract_git_repo(rest: &str) -> Option<String> {
    let repo = rest
        .split_whitespace()
        .next()?
        .trim_matches(|c| matches!(c, '\'' | '"' | '/'));
    (!repo.is_empty()).then(|| repo.to_owned())
}

fn basename(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

fn git_subcommand(cmdline: &[String]) -> Option<&str> {
    let mut skip_next = false;
    for arg in cmdline.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(arg.as_str(), "-C" | "-c" | "--git-dir" | "--work-tree") {
            skip_next = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.as_str());
    }
    None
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

    #[test]
    fn git_request_distinguishes_fetch_push_and_contradictions() {
        let fetch_chain = vec![
            Process {
                pid: 3,
                name: "ssh".into(),
                cmdline: vec![
                    "/usr/bin/ssh".into(),
                    "git@git.example.com".into(),
                    "git-upload-pack 'team/demo/repo.git'".into(),
                ],
            },
            Process {
                pid: 2,
                name: "git".into(),
                cmdline: vec![
                    "git".into(),
                    "--git-dir".into(),
                    "/tmp/repo/.git".into(),
                    "ls-remote".into(),
                ],
            },
            Process {
                pid: 1,
                name: "t3".into(),
                cmdline: vec!["/opt/t3".into(), "__process-launcher".into()],
            },
        ];
        assert_eq!(
            git_request(&fetch_chain),
            Some(GitRequest {
                op: GitOp::Fetch,
                repo: "team/demo/repo.git".into(),
                caller: Some("t3".into()),
            })
        );

        let mut contradicted = fetch_chain.clone();
        contradicted[1].cmdline = vec!["git".into(), "push".into()];
        assert_eq!(git_request(&contradicted).unwrap().op, GitOp::Push);

        let mut push_chain = fetch_chain;
        push_chain[0].cmdline[2] = "git-receive-pack 'team/demo/repo.git'".into();
        assert_eq!(git_request(&push_chain).unwrap().op, GitOp::Push);
    }
}
