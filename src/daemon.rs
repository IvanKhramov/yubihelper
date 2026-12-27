//! Starting the agent the way `ssh-agent` is started: in the background,
//! with shell commands on the standard output that tell where it is.

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::time::Duration;

/// The shell the printed commands are for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Sh,
    Csh,
    PowerShell,
}

impl Shell {
    /// As `ssh-agent` chooses: csh syntax when `$SHELL` looks like a csh.
    /// On Windows without `$SHELL`, PowerShell syntax is printed.
    pub fn detect(shell: Option<&OsStr>) -> Self {
        match shell.and_then(OsStr::to_str) {
            Some(shell) if shell.ends_with("csh") => Self::Csh,
            Some(_) => Self::Sh,
            #[cfg(windows)]
            None => Self::PowerShell,
            #[cfg(not(windows))]
            None => Self::Sh,
        }
    }

    /// Commands that make a shell use the agent.
    pub fn start_commands(self, socket: &Path, pid: u32) -> String {
        self.start_commands_with_other(socket, pid, None)
    }

    /// Commands that make a shell use the agent while preserving a previous
    /// `SSH_AUTH_SOCK` in `YKH_OTHER_AGENT` so upstream keys remain reachable.
    pub fn start_commands_with_other(
        self,
        socket: &Path,
        pid: u32,
        other_agent: Option<&Path>,
    ) -> String {
        let raw = socket.to_string_lossy();
        let other = other_agent.filter(|other| *other != socket);
        match self {
            Self::Sh => {
                let mut out = String::new();
                if let Some(other) = other {
                    let q = quote(&other.to_string_lossy());
                    out.push_str(&format!(
                        "{}={q}; export {};\n",
                        crate::upstream::OTHER_AGENT_VARIABLE,
                        crate::upstream::OTHER_AGENT_VARIABLE
                    ));
                }
                let socket = quote(&raw);
                out.push_str(&format!(
                    "SSH_AUTH_SOCK={socket}; export SSH_AUTH_SOCK;\n\
                     SSH_AGENT_PID={pid}; export SSH_AGENT_PID;\n\
                     echo Agent pid {pid};\n"
                ));
                out
            }
            Self::Csh => {
                let mut out = String::new();
                if let Some(other) = other {
                    let q = quote(&other.to_string_lossy());
                    out.push_str(&format!(
                        "setenv {} {q};\n",
                        crate::upstream::OTHER_AGENT_VARIABLE
                    ));
                }
                let socket = quote(&raw);
                out.push_str(&format!(
                    "setenv SSH_AUTH_SOCK {socket};\n\
                     setenv SSH_AGENT_PID {pid};\n\
                     echo Agent pid {pid};\n"
                ));
                out
            }
            Self::PowerShell => {
                let mut out = String::new();
                if let Some(other) = other {
                    let q = quote_powershell(&other.to_string_lossy());
                    out.push_str(&format!(
                        "$env:{} = {q};\n",
                        crate::upstream::OTHER_AGENT_VARIABLE
                    ));
                }
                let socket = quote_powershell(&raw);
                out.push_str(&format!(
                    "$env:SSH_AUTH_SOCK = {socket};\n\
                     $env:SSH_AGENT_PID = '{pid}';\n\
                     Write-Output \"Agent pid {pid}\";\n"
                ));
                out
            }
        }
    }

    /// Commands that make a shell forget the agent.
    pub fn kill_commands(self, pid: u32) -> String {
        match self {
            Self::Sh => format!(
                "unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid {pid} killed;\n"
            ),
            Self::Csh => format!(
                "unsetenv SSH_AUTH_SOCK;\nunsetenv SSH_AGENT_PID;\necho Agent pid {pid} killed;\n"
            ),
            Self::PowerShell => format!(
                "Remove-Item Env:SSH_AUTH_SOCK -ErrorAction SilentlyContinue;\n\
                 Remove-Item Env:SSH_AGENT_PID -ErrorAction SilentlyContinue;\n\
                 Write-Output \"Agent pid {pid} killed\";\n"
            ),
        }
    }
}

/// A word both sh and csh read as the text itself.
fn quote(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+:@%,".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        return text.to_owned();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn quote_powershell(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// A time span as `ssh-agent -t` takes it: seconds, or numbers with the
/// units `s`, `m`, `h`, `d`, `w`, as in `1h30m`.
pub fn parse_life(text: &str) -> Result<Duration, String> {
    let mut total: u64 = 0;
    let mut digits = String::new();
    let add = |total: u64, digits: &str, unit: u64| {
        digits
            .parse::<u64>()
            .ok()
            .and_then(|number| number.checked_mul(unit))
            .and_then(|seconds| total.checked_add(seconds))
            .ok_or_else(|| format!("not a time span: {text}"))
    };
    for c in text.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604_800,
            _ => return Err(format!("not a time span: {text}")),
        };
        total = add(total, &digits, unit)?;
        digits.clear();
    }
    if !digits.is_empty() {
        total = add(total, &digits, 1)?;
    } else if text.is_empty() {
        return Err("an empty time span".to_owned());
    }
    Ok(Duration::from_secs(total))
}

/// Which side of a fork this is.
#[cfg(unix)]
pub enum Fork {
    Parent { child: u32 },
    Child,
}

/// Splits the process in two. Only for a process with a single thread.
#[cfg(unix)]
pub fn fork() -> io::Result<Fork> {
    // SAFETY: the caller has not started any threads, so the child is a
    // complete copy of the process.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Fork::Child),
        child => Ok(Fork::Parent {
            child: child as u32,
        }),
    }
}

/// Leaves the terminal and the session of whoever started the process, and
/// lets go of its standard streams: a shell reading the output of the start
/// command must not wait for the agent to exit.
#[cfg(unix)]
pub fn detach() -> io::Result<()> {
    // SAFETY: plain system calls on descriptors this process owns.
    unsafe {
        if libc::setsid() == -1 {
            return Err(io::Error::last_os_error());
        }
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if null == -1 {
            return Err(io::Error::last_os_error());
        }
        for fd in 0..=2 {
            if libc::dup2(null, fd) == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        if null > 2 {
            libc::close(null);
        }
    }
    std::env::set_current_dir("/")
}

/// Asks the process to stop.
pub fn terminate(pid: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        let pid = libc::pid_t::try_from(pid)
            .ok()
            .filter(|&pid| pid > 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a process id"))?;
        // SAFETY: sends a signal, nothing else.
        match unsafe { libc::kill(pid, libc::SIGTERM) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        if pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a process id",
            ));
        }
        // SAFETY: standard Win32 handle open/terminate/close sequence.
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let ok = TerminateProcess(handle, 0);
            let err = io::Error::last_os_error();
            CloseHandle(handle);
            if ok != 0 { Ok(()) } else { Err(err) }
        }
    }
}

/// The process that started this one, while it is alive.
#[cfg(unix)]
pub fn parent() -> u32 {
    std::os::unix::process::parent_id()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_commands_are_those_of_ssh_agent() {
        let socket = Path::new("/run/user/1000/yubihelper/agent.sock");
        assert_eq!(
            Shell::Sh.start_commands(socket, 4242),
            "SSH_AUTH_SOCK=/run/user/1000/yubihelper/agent.sock; export SSH_AUTH_SOCK;\n\
             SSH_AGENT_PID=4242; export SSH_AGENT_PID;\n\
             echo Agent pid 4242;\n"
        );
        assert_eq!(
            Shell::Csh.start_commands(socket, 4242),
            "setenv SSH_AUTH_SOCK /run/user/1000/yubihelper/agent.sock;\n\
             setenv SSH_AGENT_PID 4242;\n\
             echo Agent pid 4242;\n"
        );
    }

    #[test]
    fn kill_commands_are_those_of_ssh_agent() {
        assert_eq!(
            Shell::Sh.kill_commands(7),
            "unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid 7 killed;\n"
        );
        assert_eq!(
            Shell::Csh.kill_commands(7),
            "unsetenv SSH_AUTH_SOCK;\nunsetenv SSH_AGENT_PID;\necho Agent pid 7 killed;\n"
        );
    }

    #[test]
    fn socket_path_with_a_space_or_a_quote_stays_one_word() {
        let commands = Shell::Sh.start_commands(Path::new("/home/a b/it's.sock"), 1);
        assert!(
            commands.starts_with("SSH_AUTH_SOCK='/home/a b/it'\\''s.sock'; export"),
            "{commands}"
        );
    }

    #[test]
    fn powershell_commands_set_and_remove_environment_variables() {
        let pipe = Path::new(r"\\.\pipe\yubihelper-agent");
        assert_eq!(
            Shell::PowerShell.start_commands(pipe, 4242),
            "$env:SSH_AUTH_SOCK = '\\\\.\\pipe\\yubihelper-agent';\n\
             $env:SSH_AGENT_PID = '4242';\n\
             Write-Output \"Agent pid 4242\";\n"
        );
        assert_eq!(
            Shell::PowerShell.kill_commands(4242),
            "Remove-Item Env:SSH_AUTH_SOCK -ErrorAction SilentlyContinue;\n\
             Remove-Item Env:SSH_AGENT_PID -ErrorAction SilentlyContinue;\n\
             Write-Output \"Agent pid 4242 killed\";\n"
        );
    }

    #[test]
    fn shell_syntax_follows_the_login_shell() {
        assert_eq!(Shell::detect(Some(OsStr::new("/bin/tcsh"))), Shell::Csh);
        assert_eq!(Shell::detect(Some(OsStr::new("/bin/csh"))), Shell::Csh);
        assert_eq!(Shell::detect(Some(OsStr::new("/bin/bash"))), Shell::Sh);
        #[cfg(unix)]
        assert_eq!(Shell::detect(None), Shell::Sh);
        #[cfg(windows)]
        assert_eq!(Shell::detect(None), Shell::PowerShell);
    }

    #[test]
    fn life_is_seconds_or_numbers_with_units() {
        assert_eq!(parse_life("600"), Ok(Duration::from_secs(600)));
        assert_eq!(parse_life("10m"), Ok(Duration::from_secs(600)));
        assert_eq!(parse_life("1h30m"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse_life("1d"), Ok(Duration::from_secs(86400)));
        assert_eq!(parse_life("1w"), Ok(Duration::from_secs(604_800)));
        assert_eq!(parse_life("1H"), Ok(Duration::from_secs(3600)));
        assert_eq!(parse_life("0"), Ok(Duration::ZERO));
        for wrong in ["", "h", "10x", "1.5h", "-5", "99999999999999999999"] {
            assert!(parse_life(wrong).is_err(), "{wrong:?}");
        }
    }
}
