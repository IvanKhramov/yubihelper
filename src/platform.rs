//! Defaults and OS helpers that differ between operating systems.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use crate::peer;
use crate::peer::ProcessId;

/// Default named pipe used by the agent on Windows.
#[cfg(windows)]
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\yubihelper-agent";

/// Where the agent socket or named pipe lives unless configured otherwise.
pub fn default_socket_path() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("yubihelper/agent.sock");
    }
    #[cfg(windows)]
    {
        PathBuf::from(DEFAULT_WINDOWS_PIPE)
    }
    #[cfg(not(windows))]
    home_dir().join(".yubihelper/agent.sock")
}

/// Resolves the socket or named pipe path to a canonical form.
///
/// On Windows, OpenSSH and `npiperelay` accept both `\\.\pipe\...` and
/// `//./pipe/...`; forward-slash spellings are normalized to `\\.\pipe\...`
/// without passing them through filesystem path resolution.
pub fn normalize_socket_path(path: &Path) -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy();
        let normalized = normalize_windows_pipe(&text);
        if is_windows_pipe(&normalized) {
            return Ok(PathBuf::from(normalized));
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "on Windows the agent address must be a named pipe such as {DEFAULT_WINDOWS_PIPE}, got {}",
                path.display()
            ),
        ))
    }
    #[cfg(not(windows))]
    {
        std::path::absolute(path)
    }
}

/// Turns `//./pipe/name` or `\\.\PIPE\name` into `\\.\pipe\name`.
#[cfg(any(windows, test))]
pub(crate) fn normalize_windows_pipe(text: &str) -> String {
    let slashes = text.replace('/', "\\");
    if let Some(rest) = slashes
        .strip_prefix(r"\\.\")
        .or_else(|| slashes.strip_prefix(r"\\?\"))
        && rest.len() >= 5
        && rest[..5].eq_ignore_ascii_case("pipe\\")
    {
        return format!(r"\\.\pipe\{}", &rest[5..]);
    }
    slashes
}

#[cfg(any(windows, test))]
pub(crate) fn is_windows_pipe(text: &str) -> bool {
    text.strip_prefix(r"\\.\pipe\")
        .is_some_and(|name| !name.is_empty() && !name.contains('\\'))
}

pub fn home_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        return PathBuf::from(profile);
    }
    std::env::var_os("HOME").map_or_else(
        || {
            #[cfg(windows)]
            {
                PathBuf::from(r"C:\")
            }
            #[cfg(not(windows))]
            {
                PathBuf::from("/")
            }
        },
        PathBuf::from,
    )
}

/// The user this process acts as.
#[cfg(unix)]
pub fn user_id() -> u32 {
    // SAFETY: takes no arguments, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
}

/// Command line that runs a dialog of this program, see `ui`.
///
/// The program is started by the path it runs from, not looked up by name:
/// what is first in `PATH` is not for anyone else to decide.
pub fn builtin_dialog(kind: &str) -> Vec<String> {
    let program = std::env::current_exe()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "yubihelper".to_string());
    vec![program, "dialog".to_string(), kind.to_string()]
}

/// Keeps the memory of this process, which may hold the PIN, away from core
/// files and from other processes of the same user.
pub fn protect_memory() -> io::Result<()> {
    #[cfg(unix)]
    {
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the pointer is to a valid `rlimit` that outlives the call.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // A process that is not dumpable cannot be attached to with ptrace and
        // its /proc/<pid>/mem is closed to its own user.
        #[cfg(target_os = "linux")]
        // SAFETY: PR_SET_DUMPABLE takes an integer and touches no memory.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
        };
        // Suppresses Windows Error Reporting crash dialogs / dump prompts.
        // SAFETY: thread-safe process error mode flag update.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        }
        Ok(())
    }
}

/// Time on a clock that keeps running while the machine sleeps, counted
/// from a moment that does not change while the system is up.
///
/// `std::time::Instant` stands still during a suspend: a laptop with its
/// lid closed overnight would be a few minutes older in the morning.
pub fn time_through_sleep() -> std::time::Duration {
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
        // On macOS this clock goes on while the system is asleep.
        #[cfg(not(target_os = "linux"))]
        const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: the pointer is to a valid `timespec` that outlives the call.
        if unsafe { libc::clock_gettime(CLOCK, &mut now) } != 0 {
            // No such clock: the one that stops during sleep is still a clock.
            static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            return START.get_or_init(std::time::Instant::now).elapsed();
        }
        std::time::Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::GetTickCount64;
        // `GetTickCount64` advances during sleep and hibernation.
        // SAFETY: takes no arguments and cannot fail.
        let ms = unsafe { GetTickCount64() };
        std::time::Duration::from_millis(ms)
    }
}

/// Where the system keeps its colour emoji font, most likely place first.
pub fn color_emoji_fonts() -> &'static [&'static str] {
    #[cfg(target_os = "macos")]
    {
        &["/System/Library/Fonts/Apple Color Emoji.ttc"]
    }
    #[cfg(windows)]
    {
        &[r"C:\Windows\Fonts\seguiemj.ttf"]
    }
    #[cfg(all(not(target_os = "macos"), not(windows)))]
    {
        &[
            "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf",
            "/usr/share/fonts/noto/NotoColorEmoji.ttf",
            "/usr/share/fonts/google-noto-color-emoji-fonts/NotoColorEmoji.ttf",
        ]
    }
}

/// Identifies the parent of the current process, so a child dialog can close
/// itself if the agent disappears.
pub fn parent_process() -> Option<ProcessId> {
    #[cfg(unix)]
    {
        let pid = std::os::unix::process::parent_id();
        Some(ProcessId { pid, started: 0 })
    }
    #[cfg(windows)]
    {
        peer::parent_of(std::process::id())
    }
}

/// Whether `parent` is still this process's live parent.
pub fn parent_is_alive(parent: Option<ProcessId>) -> bool {
    let Some(parent) = parent else {
        return true;
    };
    #[cfg(unix)]
    {
        std::os::unix::process::parent_id() == parent.pid
    }
    #[cfg(windows)]
    {
        peer::identify(parent.pid) == Some(parent)
    }
}

/// Prevents a spawned helper command from flashing a console window on Windows.
#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pipe_paths_are_normalized() {
        assert_eq!(
            normalize_windows_pipe("//./pipe/yubihelper-agent"),
            r"\\.\pipe\yubihelper-agent"
        );
        assert_eq!(
            normalize_windows_pipe(r"\\.\PIPE\openssh-ssh-agent"),
            r"\\.\pipe\openssh-ssh-agent"
        );
        assert!(is_windows_pipe(r"\\.\pipe\yubihelper-agent"));
        assert!(!is_windows_pipe(r"\\.\pipe\"));
        assert!(!is_windows_pipe(r"\\.\pipe\nested\name"));
        assert!(!is_windows_pipe(r"C:\temp\agent.sock"));
    }
}
