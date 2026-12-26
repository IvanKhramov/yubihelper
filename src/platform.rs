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

/// Whether automatic PIN wipe on OS screen lock/suspend is active on this OS.
pub const SESSION_LOCK_SUPPORTED: bool = true;

/// Human-readable description of session lock / device removal protection on this OS.
pub fn session_lock_description() -> &'static str {
    #[cfg(windows)]
    {
        "Windows WTS lock/disconnect, suspend, and USB removal"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS screen-lock/screensaver notifications, sleep, and USB removal"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux logind Lock/PrepareForSleep (when dbus-monitor/gdbus is present) and USB removal"
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        "PC/SC USB removal"
    }
}

/// Starts background watchers that invoke `on_lock` when the OS session is
/// locked, disconnected, or suspended, or when a YubiKey is unplugged.
pub fn watch_session_lock(on_lock: std::sync::Arc<dyn Fn() + Send + Sync>) {
    #[cfg(windows)]
    windows_session_watch::start(on_lock.clone());
    #[cfg(target_os = "macos")]
    macos_session_watch::start(on_lock.clone());
    #[cfg(target_os = "linux")]
    linux_session_watch::start(on_lock.clone());
    pcsc_removal_watch::start(on_lock);
}

/// Watches PC/SC YubiKey readers and fires `on_lock` whenever a previously
/// present YubiKey is unplugged or removed from its reader.
mod pcsc_removal_watch {
    use std::collections::HashSet;
    use std::ffi::{CStr, CString};
    use std::sync::Arc;
    use std::time::Duration;

    pub fn start(on_lock: Arc<dyn Fn() + Send + Sync>) {
        let _ = std::thread::Builder::new()
            .name("yubikey-removal-watch".into())
            .spawn(move || run(on_lock));
    }

    fn run(on_lock: Arc<dyn Fn() + Send + Sync>) {
        let mut prev_readers: HashSet<String> = HashSet::new();
        loop {
            let Ok(ctx) = pcsc::Context::establish(pcsc::Scope::User) else {
                std::thread::sleep(Duration::from_secs(5));
                continue;
            };
            let pnp = CString::new(r"\\?PnP?\Notification").expect("static cstr");
            loop {
                let mut buf = [0u8; 2048];
                let current_c: Vec<CString> = match ctx.list_readers(&mut buf) {
                    Ok(iter) => iter
                        .filter(|name| name.to_string_lossy().to_lowercase().contains("yubikey"))
                        .map(CStr::to_owned)
                        .collect(),
                    Err(pcsc::Error::NoReadersAvailable) => Vec::new(),
                    Err(_) => break,
                };
                let current_names: HashSet<String> = current_c
                    .iter()
                    .map(|c| c.to_string_lossy().into_owned())
                    .collect();
                if prev_readers.iter().any(|old| !current_names.contains(old)) {
                    log::info!("YubiKey unplugged: triggering session lock wipe");
                    on_lock();
                }
                prev_readers = current_names;

                let mut states = Vec::with_capacity(current_c.len() + 1);
                states.push(pcsc::ReaderState::new(pnp.clone(), pcsc::State::UNAWARE));
                for reader in &current_c {
                    states.push(pcsc::ReaderState::new(reader.clone(), pcsc::State::UNAWARE));
                }
                // Populate initial states without blocking.
                if ctx.get_status_change(Duration::ZERO, &mut states).is_err() {
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
                for s in &mut states {
                    s.sync_current_state();
                }
                // Block until any YubiKey is added/removed or its card disappears.
                match ctx.get_status_change(Duration::from_secs(30), &mut states) {
                    Ok(()) => {
                        let card_removed = states.iter().skip(1).any(|s| {
                            let ev = s.event_state();
                            ev.contains(pcsc::State::CHANGED)
                                && (ev.contains(pcsc::State::EMPTY)
                                    || ev.contains(pcsc::State::UNAVAILABLE)
                                    || ev.contains(pcsc::State::UNKNOWN))
                        });
                        if card_removed {
                            log::info!("YubiKey card removed: triggering session lock wipe");
                            on_lock();
                        }
                    }
                    Err(pcsc::Error::Timeout) => {}
                    Err(_) => break,
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_session_watch {
    use std::ffi::c_void;
    use std::sync::{Arc, OnceLock};

    static CALLBACK: OnceLock<Arc<dyn Fn() + Send + Sync>> = OnceLock::new();

    type CFNotificationCenterRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFNotificationCallback = extern "C" fn(
        center: CFNotificationCenterRef,
        observer: *mut c_void,
        name: CFStringRef,
        object: *const c_void,
        user_info: CFDictionaryRef,
    );

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NOTIFICATION_SUSPENSION_BEHAVIOR_DELIVER_IMMEDIATELY: isize = 4;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFNotificationCenterGetDistributedCenter() -> CFNotificationCenterRef;
        fn CFNotificationCenterAddObserver(
            center: CFNotificationCenterRef,
            observer: *const c_void,
            callback: CFNotificationCallback,
            name: CFStringRef,
            object: *const c_void,
            suspension_behavior: isize,
        );
        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFRelease(cf: *const c_void);
        fn CFRunLoopRun();
    }

    extern "C" fn on_notification(
        _center: CFNotificationCenterRef,
        _observer: *mut c_void,
        _name: CFStringRef,
        _object: *const c_void,
        _user_info: CFDictionaryRef,
    ) {
        if let Some(cb) = CALLBACK.get() {
            cb();
        }
    }

    pub fn start(on_lock: Arc<dyn Fn() + Send + Sync>) {
        if CALLBACK.set(on_lock).is_err() {
            return;
        }
        let _ = std::thread::Builder::new()
            .name("macos-session-watch".into())
            .spawn(|| {
                // SAFETY: CoreFoundation distributed notification center API.
                unsafe {
                    let center = CFNotificationCenterGetDistributedCenter();
                    if center.is_null() {
                        return;
                    }
                    let names = [
                        "com.apple.screenIsLocked",
                        "com.apple.screensaver.didstart",
                        "com.apple.sessionDidResignActive",
                    ];
                    for name in names {
                        let cf = CFStringCreateWithBytes(
                            std::ptr::null(),
                            name.as_ptr(),
                            name.len() as isize,
                            K_CF_STRING_ENCODING_UTF8,
                            0,
                        );
                        if !cf.is_null() {
                            CFNotificationCenterAddObserver(
                                center,
                                std::ptr::null(),
                                on_notification,
                                cf,
                                std::ptr::null(),
                                K_CF_NOTIFICATION_SUSPENSION_BEHAVIOR_DELIVER_IMMEDIATELY,
                            );
                            CFRelease(cf);
                        }
                    }
                    CFRunLoopRun();
                }
            });
    }
}

#[cfg(target_os = "linux")]
mod linux_session_watch {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::Arc;

    pub fn start(on_lock: Arc<dyn Fn() + Send + Sync>) {
        let _ = std::thread::Builder::new()
            .name("linux-session-watch".into())
            .spawn(move || {
                // Subscribe to logind Lock / LockedHint / PrepareForSleep via
                // `gdbus` or `dbus-monitor` (no libdbus link dependency so the
                // portable glibc 2.17 binary keeps working everywhere).
                let child = Command::new("gdbus")
                    .args([
                        "monitor",
                        "--system",
                        "--dest",
                        "org.freedesktop.login1",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .or_else(|_| {
                        Command::new("dbus-monitor")
                            .args([
                                "--system",
                                "type='signal',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'",
                                "type='signal',interface='org.freedesktop.login1.Session',member='Lock'",
                                "type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',arg0='org.freedesktop.login1.Session'",
                            ])
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::null())
                            .spawn()
                    });
                let Ok(mut child) = child else {
                    log::debug!("linux session watcher: neither gdbus nor dbus-monitor available");
                    return;
                };
                let Some(stdout) = child.stdout.take() else {
                    return;
                };
                let reader = BufReader::new(stdout);
                let mut saw_prepare_sleep = false;
                let mut saw_locked_hint = false;
                for line in reader.lines().map_while(Result::ok) {
                    if line.contains("PrepareForSleep (true,)")
                        || line.contains("LockedHint': <true>")
                        || line.contains(".Session.Lock ()")
                        || line.contains("member=Lock")
                    {
                        on_lock();
                        saw_prepare_sleep = false;
                        saw_locked_hint = false;
                        continue;
                    }
                    if line.contains("member=PrepareForSleep") {
                        saw_prepare_sleep = true;
                        continue;
                    }
                    if line.contains("string \"LockedHint\"") {
                        saw_locked_hint = true;
                        continue;
                    }
                    if (saw_prepare_sleep || saw_locked_hint) && line.contains("boolean true") {
                        on_lock();
                        saw_prepare_sleep = false;
                        saw_locked_hint = false;
                    } else if line.contains("boolean false") {
                        saw_prepare_sleep = false;
                        saw_locked_hint = false;
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
            });
    }
}

#[cfg(windows)]
mod windows_session_watch {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::{Arc, OnceLock};

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, HWND_MESSAGE, MSG,
        PBT_APMSUSPEND, RegisterClassW, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW,
        WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
    };

    static CALLBACK: OnceLock<Arc<dyn Fn() + Send + Sync>> = OnceLock::new();

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let should_lock = match msg {
            WM_WTSSESSION_CHANGE => matches!(
                wparam as u32,
                WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT
            ),
            WM_POWERBROADCAST => wparam as u32 == PBT_APMSUSPEND,
            _ => false,
        };
        if should_lock && let Some(cb) = CALLBACK.get() {
            cb();
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn start(on_lock: Arc<dyn Fn() + Send + Sync>) {
        if CALLBACK.set(on_lock).is_err() {
            return;
        }
        let _ = std::thread::Builder::new()
            .name("session-watch".into())
            .spawn(|| {
                let class_name: Vec<u16> = OsStr::new("YubihelperSessionWatch")
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                // SAFETY: creates a private message-only window for this thread
                // and registers for WTS session notifications.
                unsafe {
                    let hinstance = GetModuleHandleW(std::ptr::null());
                    let wc = WNDCLASSW {
                        style: 0,
                        lpfnWndProc: Some(wndproc),
                        cbClsExtra: 0,
                        cbWndExtra: 0,
                        hInstance: hinstance,
                        hIcon: std::ptr::null_mut(),
                        hCursor: std::ptr::null_mut(),
                        hbrBackground: std::ptr::null_mut(),
                        lpszMenuName: std::ptr::null(),
                        lpszClassName: class_name.as_ptr(),
                    };
                    RegisterClassW(&raw const wc);
                    let hwnd = CreateWindowExW(
                        0,
                        class_name.as_ptr(),
                        class_name.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        HWND_MESSAGE,
                        std::ptr::null_mut(),
                        hinstance,
                        std::ptr::null(),
                    );
                    if hwnd.is_null() {
                        log::warn!("session lock watcher: failed to create message window");
                        return;
                    }
                    if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
                        log::warn!("session lock watcher: WTSRegisterSessionNotification failed");
                    }
                    let mut msg: MSG = std::mem::zeroed();
                    while GetMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                        DispatchMessageW(&raw const msg);
                    }
                }
            });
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
