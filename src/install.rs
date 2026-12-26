//! Idempotent autostart installation and removal (`yubihelper install` / `uninstall`).
//!
//! Creates and removes only yubihelper's own service definition (systemd user
//! unit on Linux, LaunchAgent plist on macOS, Task Scheduler entry on Windows).
//! Never edits `~/.ssh/config` or touches keys.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::Context;

#[cfg(unix)]
use crate::platform;

/// Options for `yubihelper install`.
#[derive(Clone, Debug)]
pub struct InstallOptions {
    pub dry_run: bool,
    pub socket: Option<PathBuf>,
    pub bridge_relay: Vec<OsString>,
}

/// Installs (or previews with `dry_run`) the OS autostart entry for yubihelper.
pub fn install(options: &InstallOptions) -> anyhow::Result<String> {
    let exe = std::env::current_exe().context("locating yubihelper executable")?;
    #[cfg(target_os = "linux")]
    {
        install_linux(&exe, options)
    }
    #[cfg(target_os = "macos")]
    {
        install_macos(&exe, options)
    }
    #[cfg(windows)]
    {
        install_windows(&exe, options)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (exe, options);
        anyhow::bail!("autostart installation is not supported on this operating system")
    }
}

/// Removes (or previews with `dry_run`) only yubihelper's own autostart entry.
pub fn uninstall(dry_run: bool, bridge: bool) -> anyhow::Result<String> {
    #[cfg(target_os = "linux")]
    {
        uninstall_linux(dry_run, bridge)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = bridge;
        uninstall_macos(dry_run)
    }
    #[cfg(windows)]
    {
        let _ = bridge;
        uninstall_windows(dry_run)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (dry_run, bridge);
        anyhow::bail!("autostart removal is not supported on this operating system")
    }
}

/// Renders the Linux `systemd --user` unit file for either the native agent
/// or the WSL2 bridge.
pub fn render_systemd_unit(exe: &Path, socket: Option<&Path>, bridge_relay: &[OsString]) -> String {
    let mut exec = quote_systemd(&exe.to_string_lossy());
    if bridge_relay.is_empty() {
        exec.push_str(" agent -D");
        if let Some(socket) = socket {
            exec.push_str(" -a ");
            exec.push_str(&quote_systemd(&socket.to_string_lossy()));
        }
    } else {
        exec.push_str(" bridge");
        if let Some(socket) = socket {
            exec.push_str(" -a ");
            exec.push_str(&quote_systemd(&socket.to_string_lossy()));
        }
        exec.push_str(" --");
        for arg in bridge_relay {
            exec.push(' ');
            exec.push_str(&quote_systemd(&arg.to_string_lossy()));
        }
    }
    let desc = if bridge_relay.is_empty() {
        "yubihelper SSH agent"
    } else {
        "yubihelper Windows named-pipe bridge"
    };
    format!(
        "[Unit]\n\
         Description={desc}\n\
         \n\
         [Service]\n\
         ExecStart={exec}\n\
         Restart=on-failure\n\
         RestartSec=1\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

fn quote_systemd(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '\\')
    {
        let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        arg.to_owned()
    }
}

/// Renders the macOS LaunchAgent plist.
pub fn render_launchd_plist(exe: &Path, socket: Option<&Path>) -> String {
    let mut args = vec![
        exe.to_string_lossy().into_owned(),
        "agent".to_owned(),
        "-D".to_owned(),
    ];
    if let Some(socket) = socket {
        args.push("-a".to_owned());
        args.push(socket.to_string_lossy().into_owned());
    }
    let items: String = args
        .iter()
        .map(|a| format!("        <string>{}</string>\n", xml_escape(a)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
             <key>Label</key>\n\
             <string>com.yubihelper.agent</string>\n\
             <key>ProgramArguments</key>\n\
             <array>\n\
         {items}\
             </array>\n\
             <key>RunAtLoad</key>\n\
             <true/>\n\
             <key>KeepAlive</key>\n\
             <true/>\n\
         </dict>\n\
         </plist>\n"
    )
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Builds the Windows Task Scheduler command string for `schtasks /TR`.
pub fn render_windows_task_command(exe: &Path, socket: Option<&Path>) -> String {
    let mut cmd = format!("\"{}\" agent -D --background-child", exe.display());
    if let Some(socket) = socket {
        cmd.push_str(&format!(" --socket \"{}\"", socket.display()));
    }
    cmd
}

#[cfg(target_os = "linux")]
fn install_linux(exe: &Path, options: &InstallOptions) -> anyhow::Result<String> {
    let unit_name = if options.bridge_relay.is_empty() {
        "yubihelper.service"
    } else {
        "yubihelper-bridge.service"
    };
    let dir = platform::home_dir().join(".config/systemd/user");
    let path = dir.join(unit_name);
    let unit = render_systemd_unit(exe, options.socket.as_deref(), &options.bridge_relay);
    if options.dry_run {
        return Ok(format!(
            "[dry-run] would write {}:\n{unit}\n[dry-run] would run: systemctl --user daemon-reload && systemctl --user enable --now {unit_name}\n",
            path.display()
        ));
    }
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::write(&path, &unit).with_context(|| format!("writing {}", path.display()))?;
    run_checked("systemctl", &["--user", "daemon-reload"])?;
    run_checked("systemctl", &["--user", "enable", "--now", unit_name])?;
    Ok(format!(
        "installed and started {} ({})\n",
        unit_name,
        path.display()
    ))
}

#[cfg(target_os = "linux")]
fn uninstall_linux(dry_run: bool, bridge: bool) -> anyhow::Result<String> {
    let unit_name = if bridge {
        "yubihelper-bridge.service"
    } else {
        "yubihelper.service"
    };
    let path = platform::home_dir()
        .join(".config/systemd/user")
        .join(unit_name);
    if dry_run {
        return Ok(format!(
            "[dry-run] would run: systemctl --user disable --now {unit_name}\n[dry-run] would remove {}\n",
            path.display()
        ));
    }
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "disable", "--now", unit_name])
        .status();
    if path.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    }
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();
    Ok(format!("removed {unit_name} ({})\n", path.display()))
}

#[cfg(target_os = "macos")]
fn install_macos(exe: &Path, options: &InstallOptions) -> anyhow::Result<String> {
    let dir = platform::home_dir().join("Library/LaunchAgents");
    let path = dir.join("com.yubihelper.agent.plist");
    let plist = render_launchd_plist(exe, options.socket.as_deref());
    let uid = platform::user_id();
    let domain = format!("gui/{uid}");
    if options.dry_run {
        return Ok(format!(
            "[dry-run] would write {}:\n{plist}\n[dry-run] would run: launchctl bootstrap {domain} {}\n",
            path.display(),
            path.display()
        ));
    }
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::write(&path, &plist).with_context(|| format!("writing {}", path.display()))?;
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &domain])
        .arg(&path)
        .status();
    run_checked(
        "launchctl",
        &["bootstrap", &domain, &path.to_string_lossy()],
    )?;
    Ok(format!(
        "installed and started LaunchAgent ({})\n",
        path.display()
    ))
}

#[cfg(target_os = "macos")]
fn uninstall_macos(dry_run: bool) -> anyhow::Result<String> {
    let path = platform::home_dir().join("Library/LaunchAgents/com.yubihelper.agent.plist");
    let uid = platform::user_id();
    let domain = format!("gui/{uid}");
    if dry_run {
        return Ok(format!(
            "[dry-run] would run: launchctl bootout {domain} {}\n[dry-run] would remove {}\n",
            path.display(),
            path.display()
        ));
    }
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &domain])
        .arg(&path)
        .status();
    if path.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    }
    Ok(format!("removed LaunchAgent ({})\n", path.display()))
}

#[cfg(windows)]
fn install_windows(exe: &Path, options: &InstallOptions) -> anyhow::Result<String> {
    let task_cmd = render_windows_task_command(exe, options.socket.as_deref());
    if options.dry_run {
        return Ok(format!(
            "[dry-run] would create Windows Task Scheduler task 'yubihelper' (ONLOGON):\n  {task_cmd}\n"
        ));
    }
    run_checked(
        "schtasks.exe",
        &[
            "/Create",
            "/F",
            "/SC",
            "ONLOGON",
            "/TN",
            "yubihelper",
            "/TR",
            &task_cmd,
        ],
    )?;
    let _ = std::process::Command::new("schtasks.exe")
        .args(["/Run", "/TN", "yubihelper"])
        .status();
    Ok(format!(
        "installed and started Windows Task Scheduler task 'yubihelper' ({task_cmd})\n"
    ))
}

#[cfg(windows)]
fn uninstall_windows(dry_run: bool) -> anyhow::Result<String> {
    if dry_run {
        return Ok("[dry-run] would delete Windows Task Scheduler task 'yubihelper'\n".to_owned());
    }
    run_checked("schtasks.exe", &["/Delete", "/F", "/TN", "yubihelper"])?;
    Ok("removed Windows Task Scheduler task 'yubihelper'\n".to_owned())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn run_checked(program: &str, args: &[&str]) -> anyhow::Result<()> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("running {program}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("{program} {:?} failed: {}", args, stderr.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_systemd_agent_and_bridge_units() {
        let agent = render_systemd_unit(Path::new("/usr/local/bin/yubihelper"), None, &[]);
        assert!(agent.contains("ExecStart=/usr/local/bin/yubihelper agent -D"));
        assert!(agent.contains("WantedBy=default.target"));

        let bridge = render_systemd_unit(
            Path::new("/home/u/.local/bin/yubihelper"),
            Some(Path::new("/home/u/.yubihelper/agent.sock")),
            &[
                OsString::from("npiperelay.exe"),
                OsString::from("-ei"),
                OsString::from("-s"),
                OsString::from("//./pipe/yubihelper-agent"),
            ],
        );
        assert!(bridge.contains(
            "ExecStart=/home/u/.local/bin/yubihelper bridge -a /home/u/.yubihelper/agent.sock -- npiperelay.exe -ei -s //./pipe/yubihelper-agent"
        ));
    }

    #[test]
    fn renders_launchd_plist_and_windows_task() {
        let plist = render_launchd_plist(Path::new("/usr/local/bin/yubihelper"), None);
        assert!(plist.contains("<string>com.yubihelper.agent</string>"));
        assert!(plist.contains("<string>/usr/local/bin/yubihelper</string>"));

        let win = render_windows_task_command(
            Path::new(r"C:\Users\me\yubihelper.exe"),
            Some(Path::new(r"\\.\pipe\yubihelper-agent")),
        );
        assert!(win.contains(r#""C:\Users\me\yubihelper.exe" agent -D --background-child"#));
        assert!(win.contains(r#"--socket "\\.\pipe\yubihelper-agent""#));
    }
}
