//! Self-update command (`yubihelper update`) with SHA-256 verification.
//!
//! Resolves the latest release tag via GitHub's `/releases/latest` redirect
//! (avoiding unauthenticated API rate limits), downloads the platform binary
//! and its `.sha256` sidecar using the system `curl`, verifies the checksum in
//! pure Rust, atomically swaps the executable, and restarts any active
//! yubihelper background service.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};

/// Default GitHub repository (`owner/repo`) hosting prebuilt releases.
pub const DEFAULT_REPO: &str = "IvanKhramov/yubihelper";

/// Options for [`run`].
#[derive(Clone, Debug)]
pub struct UpdateOptions {
    pub check_only: bool,
    pub force: bool,
    pub version: Option<String>,
    pub repo: String,
    pub socket: PathBuf,
}

/// Runs `yubihelper update` and returns a human-readable summary.
pub fn run(options: &UpdateOptions) -> anyhow::Result<String> {
    let asset = platform_asset()?;
    let current = env!("CARGO_PKG_VERSION");
    let target_tag = match &options.version {
        Some(tag) => normalize_tag(tag),
        None => resolve_latest_tag(&options.repo)?,
    };
    let target_ver = strip_v(&target_tag);

    let mut out = String::new();
    let _ = writeln!(out, "current: v{current}");
    let _ = writeln!(out, "target:  {target_tag} ({asset})");

    let newer = is_newer(current, target_ver);
    if options.check_only {
        if newer {
            let _ = writeln!(out, "status:  update available (run `yubihelper update`)");
        } else if strip_v(current) == target_ver {
            let _ = writeln!(out, "status:  up to date");
        } else {
            let _ = writeln!(out, "status:  current build is newer than {target_tag}");
        }
        return Ok(out);
    }

    if !options.force && !newer && options.version.is_none() {
        let _ = writeln!(out, "already up to date (v{current})");
        return Ok(out);
    }

    let exe = std::env::current_exe().context("locating current yubihelper executable")?;
    let parent = exe
        .parent()
        .context("current executable has no parent directory")?;
    let stem = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("yubihelper");

    // Clean up any leftover `.old` binary from an earlier Windows update.
    let backup = parent.join(format!("{stem}.old"));
    if backup.exists() {
        let _ = std::fs::remove_file(&backup);
    }

    let staged = parent.join(format!("{stem}.new"));
    let base_url = format!(
        "https://github.com/{}/releases/download/{target_tag}",
        options.repo
    );
    let bin_url = format!("{base_url}/{asset}");
    let sha_url = format!("{base_url}/{asset}.sha256");

    let sha_text = fetch_text(&sha_url)
        .with_context(|| format!("downloading checksum file from {sha_url}"))?;
    let expected = parse_sha256(&sha_text)
        .with_context(|| format!("parsing SHA-256 checksum from {sha_url}"))?;

    if let Err(e) = download_file(&bin_url, &staged) {
        let _ = std::fs::remove_file(&staged);
        return Err(e).with_context(|| format!("downloading {bin_url}"));
    }

    let actual = match file_sha256(&staged) {
        Ok(hash) => hash,
        Err(e) => {
            let _ = std::fs::remove_file(&staged);
            return Err(e).context("computing SHA-256 of downloaded binary");
        }
    };
    if actual != expected {
        let _ = std::fs::remove_file(&staged);
        bail!("SHA-256 mismatch for {asset}: expected {expected}, got {actual}");
    }
    let _ = writeln!(out, "sha256:  verified ({actual})");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)) {
            let _ = std::fs::remove_file(&staged);
            return Err(e).context("setting executable permission on downloaded binary");
        }
    }

    let replaced_note = replace_executable(&exe, &staged, &backup, &options.socket)?;
    let _ = writeln!(out, "updated: {} -> {target_tag}", exe.display());
    if let Some(note) = replaced_note {
        let _ = writeln!(out, "{note}");
    }
    Ok(out)
}

fn platform_asset() -> anyhow::Result<&'static str> {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        Ok("yubihelper-x86_64-windows.exe")
    }
    #[cfg(target_os = "macos")]
    {
        Ok("yubihelper-universal-macos")
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        Ok("yubihelper-x86_64-linux")
    }
    #[cfg(not(any(
        all(target_os = "windows", target_arch = "x86_64"),
        target_os = "macos",
        all(target_os = "linux", target_arch = "x86_64")
    )))]
    {
        bail!("no prebuilt release binary is published for this OS/architecture")
    }
}

fn curl_binary() -> &'static str {
    #[cfg(windows)]
    {
        "curl.exe"
    }
    #[cfg(not(windows))]
    {
        "curl"
    }
}

fn resolve_latest_tag(repo: &str) -> anyhow::Result<String> {
    let url = format!("https://github.com/{repo}/releases/latest");
    let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let output = Command::new(curl_binary())
        .args(["-fsSLI", "-o", null_sink, "-w", "%{url_effective}", &url])
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {} to check latest release", curl_binary()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "checking latest release at {url} failed ({}): {}",
            output.status,
            stderr.trim()
        );
    }
    let effective = String::from_utf8_lossy(&output.stdout);
    parse_tag_from_release_url(effective.trim())
        .with_context(|| format!("could not determine release tag from {}", effective.trim()))
}

fn fetch_text(url: &str) -> anyhow::Result<String> {
    let output = Command::new(curl_binary())
        .args(["-fsSL", url])
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {}", curl_binary()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "{} failed ({}): {}",
            curl_binary(),
            output.status,
            stderr.trim()
        );
    }
    String::from_utf8(output.stdout).context("non-UTF-8 response body")
}

fn download_file(url: &str, dest: &Path) -> anyhow::Result<()> {
    let status = Command::new(curl_binary())
        .args(["-fL", "--progress-bar", "-o"])
        .arg(dest)
        .arg(url)
        .stdin(Stdio::null())
        .status()
        .with_context(|| format!("running {}", curl_binary()))?;
    if !status.success() {
        bail!("{} exited with {status}", curl_binary());
    }
    Ok(())
}

/// Computes the lowercase hex SHA-256 digest of a file.
pub fn file_sha256(path: &Path) -> anyhow::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Parses a 64-character hex SHA-256 digest from a `.sha256` file.
pub fn parse_sha256(text: &str) -> anyhow::Result<String> {
    let token = text
        .split_whitespace()
        .next()
        .context("checksum file is empty")?
        .trim_start_matches('\u{feff}')
        .to_ascii_lowercase();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("unexpected SHA-256 format: {token:?}");
    }
    Ok(token)
}

/// Extracts `vX.Y.Z` from a GitHub release redirect URL such as
/// `https://github.com/owner/repo/releases/tag/v0.8.0`.
pub fn parse_tag_from_release_url(url: &str) -> Option<String> {
    let (_, tail) = url.rsplit_once("/releases/tag/")?;
    let tag = tail.trim_end_matches('/').split(['?', '#']).next()?;
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_owned())
    }
}

fn normalize_tag(tag: &str) -> String {
    let trimmed = tag.trim();
    if trimmed.starts_with('v') {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    }
}

fn strip_v(version: &str) -> &str {
    version.trim().strip_prefix('v').unwrap_or(version.trim())
}

/// Returns true when `candidate` is strictly newer than `current` (by numeric
/// `major.minor.patch` comparison).
pub fn is_newer(current: &str, candidate: &str) -> bool {
    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let core = strip_v(s).split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next().unwrap_or("0").parse().ok()?;
        Some((major, minor, patch))
    };
    match (parse(current), parse(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => strip_v(current) != strip_v(candidate),
    }
}

fn replace_executable(
    exe: &Path,
    staged: &Path,
    backup: &Path,
    socket: &Path,
) -> anyhow::Result<Option<String>> {
    #[cfg(unix)]
    {
        let _ = (backup, socket);
        if let Err(e) = std::fs::rename(staged, exe) {
            let _ = std::fs::remove_file(staged);
            return Err(e).with_context(|| {
                format!(
                    "replacing {} (if installed under /usr/local/bin, re-run with sudo)",
                    exe.display()
                )
            });
        }
        Ok(restart_unix_service())
    }

    #[cfg(windows)]
    {
        // Stop any running background agent holding the pipe before swapping.
        if let Some(Ok(pid)) = crate::agent::running(socket)
            && pid != std::process::id()
        {
            let _ = crate::daemon::terminate(pid);
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        // Windows allows renaming a running `.exe`, even while this process executes.
        std::fs::rename(exe, backup).with_context(|| {
            format!(
                "moving current binary {} to {} before replacement",
                exe.display(),
                backup.display()
            )
        })?;
        if let Err(e) = std::fs::rename(staged, exe) {
            let _ = std::fs::rename(backup, exe);
            let _ = std::fs::remove_file(staged);
            return Err(e).with_context(|| format!("installing new binary at {}", exe.display()));
        }
        Ok(restart_windows_task())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (exe, staged, backup, socket);
        bail!("self-update is not supported on this operating system")
    }
}

#[cfg(target_os = "linux")]
fn restart_unix_service() -> Option<String> {
    let mut restarted = Vec::new();
    for unit in ["yubihelper.service", "yubihelper-bridge.service"] {
        let active = Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", unit])
            .stdin(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if active
            && Command::new("systemctl")
                .args(["--user", "restart", unit])
                .stdin(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        {
            restarted.push(unit);
        }
    }
    if restarted.is_empty() {
        None
    } else {
        Some(format!("restarted: {}", restarted.join(", ")))
    }
}

#[cfg(target_os = "macos")]
fn restart_unix_service() -> Option<String> {
    // SAFETY: `getuid` has no preconditions.
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/com.yubihelper.agent");
    let loaded = Command::new("launchctl")
        .args(["print", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if loaded
        && Command::new("launchctl")
            .args(["kickstart", "-k", &target])
            .stdin(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    {
        return Some(format!("restarted: {target}"));
    }
    None
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn restart_unix_service() -> Option<String> {
    None
}

#[cfg(windows)]
fn restart_windows_task() -> Option<String> {
    let exists = Command::new("schtasks")
        .args(["/Query", "/TN", "yubihelper"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if exists
        && Command::new("schtasks")
            .args(["/Run", "/TN", "yubihelper"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    {
        return Some("restarted: Scheduled Task \"yubihelper\"".to_owned());
    }
    Some("note: restart your agent (`yubihelper agent`) to run the new version".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_tag_from_github_redirect_url() {
        assert_eq!(
            parse_tag_from_release_url(
                "https://github.com/IvanKhramov/yubihelper/releases/tag/v0.8.0"
            ),
            Some("v0.8.0".to_owned())
        );
        assert_eq!(
            parse_tag_from_release_url(
                "https://github.com/IvanKhramov/yubihelper/releases/tag/v1.2.3/"
            ),
            Some("v1.2.3".to_owned())
        );
        assert_eq!(
            parse_tag_from_release_url("https://github.com/IvanKhramov/yubihelper/releases"),
            None
        );
    }

    #[test]
    fn compares_semver_versions_correctly() {
        assert!(is_newer("0.7.1", "0.8.0"));
        assert!(is_newer("0.7.1", "v0.8.0"));
        assert!(is_newer("0.9.0", "0.10.0"));
        assert!(is_newer("0.8.0", "1.0.0"));
        assert!(!is_newer("0.8.0", "0.8.0"));
        assert!(!is_newer("0.8.0", "v0.8.0"));
        assert!(!is_newer("0.8.0", "0.7.1"));
    }

    #[test]
    fn parses_sha256_sidecar_formats() {
        let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(
            parse_sha256(&format!("{hash}  yubihelper-x86_64-linux\n")).unwrap(),
            hash
        );
        assert_eq!(
            parse_sha256(&format!("\u{feff}{}", hash.to_ascii_uppercase())).unwrap(),
            hash
        );
        assert!(parse_sha256("not-a-hash").is_err());
    }

    #[test]
    fn computes_file_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("empty");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(
            file_sha256(&file).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
