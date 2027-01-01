//! Self-diagnostics for `yubihelper doctor`.

use std::fmt::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ssh_key::certificate::{CertType, Certificate};
use ssh_key::{HashAlg, PublicKey};

use crate::agent;
use crate::config::Config;
use crate::hosts::{HostKeys, SshConfigHosts};
use crate::pin::PinCache;
use crate::platform;
use crate::token::TouchPolicy;
use crate::token::piv::{PivToken, SlotKey, slot_name};

/// Runs diagnostics against the local environment and returns a human-readable
/// report. Never fails on missing YubiKey or files; issues are marked inline.
pub fn report(config: &Config, config_path: Option<&Path>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "yubihelper {} ({}/{})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    // Configuration
    let default_cfg = platform::home_dir().join(".config/yubihelper/config.toml");
    let (cfg_label, cfg_exists) = match config_path {
        Some(path) => (path.display().to_string(), path.exists()),
        None => (default_cfg.display().to_string(), default_cfg.exists()),
    };
    if cfg_exists {
        let _ = writeln!(out, "[OK]   config: {cfg_label}");
    } else {
        let _ = writeln!(
            out,
            "[INFO] config: {cfg_label} (not found, using defaults)"
        );
    }

    let pin_ttl = match config.pin_cache_ttl() {
        None => "forever".to_owned(),
        Some(d) if d.is_zero() => "0s (ask every time)".to_owned(),
        Some(d) => format_duration(d),
    };
    let _ = writeln!(
        out,
        "[INFO] policy: refuse={:?}, require_touch_always={}, deny_rules={}, pin_cache_ttl={pin_ttl}",
        config.policy.refuse,
        config.policy.require_touch_always,
        config.policy.deny.len(),
    );
    let _ = writeln!(
        out,
        "[OK]   session-lock PIN wipe: {}",
        platform::session_lock_description()
    );

    // Agent socket / named pipe
    let socket = platform::normalize_socket_path(&config.socket_path())
        .unwrap_or_else(|_| config.socket_path());
    match agent::running(&socket) {
        Some(Ok(pid)) => {
            let _ = writeln!(
                out,
                "[OK]   agent: running (pid {pid}) on {}",
                socket.display()
            );
        }
        Some(Err(e)) => {
            let _ = writeln!(
                out,
                "[WARN] agent: another process listens on {} ({e})",
                socket.display()
            );
        }
        None => {
            let _ = writeln!(out, "[WARN] agent: not running on {}", socket.display());
        }
    }
    match std::env::var_os("SSH_AUTH_SOCK") {
        Some(sock) => {
            let env_path = Path::new(&sock);
            let normalized = platform::normalize_socket_path(env_path)
                .unwrap_or_else(|_| env_path.to_path_buf());
            if normalized == socket {
                let _ = writeln!(out, "[OK]   SSH_AUTH_SOCK={}", env_path.display());
            } else {
                let _ = writeln!(
                    out,
                    "[INFO] SSH_AUTH_SOCK={} (configured socket is {})",
                    env_path.display(),
                    socket.display()
                );
            }
        }
        None => {
            let _ = writeln!(out, "[INFO] SSH_AUTH_SOCK is not set in this shell");
        }
    }

    let touch_slot = config
        .upstream
        .touch_confirm_slot
        .as_deref()
        .and_then(|s| crate::token::piv::parse_slot(s).ok());
    // YubiKey PIV slots
    let mut loaded_keys: Option<Vec<SlotKey>> = None;
    match PivToken::new_multi(
        config.allowed_serials().as_deref(),
        config.slots.as_deref(),
        PinCache::new(None),
    )
    .and_then(|t| t.with_touch_confirm_slot(config.upstream.touch_confirm_slot.as_deref()))
    .and_then(|t| t.slot_keys())
    {
        Ok(keys) if keys.is_empty() => {
            let _ = writeln!(
                out,
                "[WARN] yubikey: connected, but no PIV slot with a supported key/certificate was found"
            );
            loaded_keys = Some(keys);
        }
        Ok(keys) => {
            let _ = writeln!(out, "[OK]   yubikey: {} PIV key(s) found", keys.len());
            for key in &keys {
                let fp = key.key.fingerprint(HashAlg::Sha256);
                let alg = PublicKey::new(key.key.clone(), "").algorithm().to_string();
                let mut note = String::new();
                if touch_slot == Some(key.slot) {
                    note.push_str(" [touch-confirm button, hidden from SSH]");
                }
                if key.touch != TouchPolicy::Always {
                    if config.policy.require_touch_always {
                        note.push_str(" [WARN: hidden by policy.require_touch_always]");
                    } else {
                        note.push_str(" [WARN: touch policy is not Always]");
                    }
                }
                let _ = writeln!(
                    out,
                    "       #{} slot {}: {alg} {fp} | touch={:?} | pin={:?}{note}",
                    key.serial,
                    slot_name(key.slot),
                    key.touch,
                    key.pin_policy,
                );
            }
            loaded_keys = Some(keys);
        }
        Err(e) => {
            let _ = writeln!(out, "[WARN] yubikey: {e}");
        }
    }

    // User certificates (configured + auto-discovered ~/.ssh/*-cert.pub)
    let cert_paths = config.all_certificates();
    if cert_paths.is_empty() {
        let _ = writeln!(out, "[INFO] certificates: none found");
    } else {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for path in &cert_paths {
            inspect_certificate_file(&mut out, path, now, loaded_keys.as_deref());
        }
    }

    let _ = writeln!(
        out,
        "[INFO] upstream: socket={:?}, confirm={:?}, touch_confirm={}, touch_confirm_slot={:?}",
        config.upstream.socket,
        config.upstream.confirm,
        config.upstream.touch_confirm,
        config.upstream.touch_confirm_slot
    );

    // Known hosts and ssh_config
    let known_hosts = config.known_hosts();
    for path in &known_hosts {
        match std::fs::read_to_string(path) {
            Ok(content) => {
                let parsed = HostKeys::parse(&content);
                let _ = writeln!(
                    out,
                    "[OK]   known_hosts: {} ({} entries)",
                    path.display(),
                    parsed.entry_count()
                );
            }
            Err(e) => {
                let _ = writeln!(out, "[WARN] known_hosts: {} ({e})", path.display());
            }
        }
    }
    let ssh_configs = SshConfigHosts::load(&config.ssh_configs(), &known_hosts);
    let _ = writeln!(
        out,
        "[INFO] ssh_config: {} hostnames/aliases indexed",
        ssh_configs.candidates().len()
    );

    out
}

fn inspect_certificate_file(
    out: &mut String,
    path: &Path,
    now: u64,
    slot_keys: Option<&[SlotKey]>,
) {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            let _ = writeln!(out, "[WARN] cert {}: {e}", path.display());
            return;
        }
    };
    let mut found = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        found += 1;
        match Certificate::from_openssh(trimmed) {
            Ok(cert) => {
                if cert.cert_type() != CertType::User {
                    let _ = writeln!(
                        out,
                        "[WARN] cert {}: not a user certificate",
                        path.display()
                    );
                    continue;
                }
                let principals = if cert.valid_principals().is_empty() {
                    "*".to_owned()
                } else {
                    cert.valid_principals().join(",")
                };
                let valid = cert.valid_after() <= now && now < cert.valid_before();
                let ttl = if !valid {
                    "EXPIRED".to_owned()
                } else if cert.valid_before() == u64::MAX {
                    "valid forever".to_owned()
                } else {
                    format!(
                        "valid for {}",
                        format_duration(Duration::from_secs(
                            cert.valid_before().saturating_sub(now)
                        ))
                    )
                };
                let key_match = match slot_keys {
                    Some(keys) if keys.iter().any(|k| &k.key == cert.public_key()) => {
                        ", matches YubiKey"
                    }
                    Some(_) => ", DOES NOT match connected YubiKey",
                    None => "",
                };
                let status = if valid && !key_match.contains("DOES NOT") {
                    "[OK]  "
                } else {
                    "[WARN]"
                };
                let _ = writeln!(
                    out,
                    "{status} cert {}: principals=[{principals}], {ttl}{key_match}",
                    path.display()
                );
            }
            Err(e) => {
                let _ = writeln!(out, "[WARN] cert {}: parse error ({e})", path.display());
            }
        }
    }
    if found == 0 {
        let _ = writeln!(out, "[WARN] cert {}: file is empty", path.display());
    }
}

fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins}m");
    }
    let hours = mins / 60;
    let rem_mins = mins % 60;
    if hours < 48 {
        if rem_mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {rem_mins}m")
        }
    } else {
        let days = hours / 24;
        let rem_hours = hours % 24;
        if rem_hours == 0 {
            format!("{days}d")
        } else {
            format!("{days}d {rem_hours}h")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_durations_compactly() {
        assert_eq!(format_duration(Duration::from_secs(45)), "45s");
        assert_eq!(format_duration(Duration::from_secs(15 * 60)), "15m");
        assert_eq!(format_duration(Duration::from_secs(8 * 3600)), "8h");
        assert_eq!(
            format_duration(Duration::from_secs(8 * 3600 + 20 * 60)),
            "8h 20m"
        );
        assert_eq!(format_duration(Duration::from_secs(72 * 3600)), "3d");
    }

    #[test]
    fn report_handles_missing_files_gracefully() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            socket: Some(dir.path().join("missing.sock")),
            certificates: vec![dir.path().join("missing-cert.pub")],
            hosts: crate::config::HostsConfig {
                known_hosts: vec![dir.path().join("missing_known_hosts")],
                ..Default::default()
            },
            ..Config::default()
        };
        let text = report(&config, Some(&dir.path().join("missing.toml")));
        assert!(text.contains("yubihelper "));
        assert!(text.contains("not running"));
        assert!(text.contains("missing-cert.pub"));
        assert!(text.contains("missing_known_hosts"));
    }
}
