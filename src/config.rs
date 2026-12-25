//! Configuration file.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use serde::Deserialize;

use crate::platform;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Agent socket path.
    pub socket: Option<PathBuf>,
    /// Use the YubiKey with this serial number; required when several are connected.
    pub serial: Option<u32>,
    /// PIV slots to offer, as hex numbers such as "9a". Default: every slot with a certificate.
    pub slots: Option<Vec<String>>,
    /// Seconds the PIN stays in memory. Absent: until the agent exits or
    /// `ssh-add -D`. Zero: ask every time.
    pub pin_cache_ttl: Option<u64>,
    pub dialog: DialogConfig,
    pub hosts: HostsConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DialogConfig {
    /// Dialog command, see `platform::default_dialog_command`. An empty list disables the dialog.
    pub command: Vec<String>,
    /// For keys that may or may not need a touch: how long a signature may
    /// take before the dialog is shown.
    pub touch_delay_ms: u64,
}

impl Default for DialogConfig {
    fn default() -> Self {
        Self {
            command: platform::default_dialog_command(),
            touch_delay_ms: 250,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostsConfig {
    /// Files consulted to name a server by its host key.
    pub known_hosts: Vec<PathBuf>,
    /// Run `ssh -G` to resolve aliases from `ssh_config` into host names.
    pub resolve_with_ssh: bool,
}

impl Default for HostsConfig {
    fn default() -> Self {
        Self {
            known_hosts: vec![PathBuf::from("~/.ssh/known_hosts")],
            resolve_with_ssh: true,
        }
    }
}

impl Config {
    /// Loads `path`, or the default location if it exists, or built-in defaults.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let default_path = platform::home_dir().join(".config/yubikey-helper/config.toml");
        let path = match path {
            Some(path) => path,
            None if default_path.exists() => &default_path,
            None => return Ok(Self::default()),
        };
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn socket_path(&self) -> PathBuf {
        self.socket
            .as_deref()
            .map_or_else(platform::default_socket_path, expand_home)
    }

    pub fn pin_cache_ttl(&self) -> Option<Duration> {
        self.pin_cache_ttl.map(Duration::from_secs)
    }

    pub fn known_hosts(&self) -> Vec<PathBuf> {
        self.hosts
            .known_hosts
            .iter()
            .map(|p| expand_home(p))
            .collect()
    }
}

fn expand_home(path: &Path) -> PathBuf {
    match path.strip_prefix("~") {
        Ok(rest) => platform::home_dir().join(rest),
        Err(_) => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_gives_defaults() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.dialog.touch_delay_ms, 250);
        assert!(!config.dialog.command.is_empty());
        assert!(config.hosts.resolve_with_ssh);
        assert_eq!(config.pin_cache_ttl(), None);
    }

    #[test]
    fn full_file_parses() {
        let config: Config = toml::from_str(
            r#"
            socket = "~/agent.sock"
            serial = 12345678
            slots = ["9a", "82"]
            pin_cache_ttl = 0

            [dialog]
            command = ["my-dialog", "{text}"]
            touch_delay_ms = 100


            [hosts]
            known_hosts = ["~/.ssh/known_hosts", "/etc/ssh/ssh_known_hosts"]
            resolve_with_ssh = false
            "#,
        )
        .unwrap();
        assert_eq!(
            config.socket_path(),
            platform::home_dir().join("agent.sock")
        );
        assert_eq!(config.serial, Some(12345678));
        assert_eq!(config.pin_cache_ttl(), Some(Duration::ZERO));
        assert_eq!(
            config.known_hosts()[0],
            platform::home_dir().join(".ssh/known_hosts")
        );
        assert_eq!(
            config.known_hosts()[1],
            PathBuf::from("/etc/ssh/ssh_known_hosts")
        );
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(toml::from_str::<Config>("sokcet = \"/tmp/x\"").is_err());
    }
}
