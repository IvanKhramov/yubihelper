//! Naming a server by its host key using `known_hosts`.
//!
//! With `HashKnownHosts yes` the file stores salted hashes of host names, so a
//! key cannot be turned back into a name. A hashed entry can only confirm a
//! candidate name taken from elsewhere, here from the client's command line.

use std::path::PathBuf;
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha1::Sha1;
use ssh_key::known_hosts::{HostPatterns, KnownHosts, Marker};
use ssh_key::public::KeyData;

/// How many command line words are tried as host names.
const MAX_CANDIDATES: usize = 4;
const SSH_CONFIG_TIMEOUT: Duration = Duration::from_secs(2);

/// What `known_hosts` says about a host key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostMatch {
    /// The key belongs to these names.
    Named(Vec<String>),
    /// The key is recorded, but only under hashed names that match no candidate.
    KnownHashed,
    /// The key is not recorded at all.
    Unknown,
}

struct Entry {
    patterns: HostPatterns,
    key: KeyData,
}

pub struct HostKeys {
    entries: Vec<Entry>,
    /// Keys of `@cert-authority` lines.
    authorities: Vec<KeyData>,
}

impl HostKeys {
    /// Reads the given files; missing and unreadable files are skipped.
    pub fn load(paths: &[PathBuf]) -> Self {
        let mut content = String::new();
        for path in paths {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    content.push_str(&text);
                    content.push('\n');
                }
                Err(e) => log::debug!("known_hosts {}: {e}", path.display()),
            }
        }
        Self::parse(&content)
    }

    pub fn parse(content: &str) -> Self {
        let mut entries = Vec::new();
        let mut authorities = Vec::new();
        for entry in KnownHosts::new(content).filter_map(Result::ok) {
            let key = entry.public_key().key_data().clone();
            match entry.marker() {
                None => entries.push(Entry {
                    patterns: entry.host_patterns().clone(),
                    key,
                }),
                Some(Marker::CertAuthority) => authorities.push(key),
                // A revoked key identifies no host.
                Some(Marker::Revoked) => {}
            }
        }
        Self {
            entries,
            authorities,
        }
    }

    /// Whether `known_hosts` trusts this key to sign host certificates.
    pub fn is_authority(&self, key: &KeyData) -> bool {
        self.authorities.contains(key)
    }

    pub fn lookup(&self, key: &KeyData, candidates: &[String]) -> HostMatch {
        let mut names = Vec::new();
        let mut known = false;
        for entry in self.entries.iter().filter(|e| &e.key == key) {
            known = true;
            match &entry.patterns {
                HostPatterns::Patterns(patterns) => {
                    names.extend(patterns.iter().filter(|p| !p.starts_with('!')).cloned());
                }
                HostPatterns::HashedName { salt, hash } => {
                    names.extend(
                        candidates
                            .iter()
                            .filter(|name| hashed_name_matches(salt, hash, name))
                            .cloned(),
                    );
                }
            }
        }
        names.sort();
        names.dedup();
        match (known, names.is_empty()) {
            (false, _) => HostMatch::Unknown,
            (true, true) => HostMatch::KnownHashed,
            (true, false) => HostMatch::Named(names),
        }
    }
}

fn hashed_name_matches(salt: &[u8], hash: &[u8; 20], name: &str) -> bool {
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(salt) else {
        return false;
    };
    mac.update(name.as_bytes());
    mac.verify_slice(hash).is_ok()
}

/// What an `ssh` command line says about where it connects.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientTarget {
    /// Destination, jump hosts and `-W` target, without user and port.
    pub hosts: Vec<String>,
    pub ports: Vec<String>,
    /// Value of `-F`.
    pub config: Option<String>,
}

/// Options of ssh(1) that take an argument.
const SSH_OPTIONS_WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";

impl ClientTarget {
    /// Reads an `ssh` command line the way ssh does: options first, then the
    /// destination; whatever follows is the remote command and is ignored.
    pub fn from_cmdline(cmdline: &[String]) -> Self {
        let mut target = Self::default();
        let mut args = cmdline.iter().skip(1);
        while let Some(arg) = args.next() {
            let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
                target.add_host(arg);
                break;
            };
            if flags == "-" {
                if let Some(destination) = args.next() {
                    target.add_host(destination);
                }
                break;
            }
            // A word may bundle flags; the first one that takes a value ends it.
            for (i, flag) in flags.char_indices() {
                if !SSH_OPTIONS_WITH_VALUE.contains(flag) {
                    continue;
                }
                let attached = &flags[i + flag.len_utf8()..];
                let value = if attached.is_empty() {
                    args.next().map(String::as_str)
                } else {
                    Some(attached)
                };
                if let Some(value) = value {
                    target.option(flag, value);
                }
                break;
            }
        }
        target.hosts.truncate(MAX_CANDIDATES);
        target
    }

    fn option(&mut self, flag: char, value: &str) {
        match flag {
            'p' if is_port(value) => self.ports.push(value.to_string()),
            'F' => self.config = Some(value.to_string()),
            'J' => value.split(',').for_each(|hop| self.add_host(hop)),
            'W' => self.add_host(value),
            'o' => {
                let (key, value) = value
                    .split_once(['=', ' '])
                    .map_or((value, ""), |(k, v)| (k.trim(), v.trim()));
                match key.to_ascii_lowercase().as_str() {
                    "hostname" | "hostkeyalias" => self.add_host(value),
                    "port" if is_port(value) => self.ports.push(value.to_string()),
                    "proxyjump" => value.split(',').for_each(|hop| self.add_host(hop)),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn add_host(&mut self, word: &str) {
        let (host, port) = split_host_port(word);
        if let Some(port) = port {
            self.ports.push(port);
        }
        if !host.is_empty() && !self.hosts.contains(&host) {
            self.hosts.push(host);
        }
    }

    /// The hosts in the spellings `known_hosts` uses: `host` and `[host]:port`.
    pub fn candidates(&self) -> Vec<String> {
        with_ports(&self.hosts, &self.ports)
    }

    /// Asks `ssh -G` what host name and port each host resolves to, so that
    /// aliases from `ssh_config` can be matched against `known_hosts`.
    pub async fn resolved_candidates(&self) -> Vec<String> {
        let mut out = Vec::new();
        for name in &self.hosts {
            let mut command = tokio::process::Command::new("ssh");
            command.arg("-G");
            if let Some(config) = &self.config {
                command.args(["-F", config]);
            }
            if let Some(port) = self.ports.first() {
                command.args(["-p", port]);
            }
            let run = command
                .args(["--", name])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .output();
            let Ok(Ok(output)) = tokio::time::timeout(SSH_CONFIG_TIMEOUT, run).await else {
                continue;
            };
            if !output.status.success() {
                continue;
            }
            let text = String::from_utf8_lossy(&output.stdout);
            let option = |key: &str| {
                text.lines()
                    .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
                    .map(str::to_string)
            };
            let hosts: Vec<String> = [option("hostkeyalias"), option("hostname")]
                .into_iter()
                .flatten()
                .collect();
            let ports: Vec<String> = option("port").into_iter().collect();
            out.extend(with_ports(&hosts, &ports));
        }
        out.sort();
        out.dedup();
        out
    }
}

fn with_ports(hosts: &[String], ports: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for host in hosts {
        out.push(host.clone());
        for port in ports.iter().filter(|p| p.as_str() != "22") {
            out.push(format!("[{host}]:{port}"));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Splits `user@host`, `host:port`, `[host]:port` and `ssh://user@host:port`.
fn split_host_port(arg: &str) -> (String, Option<String>) {
    let arg = arg.strip_prefix("ssh://").unwrap_or(arg);
    let arg = arg.rsplit_once('@').map_or(arg, |(_, host)| host);
    let arg = arg.trim_end_matches('/');
    if let Some((host, tail)) = arg.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        let port = tail.strip_prefix(':').filter(|p| is_port(p));
        return (host.to_string(), port.map(str::to_string));
    }
    match arg.rsplit_once(':') {
        // A single colon separates a port; more colons mean an IPv6 address.
        Some((host, port)) if is_port(port) && !host.contains(':') => {
            (host.to_string(), Some(port.to_string()))
        }
        _ => (arg.to_string(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
    const KEY_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB9dG4kjRhQTtWTVzd2t27+t0DEHBPW7iOD23TUiYLio";

    fn key(text: &str) -> KeyData {
        ssh_key::PublicKey::from_openssh(text)
            .unwrap()
            .key_data()
            .clone()
    }

    fn hashed(name: &str, salt: &[u8]) -> String {
        use ssh_key::known_hosts::HostPatterns;
        let mut mac = Hmac::<Sha1>::new_from_slice(salt).unwrap();
        mac.update(name.as_bytes());
        let hash: [u8; 20] = mac.finalize().into_bytes().into();
        HostPatterns::HashedName {
            salt: salt.to_vec(),
            hash,
        }
        .to_string()
    }

    fn host_keys(content: &str) -> HostKeys {
        HostKeys::parse(content)
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn plain_entries_name_the_host() {
        let hosts = host_keys(&format!("db.example.com,10.0.0.5 {KEY_A}\n"));
        assert_eq!(
            hosts.lookup(&key(KEY_A), &[]),
            HostMatch::Named(names(&["10.0.0.5", "db.example.com"]))
        );
        assert_eq!(hosts.lookup(&key(KEY_B), &[]), HostMatch::Unknown);
    }

    #[test]
    fn hashed_entries_confirm_only_candidates() {
        let line = format!(
            "{} {KEY_A}\n",
            hashed("db.example.com", b"salt-salt-salt-salt!")
        );
        let hosts = host_keys(&line);
        assert_eq!(hosts.lookup(&key(KEY_A), &[]), HostMatch::KnownHashed);
        assert_eq!(
            hosts.lookup(&key(KEY_A), &names(&["other.example.com"])),
            HostMatch::KnownHashed
        );
        assert_eq!(
            hosts.lookup(
                &key(KEY_A),
                &names(&["other.example.com", "db.example.com"])
            ),
            HostMatch::Named(names(&["db.example.com"]))
        );
    }

    #[test]
    fn revoked_and_ca_entries_name_no_host() {
        let hosts = host_keys(&format!(
            "@revoked bad.example.com {KEY_A}\n@cert-authority *.example.com {KEY_B}\n"
        ));
        assert_eq!(hosts.lookup(&key(KEY_A), &[]), HostMatch::Unknown);
        assert_eq!(hosts.lookup(&key(KEY_B), &[]), HostMatch::Unknown);
        assert!(hosts.is_authority(&key(KEY_B)));
        assert!(!hosts.is_authority(&key(KEY_A)));
    }

    fn target(cmdline: &str) -> ClientTarget {
        let words: Vec<String> = cmdline.split(' ').map(str::to_string).collect();
        ClientTarget::from_cmdline(&words)
    }

    #[test]
    fn destination_is_found_in_common_command_lines() {
        assert_eq!(target("ssh myhost").candidates(), names(&["myhost"]));
        assert_eq!(
            target("ssh -p 2222 root@db.example.com").candidates(),
            names(&["[db.example.com]:2222", "db.example.com"])
        );
        assert_eq!(
            target("ssh -p2200 ssh://git@code.example.com/").candidates(),
            names(&["[code.example.com]:2200", "code.example.com"])
        );
        assert_eq!(target("ssh fe80::1").candidates(), names(&["fe80::1"]));
        assert_eq!(
            target("ssh -- myhost uptime").candidates(),
            names(&["myhost"])
        );
    }

    #[test]
    fn option_values_and_the_remote_command_are_not_hosts() {
        // The way ansible calls ssh.
        let ansible = target(
            "ssh -C -o ControlMaster=auto -o ControlPersist=60s -o ConnectTimeout=10 \
             -o ControlPath=/tmp/cp -tt db.example.com /bin/sh -c echo",
        );
        assert_eq!(ansible.candidates(), names(&["db.example.com"]));

        let options =
            target("ssh -i key -l root -F cfg -oIdentitiesOnly=yes -vvp 2222 db uptime -p 1");
        assert_eq!(options.hosts, names(&["db"]));
        assert_eq!(options.ports, names(&["2222"]));
        assert_eq!(options.config.as_deref(), Some("cfg"));
    }

    #[test]
    fn jump_hosts_and_forward_targets_are_hosts_too() {
        assert_eq!(
            target("ssh -W [target]:2022 jump").candidates(),
            names(&["[jump]:2022", "[target]:2022", "jump", "target"])
        );
        assert_eq!(
            target("ssh -J admin@jump1:2201,jump2 -o HostKeyAlias=db-alias db").hosts,
            names(&["jump1", "jump2", "db-alias", "db"])
        );
    }
}
