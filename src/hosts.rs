//! Naming a server by its host key using `known_hosts`.
//!
//! With `HashKnownHosts yes` the file stores salted hashes of host names, so a
//! key cannot be turned back into a name. A hashed entry can only confirm a
//! candidate name taken from elsewhere, here from the client's command line.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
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
    /// `@cert-authority` lines: the key and the hosts it may certify.
    authorities: Vec<Entry>,
    /// Keys of `@revoked` lines.
    revoked: Vec<KeyData>,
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
        let mut revoked = Vec::new();
        for entry in KnownHosts::new(content).filter_map(Result::ok) {
            let key = entry.public_key().key_data().clone();
            let patterns = entry.host_patterns().clone();
            match entry.marker() {
                None => entries.push(Entry { patterns, key }),
                Some(Marker::CertAuthority) => authorities.push(Entry { patterns, key }),
                // A revoked key identifies no host, whatever names its line has.
                Some(Marker::Revoked) => revoked.push(key),
            }
        }
        Self {
            entries,
            authorities,
            revoked,
        }
    }

    /// Total number of parsed host, authority and revoked entries.
    pub fn entry_count(&self) -> usize {
        self.entries.len() + self.authorities.len() + self.revoked.len()
    }

    /// Whether `known_hosts` trusts this key to sign host certificates.
    pub fn is_authority(&self, key: &KeyData) -> bool {
        self.authorities
            .iter()
            .any(|authority| &authority.key == key)
    }

    /// Whether a `@revoked` line withdraws this key. `ssh` refuses such a
    /// key as a host key and as an authority, wherever else it is listed.
    pub fn is_revoked(&self, key: &KeyData) -> bool {
        self.revoked.contains(key)
    }

    /// The names a certificate signed by `authority` stands for.
    ///
    /// A `@cert-authority` line trusts its key for the hosts the line
    /// names, so only the principals those names cover count. `None` means
    /// the certificate names no host: the key is not an authority here, or
    /// none of the principals is within what it may certify. A certificate
    /// without principals is good for every host of its authority and
    /// gives an empty list.
    pub fn certified(&self, authority: &KeyData, principals: &[String]) -> Option<Vec<String>> {
        if !self.is_authority(authority) {
            return None;
        }
        let covered = |name: &String| {
            self.authorities
                .iter()
                .any(|line| &line.key == authority && covers(&line.patterns, name))
        };
        let names: Vec<String> = principals
            .iter()
            .filter(|name| covered(name))
            .cloned()
            .collect();
        (principals.is_empty() || !names.is_empty()).then_some(names)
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

/// Whether the host names of a `known_hosts` line include `name`, read the
/// way `ssh` reads them: `*` and `?` are wildcards, and a pattern that
/// starts with `!` excludes what it matches from the whole line.
fn covers(patterns: &HostPatterns, name: &str) -> bool {
    match patterns {
        HostPatterns::Patterns(patterns) => {
            let name = name.to_lowercase();
            let matches = |pattern: &str| wildcard_matches(&pattern.to_lowercase(), &name);
            let (excluding, including): (Vec<&str>, Vec<&str>) = patterns
                .iter()
                .map(|pattern| pattern.as_str())
                .partition(|pattern| pattern.starts_with('!'));
            !excluding.iter().any(|pattern| matches(&pattern[1..]))
                && including.iter().any(|pattern| matches(pattern))
        }
        HostPatterns::HashedName { salt, hash } => hashed_name_matches(salt, hash, name),
    }
}

pub(crate) fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    // Where to resume when the text stops fitting: after the last `*`,
    // with one more character of the text given to it.
    let mut resume: Option<(usize, usize)> = None;
    let (mut p, mut t) = (0, 0);
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                resume = Some((p + 1, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match resume {
                Some((after_star, taken)) => {
                    resume = Some((after_star, taken + 1));
                    p = after_star;
                    t = taken + 1;
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

fn hashed_name_matches(salt: &[u8], hash: &[u8; 20], name: &str) -> bool {
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(salt) else {
        return false;
    };
    mac.update(name.as_bytes());
    mac.verify_slice(hash).is_ok()
}

use crate::peer::Process;

/// Extracts the final destination host when `chain[0]` is an `ssh -W host:port`
/// jump/bastion proxy command (for example `ProxyCommand ssh bastion -W %h:%p`
/// or `ProxyJump`).
///
/// Prefers the target named by the parent `ssh` command in `chain[1..]`, and
/// falls back to enriching the `-W` target host/IP via `SshConfigHosts`.
pub fn jump_destination(chain: &[Process], config_hosts: &SshConfigHosts) -> Option<String> {
    let forward = extract_w_target(&chain.first()?.cmdline)?;
    let (dest_host, _) = split_host_port(&forward);
    if dest_host.is_empty() {
        return None;
    }

    for parent in chain.iter().skip(1) {
        let base = parent
            .name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&parent.name);
        if base.eq_ignore_ascii_case("ssh") || base.eq_ignore_ascii_case("ssh.exe") {
            let parent_target = ClientTarget::from_cmdline(&parent.cmdline);
            if let Some(alias) = parent_target.hosts.last()
                && !alias.is_empty()
                && !alias.eq_ignore_ascii_case(&dest_host)
            {
                return Some(format!("{alias} ({dest_host})"));
            }
        }
    }

    let enriched = config_hosts.enrich(std::slice::from_ref(&dest_host));
    Some(enriched.into_iter().next().unwrap_or(dest_host))
}

/// Extracts the `<host>:<port>` value of `-W` from an `ssh` command line.
pub fn extract_w_target(cmdline: &[String]) -> Option<String> {
    let mut args = cmdline.iter().skip(1);
    while let Some(arg) = args.next() {
        let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
            // Positional host name: in OpenSSH options can still follow in some
            // invocations (e.g. `ssh bastion -W 10.0.0.1:22`), so keep scanning.
            continue;
        };
        if flags == "-" {
            break;
        }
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
            if flag == 'W' {
                return value.map(str::to_owned);
            }
            break;
        }
    }
    None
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
            #[cfg(windows)]
            command.creation_flags(crate::platform::CREATE_NO_WINDOW);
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

const MAX_INCLUDE_DEPTH: usize = 4;

/// Host names and aliases extracted from OpenSSH config files.
///
/// Used to confirm hashed `known_hosts` entries even when the agent cannot see
/// the `ssh` command line (for example, through a WSL `npiperelay` bridge),
/// and to label raw IPs with the `Host` alias from the user's config.
#[derive(Clone, Debug, Default)]
pub struct SshConfigHosts {
    candidates: Vec<String>,
    /// Lowercased `HostName` (or `[HostName]:port`) -> concrete `Host` aliases.
    aliases_by_target: HashMap<String, Vec<String>>,
}

impl SshConfigHosts {
    /// Loads `ssh_configs` plus any sibling `config` file next to each path in
    /// `known_hosts`. Missing or unreadable files are skipped.
    pub fn load(ssh_configs: &[PathBuf], known_hosts: &[PathBuf]) -> Self {
        let mut files: Vec<PathBuf> = ssh_configs.to_vec();
        for kh in known_hosts {
            if let Some(parent) = kh.parent() {
                let sibling = parent.join("config");
                if !files.contains(&sibling) {
                    files.push(sibling);
                }
            }
        }
        let mut out = Self::default();
        let mut visited = HashSet::new();
        for file in files {
            out.parse_file(&file, &mut visited, 0);
        }
        out.candidates.sort();
        out.candidates.dedup();
        out
    }

    pub fn candidates(&self) -> &[String] {
        &self.candidates
    }

    /// Adds the `Host` alias from `ssh_config` when `known_hosts` matched a
    /// raw address or `HostName` that maps to 1 or 2 aliases.
    pub fn enrich(&self, names: &[String]) -> Vec<String> {
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let key = name.to_ascii_lowercase();
            let aliases = self.aliases_by_target.get(&key);
            if let Some(aliases) = aliases
                && (1..=2).contains(&aliases.len())
                && !aliases
                    .iter()
                    .any(|a| names.iter().any(|n| n.eq_ignore_ascii_case(a)))
            {
                out.push(format!("{} ({name})", aliases.join(", ")));
            } else {
                out.push(name.clone());
            }
        }
        out
    }

    fn parse_file(&mut self, path: &Path, visited: &mut HashSet<PathBuf>, depth: usize) {
        if depth > MAX_INCLUDE_DEPTH || !visited.insert(path.to_path_buf()) {
            return;
        }
        let Ok(content) = std::fs::read_to_string(path) else {
            return;
        };
        let includes = self.parse_str(&content);
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        for pattern in includes {
            for target in resolve_include_pattern(base_dir, &pattern) {
                self.parse_file(&target, visited, depth + 1);
            }
        }
    }

    /// Parses one config file's text and returns any `Include` patterns found.
    pub fn parse_str(&mut self, content: &str) -> Vec<String> {
        let mut includes = Vec::new();
        let mut block = HostBlock::default();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((keyword, value)) = split_config_kv(line) else {
                continue;
            };
            match keyword.to_ascii_lowercase().as_str() {
                "include" => {
                    for word in split_config_words(value) {
                        if !word.is_empty() {
                            includes.push(word);
                        }
                    }
                }
                "host" => {
                    self.finish_block(&mut block);
                    block.aliases = split_config_words(value)
                        .into_iter()
                        .filter(|p| {
                            !p.is_empty()
                                && !p.starts_with('!')
                                && !p.contains('*')
                                && !p.contains('?')
                        })
                        .collect();
                }
                "match" => {
                    self.finish_block(&mut block);
                }
                "hostname" if block.hostname.is_none() => {
                    block.hostname = split_config_words(value).into_iter().next();
                }
                "hostkeyalias" if block.hostkeyalias.is_none() => {
                    block.hostkeyalias = split_config_words(value).into_iter().next();
                }
                "port" if block.port.is_none() => {
                    block.port = split_config_words(value)
                        .into_iter()
                        .next()
                        .filter(|p| is_port(p));
                }
                _ => {}
            }
        }
        self.finish_block(&mut block);
        includes
    }

    fn finish_block(&mut self, block: &mut HostBlock) {
        let aliases = std::mem::take(&mut block.aliases);
        let hostname = block.hostname.take();
        let hostkeyalias = block.hostkeyalias.take();
        let port = block.port.take();

        let mut hosts = Vec::new();
        hosts.extend(aliases.iter().cloned());
        if let Some(h) = &hostname
            && !h.contains('%')
        {
            hosts.push(h.clone());
        }
        if let Some(h) = &hostkeyalias
            && !h.contains('%')
        {
            hosts.push(h.clone());
        }
        let ports: Vec<String> = port.iter().cloned().collect();
        self.candidates.extend(with_ports(&hosts, &ports));

        if let Some(h) = hostname.filter(|h| !h.contains('%')) {
            let concrete: Vec<String> = aliases
                .into_iter()
                .filter(|a| !a.eq_ignore_ascii_case(&h))
                .collect();
            if !concrete.is_empty() {
                for target in with_ports(&[h], &ports) {
                    let entry = self
                        .aliases_by_target
                        .entry(target.to_ascii_lowercase())
                        .or_default();
                    for alias in &concrete {
                        if !entry.iter().any(|e| e.eq_ignore_ascii_case(alias)) {
                            entry.push(alias.clone());
                        }
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct HostBlock {
    aliases: Vec<String>,
    hostname: Option<String>,
    hostkeyalias: Option<String>,
    port: Option<String>,
}

fn split_config_kv(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = &line[..idx];
    let rest = line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    (!key.is_empty() && !rest.is_empty()).then_some((key, rest))
}

fn split_config_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => break,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Resolves an OpenSSH `Include` pattern relative to `base_dir` (the `.ssh`
/// directory containing the config), supporting `*` / `?` on the filename and
/// WSL UNC roots (`//wsl.localhost/<distro>` / `\\wsl$\<distro>`).
fn resolve_include_pattern(base_dir: &Path, pattern: &str) -> Vec<PathBuf> {
    let resolved = if let Some(rest) = pattern.strip_prefix("~/") {
        // Parent of `~/.ssh` is the user's home directory for that config.
        let home = base_dir
            .file_name()
            .is_some_and(|n| n == ".ssh")
            .then(|| base_dir.parent())
            .flatten()
            .unwrap_or(base_dir);
        home.join(rest)
    } else if let Some(rest) = pattern.strip_prefix('/') {
        if let Some(wsl_root) = wsl_unc_root(base_dir) {
            wsl_root.join(rest)
        } else {
            PathBuf::from(pattern)
        }
    } else {
        base_dir.join(pattern)
    };

    let Some(file_name) = resolved.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    if !file_name.contains('*') && !file_name.contains('?') {
        return vec![resolved];
    }
    let Some(dir) = resolved.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut matched: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| wildcard_matches(file_name, name))
        })
        .collect();
    matched.sort();
    matched
}

/// Extracts `//wsl.localhost/<distro>` or `\\wsl$\<distro>` if `path` lives on
/// a WSL share.
fn wsl_unc_root(path: &Path) -> Option<PathBuf> {
    let raw = path.to_string_lossy();
    let normalized = raw.replace('\\', "/");
    for prefix in ["//wsl.localhost/", "//wsl$/"] {
        if let Some(rest) = normalized.strip_prefix(prefix) {
            let distro = rest.split('/').next().filter(|d| !d.is_empty())?;
            return Some(PathBuf::from(format!("{prefix}{distro}")));
        }
    }
    None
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

    #[test]
    fn revoked_key_is_revoked_wherever_else_it_is_listed() {
        let hosts = host_keys(&format!(
            "db.example.com {KEY_A}\n@revoked * {KEY_A}\n@cert-authority * {KEY_B}\n"
        ));
        assert!(hosts.is_revoked(&key(KEY_A)));
        assert!(!hosts.is_revoked(&key(KEY_B)));

        let revoked_authority =
            host_keys(&format!("@cert-authority * {KEY_B}\n@revoked * {KEY_B}\n"));
        assert!(revoked_authority.is_revoked(&key(KEY_B)));
    }

    #[test]
    fn authority_certifies_only_the_hosts_its_line_names() {
        let hosts = host_keys(&format!(
            "@cert-authority *.dev.example.com,!build.dev.example.com {KEY_B}\n"
        ));
        let certified = |principals: &[&str]| hosts.certified(&key(KEY_B), &names(principals));
        assert_eq!(
            certified(&["db.dev.example.com"]),
            Some(names(&["db.dev.example.com"]))
        );
        // A name is matched without regard to case, as host names are.
        assert_eq!(
            certified(&["DB.Dev.Example.COM"]),
            Some(names(&["DB.Dev.Example.COM"]))
        );
        // Of several principals those outside the line are left out.
        assert_eq!(
            certified(&["db.prod.example.com", "db.dev.example.com"]),
            Some(names(&["db.dev.example.com"]))
        );
        assert_eq!(certified(&["db.prod.example.com"]), None);
        assert_eq!(certified(&["build.dev.example.com"]), None);
        // No principals: any host of this authority, none of them by name.
        assert_eq!(certified(&[]), Some(Vec::new()));
        // A key that is no authority certifies nothing.
        assert_eq!(
            hosts.certified(&key(KEY_A), &names(&["db.dev.example.com"])),
            None
        );
        assert_eq!(hosts.certified(&key(KEY_A), &[]), None);
    }

    #[test]
    fn authority_may_be_given_hosts_on_several_lines_and_under_a_hash() {
        let hosts = host_keys(&format!(
            "@cert-authority a.example.com {KEY_B}\n@cert-authority {} {KEY_B}\n",
            hashed("b.example.com", b"salt-salt-salt-salt!")
        ));
        assert_eq!(
            hosts.certified(
                &key(KEY_B),
                &names(&["a.example.com", "b.example.com", "c.example.com"])
            ),
            Some(names(&["a.example.com", "b.example.com"]))
        );
    }

    #[test]
    fn wildcards_are_those_of_ssh() {
        for (pattern, text, matches) in [
            ("*", "db.example.com", true),
            ("*", "", true),
            ("*.example.com", "db.example.com", true),
            ("*.example.com", "example.com", false),
            ("*.example.com", "db.example.org", false),
            ("db?.example.com", "db1.example.com", true),
            ("db?.example.com", "db.example.com", false),
            ("db*.example.*", "db-1.example.co.uk", true),
            ("a*b*c", "aXbXbXc", true),
            ("a*b*c", "aXbXbX", false),
            ("db.example.com", "db.example.com", true),
            ("db.example.com", "db.example.com.evil.org", false),
            ("", "", true),
            ("", "a", false),
        ] {
            assert_eq!(
                wildcard_matches(pattern, text),
                matches,
                "{pattern:?} {text:?}"
            );
        }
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

    #[test]
    fn ssh_config_hosts_resolves_hashed_known_hosts_and_enriches_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let ssh_dir = dir.path().join(".ssh");
        let extra = ssh_dir.join("config.d");
        std::fs::create_dir_all(&extra).unwrap();
        std::fs::write(
            ssh_dir.join("config"),
            "Include config.d/*\n\nHost *\n  User admin\n",
        )
        .unwrap();
        std::fs::write(
            extra.join("work.conf"),
            "Host prod-app.vm-01\n  HostName 10.12.0.109\n  Port 2222\n",
        )
        .unwrap();
        let kh_path = ssh_dir.join("known_hosts");
        let hashed_line = format!(
            "{} {KEY_A}\n",
            hashed("[10.12.0.109]:2222", b"salt-salt-salt-salt!")
        );
        std::fs::write(&kh_path, &hashed_line).unwrap();

        let cfg = SshConfigHosts::load(&[], std::slice::from_ref(&kh_path));
        let known = HostKeys::load(&[kh_path]);
        let found = known.lookup(&key(KEY_A), cfg.candidates());
        assert_eq!(found, HostMatch::Named(names(&["[10.12.0.109]:2222"])));
        assert_eq!(
            cfg.enrich(&names(&["[10.12.0.109]:2222"])),
            names(&["prod-app.vm-01 ([10.12.0.109]:2222)"])
        );
    }

    #[test]
    fn jump_destination_extracts_parent_ssh_alias_and_ssh_config_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let ssh_dir = dir.path().join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        std::fs::write(
            ssh_dir.join("config"),
            "Host prod-app.vm-01\n  HostName 10.12.0.109\n",
        )
        .unwrap();
        let kh_path = ssh_dir.join("known_hosts");
        let cfg = SshConfigHosts::load(&[], std::slice::from_ref(&kh_path));

        // 1. With parent `ssh` in chain: shows parent alias + `-W` IP.
        let with_parent = vec![
            Process {
                pid: 20,
                name: "ssh".into(),
                cmdline: vec![
                    "ssh".into(),
                    "bastion.example.com".into(),
                    "-W".into(),
                    "10.12.0.109:22".into(),
                ],
            },
            Process {
                pid: 10,
                name: "ssh".into(),
                cmdline: vec!["ssh".into(), "my-target-vm".into(), "-A".into()],
            },
        ];
        assert_eq!(
            jump_destination(&with_parent, &cfg).as_deref(),
            Some("my-target-vm (10.12.0.109)")
        );

        // 2. Without parent `ssh`: falls back to `ssh_config` alias enrichment.
        let without_parent = vec![with_parent[0].clone()];
        assert_eq!(
            jump_destination(&without_parent, &cfg).as_deref(),
            Some("prod-app.vm-01 (10.12.0.109)")
        );

        // 3. Direct non-jump `ssh`: returns None.
        let direct = vec![Process {
            pid: 30,
            name: "ssh".into(),
            cmdline: vec!["ssh".into(), "bastion.example.com".into()],
        }];
        assert_eq!(jump_destination(&direct, &cfg), None);
    }
}
