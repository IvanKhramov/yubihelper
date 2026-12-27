//! Forwarding non-YubiKey SSH agent requests to another agent (such as
//! `ssh-agent`, macOS Keychain, GNOME Keyring, or Windows `openssh-ssh-agent`).
//!
//! `ssh` talks to only one agent. Listing upstream keys after the YubiKey's
//! keys and forwarding `ssh-add` / non-YubiKey signatures lets both hardware
//! and ordinary keys coexist behind a single `SSH_AUTH_SOCK`, while still
//! asking for explicit confirmation before signing with a software key.

use std::io;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use ssh_agent_lib::proto::{Identity, Response};
use ssh_agent_lib::ssh_encoding::Decode;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::platform;
use crate::prompt::Dialog;

/// Environment variable where `eval $(yubihelper agent)` preserves the
/// previous `SSH_AUTH_SOCK` so an existing agent stays discoverable.
pub const OTHER_AGENT_VARIABLE: &str = "YKH_OTHER_AGENT";

/// Maximum protocol frame size, matching OpenSSH.
const MAX_MESSAGE_LEN: usize = 256 * 1024;

/// Maximum time to wait for the upstream agent to connect and reply.
const IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Where the other agent listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// Discover automatically from `YKH_OTHER_AGENT`, `SSH_AUTH_SOCK`, or OS defaults.
    Auto,
    /// Disable upstream agent proxying; offer YubiKey keys only.
    Off,
    /// Connect only to this Unix socket or Windows named pipe.
    Socket(PathBuf),
}

impl Source {
    pub fn parse(value: &str, expand_home: impl Fn(&Path) -> PathBuf) -> Self {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
            Self::Auto
        } else if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("off") {
            Self::Off
        } else {
            Self::Socket(expand_home(Path::new(trimmed)))
        }
    }
}

/// When to show a confirmation dialog before signing with an upstream key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Confirm {
    /// Ask in a dialog for every signature using an upstream key.
    #[default]
    Always,
    /// Ask only when the request arrived over a forwarded agent (`ssh -A`).
    Forwarded,
    /// Never ask for upstream keys.
    Never,
}

impl Confirm {
    pub fn needed(self, forwarded: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Forwarded => forwarded,
            Self::Never => false,
        }
    }
}

/// Configuration for proxying non-YubiKey requests to another SSH agent.
#[derive(Clone, Debug)]
pub struct Upstream {
    pub source: Source,
    pub confirm: Confirm,
    /// Allow confirming an upstream signature by touching the YubiKey in
    /// addition to clicking "Allow".
    pub touch_confirm: bool,
    /// This agent's own socket/pipe path so we never connect back to ourselves.
    pub own_socket: Option<PathBuf>,
    /// Dialog shown to confirm upstream signatures (`yubihelper dialog confirm`).
    pub confirm_dialog: Option<Dialog>,
}

impl Upstream {
    pub fn off() -> Self {
        Self {
            source: Source::Off,
            confirm: Confirm::default(),
            touch_confirm: false,
            own_socket: None,
            confirm_dialog: None,
        }
    }

    pub fn is_off(&self) -> bool {
        self.source == Source::Off
    }

    /// Candidate upstream agent addresses, most specific first.
    pub fn candidates(&self) -> Vec<PathBuf> {
        let own = self
            .own_socket
            .as_deref()
            .map(|p| platform::normalize_socket_path(p).unwrap_or_else(|_| p.to_path_buf()));
        let mut out = Vec::new();
        let mut push = |path: PathBuf| {
            let norm = platform::normalize_socket_path(&path).unwrap_or(path);
            if own.as_ref().is_some_and(|o| o == &norm) {
                return;
            }
            if !out.contains(&norm) {
                out.push(norm);
            }
        };

        match &self.source {
            Source::Off => return out,
            Source::Socket(path) => {
                push(path.clone());
                return out;
            }
            Source::Auto => {}
        }

        for var in [OTHER_AGENT_VARIABLE, "SSH_AUTH_SOCK"] {
            if let Some(val) = std::env::var_os(var)
                && !val.is_empty()
            {
                push(PathBuf::from(val));
            }
        }

        #[cfg(windows)]
        {
            push(PathBuf::from(r"\\.\pipe\openssh-ssh-agent"));
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
                let base = PathBuf::from(runtime);
                for rel in ["keyring/ssh", "openssh_agent", "gnupg/S.gpg-agent.ssh"] {
                    let candidate = base.join(rel);
                    if candidate.exists() {
                        push(candidate);
                    }
                }
            }
        }

        out
    }

    /// Lists identities currently held by the upstream agent. Returns empty
    /// silently if no upstream agent is reachable.
    pub async fn identities(&self) -> Vec<Identity> {
        let Ok(reply) = self.roundtrip(&[11u8]).await else {
            return Vec::new();
        };
        match Response::decode(&mut reply.as_slice()) {
            Ok(Response::IdentitiesAnswer(ids)) => ids,
            _ => Vec::new(),
        }
    }

    /// Sends one raw SSH-agent frame to the first reachable upstream agent and
    /// returns the raw reply frame.
    pub async fn roundtrip(&self, raw_frame: &[u8]) -> io::Result<Vec<u8>> {
        let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no upstream agent configured");
        for path in self.candidates() {
            match roundtrip_socket(&path, raw_frame).await {
                Ok(reply) => return Ok(reply),
                Err(e) => {
                    log::debug!("upstream {}: {e}", path.display());
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    /// Forwards a potentially sensitive raw frame (such as `SSH_AGENTC_ADD_IDENTITY`)
    /// without decoding it, wiping the buffer immediately upon return.
    pub async fn forward_sensitive(&self, raw_frame: Zeroizing<Vec<u8>>) -> io::Result<Vec<u8>> {
        self.roundtrip(&raw_frame).await
    }
}

/// Performs a single framed SSH-agent request/response exchange against `path`.
pub async fn roundtrip_socket(path: &Path, raw_frame: &[u8]) -> io::Result<Vec<u8>> {
    if raw_frame.len() > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "oversized agent request",
        ));
    }
    tokio::time::timeout(IO_TIMEOUT, async {
        #[cfg(unix)]
        {
            verify_unix_socket_owner(path)?;
            let mut stream = tokio::net::UnixStream::connect(path).await?;
            exchange_stream(&mut stream, raw_frame).await
        }
        #[cfg(windows)]
        {
            let normalized = platform::normalize_socket_path(path)?;
            let pipe_name = normalized.to_string_lossy().into_owned();
            let mut client =
                tokio::net::windows::named_pipe::ClientOptions::new().open(&pipe_name)?;
            exchange_stream(&mut client, raw_frame).await
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream agent timed out"))?
}

#[cfg(unix)]
fn verify_unix_socket_owner(path: &Path) -> io::Result<()> {
    let meta = std::fs::metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "upstream path is not a socket",
        ));
    }
    let own = platform::user_id();
    if meta.uid() != own && meta.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "upstream socket belongs to another user",
        ));
    }
    Ok(())
}

async fn exchange_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    raw_frame: &[u8],
) -> io::Result<Vec<u8>> {
    stream
        .write_all(&(raw_frame.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(raw_frame).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid upstream agent response length",
        ));
    }
    let mut reply = vec![0u8; len];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_sources() {
        let id = |p: &Path| p.to_path_buf();
        assert_eq!(Source::parse("auto", id), Source::Auto);
        assert_eq!(Source::parse("", id), Source::Auto);
        assert_eq!(Source::parse("none", id), Source::Off);
        assert_eq!(Source::parse("off", id), Source::Off);
        assert_eq!(
            Source::parse("/tmp/other.sock", id),
            Source::Socket(PathBuf::from("/tmp/other.sock"))
        );
    }

    #[test]
    fn confirm_policy_rules() {
        assert!(Confirm::Always.needed(false));
        assert!(Confirm::Always.needed(true));
        assert!(!Confirm::Forwarded.needed(false));
        assert!(Confirm::Forwarded.needed(true));
        assert!(!Confirm::Never.needed(false));
        assert!(!Confirm::Never.needed(true));
    }

    #[test]
    fn own_socket_is_excluded_from_candidates() {
        #[cfg(unix)]
        let sock = PathBuf::from("/tmp/yubihelper-self-test.sock");
        #[cfg(windows)]
        let sock = PathBuf::from(r"\\.\pipe\yubihelper-self-test");
        let up = Upstream {
            source: Source::Socket(sock.clone()),
            confirm: Confirm::Always,
            touch_confirm: false,
            own_socket: Some(sock),
            confirm_dialog: None,
        };
        assert!(up.candidates().is_empty());
    }
}
