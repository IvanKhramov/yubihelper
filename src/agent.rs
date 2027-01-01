//! The SSH agent protocol server.
//!
//! One connection is one client process. A signature request reserves the
//! token, shows the touch dialog and then waits for whichever comes first:
//! the signature, the user dismissing the dialog, or the client hanging up.

use std::collections::{HashMap, HashSet};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use ssh_agent_lib::proto::{Extension, Identity, PublicCredential, Request, Response};
use ssh_agent_lib::ssh_encoding::{Decode, Encode};
use ssh_key::certificate::{CertType, Certificate};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, Signature};
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Child;
use tokio::sync::{Mutex, OwnedMutexGuard, mpsc};
use tokio::task::{JoinHandle, spawn_blocking};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;

use crate::config::{DenyGitOp, DenyRule};
use crate::hostcert::{self, UserCertInfo};
use crate::hosts::{self, ClientTarget, HostKeys, HostMatch, SshConfigHosts};
use crate::i18n::Lang;
use crate::locked;
use crate::peer::{self, GitOp, Process};
use crate::pin::{Pin, PinEntry};
use crate::platform;
use crate::prompt::{self, CertDetails, ConfirmOutcome, Details, Dialog, Host, Target};
use crate::request::{self, Bind, HostIdentity, HostKey, Purpose};
use crate::tags::{self, Marks};
use crate::token::{Attendant, KeyInfo, Stage, Token, TokenError, TouchPolicy};
#[cfg(unix)]
use crate::upstream;
use crate::upstream::Upstream;
use zeroize::Zeroizing;

/// Upper bound for one protocol message, the same as in OpenSSH.
const MAX_MESSAGE_LEN: usize = 256 * 1024;

/// A dialog that exits with an error this soon most likely never got on screen.
const DIALOG_STARTUP: Duration = Duration::from_millis(300);

/// How many times the dialog is started for one request before giving up on it.
const DIALOG_ATTEMPTS: u32 = 2;

/// Sessions one connection may announce, the same as in OpenSSH.
const MAX_BINDS: usize = 16;

const SESSION_BIND: &str = "session-bind@openssh.com";
#[cfg(unix)]
const AGENTC_REQUEST_IDENTITIES: u8 = 11;
const AGENTC_SIGN_REQUEST: u8 = 13;
const AGENTC_ADD_IDENTITY: u8 = 17;
const AGENTC_REMOVE_IDENTITY: u8 = 18;
const AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
const AGENTC_LOCK: u8 = 22;
const AGENTC_UNLOCK: u8 = 23;
const AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
const AGENT_FAILURE: u8 = 5;
#[cfg(unix)]
const AGENT_SUCCESS: u8 = 6;

/// Exit status returned by `yubihelper dialog touch` when the user clicks
/// "Mute 15m" to suppress repetitive background Git fetches from that caller.
pub const EXIT_SNOOZE: i32 = 2;

/// How long clicking "Mute 15m" suppresses background Git fetches from the
/// same calling application.
const SNOOZE_DURATION: Duration = Duration::from_secs(15 * 60);

/// Maximum time the bridge waits for the remote agent to acknowledge the
/// initial `client-info@yubihelper` frame before dropping the connection.
#[cfg(unix)]
const BRIDGE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Touch timeout of a YubiKey as documented by Yubico.
const DEFAULT_TOUCH_TIMEOUT: Duration = Duration::from_secs(15);

/// A refusal that comes sooner than this is not a touch timeout.
const SHORTEST_TOUCH_TIMEOUT: Duration = Duration::from_secs(1);

/// A request the agent refuses instead of only saying what is wrong with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refuse {
    /// The touch dialog is configured and could not be shown: the key
    /// would blink with nothing on screen that says for whom.
    NoDialog,
    /// The data is neither an SSH login nor an SSH signature.
    UnknownData,
    /// A login whose server cannot be determined: the session the client
    /// announced is not the one it signs, or a forwarded agent relays a
    /// request that does not name the server in the signed data.
    HostMismatch,
}

#[derive(Clone)]
pub struct Settings {
    /// What is refused, see [`Refuse`].
    pub refuse: Vec<Refuse>,
    /// When true, only keys whose PIV slot has `touch=always` are offered and signed.
    pub require_touch_always: bool,
    /// Static deny rules for repetitive background Git requests.
    pub deny: Vec<DenyRule>,
    /// `None` disables the dialog.
    pub dialog: Option<Dialog>,
    /// How the PIN is asked for.
    pub pin: PinEntry,
    /// How long a signature with an unknown touch policy may take before the
    /// dialog is shown.
    pub touch_delay: Duration,
    pub known_hosts: Vec<PathBuf>,
    /// Optional OpenSSH config files consulted alongside sibling `config` files
    /// next to `known_hosts` to unhash host names and display `Host` aliases.
    pub ssh_configs: Vec<PathBuf>,
    /// User certificate files to offer alongside the token's keys.
    pub certificates: Vec<PathBuf>,
    /// Also auto-discover `~/.ssh/*-cert.pub` files alongside `certificates`.
    pub auto_discover_certs: bool,
    /// Optional non-blocking notice dialog (e.g. expired user certificate).
    pub notice_dialog: Option<Dialog>,
    pub resolve_with_ssh: bool,
    /// The language of the dialogs.
    pub lang: Lang,
    /// Optional upstream SSH agent for non-YubiKey keys.
    pub upstream: Upstream,
}

type SettingsReloader = Arc<dyn Fn() -> Result<Settings, String> + Send + Sync>;

pub struct Agent {
    token: Arc<dyn Token>,
    settings: Arc<std::sync::Mutex<Settings>>,
    reloader: Option<SettingsReloader>,
    /// Held by the request whose signature is being made, from before the
    /// PIN is asked for until the key has answered: there is one dialog at
    /// a time. Access to the device itself is the token's to guard.
    signing: Arc<Mutex<()>>,
    /// How long the key waits for a touch, in milliseconds. The key does not
    /// tell; this starts as the documented value and is replaced by what is
    /// observed when a request runs into the timeout.
    touch_timeout_ms: Arc<AtomicU64>,
    /// Marks handed out to `ssh` processes, see `tags`.
    marks: Arc<std::sync::Mutex<Marks>>,
    /// Temporary caller-scoped mutes for repetitive background Git fetches.
    snoozes: Arc<std::sync::Mutex<HashMap<String, Instant>>>,
    /// Number of background Git requests refused by `[[policy.deny]]` or snooze.
    denied_count: Arc<AtomicU64>,
    /// Expired certificate files already surfaced to the user, keyed by `(path, mtime_secs)`.
    notified_expired_certs: Arc<std::sync::Mutex<HashSet<(PathBuf, u64)>>>,
    /// Cancelled when the workstation locks, disconnects, or suspends.
    session_cancel: Arc<std::sync::Mutex<CancellationToken>>,
}

/// The agent's side of a signature in progress, on the token's thread.
struct Attending {
    /// Cancelled once nobody waits for the signature any more.
    abandoned: CancellationToken,
    /// Tells the request's task that the key is about to wait for a touch.
    touch_tx: mpsc::UnboundedSender<()>,
    pin: PinEntry,
    details: Details,
}

impl Attendant for Attending {
    fn proceed(&mut self, stage: Stage) -> bool {
        let proceed = !self.abandoned.is_cancelled();
        if proceed && stage == Stage::Touch {
            let _ = self.touch_tx.send(());
        }
        proceed
    }

    fn pin(&mut self, request: &str, error: Option<&str>) -> Result<Pin, TokenError> {
        let text = prompt::render_pin(&self.details, request, error);
        let abandoned = &self.abandoned;
        self.pin.ask(&text, &|| abandoned.is_cancelled())
    }
}

/// State of one client connection.
struct Session {
    peer_pid: Option<u32>,
    /// Calling process chain forwarded by `yubihelper bridge` (e.g. from WSL).
    relayed_chain: Option<Vec<Process>>,
    /// Terminal emoji mark forwarded by `yubihelper bridge`, if marks are used there.
    relayed_mark: Option<tags::Mark>,
    /// Sessions the client announced with `session-bind@openssh.com`, verified.
    binds: Vec<Bind>,
}

#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("only user certificates are supported")]
    Certificate,
    #[error("cancelled: {0}")]
    Cancelled(&'static str),
    #[error("refused by the policy: {0}")]
    Policy(&'static str),
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("internal error: {0}")]
    Internal(String),
}

impl Agent {
    pub fn new(token: Arc<dyn Token>, settings: Settings) -> Arc<Self> {
        Self::new_with_reloader(token, settings, None)
    }

    pub fn new_with_reloader(
        token: Arc<dyn Token>,
        settings: Settings,
        reloader: Option<SettingsReloader>,
    ) -> Arc<Self> {
        Arc::new(Self {
            token,
            settings: Arc::new(std::sync::Mutex::new(settings)),
            reloader,
            signing: Arc::new(Mutex::new(())),
            touch_timeout_ms: Arc::new(AtomicU64::new(DEFAULT_TOUCH_TIMEOUT.as_millis() as u64)),
            marks: Arc::default(),
            snoozes: Arc::default(),
            denied_count: Arc::new(AtomicU64::new(0)),
            notified_expired_certs: Arc::default(),
            session_cancel: Arc::new(std::sync::Mutex::new(CancellationToken::new())),
        })
    }

    fn settings(&self) -> Settings {
        locked(&self.settings).clone()
    }

    /// Reloads runtime settings from the configuration file; keeps the previous
    /// settings intact if loading or parsing fails.
    pub fn reload(&self) -> Result<String, String> {
        let Some(reloader) = &self.reloader else {
            return Err("reload is not configured for this agent".into());
        };
        let next = reloader()?;
        let deny_rules = next.deny.len();
        let require_touch_always = next.require_touch_always;
        *locked(&self.settings) = next;
        log::info!(
            "configuration reloaded (require_touch_always={require_touch_always}, deny_rules={deny_rules})"
        );
        Ok(format!(
            "reloaded (require_touch_always={require_touch_always}, deny_rules={deny_rules})"
        ))
    }

    /// Live status summary for `yubihelper status` (never includes PIN bytes).
    pub async fn status_report(&self) -> String {
        use std::fmt::Write;
        let settings = self.settings();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "yubihelper {} (pid {})",
            env!("CARGO_PKG_VERSION"),
            std::process::id()
        );
        let keys = self.keys().await.unwrap_or_default();
        let _ = writeln!(out, "keys: {} active", keys.len());
        for k in &keys {
            let _ = writeln!(
                out,
                "  - {} ({}, touch={:?})",
                k.comment,
                k.key.fingerprint(HashAlg::Sha256),
                k.touch
            );
        }
        let pins = self.token.pin_status();
        if pins.is_empty() {
            let _ = writeln!(out, "pin cache: empty");
        } else {
            let parts: Vec<String> = pins
                .into_iter()
                .map(|(serial, rem)| match rem {
                    Some(d) => format!("#{serial} ({}m left)", d.as_secs().div_ceil(60)),
                    None => format!("#{serial} (forever)"),
                })
                .collect();
            let _ = writeln!(out, "pin cache: {}", parts.join(", "));
        }
        let now = Instant::now();
        let active_snoozes: Vec<String> = {
            let mut guard = locked(&self.snoozes);
            guard.retain(|_, until| *until > now);
            let mut items: Vec<_> = guard
                .iter()
                .map(|(caller, until)| {
                    let mins = until.saturating_duration_since(now).as_secs().div_ceil(60);
                    format!("{caller} ({mins}m left)")
                })
                .collect();
            items.sort();
            items
        };
        if active_snoozes.is_empty() {
            let _ = writeln!(out, "snoozes: none");
        } else {
            let _ = writeln!(out, "snoozes: {}", active_snoozes.join(", "));
        }
        let _ = writeln!(
            out,
            "policy: refuse={:?}, require_touch_always={}, deny_rules={}, denied_total={}",
            settings.refuse,
            settings.require_touch_always,
            settings.deny.len(),
            self.denied_count.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            out,
            "session lock: {}",
            platform::session_lock_description()
        );
        out
    }

    /// Drops the cached PIN and cancels every in-flight or waiting signature
    /// request (for example when the workstation locks or suspends).
    pub fn lock_session(&self) {
        let old = {
            let mut guard = locked(&self.session_cancel);
            std::mem::replace(&mut *guard, CancellationToken::new())
        };
        old.cancel();
        self.token.forget();
        log::info!(
            "session locked or suspended: cleared cached PIN and cancelled pending requests"
        );
    }

    /// Accepts connections until the listener fails for good.
    #[cfg(unix)]
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> io::Result<()> {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let agent = self.clone();
                    tokio::spawn(async move { agent.connection(stream).await });
                }
                Err(e) => {
                    // Typically a file descriptor shortage; it passes.
                    log::error!("accepting a connection: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    /// Accepts connections on a Windows named pipe until interrupted.
    #[cfg(windows)]
    pub async fn serve(self: Arc<Self>, mut listener: NamedPipeListener) -> io::Result<()> {
        loop {
            let server = listener.accept().await?;
            let peer_pid = pipe_client_pid(&server);
            let agent = self.clone();
            tokio::spawn(async move { agent.serve_stream(server, peer_pid).await });
        }
    }

    #[cfg(unix)]
    async fn connection(self: Arc<Self>, stream: UnixStream) {
        // The mode of the socket file keeps other users out, but the file is
        // only as private as its directory. Who is really there, the kernel
        // tells.
        let peer = match stream.peer_cred() {
            Ok(peer) if peer_allowed(peer.uid(), platform::user_id()) => peer,
            Ok(peer) => {
                log::warn!("connection of another user (uid {}) refused", peer.uid());
                return;
            }
            Err(e) => {
                log::warn!("connection refused, who connected is not known: {e}");
                return;
            }
        };
        let peer_pid = peer.pid().and_then(|pid| u32::try_from(pid).ok());
        self.serve_stream(stream, peer_pid).await;
    }

    async fn serve_stream<S: AsyncRead + AsyncWrite + Unpin>(
        self: Arc<Self>,
        stream: S,
        peer_pid: Option<u32>,
    ) {
        let mut session = Session {
            peer_pid,
            relayed_chain: None,
            relayed_mark: None,
            binds: Vec::new(),
        };
        let mut codec = LengthDelimitedCodec::new();
        codec.set_max_frame_length(MAX_MESSAGE_LEN);
        let mut frames = Framed::new(stream, codec);
        // The message that arrived while a signature was pending. One at
        // most: reading stops there until the signature is answered.
        let mut read_ahead = None;
        let mut hung_up = false;

        loop {
            let frame = match read_ahead.take() {
                Some(frame) => frame,
                None => match frames.next().await {
                    Some(Ok(frame)) => frame,
                    _ => return,
                },
            };

            // Forward raw upstream-only mutation frames (`ssh-add`, `-d`, lock/unlock)
            // without decoding private key material, wiping the buffer immediately.
            if let Some(&msg_type) = frame.first()
                && matches!(
                    msg_type,
                    AGENTC_ADD_IDENTITY
                        | AGENTC_REMOVE_IDENTITY
                        | AGENTC_LOCK
                        | AGENTC_UNLOCK
                        | AGENTC_ADD_ID_CONSTRAINED
                )
            {
                let raw_reply = if !session.is_forwarded() {
                    let up = self.settings().upstream;
                    if !up.is_off() {
                        up.forward_sensitive(Zeroizing::new(frame.to_vec()))
                            .await
                            .unwrap_or_else(|_| vec![AGENT_FAILURE])
                    } else {
                        vec![AGENT_FAILURE]
                    }
                } else {
                    vec![AGENT_FAILURE]
                };
                if frames.send(Bytes::from(raw_reply)).await.is_err() {
                    return;
                }
                continue;
            }

            let raw_frame = frame.clone();
            let decoded = match Request::decode(&mut &frame[..]) {
                Ok(Request::SignRequest(request)) => {
                    Ok(DecodedRequest::Sign(SignPayload::Credential {
                        credential: request.credential,
                        data: request.data,
                        flags: request.flags,
                    }))
                }
                Ok(Request::Extension(ext)) if ext.name == tags::CONFIRM_EXTENSION => {
                    Ok(DecodedRequest::Confirm(ext.details.as_ref().to_vec()))
                }
                Ok(request) => Ok(DecodedRequest::Other(request)),
                Err(e) => decode_sign_request_fallback(&frame)
                    .map(DecodedRequest::Sign)
                    .ok_or(e),
            };
            let response = match decoded {
                Ok(DecodedRequest::Sign(request)) => {
                    let cancel = locked(&self.session_cancel).child_token();
                    let work = self.sign(&session, request, raw_frame.freeze(), cancel.clone());
                    tokio::pin!(work);
                    let mut watching = true;
                    loop {
                        tokio::select! {
                            response = &mut work => break response,
                            next = frames.next(), if watching => {
                                watching = false;
                                match next {
                                    Some(Ok(frame)) => read_ahead = Some(frame),
                                    _ => {
                                        hung_up = true;
                                        cancel.cancel();
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(DecodedRequest::Confirm(payload)) => {
                    let cancel = locked(&self.session_cancel).child_token();
                    let work = self.handle_confirm(&session, payload, cancel.clone());
                    tokio::pin!(work);
                    let mut watching = true;
                    loop {
                        tokio::select! {
                            response = &mut work => break response,
                            next = frames.next(), if watching => {
                                watching = false;
                                match next {
                                    Some(Ok(frame)) => read_ahead = Some(frame),
                                    _ => {
                                        hung_up = true;
                                        cancel.cancel();
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(DecodedRequest::Other(request)) => self.handle(&mut session, request).await,
                Err(e) => {
                    log::debug!("undecodable request: {e}");
                    Response::Failure
                }
            };
            if hung_up {
                return;
            }
            let mut out = Vec::new();
            if let Err(e) = response.encode(&mut out) {
                log::error!("encoding a response: {e}");
                return;
            }
            if frames.send(Bytes::from(out)).await.is_err() {
                return;
            }
        }
    }

    async fn handle(&self, session: &mut Session, request: Request) -> Response {
        match request {
            Request::RequestIdentities => match self.identities().await {
                Ok(identities) => Response::IdentitiesAnswer(identities),
                Err(e) => {
                    log::warn!("listing keys: {e}");
                    Response::Failure
                }
            },
            Request::Extension(extension) if extension.name == tags::EXTENSION => {
                self.issue_mark(session).await
            }
            // For a second start of the agent, which reports this one instead.
            Request::Extension(extension) if extension.name == tags::PID_EXTENSION => {
                Response::ExtensionResponse(Extension {
                    name: tags::PID_EXTENSION.to_string(),
                    details: std::process::id().to_be_bytes().to_vec().into(),
                })
            }
            Request::Extension(extension) if extension.name == "query" => {
                // RFC 9987 section 4.7: reply with the list of supported extension names.
                let mut details = Vec::new();
                for name in [
                    SESSION_BIND,
                    tags::EXTENSION,
                    tags::PID_EXTENSION,
                    tags::CLIENT_INFO_EXTENSION,
                    tags::STATUS_EXTENSION,
                    tags::RELOAD_EXTENSION,
                    tags::CONFIRM_EXTENSION,
                ] {
                    details.extend_from_slice(&(name.len() as u32).to_be_bytes());
                    details.extend_from_slice(name.as_bytes());
                }
                Response::ExtensionResponse(Extension {
                    name: "query".to_string(),
                    details: details.into(),
                })
            }
            Request::Extension(extension) if extension.name == tags::STATUS_EXTENSION => {
                if session.is_forwarded() {
                    return Response::Failure;
                }
                let report = self.status_report().await;
                Response::ExtensionResponse(Extension {
                    name: tags::STATUS_EXTENSION.to_string(),
                    details: report.into_bytes().into(),
                })
            }
            Request::Extension(extension) if extension.name == tags::RELOAD_EXTENSION => {
                if session.is_forwarded() {
                    return Response::Failure;
                }
                match self.reload() {
                    Ok(msg) => Response::ExtensionResponse(Extension {
                        name: tags::RELOAD_EXTENSION.to_string(),
                        details: msg.into_bytes().into(),
                    }),
                    Err(e) => {
                        log::warn!("config reload failed: {e}");
                        Response::ExtensionResponse(Extension {
                            name: tags::RELOAD_EXTENSION.to_string(),
                            details: format!("error: {e}").into_bytes().into(),
                        })
                    }
                }
            }
            Request::Extension(extension) if extension.name == tags::CLIENT_INFO_EXTENSION => {
                if session.relayed_chain.is_some() {
                    return Response::Failure;
                }
                match tags::decode_client_info_with_mark(extension.details.as_ref()) {
                    Some((chain, mark)) => {
                        session.relayed_chain = Some(chain);
                        session.relayed_mark = mark;
                        Response::Success
                    }
                    None => {
                        log::warn!("malformed client-info extension");
                        Response::Failure
                    }
                }
            }
            Request::Extension(extension) => bind_session(session, &extension),
            // `ssh-add -D`: drop cached PINs and active snoozes, and forward to
            // the upstream agent when configured on a direct connection.
            Request::RemoveAllIdentities => {
                self.token.forget();
                locked(&self.snoozes).clear();
                let up = self.settings().upstream;
                if !session.is_forwarded() && !up.is_off() {
                    let _ = up.roundtrip(&[AGENTC_REMOVE_ALL_IDENTITIES]).await;
                }
                log::info!("cached PIN and active snoozes dropped on client request");
                Response::Success
            }
            _ => Response::Failure,
        }
    }

    /// Shows a native confirmation dialog on behalf of `yubihelper bridge --fallback-agent`.
    async fn handle_confirm(
        &self,
        session: &Session,
        payload: Vec<u8>,
        cancel: CancellationToken,
    ) -> Response {
        if session.is_forwarded() {
            return Response::Failure;
        }
        let Some(text) = tags::decode_confirm_request(&payload) else {
            log::warn!("malformed confirm@yubihelper payload");
            return Response::Failure;
        };
        let chain = session.relayed_chain.as_deref();
        let settings = self.settings();
        if let Some(chain) = chain
            && let Some(reason) = self.denied_or_snoozed_chain(&settings, chain)
        {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            log::info!("fallback confirmation refused: {reason}");
            return Response::Failure;
        }
        let reservation = tokio::select! {
            guard = self.signing.clone().lock_owned() => guard,
            _ = cancel.cancelled() => return Response::Failure,
        };
        let settings = self.settings();
        if let Some(chain) = chain
            && let Some(reason) = self.denied_or_snoozed_chain(&settings, chain)
        {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            log::info!("fallback confirmation refused: {reason}");
            return Response::Failure;
        }
        let Some(dialog) = settings.upstream.confirm_dialog.as_ref() else {
            return Response::Failure;
        };
        match self
            .confirm_with_optional_touch(dialog, &text, &settings, reservation, cancel)
            .await
        {
            Ok(ConfirmOutcome::Allowed) => Response::Success,
            Ok(ConfirmOutcome::Snoozed) => {
                if let Some(chain) = chain {
                    self.record_snooze_chain(chain);
                }
                Response::Failure
            }
            Ok(ConfirmOutcome::Cancelled) => Response::Failure,
            Err(e) => {
                log::warn!("confirm dialog failed: {e}");
                Response::Failure
            }
        }
    }

    /// Shows the confirmation dialog and, when enabled and a pinless/cached
    /// YubiKey touch slot is ready, also listens for a physical YubiKey touch
    /// to approve without switching focus to click Allow.
    async fn confirm_with_optional_touch(
        &self,
        dialog: &Dialog,
        text: &prompt::Text,
        settings: &Settings,
        reservation: OwnedMutexGuard<()>,
        cancel: CancellationToken,
    ) -> io::Result<ConfirmOutcome> {
        let touch_active = if settings.upstream.touch_confirm {
            let token = self.token.clone();
            spawn_blocking(move || token.can_touch_confirm())
                .await
                .unwrap_or(false)
        } else {
            false
        };

        let mut child = dialog.spawn_confirm(text, touch_active)?;

        if !touch_active {
            let outcome = tokio::select! {
                status = child.wait() => Ok(confirm_outcome_from_status(status?)),
                _ = cancel.cancelled() => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    Ok(ConfirmOutcome::Cancelled)
                }
            };
            drop(reservation);
            return outcome;
        }

        let abandoned = cancel.child_token();
        let token = self.token.clone();
        let wait_abandoned = abandoned.clone();
        let mut touch_job =
            spawn_blocking(move || token.wait_for_touch(&mut || !wait_abandoned.is_cancelled()));

        tokio::select! {
            result = &mut touch_job => {
                match result {
                    Ok(Ok(true)) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        drop(reservation);
                        return Ok(ConfirmOutcome::Allowed);
                    }
                    Ok(Err(TokenError::NotTouched)) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        drop(reservation);
                        return Ok(ConfirmOutcome::Cancelled);
                    }
                    Ok(Ok(false)) => {
                        log::debug!("touch-to-confirm unavailable at wait time; waiting for dialog");
                    }
                    Ok(Err(e)) => {
                        log::warn!("touch-to-confirm failed ({e}); waiting for dialog");
                    }
                    Err(e) => {
                        log::warn!("touch-to-confirm task panicked ({e}); waiting for dialog");
                    }
                }
                // Fall back cleanly to clicking Allow / Cancel in the open dialog.
                let outcome = tokio::select! {
                    status = child.wait() => Ok(confirm_outcome_from_status(status?)),
                    _ = cancel.cancelled() => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        Ok(ConfirmOutcome::Cancelled)
                    }
                };
                drop(reservation);
                outcome
            }
            status = child.wait() => {
                abandoned.cancel();
                tokio::spawn(async move {
                    let _ = touch_job.await;
                    drop(reservation);
                });
                Ok(confirm_outcome_from_status(status?))
            }
            _ = cancel.cancelled() => {
                abandoned.cancel();
                let _ = child.kill().await;
                let _ = child.wait().await;
                tokio::spawn(async move {
                    let _ = touch_job.await;
                    drop(reservation);
                });
                Ok(ConfirmOutcome::Cancelled)
            }
        }
    }
    /// Hands the program that ran the asking helper its mark.
    async fn issue_mark(&self, session: &Session) -> Response {
        let Some(helper) = session.peer_pid else {
            return Response::Failure;
        };
        let marks = self.marks.clone();
        let issued = spawn_blocking(move || {
            let owner = peer::invoker(helper)
                .ok_or_else(|| io::Error::other("the asking process is gone"))?;
            locked(&marks).issue(owner, tags::system_random, |process| {
                peer::identify(process.pid) == Some(process)
            })
        })
        .await;
        match issued {
            Ok(Ok((mark, fresh))) => Response::ExtensionResponse(Extension {
                name: tags::EXTENSION.to_string(),
                details: tags::encode_reply(&mark, fresh).into(),
            }),
            Ok(Err(e)) => {
                log::warn!("no mark issued: {e}");
                Response::Failure
            }
            Err(e) => {
                log::error!("issuing a mark: {e}");
                Response::Failure
            }
        }
    }

    async fn keys(&self) -> Result<Vec<KeyInfo>, Refusal> {
        let token = self.token.clone();
        let require_touch_always = self.settings().require_touch_always;
        let keys = spawn_blocking(move || token.keys())
            .await
            .map_err(|e| Refusal::Internal(e.to_string()))?
            .map_err(Refusal::Token)?;
        if !require_touch_always {
            return Ok(keys);
        }
        Ok(keys
            .into_iter()
            .filter(|k| {
                let ok = k.touch == TouchPolicy::Always;
                if !ok {
                    log::debug!(
                        "hiding key {} because policy.require_touch_always is enabled (touch={:?})",
                        k.comment,
                        k.touch
                    );
                }
                ok
            })
            .collect())
    }

    async fn identities(&self) -> Result<Vec<Identity>, Refusal> {
        let keys = self.keys().await?;
        let settings = self.settings();
        let mut identities = Vec::new();
        if !keys.is_empty() && (!settings.certificates.is_empty() || settings.auto_discover_certs) {
            let mut paths = settings.certificates.clone();
            if settings.auto_discover_certs {
                for discovered in crate::config::discover_ssh_certificates() {
                    if !paths.contains(&discovered) {
                        paths.push(discovered);
                    }
                }
            }
            if !paths.is_empty() {
                let slot_keys = keys.clone();
                let (certs, expired) =
                    spawn_blocking(move || load_user_certificates(&paths, &slot_keys))
                        .await
                        .unwrap_or_default();
                identities.extend(certs);
                for exp in expired {
                    let key = (exp.path.clone(), exp.modified_secs);
                    let fresh = locked(&self.notified_expired_certs).insert(key);
                    if fresh {
                        log::warn!(
                            "user certificate {} for {} has expired",
                            exp.path.display(),
                            exp.key_comment
                        );
                        if let Some(notice) = settings.notice_dialog.as_ref() {
                            let text = prompt::render_expired_cert_file(
                                &exp.path,
                                &exp.principals,
                                &exp.key_comment,
                                settings.lang,
                            );
                            if let Err(e) = notice.spawn_detached(&text) {
                                log::debug!("expired cert notice dialog failed: {e}");
                            }
                        }
                    }
                }
            }
        }
        identities.extend(keys.into_iter().map(|k| Identity {
            credential: PublicCredential::Key(k.key),
            comment: k.comment,
        }));
        if !settings.upstream.is_off() {
            for up_id in settings.upstream.identities().await {
                if !identities.iter().any(|i| i.credential == up_id.credential) {
                    identities.push(up_id);
                }
            }
        }
        Ok(identities)
    }

    async fn sign(
        &self,
        session: &Session,
        request: SignPayload,
        raw_frame: Bytes,
        cancel: CancellationToken,
    ) -> Response {
        match self.try_sign(session, request, raw_frame, cancel).await {
            Ok(signature) => Response::SignResponse(signature),
            Err(e) => {
                log::warn!("signature refused: {e}");
                Response::Failure
            }
        }
    }

    async fn try_sign(
        &self,
        session: &Session,
        request: SignPayload,
        raw_frame: Bytes,
        cancel: CancellationToken,
    ) -> Result<Signature, Refusal> {
        let (key, data, flags, cred_cert) = match request {
            SignPayload::Credential {
                credential: PublicCredential::Key(key),
                data,
                flags,
            } => (key, data, flags, None),
            SignPayload::Credential {
                credential: PublicCredential::Cert(cert),
                data,
                flags,
            } => {
                if cert.cert_type() != CertType::User {
                    return Err(Refusal::Certificate);
                }
                let info = UserCertInfo::from_certificate(&cert);
                (cert.public_key().clone(), data, flags, info)
            }
            SignPayload::UserCertKey {
                key,
                cert,
                data,
                flags,
            } => (key, data, flags, Some(cert)),
        };
        let settings = self.settings();
        let token_key = self.keys().await?.into_iter().find(|k| k.key == key);
        let Some(info) = token_key else {
            return self
                .try_sign_upstream(session, key, data, cred_cert, raw_frame, settings, cancel)
                .await;
        };
        let (details, cert_expired) = self
            .describe(session, &info, &data, cred_cert, &settings)
            .await;
        let text = prompt::render(&details);
        log::info!("signature requested: {}", prompt::summary(&details));
        log::debug!("the dialog of that request:\n{}", text.body);
        // Before the device is reserved: a request that is refused for
        // what it is does not make the key blink.
        if cert_expired {
            if let Some(notice) = settings.notice_dialog.as_ref() {
                let notice_text = prompt::render_expired_cert_sign(&details);
                if let Err(e) = notice.spawn_detached(&notice_text) {
                    log::debug!("expired cert notice dialog failed: {e}");
                }
            }
            return Err(Refusal::Policy("the user certificate has expired"));
        }
        if let Some(reason) = refused(&settings, &details.target) {
            return Err(Refusal::Policy(reason));
        }
        if let Some(reason) = self.denied_or_snoozed(&settings, &details) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err(Refusal::Policy(reason));
        }

        let reservation = tokio::select! {
            guard = self.signing.clone().lock_owned() => guard,
            _ = cancel.cancelled() => return Err(Refusal::Cancelled("the client went away")),
        };
        // Re-check after acquiring the signing lock so queued background
        // fetches are dropped immediately if the user just snoozed that caller.
        let settings = self.settings();
        if let Some(reason) = self.denied_or_snoozed(&settings, &details) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err(Refusal::Policy(reason));
        }

        // Cancelled when the request is given up for any reason: with the
        // client gone, which `cancel` says, or by the user in the dialog.
        let abandoned = cancel.child_token();
        let (touch_tx, mut touch_rx) = mpsc::unbounded_channel();
        let mut job = {
            let token = self.token.clone();
            let mut attending = Attending {
                abandoned: abandoned.clone(),
                touch_tx,
                pin: settings.pin.clone(),
                details: details.clone(),
            };
            spawn_blocking(move || token.sign(&key, &data, flags, &mut attending))
        };

        let mut dialog = TouchDialog::new(
            settings.dialog.as_ref(),
            &text,
            settings.refuse.contains(&Refuse::NoDialog),
        );
        let mut touch_started: Option<Instant> = None;
        let reason = loop {
            tokio::select! {
                result = &mut job => {
                    dialog.close().await;
                    let result = result.map_err(|e| Refusal::Internal(e.to_string()))?;
                    note_touch_timeout(&self.touch_timeout_ms, touch_started, &result);
                    return result.map_err(Refusal::Token);
                }
                Some(()) = touch_rx.recv(), if touch_started.is_none() => {
                    touch_started = Some(Instant::now());
                    dialog.key_waits(info.touch, settings.touch_delay);
                }
                end = dialog.ended() => break match end {
                    DialogEnd::Dismissed => "dismissed in the dialog",
                    DialogEnd::Snoozed => {
                        self.record_snooze(&details);
                        "snoozed for 15 minutes"
                    }
                    DialogEnd::NotShown => "the touch dialog could not be shown",
                },
                _ = cancel.cancelled() => break "the client went away",
            }
        };

        abandoned.cancel();
        dialog.close().await;
        self.leave_to_finish(job, reservation, touch_started);
        Err(Refusal::Cancelled(reason))
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_sign_upstream(
        &self,
        session: &Session,
        key: KeyData,
        data: Vec<u8>,
        cred_cert: Option<UserCertInfo>,
        raw_frame: Bytes,
        settings: Settings,
        cancel: CancellationToken,
    ) -> Result<Signature, Refusal> {
        if settings.upstream.is_off() {
            return Err(TokenError::UnknownKey.into());
        }
        let upstream_ids = settings.upstream.identities().await;
        let matched = upstream_ids.into_iter().find(|id| match &id.credential {
            PublicCredential::Key(k) => k == &key,
            PublicCredential::Cert(c) => c.public_key() == &key,
        });
        let Some(matched) = matched else {
            return Err(TokenError::UnknownKey.into());
        };
        let comment = if matched.comment.is_empty() {
            "other agent key".to_owned()
        } else {
            matched.comment
        };
        let info = KeyInfo {
            key,
            comment,
            touch: TouchPolicy::Never,
        };
        let (details, cert_expired) = self
            .describe(session, &info, &data, cred_cert, &settings)
            .await;
        log::info!(
            "upstream signature requested: {}",
            prompt::summary(&details)
        );
        if cert_expired {
            if let Some(notice) = settings.notice_dialog.as_ref() {
                let notice_text = prompt::render_expired_cert_sign(&details);
                if let Err(e) = notice.spawn_detached(&notice_text) {
                    log::debug!("expired cert notice dialog failed: {e}");
                }
            }
            return Err(Refusal::Policy("the user certificate has expired"));
        }
        if let Some(reason) = refused(&settings, &details.target) {
            return Err(Refusal::Policy(reason));
        }
        if let Some(reason) = self.denied_or_snoozed(&settings, &details) {
            self.denied_count.fetch_add(1, Ordering::Relaxed);
            return Err(Refusal::Policy(reason));
        }

        if settings.upstream.confirm.needed(details.forwarded) {
            let reservation = tokio::select! {
                guard = self.signing.clone().lock_owned() => guard,
                _ = cancel.cancelled() => return Err(Refusal::Cancelled("the client went away")),
            };
            let current = self.settings();
            if let Some(reason) = self.denied_or_snoozed(&current, &details) {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                return Err(Refusal::Policy(reason));
            }
            let Some(dialog) = current.upstream.confirm_dialog.as_ref() else {
                return Err(Refusal::Policy("no confirmation dialog is configured"));
            };
            let text = prompt::render_confirm(&details);
            match self
                .confirm_with_optional_touch(dialog, &text, &current, reservation, cancel.clone())
                .await
            {
                Ok(ConfirmOutcome::Allowed) => {}
                Ok(ConfirmOutcome::Snoozed) => {
                    self.record_snooze(&details);
                    return Err(Refusal::Cancelled("snoozed for 15 minutes"));
                }
                Ok(ConfirmOutcome::Cancelled) => {
                    return Err(Refusal::Cancelled("dismissed in the dialog"));
                }
                Err(e) => {
                    if current.refuse.contains(&Refuse::NoDialog) {
                        log::warn!("upstream confirmation dialog could not be shown: {e}");
                        return Err(Refusal::Cancelled(
                            "the confirmation dialog could not be shown",
                        ));
                    }
                    log::warn!("upstream confirmation dialog could not be shown, continuing: {e}");
                }
            }
        }

        let reply = settings
            .upstream
            .roundtrip(&raw_frame)
            .await
            .map_err(|e| Refusal::Token(TokenError::Device(format!("upstream agent: {e}"))))?;
        match Response::decode(&mut reply.as_slice()) {
            Ok(Response::SignResponse(sig)) => Ok(sig),
            _ => Err(Refusal::Token(TokenError::Device(
                "upstream agent refused the signature".into(),
            ))),
        }
    }

    /// Checks static `[[policy.deny]]` rules and active 15-minute snoozes.
    ///
    /// Only applies to direct local SSH logins carrying a Git command — never
    /// to `SSHSIG` commit signing, never to forwarded agent requests, and never
    /// to auto-approve a signature.
    fn denied_or_snoozed(&self, settings: &Settings, details: &Details) -> Option<&'static str> {
        if details.forwarded || !matches!(details.target, Target::Login { .. }) {
            return None;
        }
        self.denied_or_snoozed_chain(settings, &details.chain)
    }

    fn denied_or_snoozed_chain(
        &self,
        settings: &Settings,
        chain: &[Process],
    ) -> Option<&'static str> {
        let git = peer::git_request(chain)?;
        if settings
            .deny
            .iter()
            .any(|rule| deny_rule_matches(rule, &git))
        {
            return Some("denied by [[policy.deny]] rule");
        }
        if git.op == GitOp::Fetch
            && let Some(caller) = &git.caller
        {
            let now = Instant::now();
            let mut snoozes = locked(&self.snoozes);
            snoozes.retain(|_, until| *until > now);
            if snoozes.contains_key(caller) {
                return Some("background git fetches from this caller are snoozed");
            }
        }
        None
    }

    fn record_snooze(&self, details: &Details) {
        if details.forwarded || !matches!(details.target, Target::Login { .. }) {
            return;
        }
        self.record_snooze_chain(&details.chain);
    }

    fn record_snooze_chain(&self, chain: &[Process]) {
        let Some(git) = peer::git_request(chain) else {
            return;
        };
        if git.op != GitOp::Fetch {
            return;
        }
        let Some(caller) = git.caller else {
            return;
        };
        let until = Instant::now() + SNOOZE_DURATION;
        locked(&self.snoozes).insert(caller.clone(), until);
        log::info!(
            "snoozed background git fetches from '{caller}' for {} minutes",
            SNOOZE_DURATION.as_secs() / 60
        );
    }

    /// Lets an abandoned signature come to its end by itself.
    ///
    /// Nothing can interrupt a key that is waiting for a touch (see
    /// "Cancelling a touch wait" in README.md). The device stays reserved
    /// until the operation returns on its own, and whatever it returns goes
    /// nowhere.
    fn leave_to_finish(
        &self,
        job: JoinHandle<Result<Signature, TokenError>>,
        reservation: OwnedMutexGuard<()>,
        touch_started: Option<Instant>,
    ) {
        let touch_timeout_ms = self.touch_timeout_ms.clone();
        tokio::spawn(async move {
            if let Ok(result) = job.await {
                note_touch_timeout(&touch_timeout_ms, touch_started, &result);
                if result.is_ok() {
                    log::warn!(
                        "the key was touched after the request was cancelled; the signature was discarded"
                    );
                }
            }
            drop(reservation);
        });
    }

    async fn describe(
        &self,
        session: &Session,
        key: &KeyInfo,
        data: &[u8],
        cred_cert: Option<UserCertInfo>,
        settings: &Settings,
    ) -> (Details, bool) {
        let (chain, client) = match &session.relayed_chain {
            Some(relayed) => (relayed.clone(), None),
            None => match session.peer_pid {
                Some(pid) => {
                    spawn_blocking(move || (peer::process_chain(pid), peer::identify(pid)))
                        .await
                        .unwrap_or_default()
                }
                None => (Vec::new(), None),
            },
        };
        let mark = session
            .relayed_mark
            .clone()
            .unwrap_or_else(|| locked(&self.marks).of(client));
        let mut user_cert = cred_cert;
        let target = match request::purpose(data) {
            Purpose::UserAuth {
                user,
                session_id,
                host_key,
                user_cert: req_cert,
            } => {
                if user_cert.is_none() {
                    user_cert = req_cert.map(|c| *c);
                }
                let host_is_signed = host_key.is_some();
                Target::Login {
                    user,
                    host: self
                        .host(session, &session_id, host_key, &chain, settings)
                        .await,
                    host_is_signed,
                }
            }
            Purpose::SshSig { namespace } => Target::Signature { namespace },
            Purpose::Unknown => Target::Other { len: data.len() },
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let cert_expired = user_cert.as_ref().is_some_and(|c| !c.is_valid_at(now));
        let cert = user_cert.map(|c| CertDetails {
            principals: c.principals.clone(),
            remaining: c.remaining_at(now),
        });
        let via_destination = if matches!(target, Target::Login { .. })
            && chain
                .first()
                .is_some_and(|p| hosts::extract_w_target(&p.cmdline).is_some())
        {
            let ssh_configs = settings.ssh_configs.clone();
            let known_hosts = settings.known_hosts.clone();
            let chain_clone = chain.clone();
            spawn_blocking(move || {
                let config_hosts = SshConfigHosts::load(&ssh_configs, &known_hosts);
                hosts::jump_destination(&chain_clone, &config_hosts)
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };
        let details = Details {
            key: key.comment.clone(),
            key_fingerprint: key.key.fingerprint(HashAlg::Sha256).to_string(),
            cert,
            via_destination,
            chain,
            target,
            forwarded: session.is_forwarded(),
            touch_timeout: Duration::from_millis(self.touch_timeout_ms.load(Ordering::Relaxed)),
            mark,
            lang: settings.lang,
        };
        (details, cert_expired)
    }

    /// Works out which server a login request is for.
    ///
    /// Two sources name the server: the signed data, when the client used
    /// the host-bound method, and the session the client announced last.
    /// Only the first is covered by the signature. An announcement alone is
    /// accepted for a direct connection; through a forwarded agent it proves
    /// nothing, because the host in the middle can announce a session of its
    /// own choosing under its own key.
    async fn host(
        &self,
        session: &Session,
        session_id: &[u8],
        signed: Option<HostKey>,
        chain: &[Process],
        settings: &Settings,
    ) -> Host {
        let host_key = match (session.binds.last(), signed) {
            (Some(bind), _) if bind.session_id != session_id => return Host::Mismatch,
            (Some(bind), Some(signed)) if bind.host != signed => return Host::Mismatch,
            (Some(_), None) if session.is_forwarded() => return Host::Mismatch,
            (Some(bind), None) => bind.host.clone(),
            (_, Some(signed)) => signed,
            (None, None) => return Host::Unbound,
        };

        let files = settings.known_hosts.clone();
        let known = spawn_blocking(move || HostKeys::load(&files))
            .await
            .unwrap_or_else(|_| HostKeys::load(&[]));
        let fingerprint = |key: &KeyData| key.fingerprint(HashAlg::Sha256).to_string();
        // A revoked key is refused by `ssh` wherever else it is listed, be
        // it the key of the host or of the authority that vouches for it.
        let revoked = match &host_key.identity {
            HostIdentity::Key(key) => vec![key],
            HostIdentity::Certificate(certificate) => {
                vec![&certificate.public_key, &certificate.authority]
            }
        }
        .into_iter()
        .find(|key| known.is_revoked(key));
        if let Some(key) = revoked {
            return Host::Revoked {
                fingerprint: fingerprint(key),
            };
        }

        match &host_key.identity {
            HostIdentity::Key(key) => self.named(&known, key, chain, settings).await,
            HostIdentity::Certificate(certificate) => {
                let authority = fingerprint(&certificate.authority);
                let principals = certificate
                    .is_valid()
                    .then(|| known.certified(&certificate.authority, &certificate.principals))
                    .flatten();
                if let Some(principals) = principals {
                    return Host::Certified {
                        principals,
                        authority,
                    };
                }
                // As `ssh` does with a certificate it cannot accept: the key
                // in it is looked up like any other host key.
                match self
                    .named(&known, &certificate.public_key, chain, settings)
                    .await
                {
                    Host::NotKnown { .. } => Host::BadCertificate { authority },
                    host => host,
                }
            }
        }
    }

    /// Names a host by its key, as `known_hosts` lists it.
    async fn named(
        &self,
        known: &HostKeys,
        key: &KeyData,
        chain: &[Process],
        settings: &Settings,
    ) -> Host {
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();

        let target = chain
            .first()
            .map(|client| ClientTarget::from_cmdline(&client.cmdline))
            .unwrap_or_default();
        let mut candidates = target.candidates();
        let ssh_configs = settings.ssh_configs.clone();
        let known_hosts = settings.known_hosts.clone();
        let config_hosts = spawn_blocking(move || SshConfigHosts::load(&ssh_configs, &known_hosts))
            .await
            .unwrap_or_default();
        let mut found = known.lookup(key, &candidates);
        if found == HostMatch::KnownHashed {
            candidates.extend(config_hosts.candidates().iter().cloned());
            found = known.lookup(key, &candidates);
        }
        if found == HostMatch::KnownHashed && settings.resolve_with_ssh {
            candidates.extend(target.resolved_candidates().await);
            found = known.lookup(key, &candidates);
        }
        match found {
            HostMatch::Named(names) => Host::Named {
                names: config_hosts.enrich(&names),
                fingerprint,
            },
            HostMatch::KnownHashed => Host::KnownHashed { fingerprint },
            HostMatch::Unknown => Host::NotKnown { fingerprint },
        }
    }
}

/// Maps a confirmation dialog's exit status to a `ConfirmOutcome`.
fn confirm_outcome_from_status(status: std::process::ExitStatus) -> ConfirmOutcome {
    if status.success() {
        ConfirmOutcome::Allowed
    } else if status.code() == Some(EXIT_SNOOZE) {
        ConfirmOutcome::Snoozed
    } else {
        ConfirmOutcome::Cancelled
    }
}

/// Why the policy refuses a request for `target`, if it does.
fn refused(settings: &Settings, target: &Target) -> Option<&'static str> {
    let refuses = |what| settings.refuse.contains(&what);
    match target {
        Target::Other { .. } if refuses(Refuse::UnknownData) => {
            Some("the data is neither a login nor an SSH signature")
        }
        Target::Login {
            host: Host::Mismatch,
            ..
        } if refuses(Refuse::HostMismatch) => Some("the server of the login is not determined"),
        _ => None,
    }
}

impl Session {
    /// The connection is a forwarded agent channel: some other host relays
    /// the requests, and what it says about them is not to be trusted.
    fn is_forwarded(&self) -> bool {
        self.binds.len() > 1 || self.binds.iter().any(|bind| bind.is_forwarding)
    }
}

enum DecodedRequest {
    Sign(SignPayload),
    Confirm(Vec<u8>),
    Other(Request),
}

enum SignPayload {
    Credential {
        credential: PublicCredential,
        data: Vec<u8>,
        flags: u32,
    },
    UserCertKey {
        key: KeyData,
        cert: UserCertInfo,
        data: Vec<u8>,
        flags: u32,
    },
}

/// Fallback parser for `SSH_AGENTC_SIGN_REQUEST` carrying a valid-forever user
/// certificate (`valid_before == u64::MAX`), which `ssh_key::Certificate` refuses
/// to decode.
fn decode_sign_request_fallback(frame: &[u8]) -> Option<SignPayload> {
    let (&tag, mut reader) = frame.split_first()?;
    if tag != AGENTC_SIGN_REQUEST {
        return None;
    }
    let blob = Vec::<u8>::decode(&mut reader).ok()?;
    let data = Vec::<u8>::decode(&mut reader).ok()?;
    let flags = u32::decode(&mut reader).ok()?;
    if !reader.is_empty() {
        return None;
    }
    let cert = hostcert::decode_user_cert(&blob)?;
    let key = cert.public_key.clone();
    Some(SignPayload::UserCertKey {
        key,
        cert,
        data,
        flags,
    })
}

fn deny_rule_matches(rule: &DenyRule, git: &peer::GitRequest) -> bool {
    if rule.caller.is_none() && rule.git.is_none() && rule.repo.is_none() {
        return false;
    }
    if let Some(expected_op) = rule.git {
        let actual = match git.op {
            GitOp::Fetch => DenyGitOp::Fetch,
            GitOp::Push => DenyGitOp::Push,
        };
        if actual != expected_op {
            return false;
        }
    }
    if let Some(expected_caller) = &rule.caller {
        let Some(actual_caller) = &git.caller else {
            return false;
        };
        if !actual_caller.eq_ignore_ascii_case(expected_caller) {
            return false;
        }
    }
    if let Some(pattern) = &rule.repo
        && !hosts::wildcard_matches(pattern, &git.repo)
    {
        return false;
    }
    true
}

struct ExpiredCert {
    path: PathBuf,
    modified_secs: u64,
    principals: Vec<String>,
    key_comment: String,
}

/// Reads configured/discovered OpenSSH user certificate files and returns the
/// currently valid certificates whose public key lives on the token, plus any
/// expired certificates matching a token key so the user can be notified once.
fn load_user_certificates(
    paths: &[PathBuf],
    keys: &[KeyInfo],
) -> (Vec<Identity>, Vec<ExpiredCert>) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut out = Vec::new();
    let mut expired = Vec::new();
    for path in paths {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) => {
                log::debug!("certificate {}: {e}", path.display());
                continue;
            }
        };
        let modified_secs = std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cert = match Certificate::from_openssh(trimmed) {
                Ok(cert) => cert,
                Err(e) => {
                    log::debug!("certificate {}: {e}", path.display());
                    continue;
                }
            };
            if cert.cert_type() != CertType::User {
                log::debug!("certificate {}: not a user certificate", path.display());
                continue;
            }
            let Some(slot_key) = keys.iter().find(|k| &k.key == cert.public_key()) else {
                log::debug!(
                    "certificate {} ({}): public key is not on this token",
                    path.display(),
                    cert.key_id()
                );
                continue;
            };
            if !(cert.valid_after() <= now && now < cert.valid_before()) {
                log::debug!(
                    "certificate {} ({}): outside validity window",
                    path.display(),
                    cert.key_id()
                );
                if now >= cert.valid_before() {
                    expired.push(ExpiredCert {
                        path: path.clone(),
                        modified_secs,
                        principals: cert.valid_principals().to_vec(),
                        key_comment: slot_key.comment.clone(),
                    });
                }
                continue;
            }
            let comment = if !cert.comment().is_empty() {
                cert.comment().to_owned()
            } else if !cert.key_id().is_empty() {
                cert.key_id().to_owned()
            } else {
                slot_key.comment.clone()
            };
            out.push(Identity {
                credential: PublicCredential::Cert(Box::new(cert)),
                comment,
            });
        }
    }
    (out, expired)
}

/// Who may talk to the agent: its own user and root, as with `ssh-agent`.
#[cfg(any(unix, test))]
fn peer_allowed(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid || peer_uid == 0
}

/// Records a session the client announced, after checking the server's signature.
fn bind_session(session: &mut Session, extension: &Extension) -> Response {
    if extension.name != SESSION_BIND {
        return Response::Failure;
    }
    // As in OpenSSH: a connection used for authentication is not rebound,
    // only a forwarding hop may be followed by another session.
    if session.binds.last().is_some_and(|bind| !bind.is_forwarding) {
        log::warn!("session-bind on a connection already bound for authentication");
        return Response::Failure;
    }
    if session.binds.len() >= MAX_BINDS {
        log::warn!("too many session-bind requests on one connection");
        return Response::Failure;
    }
    match Bind::decode(extension.details.as_ref()) {
        Ok(bind) => {
            if session
                .binds
                .iter()
                .any(|existing| existing.session_id == bind.session_id)
            {
                log::warn!("session-bind refused: duplicate session id in chain");
                return Response::Failure;
            }
            session.binds.push(bind);
            Response::Success
        }
        Err(e) => {
            log::warn!("session-bind refused: {e}");
            Response::Failure
        }
    }
}

/// Learns the key's touch timeout from a request that ran into it.
fn note_touch_timeout(
    known_ms: &AtomicU64,
    touch_started: Option<Instant>,
    result: &Result<Signature, TokenError>,
) {
    let (Some(started), Err(TokenError::NotTouched)) = (touch_started, result) else {
        return;
    };
    let waited = started.elapsed();
    if waited >= SHORTEST_TOUCH_TIMEOUT {
        known_ms.store(waited.as_millis() as u64, Ordering::Relaxed);
    }
}

/// How a touch dialog came to its end while the key was still waiting.
enum DialogEnd {
    /// The user closed it: the request is cancelled.
    Dismissed,
    /// The user clicked "Mute 15m": cancel this request and snooze this caller.
    Snoozed,
    /// It is required and could not be shown.
    NotShown,
}

/// The touch dialog of one request: when it is due, the process that shows
/// it, and how many times it was started.
///
/// At any moment the dialog is in one of three states: due at `show_at`,
/// on screen as `shown`, or neither, which is before the key waits and after
/// the dialog was given up.
struct TouchDialog<'a> {
    /// `None` when the user wants no dialog.
    command: Option<&'a Dialog>,
    text: &'a prompt::Text,
    /// A dialog that cannot be shown ends the request, see [`Refuse::NoDialog`].
    required: bool,
    show_at: Option<tokio::time::Instant>,
    /// The dialog process and when it was started.
    shown: Option<(Child, Instant)>,
    attempts: u32,
}

impl<'a> TouchDialog<'a> {
    fn new(command: Option<&'a Dialog>, text: &'a prompt::Text, required: bool) -> Self {
        Self {
            command,
            text,
            required,
            show_at: None,
            shown: None,
            attempts: 0,
        }
    }

    /// The key has begun to wait for a touch, or may have: `delay` is how
    /// long a key that does not say which is given to answer without one.
    fn key_waits(&mut self, policy: TouchPolicy, delay: Duration) {
        let now = tokio::time::Instant::now();
        self.show_at = match policy {
            TouchPolicy::Never => None,
            TouchPolicy::Always => Some(now),
            TouchPolicy::Cached | TouchPolicy::Unknown => Some(now + delay),
        };
    }

    /// Returns when the dialog is over before the key has answered: the
    /// user dismissed it, or it is required and cannot be shown. Until then
    /// it shows the dialog when it is due, and once more if it fails at
    /// once.
    ///
    /// The caller may drop this future at any time and call again: what was
    /// reached is kept in `self`, and each wait is one that can be resumed.
    async fn ended(&mut self) -> DialogEnd {
        loop {
            if let Some((child, since)) = &mut self.shown {
                let status = child.wait().await;
                let shown_for = since.elapsed();
                self.shown = None;
                match status {
                    Ok(status) if status.code() == Some(EXIT_SNOOZE) => {
                        return DialogEnd::Snoozed;
                    }
                    Ok(status) if status.success() || shown_for >= DIALOG_STARTUP => {
                        return DialogEnd::Dismissed;
                    }
                    // Either the dialog could not start, or a stray key press
                    // closed it the moment it appeared. One more try tells
                    // the two apart.
                    Ok(status) if self.attempts < DIALOG_ATTEMPTS => {
                        log::warn!("touch dialog exited at once ({status}), showing it again");
                        self.show_at = Some(tokio::time::Instant::now());
                    }
                    Ok(status) => {
                        if self.not_shown(&format!("it failed at startup ({status})")) {
                            return DialogEnd::NotShown;
                        }
                    }
                    Err(e) => {
                        if self.not_shown(&format!("it was lost: {e}")) {
                            return DialogEnd::NotShown;
                        }
                    }
                }
            } else if let Some(due) = self.show_at {
                tokio::time::sleep_until(due).await;
                self.show_at = None;
                self.attempts += 1;
                if let Some(command) = self.command {
                    match command.spawn(self.text) {
                        Ok(child) => self.shown = Some((child, Instant::now())),
                        Err(e) => {
                            if self.not_shown(&format!("it did not start: {e}")) {
                                return DialogEnd::NotShown;
                            }
                        }
                    }
                }
            } else {
                // Nothing to show and nothing on screen to be dismissed.
                std::future::pending::<()>().await;
            }
        }
    }

    /// Logs that the dialog is not on screen and tells whether that ends
    /// the request.
    fn not_shown(&self, why: &str) -> bool {
        if self.required {
            log::warn!(
                "the touch dialog could not be shown, the request is refused: {why}. \
                 To sign without the dialog, leave \"no-dialog\" out of `refuse` \
                 under [policy] in the configuration"
            );
        } else {
            log::warn!("the touch dialog could not be shown, continuing without it: {why}");
        }
        self.required
    }

    /// Takes the dialog off the screen, if it is there.
    async fn close(&mut self) {
        if let Some((mut child, _)) = self.shown.take() {
            let _ = child.kill().await;
        }
    }
}

/// Creates the agent socket, readable and writable by the owner only.
#[cfg(unix)]
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    listen(bind_std(path)?)
}

/// The same outside of an async runtime, for a process that is yet to fork.
#[cfg(unix)]
pub fn bind_std(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    if let Some(parent) = path.parent().filter(|parent| !parent.exists()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    if let Some(running) = running(path) {
        return Err(already_running_error(path, running));
    }
    remove_stale_socket(path)?;
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn already_running_error(path: &Path, running: io::Result<u32>) -> io::Error {
    match running {
        Ok(pid) => io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "another agent, pid {pid}, is listening on {}",
                path.display()
            ),
        ),
        Err(e) => io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another agent is listening on {}: {e}", path.display()),
        ),
    }
}

/// Removes the socket a previous agent left at `path`.
///
/// Nobody listens there, the caller has checked. Only a socket of this user
/// is removed: anything else at that path is not the agent's to delete.
#[cfg(unix)]
fn remove_stale_socket(path: &Path) -> io::Result<()> {
    let found = match std::fs::symlink_metadata(path) {
        Ok(found) => found,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !found.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", path.display()),
        ));
    }
    if found.uid() != platform::user_id() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("the socket {} belongs to another user", path.display()),
        ));
    }
    std::fs::remove_file(path)
}

/// The file of a socket, as told from another file that took its place
/// under the same name.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketFile {
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl SocketFile {
    /// The file that is at `path` now.
    pub fn at(path: &Path) -> io::Result<Self> {
        let found = std::fs::symlink_metadata(path)?;
        Ok(Self {
            device: found.dev(),
            inode: found.ino(),
        })
    }

    /// Removes the file at `path` if it is still this one. A socket another
    /// agent has bound there since is that agent's and stays.
    pub fn remove(self, path: &Path) {
        if Self::at(path).is_ok_and(|now| now == self) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Hands a socket made by [`bind_std`] to the async runtime.
#[cfg(unix)]
pub fn listen(listener: std::os::unix::net::UnixListener) -> io::Result<UnixListener> {
    listener.set_nonblocking(true)?;
    UnixListener::from_std(listener)
}

/// Options for `yubihelper bridge`.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct BridgeOptions {
    pub relay: Vec<std::ffi::OsString>,
    /// Optional local Unix SSH agent (e.g. WSL `~/.ssh/agent.sock`) whose keys
    /// are offered alongside the host YubiKey, with confirmation dialogs shown
    /// on the host desktop via `confirm@yubihelper`.
    pub fallback_agent: Option<PathBuf>,
    pub confirm: upstream::Confirm,
    pub known_hosts: Vec<PathBuf>,
    pub ssh_configs: Vec<PathBuf>,
    pub resolve_with_ssh: bool,
    pub lang: Lang,
}

/// Bridges a local Unix socket (for example inside WSL2) to a remote agent
/// reached through `options.relay` (such as `npiperelay.exe`), handling
/// `tag@yubihelper` locally for real Linux `ssh` PIDs, forwarding both the
/// process chain and terminal emoji mark via `client-info@yubihelper`, and
/// optionally multiplexing a local fallback SSH agent.
#[cfg(unix)]
pub async fn serve_bridge(listener: UnixListener, options: Arc<BridgeOptions>) -> io::Result<()> {
    let marks: Arc<std::sync::Mutex<Marks>> = Arc::default();
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let options = options.clone();
                let marks = marks.clone();
                tokio::spawn(async move {
                    if let Err(e) = bridge_connection(stream, &options, &marks).await {
                        log::debug!("bridge connection ended: {e}");
                    }
                });
            }
            Err(e) => {
                log::error!("accepting a bridge connection: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

#[cfg(unix)]
async fn bridge_connection(
    mut stream: UnixStream,
    options: &BridgeOptions,
    marks: &Arc<std::sync::Mutex<Marks>>,
) -> io::Result<()> {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let peer = stream.peer_cred()?;
    if !peer_allowed(peer.uid(), platform::user_id()) {
        log::warn!(
            "bridge connection of another user (uid {}) refused",
            peer.uid()
        );
        return Ok(());
    }
    let peer_pid = peer.pid().and_then(|pid| u32::try_from(pid).ok());

    // Peek the first protocol frame so `yubihelper tag` (from `Match exec`) can
    // be answered locally against the real WSL Linux PID without spawning relay.
    let mut first_len_buf = [0u8; 4];
    if let Err(e) = stream.read_exact(&mut first_len_buf).await {
        return if e.kind() == io::ErrorKind::UnexpectedEof {
            Ok(())
        } else {
            Err(e)
        };
    }
    let first_len = u32::from_be_bytes(first_len_buf) as usize;
    if first_len > MAX_MESSAGE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized client frame",
        ));
    }
    let mut first_frame = vec![0u8; first_len];
    stream.read_exact(&mut first_frame).await?;

    if is_tag_extension_frame(&first_frame) {
        let reply = if let Some(helper) = peer_pid {
            let marks = marks.clone();
            match spawn_blocking(move || {
                let owner = peer::invoker(helper)
                    .ok_or_else(|| io::Error::other("the asking process is gone"))?;
                locked(&marks).issue(owner, tags::system_random, |process| {
                    peer::identify(process.pid) == Some(process)
                })
            })
            .await
            {
                Ok(Ok((mark, fresh))) => {
                    let body = tags::encode_reply(&mark, fresh);
                    let mut out = vec![tags::AGENT_EXTENSION_RESPONSE];
                    out.extend_from_slice(&(tags::EXTENSION.len() as u32).to_be_bytes());
                    out.extend_from_slice(tags::EXTENSION.as_bytes());
                    out.extend_from_slice(&body);
                    out
                }
                _ => vec![AGENT_FAILURE],
            }
        } else {
            vec![AGENT_FAILURE]
        };
        stream
            .write_all(&(reply.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(&reply).await?;
        stream.flush().await?;
        return Ok(());
    }

    let (chain, client_id) = match peer_pid {
        Some(pid) => spawn_blocking(move || (peer::process_chain(pid), peer::identify(pid)))
            .await
            .unwrap_or_default(),
        None => (Vec::new(), None),
    };
    let mark = locked(marks).of(client_id);

    let (program, args) = options
        .relay
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty relay command"))?;
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("relay stdin unavailable"))?;
    let mut child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("relay stdout unavailable"))?;

    if !chain.is_empty() {
        let details = tags::encode_client_info_with_mark(&chain, &mark);
        let mut msg = vec![tags::AGENTC_EXTENSION];
        msg.extend_from_slice(&(tags::CLIENT_INFO_EXTENSION.len() as u32).to_be_bytes());
        msg.extend_from_slice(tags::CLIENT_INFO_EXTENSION.as_bytes());
        msg.extend_from_slice(&details);
        let reply = tokio::time::timeout(BRIDGE_HANDSHAKE_TIMEOUT, async {
            child_stdin
                .write_all(&(msg.len() as u32).to_be_bytes())
                .await?;
            child_stdin.write_all(&msg).await?;
            child_stdin.flush().await?;

            let mut len = [0u8; 4];
            child_stdout.read_exact(&mut len).await?;
            let reply_len = u32::from_be_bytes(len) as usize;
            if reply_len > MAX_MESSAGE_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized bridge handshake reply",
                ));
            }
            let mut reply = vec![0u8; reply_len];
            child_stdout.read_exact(&mut reply).await?;
            Ok(reply)
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for bridge client-info acknowledgement",
            )
        })??;
        if reply != [AGENT_SUCCESS] {
            log::warn!(
                "remote agent did not acknowledge {} (reply={reply:?}); \
                 ensure the host runs yubihelper >= 0.2.2",
                tags::CLIENT_INFO_EXTENSION
            );
        }
    }

    if let Some(fallback_path) = &options.fallback_agent {
        let res = bridge_multiplex(
            stream,
            first_frame,
            child_stdin,
            child_stdout,
            fallback_path,
            options,
            chain,
            mark,
        )
        .await;
        let _ = child.wait().await;
        return res;
    }

    // Fast transparent byte-proxy path when no local fallback agent is configured.
    child_stdin.write_all(&first_len_buf).await?;
    child_stdin.write_all(&first_frame).await?;
    child_stdin.flush().await?;

    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let to_remote = async {
        let _ = tokio::io::copy(&mut client_read, &mut child_stdin).await;
        let _ = child_stdin.shutdown().await;
    };
    let to_client = async {
        let _ = tokio::io::copy(&mut child_stdout, &mut client_write).await;
        let _ = client_write.shutdown().await;
    };
    tokio::join!(to_remote, to_client);
    let _ = child.wait().await;
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn bridge_multiplex(
    stream: UnixStream,
    first_frame: Vec<u8>,
    mut remote_stdin: tokio::process::ChildStdin,
    mut remote_stdout: tokio::process::ChildStdout,
    fallback_path: &Path,
    options: &BridgeOptions,
    chain: Vec<Process>,
    mark: tags::Mark,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn remote_roundtrip(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut tokio::process::ChildStdout,
        frame: &[u8],
    ) -> io::Result<Vec<u8>> {
        stdin.write_all(&(frame.len() as u32).to_be_bytes()).await?;
        stdin.write_all(frame).await?;
        stdin.flush().await?;
        let mut len_buf = [0u8; 4];
        stdout.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_MESSAGE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid remote agent response length",
            ));
        }
        let mut reply = vec![0u8; len];
        stdout.read_exact(&mut reply).await?;
        Ok(reply)
    }

    let mut codec = LengthDelimitedCodec::new();
    codec.set_max_frame_length(MAX_MESSAGE_LEN);
    let mut frames = Framed::new(stream, codec);
    let mut pending_first = Some(first_frame);
    let mut session = Session {
        peer_pid: None,
        relayed_chain: Some(chain.clone()),
        relayed_mark: Some(mark.clone()),
        binds: Vec::new(),
    };
    let mut remote_keys: Vec<KeyData> = Vec::new();
    let mut fallback_ids: Vec<Identity> = Vec::new();

    loop {
        let frame = match pending_first.take() {
            Some(f) => f,
            None => match frames.next().await {
                Some(Ok(f)) => f.to_vec(),
                _ => break,
            },
        };
        let Some(&msg_type) = frame.first() else {
            break;
        };

        let reply: Vec<u8> = match msg_type {
            AGENTC_REQUEST_IDENTITIES => {
                let mut merged = Vec::new();
                remote_keys.clear();
                if let Ok(r_bytes) =
                    remote_roundtrip(&mut remote_stdin, &mut remote_stdout, &frame).await
                    && let Ok(Response::IdentitiesAnswer(ids)) =
                        Response::decode(&mut r_bytes.as_slice())
                {
                    for id in ids {
                        match &id.credential {
                            PublicCredential::Key(k) => remote_keys.push(k.clone()),
                            PublicCredential::Cert(c) => remote_keys.push(c.public_key().clone()),
                        }
                        merged.push(id);
                    }
                }
                fallback_ids.clear();
                if let Ok(f_bytes) = upstream::roundtrip_socket(fallback_path, &frame).await
                    && let Ok(Response::IdentitiesAnswer(ids)) =
                        Response::decode(&mut f_bytes.as_slice())
                {
                    for id in ids {
                        fallback_ids.push(id.clone());
                        if !merged.iter().any(|m| m.credential == id.credential) {
                            merged.push(id);
                        }
                    }
                }
                let mut out = Vec::new();
                if Response::IdentitiesAnswer(merged).encode(&mut out).is_ok() {
                    out
                } else {
                    vec![AGENT_FAILURE]
                }
            }
            AGENTC_ADD_IDENTITY
            | AGENTC_REMOVE_IDENTITY
            | AGENTC_LOCK
            | AGENTC_UNLOCK
            | AGENTC_ADD_ID_CONSTRAINED => {
                if session.is_forwarded() {
                    vec![AGENT_FAILURE]
                } else {
                    let sensitive = Zeroizing::new(frame);
                    upstream::roundtrip_socket(fallback_path, &sensitive)
                        .await
                        .unwrap_or_else(|_| vec![AGENT_FAILURE])
                }
            }
            AGENTC_REMOVE_ALL_IDENTITIES => {
                let r = remote_roundtrip(&mut remote_stdin, &mut remote_stdout, &frame)
                    .await
                    .unwrap_or_else(|_| vec![AGENT_FAILURE]);
                if !session.is_forwarded() {
                    let _ = upstream::roundtrip_socket(fallback_path, &frame).await;
                }
                r
            }
            AGENTC_SIGN_REQUEST => {
                let decoded_sign = match Request::decode(&mut frame.as_slice()) {
                    Ok(Request::SignRequest(req)) => Some(SignPayload::Credential {
                        credential: req.credential,
                        data: req.data,
                        flags: req.flags,
                    }),
                    _ => decode_sign_request_fallback(&frame),
                };
                let key_opt = decoded_sign.as_ref().map(|s| match s {
                    SignPayload::Credential {
                        credential: PublicCredential::Key(k),
                        ..
                    } => k.clone(),
                    SignPayload::Credential {
                        credential: PublicCredential::Cert(c),
                        ..
                    } => c.public_key().clone(),
                    SignPayload::UserCertKey { key, .. } => key.clone(),
                });
                let use_fallback = match &key_opt {
                    Some(k) if remote_keys.contains(k) => false,
                    Some(k) => {
                        if fallback_ids.is_empty()
                            && let Ok(f_bytes) = upstream::roundtrip_socket(
                                fallback_path,
                                &[AGENTC_REQUEST_IDENTITIES],
                            )
                            .await
                            && let Ok(Response::IdentitiesAnswer(ids)) =
                                Response::decode(&mut f_bytes.as_slice())
                        {
                            fallback_ids = ids;
                        }
                        fallback_ids.iter().any(|id| match &id.credential {
                            PublicCredential::Key(fk) => fk == k,
                            PublicCredential::Cert(fc) => fc.public_key() == k,
                        })
                    }
                    None => false,
                };

                if !use_fallback {
                    remote_roundtrip(&mut remote_stdin, &mut remote_stdout, &frame).await?
                } else {
                    let mut allowed = true;
                    if options.confirm.needed(session.is_forwarded())
                        && let (Some(k), Some(sign_req)) = (&key_opt, &decoded_sign)
                    {
                        let (data, cred_cert) = match sign_req {
                            SignPayload::Credential {
                                credential: PublicCredential::Cert(c),
                                data,
                                ..
                            } => (data.as_slice(), UserCertInfo::from_certificate(c)),
                            SignPayload::Credential { data, .. } => (data.as_slice(), None),
                            SignPayload::UserCertKey { cert, data, .. } => {
                                (data.as_slice(), Some(cert.clone()))
                            }
                        };
                        let comment = fallback_ids
                            .iter()
                            .find(|id| match &id.credential {
                                PublicCredential::Key(fk) => fk == k,
                                PublicCredential::Cert(fc) => fc.public_key() == k,
                            })
                            .map(|id| id.comment.clone())
                            .filter(|c| !c.is_empty())
                            .unwrap_or_else(|| "local ssh-agent key".to_owned());
                        let details = bridge_describe_fallback(
                            &session,
                            k,
                            &comment,
                            data,
                            cred_cert,
                            options,
                            &chain,
                            mark.clone(),
                        )
                        .await;
                        let text = prompt::render_confirm(&details);
                        let payload = tags::encode_confirm_request(&text);
                        let mut ext_msg = vec![tags::AGENTC_EXTENSION];
                        ext_msg.extend_from_slice(
                            &(tags::CONFIRM_EXTENSION.len() as u32).to_be_bytes(),
                        );
                        ext_msg.extend_from_slice(tags::CONFIRM_EXTENSION.as_bytes());
                        ext_msg.extend_from_slice(&payload);
                        let confirm_reply =
                            remote_roundtrip(&mut remote_stdin, &mut remote_stdout, &ext_msg)
                                .await
                                .unwrap_or_else(|_| vec![AGENT_FAILURE]);
                        allowed = confirm_reply == [AGENT_SUCCESS];
                    }
                    if allowed {
                        upstream::roundtrip_socket(fallback_path, &frame)
                            .await
                            .unwrap_or_else(|_| vec![AGENT_FAILURE])
                    } else {
                        vec![AGENT_FAILURE]
                    }
                }
            }
            _ => {
                // Track session-bind locally so fallback confirmation dialogs show
                // the verified host key and forwarded flag.
                if let Ok(Request::Extension(ext)) = Request::decode(&mut frame.as_slice())
                    && ext.name == SESSION_BIND
                {
                    let _ = bind_session(&mut session, &ext);
                }
                remote_roundtrip(&mut remote_stdin, &mut remote_stdout, &frame).await?
            }
        };

        if frames.send(Bytes::from(reply)).await.is_err() {
            break;
        }
    }
    let _ = remote_stdin.shutdown().await;
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn bridge_describe_fallback(
    session: &Session,
    key: &KeyData,
    comment: &str,
    data: &[u8],
    cred_cert: Option<UserCertInfo>,
    options: &BridgeOptions,
    chain: &[Process],
    mark: tags::Mark,
) -> Details {
    let mut user_cert = cred_cert;
    let target = match request::purpose(data) {
        Purpose::UserAuth {
            user,
            session_id,
            host_key,
            user_cert: req_cert,
        } => {
            if user_cert.is_none() {
                user_cert = req_cert.map(|c| *c);
            }
            let host_is_signed = host_key.is_some();
            let host = bridge_resolve_host(session, &session_id, host_key, chain, options).await;
            Target::Login {
                user,
                host,
                host_is_signed,
            }
        }
        Purpose::SshSig { namespace } => Target::Signature { namespace },
        Purpose::Unknown => Target::Other { len: data.len() },
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let cert = user_cert.map(|c| CertDetails {
        principals: c.principals.clone(),
        remaining: c.remaining_at(now),
    });
    let via_destination = if matches!(target, Target::Login { .. })
        && chain
            .first()
            .is_some_and(|p| hosts::extract_w_target(&p.cmdline).is_some())
    {
        let ssh_configs = options.ssh_configs.clone();
        let known_hosts = options.known_hosts.clone();
        let chain_clone = chain.to_vec();
        spawn_blocking(move || {
            let config_hosts = SshConfigHosts::load(&ssh_configs, &known_hosts);
            hosts::jump_destination(&chain_clone, &config_hosts)
        })
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    Details {
        key: comment.to_owned(),
        key_fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        cert,
        via_destination,
        chain: chain.to_vec(),
        target,
        forwarded: session.is_forwarded(),
        touch_timeout: DEFAULT_TOUCH_TIMEOUT,
        mark,
        lang: options.lang,
    }
}

#[cfg(unix)]
async fn bridge_resolve_host(
    session: &Session,
    session_id: &[u8],
    signed: Option<HostKey>,
    chain: &[Process],
    options: &BridgeOptions,
) -> Host {
    let host_key = match (session.binds.last(), signed) {
        (Some(bind), _) if bind.session_id != session_id => return Host::Mismatch,
        (Some(bind), Some(signed)) if bind.host != signed => return Host::Mismatch,
        (Some(_), None) if session.is_forwarded() => return Host::Mismatch,
        (Some(bind), None) => bind.host.clone(),
        (_, Some(signed)) => signed,
        (None, None) => return Host::Unbound,
    };
    let files = options.known_hosts.clone();
    let known = spawn_blocking(move || HostKeys::load(&files))
        .await
        .unwrap_or_else(|_| HostKeys::load(&[]));
    let fingerprint = |key: &KeyData| key.fingerprint(HashAlg::Sha256).to_string();
    let key = match &host_key.identity {
        HostIdentity::Key(k) => k,
        HostIdentity::Certificate(c) => &c.public_key,
    };
    let target = chain
        .first()
        .map(|client| ClientTarget::from_cmdline(&client.cmdline))
        .unwrap_or_default();
    let mut candidates = target.candidates();
    let ssh_configs = options.ssh_configs.clone();
    let known_hosts = options.known_hosts.clone();
    let config_hosts = spawn_blocking(move || SshConfigHosts::load(&ssh_configs, &known_hosts))
        .await
        .unwrap_or_default();
    let mut found = known.lookup(key, &candidates);
    if found == HostMatch::KnownHashed {
        candidates.extend(config_hosts.candidates().iter().cloned());
        found = known.lookup(key, &candidates);
    }
    if found == HostMatch::KnownHashed && options.resolve_with_ssh {
        candidates.extend(target.resolved_candidates().await);
        found = known.lookup(key, &candidates);
    }
    match found {
        HostMatch::Named(names) => Host::Named {
            names: config_hosts.enrich(&names),
            fingerprint: fingerprint(key),
        },
        HostMatch::KnownHashed => Host::KnownHashed {
            fingerprint: fingerprint(key),
        },
        HostMatch::Unknown => Host::NotKnown {
            fingerprint: fingerprint(key),
        },
    }
}

#[cfg(unix)]
fn is_tag_extension_frame(frame: &[u8]) -> bool {
    let Some((&tag, rest)) = frame.split_first() else {
        return false;
    };
    if tag != tags::AGENTC_EXTENSION {
        return false;
    }
    let Some((len_bytes, rest)) = rest.split_first_chunk::<4>() else {
        return false;
    };
    let len = u32::from_be_bytes(*len_bytes) as usize;
    rest.len() == len && rest == tags::EXTENSION.as_bytes()
}

/// A named pipe listener on Windows whose DACL grants access only to the
/// current user and LocalSystem, rejecting remote SMB clients.
#[cfg(windows)]
#[derive(Debug)]
pub struct NamedPipeListener {
    pipe_name: String,
    current: tokio::net::windows::named_pipe::NamedPipeServer,
}

#[cfg(windows)]
impl NamedPipeListener {
    async fn accept(&mut self) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        self.current.connect().await?;
        let next = create_windows_pipe(&self.pipe_name, false)?;
        Ok(std::mem::replace(&mut self.current, next))
    }
}

/// Creates the Windows named pipe listener. Must be called inside a Tokio runtime.
#[cfg(windows)]
pub fn bind(path: &Path) -> io::Result<NamedPipeListener> {
    let path = platform::normalize_socket_path(path)?;
    if let Some(running) = running(&path) {
        return Err(already_running_error(&path, running));
    }
    let pipe_name = path.to_string_lossy().into_owned();
    let current = create_windows_pipe(&pipe_name, true)?;
    Ok(NamedPipeListener { pipe_name, current })
}

#[cfg(windows)]
fn create_windows_pipe(
    pipe_name: &str,
    first: bool,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let sd = OwnerSecurityDescriptor::for_current_user()?;
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.ptr,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .pipe_mode(PipeMode::Byte)
        .reject_remote_clients(true);
    // SAFETY: `attrs` points to a valid security descriptor that stays alive
    // for the duration of `CreateNamedPipeW`.
    unsafe { options.create_with_security_attributes_raw(pipe_name, (&raw mut attrs).cast()) }
}

#[cfg(windows)]
struct OwnerSecurityDescriptor {
    ptr: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
}

#[cfg(windows)]
impl OwnerSecurityDescriptor {
    fn for_current_user() -> io::Result<Self> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };

        let sid = current_user_sid()?;
        // Protected DACL: Generic All only for the current user and LocalSystem.
        let sddl = format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)");
        let wide: Vec<u16> = OsStr::new(&sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut ptr = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `ptr` receives a LocalAlloc'd SD.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &raw mut ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr })
    }
}

#[cfg(windows)]
impl Drop for OwnerSecurityDescriptor {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::LocalFree;
        if !self.ptr.is_null() {
            // SAFETY: `ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                LocalFree(self.ptr);
            }
        }
    }
}

#[cfg(windows)]
fn current_user_sid() -> io::Result<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = std::ptr::null_mut();
    // SAFETY: queries the current process's access token.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    struct TokenGuard(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for TokenGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let _guard = TokenGuard(token);

    let mut needed = 0u32;
    // SAFETY: probing required buffer size for `TokenUser`.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &raw mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: `buffer` has `needed` writable bytes.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` at buffer start.
    let user_sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    let mut sid_wide: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `user_sid` is valid while `buffer` lives; `sid_wide` is freed with `LocalFree`.
    if unsafe { ConvertSidToStringSidW(user_sid, &raw mut sid_wide) } == 0 || sid_wide.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `sid_wide` is a NUL-terminated UTF-16 string.
    let sid = unsafe {
        let mut len = 0usize;
        while *sid_wide.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wide, len));
        LocalFree(sid_wide.cast());
        text
    };
    Ok(sid)
}

#[cfg(windows)]
fn pipe_client_pid(server: &tokio::net::windows::named_pipe::NamedPipeServer) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

    let mut pid = 0u32;
    // SAFETY: `server` holds a valid connected named pipe handle.
    let ok = unsafe { GetNamedPipeClientProcessId(server.as_raw_handle(), &raw mut pid) };
    (ok != 0 && pid != 0).then_some(pid)
}

/// The process id of the agent already listening on `path`, if one is:
/// an error when whatever listens there does not say.
pub fn running(path: &Path) -> Option<io::Result<u32>> {
    let stream = tags::connect(path).ok()?;
    Some(tags::agent_pid(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_owner_and_root_may_connect() {
        assert!(peer_allowed(1000, 1000));
        assert!(peer_allowed(0, 1000));
        assert!(!peer_allowed(1001, 1000));
        assert!(!peer_allowed(1000, 0));
    }

    #[test]
    fn deny_rule_matches_caller_op_and_repo() {
        let fetch = peer::GitRequest {
            op: GitOp::Fetch,
            repo: "team/project/app.git".to_owned(),
            caller: Some("t3".to_owned()),
        };
        let push = peer::GitRequest {
            op: GitOp::Push,
            repo: "team/project/app.git".to_owned(),
            caller: Some("t3".to_owned()),
        };

        // Empty rule matches nothing.
        assert!(!deny_rule_matches(
            &DenyRule {
                caller: None,
                git: None,
                repo: None,
            },
            &fetch
        ));

        let rule = DenyRule {
            caller: Some("T3".to_owned()),
            git: Some(DenyGitOp::Fetch),
            repo: Some("team/*".to_owned()),
        };
        assert!(deny_rule_matches(&rule, &fetch));
        assert!(!deny_rule_matches(&rule, &push));

        let other_repo = DenyRule {
            caller: Some("t3".to_owned()),
            git: Some(DenyGitOp::Fetch),
            repo: Some("other/*".to_owned()),
        };
        assert!(!deny_rule_matches(&other_repo, &fetch));
    }

    #[test]
    fn lock_session_cancels_active_tokens_and_forgets_pin() {
        use std::sync::atomic::AtomicUsize;

        struct ForgetToken {
            forgets: AtomicUsize,
        }
        impl Token for ForgetToken {
            fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
                Ok(Vec::new())
            }
            fn sign(
                &self,
                _key: &KeyData,
                _data: &[u8],
                _flags: u32,
                _attendant: &mut dyn Attendant,
            ) -> Result<Signature, TokenError> {
                Err(TokenError::UnknownKey)
            }
            fn forget(&self) {
                self.forgets.fetch_add(1, Ordering::SeqCst);
            }
        }

        let token = Arc::new(ForgetToken {
            forgets: AtomicUsize::new(0),
        });
        let agent = Agent::new(
            token.clone(),
            Settings {
                refuse: Vec::new(),
                require_touch_always: false,
                deny: Vec::new(),
                dialog: None,
                pin: PinEntry::builtin(),
                touch_delay: Duration::ZERO,
                known_hosts: Vec::new(),
                ssh_configs: Vec::new(),
                certificates: Vec::new(),
                auto_discover_certs: false,
                notice_dialog: None,
                resolve_with_ssh: false,
                lang: Lang::En,
                upstream: Upstream::off(),
            },
        );
        let child = locked(&agent.session_cancel).child_token();
        assert!(!child.is_cancelled());

        agent.lock_session();

        assert!(child.is_cancelled());
        assert_eq!(token.forgets.load(Ordering::SeqCst), 1);
        // Fresh requests after lock get an uncancelled token.
        let next_child = locked(&agent.session_cancel).child_token();
        assert!(!next_child.is_cancelled());
    }

    #[cfg(unix)]
    #[test]
    fn socket_left_by_a_finished_agent_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists(), "the file outlives its listener");

        let listener = bind_std(&path).expect("the stale socket is replaced");
        drop(listener);
    }

    #[cfg(unix)]
    #[test]
    fn file_in_the_way_of_the_socket_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.txt");
        std::fs::write(&path, "not a socket").unwrap();

        let error = bind_std(&path).expect_err("a file is not replaced");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a socket");
    }

    #[cfg(unix)]
    #[test]
    fn link_in_the_way_of_the_socket_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        let link = dir.path().join("agent.sock");
        std::fs::write(&file, "not a socket").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();

        let error = bind_std(&link).expect_err("a link is not replaced");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not a socket");
    }

    #[cfg(unix)]
    #[test]
    fn agent_removes_its_own_socket_file_and_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");

        let first = bind_std(&path).unwrap();
        let first_file = SocketFile::at(&path).unwrap();
        // The file is deleted behind the back of the first agent, and a
        // second one binds the same path while the first still runs.
        std::fs::remove_file(&path).unwrap();
        let second = bind_std(&path).unwrap();
        let second_file = SocketFile::at(&path).unwrap();
        assert_ne!(first_file, second_file);

        first_file.remove(&path);
        assert!(path.exists(), "the socket of the second agent stays");
        second_file.remove(&path);
        assert!(!path.exists());
        drop((first, second));
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread")]
    async fn windows_named_pipe_binds_and_reports_running_agent() {
        use crate::token::{Attendant, KeyInfo, Token, TokenError};

        struct EmptyToken;
        impl Token for EmptyToken {
            fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
                Ok(Vec::new())
            }
            fn sign(
                &self,
                _key: &KeyData,
                _data: &[u8],
                _flags: u32,
                _attendant: &mut dyn Attendant,
            ) -> Result<Signature, TokenError> {
                Err(TokenError::UnknownKey)
            }
        }

        let pipe = PathBuf::from(format!(r"\\.\pipe\yubihelper-test-{}", std::process::id()));
        let listener = bind(&pipe).expect("named pipe binds");
        let agent = Agent::new(
            Arc::new(EmptyToken),
            Settings {
                refuse: Vec::new(),
                require_touch_always: false,
                deny: Vec::new(),
                dialog: None,
                pin: PinEntry::builtin(),
                touch_delay: Duration::ZERO,
                known_hosts: Vec::new(),
                ssh_configs: Vec::new(),
                certificates: Vec::new(),
                auto_discover_certs: false,
                notice_dialog: None,
                resolve_with_ssh: false,
                lang: Lang::En,
                upstream: Upstream::off(),
            },
        );
        let server = tokio::spawn(agent.serve(listener));
        let pid = tokio::task::spawn_blocking({
            let pipe = pipe.clone();
            move || running(&pipe)
        })
        .await
        .unwrap()
        .expect("agent is running")
        .expect("agent reports pid");
        assert_eq!(pid, std::process::id());
        // A second bind on the same pipe is refused.
        assert_eq!(bind(&pipe).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        server.abort();
    }
}
