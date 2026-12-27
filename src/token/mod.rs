//! Abstraction over the device that holds the keys.
//!
//! The agent talks to a [`Token`]; the real one is [`piv::PivToken`], tests
//! plug in a software implementation.

pub mod card;
pub mod encoding;
pub mod piv;

use ssh_key::Signature;
use ssh_key::public::KeyData;

use crate::pin::Pin;

/// Whether a signature with a key blocks on a physical touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchPolicy {
    /// Never waits for a touch.
    Never,
    /// Every signature waits for a touch.
    Always,
    /// Hardware touch is cached for 15 seconds after a touch.
    Cached,
    /// Device did not report its touch policy: a touch may be needed.
    Unknown,
}

/// Points of no return inside [`Token::sign`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// A PIN is about to be sent to the device.
    Pin,
    /// The operation that may wait for a touch is about to start.
    Touch,
}

/// A key the token can sign with.
#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub key: KeyData,
    pub comment: String,
    pub touch: TouchPolicy,
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("the token has no such key")]
    UnknownKey,
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("PIN entry was cancelled")]
    PinCancelled,
    #[error("the key refused to sign: it was not touched in time")]
    NotTouched,
    #[error("the request was abandoned before signing started")]
    Abandoned,
    #[error("{0}")]
    Device(String),
}

/// Whoever asked for a signature, as the token sees them while it works.
pub trait Attendant {
    /// Asked before each step that cannot be taken back, see [`Stage`].
    /// `false` means the request was abandoned meanwhile; the token must
    /// stop with [`TokenError::Abandoned`].
    fn proceed(&mut self, stage: Stage) -> bool;

    /// Asks the user for the PIN. `request` says what it is for, `error`
    /// what was wrong with the previous attempt.
    fn pin(&mut self, request: &str, error: Option<&str>) -> Result<Pin, TokenError>;
}

/// All methods block and must be called off the async runtime threads.
pub trait Token: Send + Sync + 'static {
    /// Keys currently available. Must not block behind a running [`Token::sign`].
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError>;

    /// Signs `data` with `key`. `flags` are the SSH agent signature flags.
    ///
    /// `attendant` is how the token reaches the requester in the meantime.
    fn sign(
        &self,
        key: &KeyData,
        data: &[u8],
        flags: u32,
        attendant: &mut dyn Attendant,
    ) -> Result<Signature, TokenError>;

    /// Drops cached secrets such as the PIN.
    fn forget(&self) {}

    /// Remaining PIN cache lifetimes per device serial, for `yubihelper status`.
    fn pin_status(&self) -> Vec<(u32, Option<std::time::Duration>)> {
        Vec::new()
    }

    /// Whether a hardware touch-to-confirm operation can start right now
    /// without prompting for a PIN (a YubiKey is connected with either a
    /// `pin=never, touch=always` slot or a `touch=always` slot whose PIN is
    /// already cached).
    fn can_touch_confirm(&self) -> bool {
        false
    }

    /// Waits for a single physical touch on the hardware key to approve an
    /// upstream (non-YubiKey) signature, without ever prompting for a PIN.
    ///
    /// Returns `Ok(true)` when touched, `Ok(false)` when no touch-capable slot
    /// is available without a PIN prompt, or `Err(...)` on timeout/cancel/error.
    fn wait_for_touch(&self, proceed: &mut dyn FnMut() -> bool) -> Result<bool, TokenError> {
        let _ = proceed;
        Ok(false)
    }
}
