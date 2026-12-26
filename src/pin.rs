//! Asking for the PIV PIN and remembering it.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use pinentry::PassphraseInput;
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::i18n::Lang;
use crate::platform;
use crate::prompt::Text;
use crate::token::TokenError;

pub type Pin = Zeroizing<String>;

/// How long the PIN prompt waits for an answer.
const PROMPT_TIMEOUT_SECS: u16 = 120;

/// How often a running PIN dialog is checked on.
const POLL: Duration = Duration::from_millis(50);

/// Exit status of a PIN dialog that the user cancelled.
pub const EXIT_CANCELLED: i32 = 1;

/// How the user is asked for the PIN.
#[derive(Clone, Debug)]
pub enum PinEntry {
    /// A program that gets the text in `YKH_TITLE`, `YKH_TEXT`, `YKH_LANG` and
    /// `YKH_MARK`, prints the PIN and exits with 0, or exits with
    /// [`EXIT_CANCELLED`]. The built-in dialog is one.
    Program(Vec<String>),
    /// The system pinentry program.
    Pinentry,
}

impl PinEntry {
    /// The dialog that is part of this program.
    pub fn builtin() -> Self {
        Self::Program(platform::builtin_dialog("pin"))
    }

    /// Asks for the PIN. `abandoned` is watched meanwhile: once it says the
    /// request is gone, the dialog is closed.
    pub fn ask(&self, text: &Text, abandoned: &dyn Fn() -> bool) -> Result<Pin, TokenError> {
        match self {
            Self::Program(command) => ask_program(command, text, abandoned),
            // pinentry shows one text; it cannot be closed from here.
            Self::Pinentry => ask(&text.body, None, text.lang),
        }
    }
}

fn ask_program(
    command: &[String],
    text: &Text,
    abandoned: &dyn Fn() -> bool,
) -> Result<Pin, TokenError> {
    let failed = |what: &str| TokenError::Device(format!("PIN dialog: {what}"));
    let (program, args) = command.split_first().ok_or_else(|| failed("no command"))?;
    let mut child = Command::new(program)
        .args(args)
        .env("YKH_TITLE", &text.title)
        .env("YKH_TEXT", &text.body)
        .env("YKH_MARK", text.mark.as_deref().unwrap_or_default())
        .env("YKH_LANG", text.lang.code())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| failed(&e.to_string()))?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(e) => return Err(failed(&e.to_string())),
        }
        let gone = abandoned();
        if gone || started.elapsed() > Duration::from_secs(PROMPT_TIMEOUT_SECS.into()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(if gone {
                TokenError::Abandoned
            } else {
                TokenError::PinCancelled
            });
        }
        std::thread::sleep(POLL);
    };
    match status.code() {
        Some(0) => {}
        Some(EXIT_CANCELLED) => return Err(TokenError::PinCancelled),
        _ => return Err(failed(&format!("ended with {status}"))),
    }
    // A PIN is a few bytes: it was waiting in the pipe when the dialog exited.
    let mut buffer = Zeroizing::new([0u8; 64]);
    let mut len = 0;
    if let Some(mut output) = child.stdout.take() {
        while len < buffer.len() {
            match output.read(&mut buffer[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) => return Err(failed(&e.to_string())),
            }
        }
    }
    let pin = std::str::from_utf8(&buffer[..len])
        .map_err(|_| failed("the answer is not text"))?
        .trim_end_matches(['\r', '\n']);
    if pin.is_empty() {
        return Err(TokenError::PinCancelled);
    }
    Ok(Zeroizing::new(pin.to_owned()))
}

/// Keeps the PIN in memory so that the user types it once, not per signature.
///
/// The PIN is remembered for one device, identified by its serial number: a
/// PIN sent to another device would cost that device one of its few retries.
pub struct PinCache {
    /// `None` keeps the PIN until cleared, zero disables caching.
    ttl: Option<Duration>,
    entry: Mutex<Option<Entry>>,
}

struct Entry {
    device: u32,
    pin: Pin,
    stored: Instant,
}

impl PinCache {
    pub fn new(ttl: Option<Duration>) -> Self {
        Self {
            ttl,
            entry: Mutex::new(None),
        }
    }

    fn entry(&self) -> std::sync::MutexGuard<'_, Option<Entry>> {
        self.entry.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The remembered PIN of `device`, if there is one and it has not expired.
    pub fn get(&self, device: u32) -> Option<Pin> {
        let mut entry = self.entry();
        let usable = entry.as_ref().is_some_and(|e| {
            e.device == device && self.ttl.is_none_or(|ttl| e.stored.elapsed() < ttl)
        });
        if !usable {
            *entry = None;
        }
        entry.as_ref().map(|e| e.pin.clone())
    }

    pub fn store(&self, device: u32, pin: &Pin) {
        if self.ttl != Some(Duration::ZERO) {
            *self.entry() = Some(Entry {
                device,
                pin: pin.clone(),
                stored: Instant::now(),
            });
        }
    }

    pub fn clear(&self) {
        *self.entry() = None;
    }
}

/// Asks the user for the PIN through the system pinentry program.
pub fn ask(description: &str, error: Option<&str>, lang: Lang) -> Result<Pin, TokenError> {
    let mut input = PassphraseInput::with_default_binary()
        .ok_or_else(|| TokenError::Device("no pinentry program found in PATH".into()))?;
    input
        .with_title("YubiKey PIV")
        .with_description(description)
        .with_prompt("PIN:")
        // An empty answer is asked again without bothering the device.
        .required(lang.texts().pin_empty)
        // An unanswered prompt must not hold the device forever.
        .with_timeout(PROMPT_TIMEOUT_SECS);
    if let Some(error) = error {
        input.with_error(error);
    }
    match input.interact() {
        Ok(pin) => Ok(Zeroizing::new(pin.expose_secret().to_owned())),
        Err(pinentry::Error::Cancelled | pinentry::Error::Timeout) => Err(TokenError::PinCancelled),
        Err(e) => Err(TokenError::Device(format!("pinentry: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: u32 = 1111;

    fn pin(text: &str) -> Pin {
        Zeroizing::new(text.to_owned())
    }

    #[test]
    fn keeps_the_pin_until_cleared() {
        let cache = PinCache::new(None);
        assert!(cache.get(DEVICE).is_none());
        cache.store(DEVICE, &pin("123456"));
        assert_eq!(
            cache.get(DEVICE).as_deref().map(String::as_str),
            Some("123456")
        );
        cache.clear();
        assert!(cache.get(DEVICE).is_none());
    }

    #[test]
    fn pin_of_one_device_is_never_offered_to_another() {
        let cache = PinCache::new(None);
        cache.store(DEVICE, &pin("123456"));
        assert!(cache.get(2222).is_none());
        // Seeing another device also ends the memory of the first one.
        assert!(cache.get(DEVICE).is_none());
    }

    #[test]
    fn zero_ttl_disables_caching() {
        let cache = PinCache::new(Some(Duration::ZERO));
        cache.store(DEVICE, &pin("123456"));
        assert!(cache.get(DEVICE).is_none());
    }

    #[test]
    fn expired_pin_is_dropped() {
        let cache = PinCache::new(Some(Duration::from_millis(20)));
        cache.store(DEVICE, &pin("123456"));
        assert!(cache.get(DEVICE).is_some());
        std::thread::sleep(Duration::from_millis(40));
        assert!(cache.get(DEVICE).is_none());
    }
}
