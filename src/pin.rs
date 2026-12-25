//! Asking for the PIV PIN and remembering it.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use pinentry::PassphraseInput;
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::token::TokenError;

pub type Pin = Zeroizing<String>;

/// How long the PIN prompt waits for an answer.
const PROMPT_TIMEOUT_SECS: u16 = 120;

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
pub fn ask(description: &str, error: Option<&str>) -> Result<Pin, TokenError> {
    let mut input = PassphraseInput::with_default_binary()
        .ok_or_else(|| TokenError::Device("no pinentry program found in PATH".into()))?;
    input
        .with_title("YubiKey PIV")
        .with_description(description)
        .with_prompt("PIN:")
        // An empty answer is asked again without bothering the device.
        .required("PIN не может быть пустым")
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
