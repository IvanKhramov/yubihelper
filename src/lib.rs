//! SSH agent for YubiKey PIV keys.
//!
//! Every signature that needs a touch is announced by a dialog that names the
//! requesting process and the destination. Touching the key is the approval;
//! the dialog only informs and offers a cancel button.

pub mod agent;
pub mod config;
pub mod daemon;
pub mod hostcert;
pub mod hosts;
pub mod i18n;
pub mod peer;
pub mod pin;
pub mod platform;
pub mod probe;
pub mod prompt;
pub mod request;
pub mod tags;
pub mod token;
pub mod ui;
