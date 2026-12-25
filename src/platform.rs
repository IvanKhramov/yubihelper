//! Defaults that differ between operating systems.

use std::path::PathBuf;

/// Label of the only button of the touch dialog.
const CANCEL_LABEL: &str = "Отмена";

/// Where the agent socket lives unless configured otherwise.
pub fn default_socket_path() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("yubikey-helper/agent.sock");
    }
    home_dir().join(".yubikey-helper/agent.sock")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from)
}

/// Command that shows the touch dialog.
///
/// The contract: the process stays alive while the dialog is on screen and
/// exits on its own only when the user dismisses it. `{title}` and `{text}`
/// are substituted in the arguments; the same values are also passed in the
/// `YKH_TITLE` and `YKH_TEXT` environment variables.
pub fn default_dialog_command() -> Vec<String> {
    #[cfg(target_os = "macos")]
    let command = vec![
        "osascript".to_string(),
        "-e".to_string(),
        // The text comes from the environment so that it cannot break out of
        // the AppleScript string literal.
        format!(
            "display dialog (system attribute \"YKH_TEXT\") \
             with title (system attribute \"YKH_TITLE\") \
             buttons {{\"{CANCEL_LABEL}\"}} default button 1 with icon caution"
        ),
    ];
    #[cfg(not(target_os = "macos"))]
    let command = vec![
        "zenity".to_string(),
        "--info".to_string(),
        // Command lines may contain `<` and `&`, which Pango markup would choke on.
        "--no-markup".to_string(),
        "--no-wrap".to_string(),
        "--title={title}".to_string(),
        "--text={text}".to_string(),
        format!("--ok-label={CANCEL_LABEL}"),
    ];
    command
}
