//! Marks that tie a dialog to the terminal a request came from.
//!
//! `ssh` cannot show anything the agent tells it. What it can do is run a
//! command while reading its configuration (`Match exec`). That command asks
//! the agent for a mark, three emoji, and prints them; the agent remembers
//! them for the `ssh` process that ran the command and shows them in the
//! dialogs of that process's requests. A dialog with other emoji, or with
//! none, is not for the `ssh` in front of the user.

use std::collections::HashMap;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::peer::{Process, ProcessId};

/// Name of the agent protocol extension that issues a mark.
pub const EXTENSION: &str = "tag@yubihelper";
/// The agent extension that tells the process id of the agent: `uint32 pid`.
pub const PID_EXTENSION: &str = "pid@yubihelper";
/// Extension used by `yubihelper bridge` (e.g. from WSL) to pass the real
/// calling process chain (and optional terminal emoji mark) on a relayed connection.
pub const CLIENT_INFO_EXTENSION: &str = "client-info@yubihelper";
/// Local control extension returning a JSON/text status summary of the running agent.
pub const STATUS_EXTENSION: &str = "status@yubihelper";
/// Local control extension asking the running agent to reload its configuration file.
pub const RELOAD_EXTENSION: &str = "reload@yubihelper";
/// Local extension used by `yubihelper bridge --fallback-agent` to show a
/// native Allow/Cancel confirmation dialog on the host desktop (e.g. Windows)
/// before signing with a local WSL SSH agent key.
pub const CONFIRM_EXTENSION: &str = "confirm@yubihelper";

/// Agent protocol message numbers.
pub(crate) const AGENTC_EXTENSION: u8 = 27;
pub(crate) const AGENT_EXTENSION_RESPONSE: u8 = 29;

/// Emoji that are one character each, look unlike each other also in one
/// colour, and that terminals have shown for years.
pub const ALPHABET: [char; 64] = [
    '🐢', '🐍', '🐙', '🐊', '🐠', '🐬', '🐳', '🐘', '🐪', '🐓', '🐇', '🐑', '🐌', '🐞', '🐝', '🐧',
    '🍌', '🍇', '🍓', '🍒', '🍍', '🍆', '🌽', '🍄', '🌵', '🌲', '🌻', '🍕', '🍩', '🍦', '☕', '🍎',
    '🌙', '⭐', '🔥', '⚡', '🌈', '⛄', '🎈', '🎁', '🔑', '🔔', '🎲', '📌', '📷', '💡', '📎', '🔒',
    '🔨', '🎩', '👑', '💎', '🎸', '🎺', '⏰', '🏠', '🚀', '🚲', '⚓', '🚗', '🚂', '🚁', '⛵', '⚽',
];

/// Emoji per mark: 18 bits, and whoever sends a request cannot choose them.
const MARK_LEN: usize = 3;

/// Marks kept at once; `ssh` processes of one user at a time are far fewer.
const MAX_MARKS: usize = 256;

/// How long the helper waits for the agent before giving up quietly.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// What a dialog says about the mark of its request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mark {
    /// Marks were never asked for: the user has not set them up.
    Unused,
    /// Marks are in use, and the requesting process has none.
    Missing,
    Present(String),
}

#[derive(Default)]
pub struct Marks {
    issued: HashMap<u32, (u64, String)>,
    in_use: bool,
}

impl Marks {
    /// The mark of `owner`, made on the first call. The flag tells whether
    /// this call made it.
    ///
    /// `random` fills a buffer with random bytes; `alive` tells whether a
    /// process still exists, so that marks of finished ones can go.
    pub fn issue(
        &mut self,
        owner: ProcessId,
        random: impl FnOnce(&mut [u8]) -> io::Result<()>,
        alive: impl Fn(ProcessId) -> bool,
    ) -> io::Result<(String, bool)> {
        self.in_use = true;
        if let Some(mark) = self.find(owner) {
            return Ok((mark.to_owned(), false));
        }
        self.issued.retain(|&pid, (started, _)| {
            alive(ProcessId {
                pid,
                started: *started,
            })
        });
        if self.issued.len() >= MAX_MARKS {
            return Err(io::Error::other("too many marks are in use"));
        }
        let mut bytes = [0u8; MARK_LEN];
        random(&mut bytes)?;
        // 64 emoji: six bits of each byte, no value more likely than another.
        let mark = bytes
            .iter()
            .map(|byte| ALPHABET[usize::from(byte & 0x3f)].to_string())
            .collect::<Vec<_>>()
            .join(" ");
        self.issued.insert(owner.pid, (owner.started, mark.clone()));
        Ok((mark, true))
    }

    fn find(&self, process: ProcessId) -> Option<&str> {
        match self.issued.get(&process.pid) {
            Some((started, mark)) if *started == process.started => Some(mark),
            _ => None,
        }
    }

    /// What to say about the mark of a request from `process`.
    pub fn of(&self, process: Option<ProcessId>) -> Mark {
        match process.and_then(|process| self.find(process)) {
            Some(mark) => Mark::Present(mark.to_owned()),
            None if self.in_use => Mark::Missing,
            None => Mark::Unused,
        }
    }
}

/// Fills `buffer` from the system's random number generator.
pub fn system_random(buffer: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open("/dev/urandom")?.read_exact(buffer)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let len = u32::try_from(buffer.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "random buffer too large"))?;
        // SAFETY: `buffer` is valid for `len` writable bytes and algorithm is null
        // with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
                status as u32
            )))
        }
    }
}

/// Body of the agent's answer: `string mark`, `boolean fresh`.
pub fn encode_reply(mark: &str, fresh: bool) -> Vec<u8> {
    let mut out = (mark.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(mark.as_bytes());
    out.push(u8::from(fresh));
    out
}

const MAX_RELAYED_PROCESSES: usize = 4;
const MAX_RELAYED_ARGS: usize = 32;
const MAX_RELAYED_TEXT: usize = 512;

fn push_string(out: &mut Vec<u8>, text: &str) {
    let truncated = if text.len() > MAX_RELAYED_TEXT {
        let mut end = MAX_RELAYED_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    out.extend_from_slice(&(truncated.len() as u32).to_be_bytes());
    out.extend_from_slice(truncated.as_bytes());
}

fn take_u32(input: &mut &[u8]) -> Option<u32> {
    let (bytes, rest) = input.split_first_chunk::<4>()?;
    *input = rest;
    Some(u32::from_be_bytes(*bytes))
}

/// Encodes a process chain for the `client-info@yubihelper` extension.
pub fn encode_client_info(chain: &[Process]) -> Vec<u8> {
    encode_client_info_with_mark(chain, &Mark::Unused)
}

const CLIENT_INFO_MARK_TAG: u8 = 0x01;

/// Encodes a process chain and an optional relayed terminal mark for
/// `client-info@yubihelper`. Backward-compatible with v1 decoders when
/// `mark` is [`Mark::Unused`].
pub fn encode_client_info_with_mark(chain: &[Process], mark: &Mark) -> Vec<u8> {
    let capped = &chain[..chain.len().min(MAX_RELAYED_PROCESSES)];
    let mut out = (capped.len() as u32).to_be_bytes().to_vec();
    for process in capped {
        out.extend_from_slice(&process.pid.to_be_bytes());
        push_string(&mut out, &process.name);
        let args = &process.cmdline[..process.cmdline.len().min(MAX_RELAYED_ARGS)];
        out.extend_from_slice(&(args.len() as u32).to_be_bytes());
        for arg in args {
            push_string(&mut out, arg);
        }
    }
    match mark {
        Mark::Unused => {}
        Mark::Missing => {
            out.push(CLIENT_INFO_MARK_TAG);
            out.push(0);
        }
        Mark::Present(text) => {
            out.push(CLIENT_INFO_MARK_TAG);
            out.push(1);
            push_string(&mut out, text);
        }
    }
    out
}

/// Decodes a `client-info@yubihelper` payload; `None` if malformed or oversized.
pub fn decode_client_info(input: &[u8]) -> Option<Vec<Process>> {
    decode_client_info_with_mark(input).map(|(chain, _)| chain)
}

/// Decodes a `client-info@yubihelper` payload together with an optional relayed mark.
pub fn decode_client_info_with_mark(mut input: &[u8]) -> Option<(Vec<Process>, Option<Mark>)> {
    let count = take_u32(&mut input)? as usize;
    if count == 0 || count > MAX_RELAYED_PROCESSES {
        return None;
    }
    let mut chain = Vec::with_capacity(count);
    for _ in 0..count {
        let pid = take_u32(&mut input)?;
        let name_bytes = take_string(&mut input)?;
        if name_bytes.len() > MAX_RELAYED_TEXT {
            return None;
        }
        let name = std::str::from_utf8(name_bytes).ok()?.to_owned();
        let argc = take_u32(&mut input)? as usize;
        if argc > MAX_RELAYED_ARGS {
            return None;
        }
        let mut cmdline = Vec::with_capacity(argc);
        for _ in 0..argc {
            let arg_bytes = take_string(&mut input)?;
            if arg_bytes.len() > MAX_RELAYED_TEXT {
                return None;
            }
            cmdline.push(std::str::from_utf8(arg_bytes).ok()?.to_owned());
        }
        chain.push(Process { pid, name, cmdline });
    }
    if input.is_empty() {
        return Some((chain, None));
    }
    let (&tag, rest) = input.split_first()?;
    if tag != CLIENT_INFO_MARK_TAG {
        return None;
    }
    let (&kind, mut rest) = rest.split_first()?;
    let mark = match kind {
        0 => {
            if !rest.is_empty() {
                return None;
            }
            Mark::Missing
        }
        1 => {
            let bytes = take_string(&mut rest)?;
            if !rest.is_empty() || bytes.len() > MAX_RELAYED_TEXT {
                return None;
            }
            Mark::Present(std::str::from_utf8(bytes).ok()?.to_owned())
        }
        _ => return None,
    };
    Some((chain, Some(mark)))
}

const MAX_CONFIRM_BODY: usize = 8192;

fn push_bounded_string(out: &mut Vec<u8>, text: &str, max_len: usize) {
    let truncated = if text.len() > max_len {
        let mut end = max_len;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    out.extend_from_slice(&(truncated.len() as u32).to_be_bytes());
    out.extend_from_slice(truncated.as_bytes());
}

/// Encodes a [`crate::prompt::Text`] for the `confirm@yubihelper` extension.
pub fn encode_confirm_request(text: &crate::prompt::Text) -> Vec<u8> {
    let mut out = Vec::new();
    push_bounded_string(&mut out, &text.title, MAX_RELAYED_TEXT);
    push_bounded_string(&mut out, &text.body, MAX_CONFIRM_BODY);
    push_bounded_string(
        &mut out,
        text.mark.as_deref().unwrap_or(""),
        MAX_RELAYED_TEXT,
    );
    push_bounded_string(&mut out, text.lang.code(), 16);
    out
}

/// Decodes a `confirm@yubihelper` extension payload into a [`crate::prompt::Text`].
pub fn decode_confirm_request(mut input: &[u8]) -> Option<crate::prompt::Text> {
    let title = std::str::from_utf8(take_string(&mut input)?)
        .ok()?
        .to_owned();
    let body_bytes = take_string(&mut input)?;
    if body_bytes.len() > MAX_CONFIRM_BODY {
        return None;
    }
    let body = std::str::from_utf8(body_bytes).ok()?.to_owned();
    let mark_raw = std::str::from_utf8(take_string(&mut input)?).ok()?;
    let mark = (!mark_raw.is_empty()).then(|| mark_raw.to_owned());
    let lang_code = std::str::from_utf8(take_string(&mut input)?).ok()?;
    if !input.is_empty() {
        return None;
    }
    let lang = crate::i18n::Lang::from_locale(lang_code).unwrap_or_default();
    Some(crate::prompt::Text {
        title,
        body,
        mark,
        lang,
    })
}

fn take_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = input.split_first_chunk::<4>()?;
    let (value, rest) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)?;
    *input = rest;
    Some(value)
}

/// Connects to the agent socket or named pipe.
#[cfg(unix)]
pub(crate) fn connect(socket: &Path) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    Ok(stream)
}

/// Connects to the agent named pipe, retrying briefly if all instances are busy.
#[cfg(windows)]
pub(crate) fn connect(pipe: &Path) -> io::Result<std::fs::File> {
    use std::fs::OpenOptions;
    use std::os::windows::ffi::OsStrExt;
    use std::time::Instant;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let normalized = crate::platform::normalize_windows_pipe(&pipe.to_string_lossy());
    let wide: Vec<u16> = std::ffi::OsStr::new(&normalized)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    loop {
        match OpenOptions::new().read(true).write(true).open(&normalized) {
            Ok(file) => return Ok(file),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, e));
                }
                let wait_ms = remaining.as_millis().min(500) as u32;
                // SAFETY: `wide` is a valid NUL-terminated UTF-16 string.
                unsafe {
                    WaitNamedPipeW(wide.as_ptr(), wait_ms.max(1));
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Asks the agent listening on `socket` for the mark of the calling program.
pub fn request(socket: &Path) -> io::Result<(String, bool)> {
    let answer = ask(connect(socket)?, EXTENSION)?;
    let mut rest = answer.as_slice();
    let mark = take_string(&mut rest).ok_or_else(malformed)?;
    let mark = std::str::from_utf8(mark).map_err(|_| malformed())?;
    match rest {
        [fresh] => Ok((mark.to_owned(), *fresh != 0)),
        _ => Err(malformed()),
    }
}

/// Asks the agent listening on `stream` for its process id. An agent that
/// is not this program does not know the question, which is an error here.
pub fn agent_pid<S: Read + Write>(stream: S) -> io::Result<u32> {
    match ask(stream, PID_EXTENSION)?.as_slice().try_into() {
        Ok(pid) => Ok(u32::from_be_bytes(pid)),
        Err(_) => Err(malformed()),
    }
}

/// Requests a live status report from the running agent at `socket`.
pub fn request_status(socket: &Path) -> io::Result<String> {
    let bytes = ask_with_limit(connect(socket)?, STATUS_EXTENSION, 64 * 1024)?;
    String::from_utf8(bytes).map_err(|_| malformed())
}

/// Asks the running agent at `socket` to reload its configuration file.
pub fn request_reload(socket: &Path) -> io::Result<String> {
    let bytes = ask_with_limit(connect(socket)?, RELOAD_EXTENSION, 8 * 1024)?;
    String::from_utf8(bytes).map_err(|_| malformed())
}

/// Sends `SSH_AGENTC_REMOVE_ALL_IDENTITIES` (`ssh-add -D`) to drop cached PINs
/// and active snoozes.
pub fn request_forget(socket: &Path) -> io::Result<()> {
    let mut stream = connect(socket)?;
    // SSH_AGENTC_REMOVE_ALL_IDENTITIES = 19
    let msg = [19u8];
    stream.write_all(&(msg.len() as u32).to_be_bytes())?;
    stream.write_all(&msg)?;
    stream.flush()?;

    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > 1024 {
        return Err(malformed());
    }
    let mut reply = vec![0u8; len];
    stream.read_exact(&mut reply)?;
    // SSH_AGENT_SUCCESS = 6
    if reply == [6u8] {
        Ok(())
    } else {
        Err(io::Error::other("agent refused forget request"))
    }
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unexpected answer")
}

/// Sends an extension request without a body and returns the body of the
/// answer.
fn ask<S: Read + Write>(stream: S, extension: &str) -> io::Result<Vec<u8>> {
    ask_with_limit(stream, extension, 1024)
}

fn ask_with_limit<S: Read + Write>(
    mut stream: S,
    extension: &str,
    max_len: usize,
) -> io::Result<Vec<u8>> {
    let mut message = vec![AGENTC_EXTENSION];
    message.extend_from_slice(&(extension.len() as u32).to_be_bytes());
    message.extend_from_slice(extension.as_bytes());
    stream.write_all(&(message.len() as u32).to_be_bytes())?;
    stream.write_all(&message)?;
    stream.flush()?;

    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max_len {
        return Err(malformed());
    }
    let mut answer = vec![0u8; len];
    stream.read_exact(&mut answer)?;

    let mut rest = match answer.split_first() {
        Some((&AGENT_EXTENSION_RESPONSE, rest)) => rest,
        _ => return Err(malformed()),
    };
    if take_string(&mut rest) != Some(extension.as_bytes()) {
        return Err(malformed());
    }
    Ok(rest.to_vec())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn process(pid: u32) -> ProcessId {
        ProcessId { pid, started: 1000 }
    }

    fn bytes(values: [u8; 3]) -> impl FnOnce(&mut [u8]) -> io::Result<()> {
        move |buffer| {
            buffer.copy_from_slice(&values);
            Ok(())
        }
    }

    #[test]
    fn alphabet_has_64_different_single_character_emoji() {
        let unique: HashSet<char> = ALPHABET.iter().copied().collect();
        assert_eq!(unique.len(), 64);
    }

    #[test]
    fn mark_is_three_emoji_picked_by_the_random_bytes() {
        let mut marks = Marks::default();
        let (mark, fresh) = marks
            .issue(process(10), bytes([0, 1, 63]), |_| true)
            .unwrap();
        assert_eq!(mark, "🐢 🐍 ⚽");
        assert!(fresh);
        // The two high bits of a byte do not matter.
        let (mark, _) = marks
            .issue(process(11), bytes([64, 129, 255]), |_| true)
            .unwrap();
        assert_eq!(mark, "🐢 🐍 ⚽");
    }

    #[test]
    fn same_process_keeps_its_mark_and_is_told_it_is_not_new() {
        let mut marks = Marks::default();
        let first = marks
            .issue(process(10), bytes([1, 2, 3]), |_| true)
            .unwrap();
        let again = marks
            .issue(process(10), bytes([4, 5, 6]), |_| true)
            .unwrap();
        assert_eq!(again, (first.0, false));
    }

    #[test]
    fn mark_belongs_to_one_process_only() {
        let mut marks = Marks::default();
        assert_eq!(marks.of(Some(process(10))), Mark::Unused);
        let (mark, _) = marks
            .issue(process(10), bytes([1, 2, 3]), |_| true)
            .unwrap();

        assert_eq!(marks.of(Some(process(10))), Mark::Present(mark));
        assert_eq!(marks.of(Some(process(11))), Mark::Missing);
        assert_eq!(marks.of(None), Mark::Missing);
        // The pid was reused by a process started later.
        let reused = ProcessId {
            pid: 10,
            started: 2000,
        };
        assert_eq!(marks.of(Some(reused)), Mark::Missing);
    }

    #[test]
    fn marks_of_finished_processes_make_room_for_new_ones() {
        let mut marks = Marks::default();
        for pid in 0..MAX_MARKS as u32 {
            marks
                .issue(process(pid), bytes([1, 2, 3]), |_| true)
                .unwrap();
        }
        // Everyone is still running: no room.
        assert!(
            marks
                .issue(process(9000), bytes([1, 2, 3]), |_| true)
                .is_err()
        );
        // Everyone but process 7 has finished.
        marks
            .issue(process(9000), bytes([1, 2, 3]), |p| p.pid == 7)
            .unwrap();
        assert_eq!(marks.of(Some(process(8))), Mark::Missing);
        assert!(matches!(marks.of(Some(process(7))), Mark::Present(_)));
    }

    #[test]
    fn failing_random_source_issues_nothing() {
        let mut marks = Marks::default();
        let broken = |_: &mut [u8]| Err(io::Error::other("no entropy"));
        assert!(marks.issue(process(10), broken, |_| true).is_err());
        assert_eq!(marks.of(Some(process(10))), Mark::Missing);
    }

    #[test]
    fn client_info_round_trips_and_rejects_malformed_payloads() {
        let chain = vec![
            Process {
                pid: 23482,
                name: "ssh".into(),
                cmdline: vec![
                    "/usr/bin/ssh".into(),
                    "git@git.example.com".into(),
                    "git-upload-pack 'org/project/app.git'".into(),
                ],
            },
            Process {
                pid: 23481,
                name: "git".into(),
                cmdline: vec!["git".into(), "ls-remote".into()],
            },
        ];
        let encoded = encode_client_info(&chain);
        assert_eq!(decode_client_info(&encoded), Some(chain.clone()));
        assert_eq!(
            decode_client_info_with_mark(&encoded),
            Some((chain.clone(), None))
        );

        let with_mark = encode_client_info_with_mark(&chain, &Mark::Present("🐢 🍌 🔑".into()));
        assert_eq!(
            decode_client_info_with_mark(&with_mark),
            Some((chain.clone(), Some(Mark::Present("🐢 🍌 🔑".into()))))
        );

        let missing = encode_client_info_with_mark(&chain, &Mark::Missing);
        assert_eq!(
            decode_client_info_with_mark(&missing),
            Some((chain, Some(Mark::Missing)))
        );

        assert_eq!(decode_client_info(&[]), None);
        assert_eq!(decode_client_info(&[0, 0, 0, 0]), None);
    }
}
