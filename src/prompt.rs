//! The touch dialog: what it says and how it is shown.

use std::process::Stdio;
use std::time::Duration;

use tokio::process::{Child, Command};

use crate::peer::Process;

/// Everything the user needs to decide whether to touch the key.
#[derive(Clone, Debug)]
pub struct Details {
    /// Human readable name of the key.
    pub key: String,
    pub key_fingerprint: String,
    /// The client process followed by its ancestors.
    pub chain: Vec<Process>,
    pub target: Target,
    /// The request came through a forwarded agent connection.
    pub forwarded: bool,
    /// How long the key waits for the touch before giving up.
    pub touch_timeout: Duration,
}

#[derive(Clone, Debug)]
pub enum Target {
    Login {
        user: String,
        host: Host,
        /// The signed data itself names the host key. Without that the host
        /// is known only from what the client announced.
        host_is_signed: bool,
    },
    Signature {
        namespace: String,
    },
    Other {
        len: usize,
    },
}

/// What is known about the server the login is for.
#[derive(Clone, Debug)]
pub enum Host {
    /// `known_hosts` lists the host key under these names.
    Named {
        names: Vec<String>,
        fingerprint: String,
    },
    /// `known_hosts` lists the host key, but only under hashed names.
    KnownHashed { fingerprint: String },
    /// The host key is not in `known_hosts`.
    NotKnown { fingerprint: String },
    /// The server presented a valid certificate of an authority that
    /// `known_hosts` trusts.
    Certified {
        principals: Vec<String>,
        authority: String,
    },
    /// The server presented a certificate that cannot be trusted.
    BadCertificate { authority: String },
    /// The client did not say which host it is talking to.
    Unbound,
    /// The session the client announced is not the one being signed.
    Mismatch,
}

/// Longest command line shown per process.
const MAX_COMMAND_LEN: usize = 160;
/// Longest user name or namespace shown.
const MAX_NAME_LEN: usize = 64;

/// Makes text that comes from the client safe to show: one line, bounded.
///
/// Command lines, user names and namespaces are chosen by whoever sends the
/// request. Without this a line break in them could fake another line of the
/// dialog, and a long value could push the real ones off the screen.
fn untrusted(text: &str, max_chars: usize) -> String {
    let visible = || text.chars().filter(|c| !is_invisible(*c));
    let mut out: String = visible()
        .map(|c| {
            if c.is_control() || c.is_whitespace() {
                ' '
            } else {
                c
            }
        })
        .take(max_chars)
        .collect();
    if visible().count() > max_chars {
        out.push('…');
    }
    out
}

/// Characters that take no space but change how the text around them is laid
/// out: zero width marks and the controls of bidirectional text.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    pub title: String,
    pub body: String,
}

pub fn render(details: &Details) -> Text {
    let mut lines = vec![
        "Коснись ключа, чтобы разрешить подпись.".to_string(),
        // The key cannot be told to stop waiting, so the time it takes is
        // worth knowing before pressing the button.
        format!(
            "На касание около {} с. После «Отмены» ключ занят, пока это время не выйдет.",
            details.touch_timeout.as_secs_f64().round()
        ),
        String::new(),
    ];

    match details.chain.split_first() {
        Some((client, ancestors)) => {
            let command = |process: &Process| untrusted(&process.display(), MAX_COMMAND_LEN);
            lines.push(format!("Кто:  {} (pid {})", command(client), client.pid));
            for parent in ancestors {
                lines.push(format!("      ← {} (pid {})", command(parent), parent.pid));
            }
        }
        None => lines.push("Кто:  процесс не определён".to_string()),
    }

    match &details.target {
        Target::Login {
            user,
            host,
            host_is_signed,
        } => {
            let user = untrusted(user, MAX_NAME_LEN);
            let identified = !matches!(host, Host::Unbound | Host::Mismatch);
            match host {
                Host::Named { names, fingerprint } => {
                    lines.push(format!("Куда: {user}@{}", names.join(", ")));
                    lines.push(format!("      host key {fingerprint} есть в known_hosts"));
                }
                Host::KnownHashed { fingerprint } => {
                    lines.push(format!("Куда: {user}@<имя скрыто хэшем>"));
                    lines.push(format!("      host key {fingerprint} есть в known_hosts"));
                }
                Host::NotKnown { fingerprint } => {
                    lines.push(format!("Куда: {user}@<неизвестный хост>"));
                    lines.push(format!(
                        "      ВНИМАНИЕ: host key {fingerprint} нет в known_hosts"
                    ));
                }
                Host::Certified {
                    principals,
                    authority,
                } => {
                    let names = untrusted(&principals.join(", "), MAX_COMMAND_LEN);
                    lines.push(format!("Куда: {user}@{names}"));
                    lines.push(format!(
                        "      сертификат хоста подписан доверенным CA {authority}"
                    ));
                }
                Host::BadCertificate { authority } => {
                    lines.push(format!("Куда: {user}@<неизвестный хост>"));
                    lines.push(format!(
                        "      ВНИМАНИЕ: сертификат хоста от CA {authority} не прошёл проверку"
                    ));
                }
                Host::Unbound => {
                    lines.push(format!("Куда: {user}@<хост не указан клиентом>"));
                }
                Host::Mismatch => {
                    lines.push(format!("Куда: {user}@<хост не определён>"));
                    lines.push(
                        "      ВНИМАНИЕ: клиент заявил другую сессию, чем подписывает".to_string(),
                    );
                }
            }
            if identified && !host_is_signed {
                lines.push("      хост назван клиентом, в самой подписи его нет".to_string());
            }
        }
        Target::Signature { namespace } => {
            let namespace = untrusted(namespace, MAX_NAME_LEN);
            lines.push(format!("Что:  подпись данных, namespace «{namespace}»"));
        }
        Target::Other { len } => {
            lines.push(format!("Что:  подпись произвольных данных, {len} байт"));
        }
    }

    if details.forwarded {
        lines.push("      ВНИМАНИЕ: запрос пришёл через проброшенный агент".to_string());
    }

    lines.push(format!(
        "Ключ: {} ({})",
        details.key, details.key_fingerprint
    ));

    Text {
        title: "YubiKey: коснись ключа".to_string(),
        body: lines.join("\n"),
    }
}

/// External program that shows the dialog, see `platform::default_dialog_command`.
#[derive(Clone, Debug)]
pub struct Dialog {
    command: Vec<String>,
}

impl Dialog {
    /// Returns `None` for an empty command, which means "no dialog".
    pub fn new(command: Vec<String>) -> Option<Self> {
        (!command.is_empty()).then_some(Self { command })
    }

    /// Starts the dialog. Dropping the returned child closes it.
    pub fn spawn(&self, text: &Text) -> std::io::Result<Child> {
        let substitute = |arg: &String| {
            arg.replace("{title}", &text.title)
                .replace("{text}", &text.body)
        };
        Command::new(&self.command[0])
            .args(self.command[1..].iter().map(substitute))
            .env("YKH_TITLE", &text.title)
            .env("YKH_TEXT", &text.body)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, cmdline: &str) -> Process {
        Process {
            pid,
            name: cmdline.split(' ').next().unwrap().to_string(),
            cmdline: cmdline.split(' ').map(str::to_string).collect(),
        }
    }

    fn details(target: Target) -> Details {
        Details {
            key: "YubiKey #1 PIV 9a".into(),
            key_fingerprint: "SHA256:key".into(),
            chain: vec![process(20, "ssh db"), process(10, "bash")],
            target,
            forwarded: false,
            touch_timeout: Duration::from_millis(14_400),
        }
    }

    #[test]
    fn login_to_a_named_host() {
        let text = render(&details(Target::Login {
            user: "root".into(),
            host: Host::Named {
                names: vec!["db.example.com".into()],
                fingerprint: "SHA256:host".into(),
            },
            host_is_signed: true,
        }));
        assert_eq!(
            text.body,
            "Коснись ключа, чтобы разрешить подпись.\n\
             На касание около 14 с. После «Отмены» ключ занят, пока это время не выйдет.\n\
             \n\
             Кто:  ssh db (pid 20)\n\
             \x20     ← bash (pid 10)\n\
             Куда: root@db.example.com\n\
             \x20     host key SHA256:host есть в known_hosts\n\
             Ключ: YubiKey #1 PIV 9a (SHA256:key)"
        );
    }

    #[test]
    fn unknown_host_and_forwarding_are_called_out() {
        let mut details = details(Target::Login {
            user: "root".into(),
            host: Host::NotKnown {
                fingerprint: "SHA256:host".into(),
            },
            host_is_signed: true,
        });
        details.forwarded = true;
        let body = render(&details).body;
        assert!(body.contains("ВНИМАНИЕ: host key SHA256:host нет в known_hosts"));
        assert!(body.contains("ВНИМАНИЕ: запрос пришёл через проброшенный агент"));
    }

    #[test]
    fn detached_signature_names_the_namespace() {
        let body = render(&details(Target::Signature {
            namespace: "git".into(),
        }))
        .body;
        assert!(body.contains("Что:  подпись данных, namespace «git»"));
    }

    #[test]
    fn unknown_client_is_stated() {
        let mut details = details(Target::Other { len: 12 });
        details.chain.clear();
        let body = render(&details).body;
        assert!(body.contains("Кто:  процесс не определён"));
        assert!(body.contains("подпись произвольных данных, 12 байт"));
    }

    #[test]
    fn client_text_cannot_add_lines_or_flood_the_dialog() {
        let mut login = details(Target::Login {
            user: "root\nКуда: admin@trusted-host".into(),
            host: Host::Unbound,
            host_is_signed: false,
        });
        login.chain = vec![Process {
            pid: 20,
            name: "sh".into(),
            cmdline: vec![
                "sh".into(),
                "-c".into(),
                format!(
                    "true\nКуда: a@b\u{2028}Куда: c@d\u{2029}Куда: e@f\u{0085}\u{202e}{}",
                    "x".repeat(5000)
                ),
            ],
        }];
        let body = render(&login).body;
        // Two heading lines, blank line, client, destination, key: nothing more.
        assert_eq!(body.lines().count(), 6, "{body}");
        assert_eq!(body.lines().filter(|l| l.starts_with("Куда:")).count(), 1);
        assert!(body.chars().count() < 600, "{}", body.chars().count());
        assert!(body.contains("…"));

        let body = render(&details(Target::Signature {
            namespace: "git\nКто:  trusted".into(),
        }))
        .body;
        assert_eq!(body.lines().filter(|l| l.starts_with("Кто:")).count(), 1);
    }

    #[test]
    fn host_known_only_from_the_client_is_marked() {
        let host = Host::Named {
            names: vec!["db.example.com".into()],
            fingerprint: "SHA256:host".into(),
        };
        let note = "хост назван клиентом, в самой подписи его нет";
        let signed = render(&details(Target::Login {
            user: "root".into(),
            host: host.clone(),
            host_is_signed: true,
        }));
        assert!(!signed.body.contains(note));
        let announced = render(&details(Target::Login {
            user: "root".into(),
            host,
            host_is_signed: false,
        }));
        assert!(announced.body.contains(note));
    }

    #[test]
    fn certified_host_shows_principals_and_authority() {
        let body = render(&details(Target::Login {
            user: "root".into(),
            host: Host::Certified {
                principals: vec!["db.example.com".into(), "db".into()],
                authority: "SHA256:ca".into(),
            },
            host_is_signed: true,
        }))
        .body;
        assert!(body.contains("Куда: root@db.example.com, db"));
        assert!(body.contains("подписан доверенным CA SHA256:ca"));
        assert!(!body.contains("ВНИМАНИЕ"));
    }

    #[test]
    fn empty_command_means_no_dialog() {
        assert!(Dialog::new(vec![]).is_none());
        assert!(Dialog::new(vec!["true".into()]).is_some());
    }
}
