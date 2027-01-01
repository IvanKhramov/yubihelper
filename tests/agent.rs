//! The agent against real OpenSSH clients, with a software token instead of
//! the YubiKey and a script instead of the dialog.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use signature::Signer;
use ssh_key::public::KeyData;
use ssh_key::{PrivateKey, Signature};
use tempfile::TempDir;
use tokio::process::Command;
use yubihelper::agent::{self, Agent, Refuse, Settings};
use yubihelper::config::{DenyGitOp, DenyRule};
use yubihelper::i18n::Lang;
use yubihelper::pin::PinEntry;
use yubihelper::prompt::Dialog;
use yubihelper::token::{Attendant, KeyInfo, Stage, Token, TokenError, TouchPolicy};

const KEY_COMMENT: &str = "software test key";

/// What the software token says when it asks for its PIN.
const PIN_REQUEST: &str = "Введите PIN для программного ключа.";

/// What the stand-in PIN dialog answers.
const TYPED_PIN: &str = "246810";

/// Signs in software after a pause that stands in for the touch wait.
struct SoftToken {
    key: PrivateKey,
    touch: TouchPolicy,
    /// Stands in for the time the PIN prompt stays open; zero means no prompt.
    pin_wait: Duration,
    touch_wait: Duration,
    /// Nobody touches the key: the wait ends in a refusal.
    never_touched: AtomicBool,
    /// The key wants its PIN before every signature.
    asks_for_pin: AtomicBool,
    /// PINs the token was given.
    pins: std::sync::Mutex<Vec<String>>,
    busy: AtomicBool,
    overlaps: AtomicUsize,
    signatures: AtomicUsize,
    /// When set, `can_touch_confirm()` returns true and `wait_for_touch()`
    /// resolves after this delay.
    touch_confirm_wait: Option<Duration>,
    touch_confirms: AtomicUsize,
}

impl Token for SoftToken {
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
        Ok(vec![KeyInfo {
            key: self.key.public_key().key_data().clone(),
            comment: KEY_COMMENT.to_string(),
            touch: self.touch,
        }])
    }

    fn can_touch_confirm(&self) -> bool {
        self.touch_confirm_wait.is_some()
    }

    fn wait_for_touch(&self, proceed: &mut dyn FnMut() -> bool) -> Result<bool, TokenError> {
        let Some(delay) = self.touch_confirm_wait else {
            return Ok(false);
        };
        if !proceed() {
            return Err(TokenError::Abandoned);
        }
        std::thread::sleep(delay);
        if self.never_touched.load(Ordering::SeqCst) {
            return Err(TokenError::NotTouched);
        }
        self.touch_confirms.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    fn sign(
        &self,
        key: &KeyData,
        data: &[u8],
        _flags: u32,
        attendant: &mut dyn Attendant,
    ) -> Result<Signature, TokenError> {
        if key != self.key.public_key().key_data() {
            return Err(TokenError::UnknownKey);
        }
        if self.busy.swap(true, Ordering::SeqCst) {
            self.overlaps.fetch_add(1, Ordering::SeqCst);
        }
        if self.asks_for_pin.load(Ordering::SeqCst) {
            let pin = attendant.pin(PIN_REQUEST, None).inspect_err(|_| {
                self.busy.store(false, Ordering::SeqCst);
            })?;
            self.pins.lock().unwrap().push(pin.to_string());
        }
        let pin_accepted = self.pin_wait.is_zero() || {
            std::thread::sleep(self.pin_wait);
            attendant.proceed(Stage::Pin)
        };
        let result = if pin_accepted && attendant.proceed(Stage::Touch) {
            std::thread::sleep(self.touch_wait);
            if self.never_touched.load(Ordering::SeqCst) {
                self.busy.store(false, Ordering::SeqCst);
                return Err(TokenError::NotTouched);
            }
            self.signatures.fetch_add(1, Ordering::SeqCst);
            self.key
                .try_sign(data)
                .map_err(|e| TokenError::Device(e.to_string()))
        } else {
            Err(TokenError::Abandoned)
        };
        self.busy.store(false, Ordering::SeqCst);
        result
    }
}

/// What the stand-in dialog does once it is on screen.
#[derive(Clone, Copy)]
enum DialogBehaviour {
    /// Stays until closed by the agent.
    Stay,
    /// The user dismisses it after half a second.
    Dismiss,
    /// Fails to start.
    Broken,
}

struct Harness {
    dir: TempDir,
    socket: PathBuf,
    token: Arc<SoftToken>,
}

impl Harness {
    async fn start(touch: TouchPolicy, touch_wait: Duration, behaviour: DialogBehaviour) -> Self {
        Self::start_with_pin(Duration::ZERO, touch, touch_wait, behaviour).await
    }

    async fn start_with_pin(
        pin_wait: Duration,
        touch: TouchPolicy,
        touch_wait: Duration,
        behaviour: DialogBehaviour,
    ) -> Self {
        // What an agent without a configuration file does.
        let refuse = vec![Refuse::NoDialog];
        Self::start_with(pin_wait, touch, touch_wait, behaviour, refuse, true).await
    }

    /// `refuse` is the policy of the agent; without `with_dialog` the user
    /// has turned the touch dialog off.
    async fn start_with(
        pin_wait: Duration,
        touch: TouchPolicy,
        touch_wait: Duration,
        behaviour: DialogBehaviour,
        refuse: Vec<Refuse>,
        with_dialog: bool,
    ) -> Self {
        Self::start_full(
            pin_wait,
            touch,
            touch_wait,
            behaviour,
            refuse,
            with_dialog,
            Vec::new(),
        )
        .await
    }

    async fn start_full(
        pin_wait: Duration,
        touch: TouchPolicy,
        touch_wait: Duration,
        behaviour: DialogBehaviour,
        refuse: Vec<Refuse>,
        with_dialog: bool,
        certificate_names: Vec<&str>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);

        run(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f"])
            .arg(path("key")))
        .await
        .expect("generating the test key");
        let token = Arc::new(SoftToken {
            key: PrivateKey::read_openssh_file(&path("key")).unwrap(),
            touch,
            pin_wait,
            touch_wait,
            never_touched: AtomicBool::new(false),
            asks_for_pin: AtomicBool::new(false),
            pins: std::sync::Mutex::new(Vec::new()),
            busy: AtomicBool::new(false),
            overlaps: AtomicUsize::new(0),
            signatures: AtomicUsize::new(0),
            touch_confirm_wait: None,
            touch_confirms: AtomicUsize::new(0),
        });
        // From here on the private key exists only inside the token.
        std::fs::remove_file(path("key")).unwrap();

        // Each run of the dialog writes its text to `shown.<pid>`.
        let ending = match behaviour {
            DialogBehaviour::Stay => "exec sleep 60",
            DialogBehaviour::Dismiss => "sleep 0.5; exit 0",
            DialogBehaviour::Broken => "exit 3",
        };
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{}/shown.'$$\n{ending}\n",
            dir.path().display()
        );
        std::fs::write(path("dialog"), script).unwrap();
        std::fs::set_permissions(path("dialog"), std::fs::Permissions::from_mode(0o755)).unwrap();

        // The stand-in PIN dialog records its text in `pin-shown.<pid>` and
        // answers at once, unless the file `pin-stay` tells it to stay open.
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{dir}/pin-shown.'$$\n\
             if [ -e '{dir}/pin-stay' ]; then exec sleep 60; fi\necho {TYPED_PIN}\n",
            dir = dir.path().display()
        );
        std::fs::write(path("pin-dialog"), script).unwrap();
        std::fs::set_permissions(path("pin-dialog"), std::fs::Permissions::from_mode(0o755))
            .unwrap();

        let certificates = certificate_names.into_iter().map(&path).collect();
        let settings = Settings {
            refuse,
            require_touch_always: false,
            deny: Vec::new(),
            dialog: Dialog::new(vec![path("dialog").to_string_lossy().into_owned()])
                .filter(|_| with_dialog),
            pin: PinEntry::Program(vec![path("pin-dialog").to_string_lossy().into_owned()]),
            touch_delay: Duration::from_millis(100),
            known_hosts: vec![path("known_hosts")],
            ssh_configs: Vec::new(),
            certificates,
            auto_discover_certs: false,
            notice_dialog: None,
            resolve_with_ssh: false,
            // The texts these tests look for are the Russian ones.
            lang: Lang::Ru,
            upstream: yubihelper::upstream::Upstream::off(),
        };
        let socket = path("agent.sock");
        let listener = agent::bind(&socket).unwrap();
        tokio::spawn(Agent::new(token.clone(), settings).serve(listener));
        Self { dir, socket, token }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env("SSH_AUTH_SOCK", &self.socket)
            .current_dir(self.dir.path())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// `ssh-keygen -Y sign` over the agent; the signature lands next to the file.
    fn sign_command(&self, file: &str) -> Command {
        std::fs::write(self.path(file), format!("content of {file}")).unwrap();
        let mut command = self.command("ssh-keygen");
        command.args(["-Y", "sign", "-n", "test", "-f", "key.pub", file]);
        command
    }

    async fn signature_is_valid(&self, file: &str) -> bool {
        let mut command = self.command("ssh-keygen");
        command
            .args([
                "-Y",
                "check-novalidate",
                "-n",
                "test",
                "-f",
                "key.pub",
                "-s",
            ])
            .arg(format!("{file}.sig"))
            .stdin(std::fs::File::open(self.path(file)).unwrap());
        run(&mut command).await.is_ok()
    }

    /// Texts and process ids of the dialogs shown so far.
    fn dialogs(&self) -> Vec<(u32, String)> {
        let mut shown: Vec<_> = std::fs::read_dir(self.dir.path())
            .unwrap()
            .filter_map(|entry| {
                let path = entry.ok()?.path();
                let pid = path
                    .file_name()?
                    .to_str()?
                    .strip_prefix("shown.")?
                    .parse()
                    .ok()?;
                Some((pid, std::fs::read_to_string(path).ok()?))
            })
            .collect();
        shown.sort();
        shown
    }
}

/// Runs a command to completion; `Err` carries what it printed.
async fn run(command: &mut Command) -> Result<String, String> {
    let output = command
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if output.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
}

#[cfg(target_os = "linux")]
fn process_is_alive(pid: u32) -> bool {
    // A killed child that the agent has not reaped yet is a zombie, state `Z`.
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        !stat
            .rsplit(')')
            .next()
            .unwrap_or("")
            .trim_start()
            .starts_with('Z')
    })
}

/// Without `/proc`: `ps` prints the state of the process, nothing if it is
/// gone, and a state that starts with `Z` for a zombie.
#[cfg(not(target_os = "linux"))]
fn process_is_alive(pid: u32) -> bool {
    let output = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("running ps");
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    !state.is_empty() && !state.starts_with('Z')
}

async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_are_listed() {
    let harness = Harness::start(TouchPolicy::Always, Duration::ZERO, DialogBehaviour::Stay).await;
    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    let expected = harness.token.key.public_key().to_openssh().unwrap();
    assert_eq!(listed.trim(), expected);
    assert!(listed.contains(KEY_COMMENT));
}

#[tokio::test(flavor = "multi_thread")]
async fn touch_delivers_the_signature_and_closes_the_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(700),
        DialogBehaviour::Stay,
    )
    .await;
    run(harness
        .command("ssh-add")
        .arg("-L")
        .stdout(std::fs::File::create(harness.path("key.pub")).unwrap()))
    .await
    .ok();
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1, "exactly one dialog per signature");
    let (pid, text) = &dialogs[0];
    assert!(text.contains("Коснись ключа"), "{text}");
    assert!(
        text.contains("ssh-keygen -Y sign"),
        "the client is named: {text}"
    );
    assert!(
        text.contains("namespace «test»"),
        "the purpose is named: {text}"
    );
    assert!(text.contains(KEY_COMMENT), "the key is named: {text}");
    eventually("the dialog is closed", || !process_is_alive(*pid)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dismissing_the_dialog_refuses_the_client_at_once() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_secs(3),
        DialogBehaviour::Dismiss,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let started = Instant::now();
    let refused = run(&mut harness.sign_command("message")).await;
    let took = started.elapsed();
    assert!(refused.is_err(), "the client must not get a signature");
    assert!(
        took < Duration::from_millis(2500),
        "refused without waiting for the touch timeout, took {took:?}"
    );
    assert!(!harness.path("message.sig").exists());

    // The simulated key is "touched" after the cancellation: the token does
    // produce a signature, and it must reach nobody.
    eventually("the abandoned operation finishes", || {
        harness.token.signatures.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(!harness.path("message.sig").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn client_hanging_up_closes_the_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_secs(3),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let mut client = harness
        .sign_command("message")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    eventually("the dialog is shown", || harness.dialogs().len() == 1).await;
    let pid = harness.dialogs()[0].0;
    assert!(process_is_alive(pid));

    client.kill().await.unwrap();
    eventually("the dialog is closed", || !process_is_alive(pid)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dialog_that_fails_to_start_does_not_block_signing() {
    // With a policy that does not require the dialog.
    let harness = Harness::start_with(
        Duration::ZERO,
        TouchPolicy::Always,
        Duration::from_millis(600),
        DialogBehaviour::Broken,
        Vec::new(),
        true,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);
    assert_eq!(
        harness.dialogs().len(),
        2,
        "the dialog is tried once more, then given up"
    );
}

/// The dialog is what tells the user whose request the key blinks for. By
/// default a signature that would be made without it is not handed out.
#[tokio::test(flavor = "multi_thread")]
async fn required_dialog_that_cannot_be_shown_refuses_the_request() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(600),
        DialogBehaviour::Broken,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let started = Instant::now();
    run(&mut harness.sign_command("message"))
        .await
        .expect_err("the request is refused");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "refused without waiting for the key: {:?}",
        started.elapsed()
    );
    assert!(!harness.path("message.sig").exists());
    assert_eq!(
        harness.dialogs().len(),
        2,
        "the dialog is tried once more before the request is refused"
    );

    // The key was waiting already and cannot be stopped: it comes to its
    // end by itself, and the signature it makes goes nowhere.
    eventually("the key finishes the abandoned operation", || {
        harness.token.signatures.load(Ordering::SeqCst) == 1
    })
    .await;
}

/// `command = []` in the configuration: no dialog is wanted, none is missing.
#[tokio::test(flavor = "multi_thread")]
async fn dialog_that_is_turned_off_is_not_required() {
    let harness = Harness::start_with(
        Duration::ZERO,
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
        vec![Refuse::NoDialog],
        false,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("message").await);
    assert!(harness.dialogs().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn request_abandoned_during_pin_entry_never_reaches_the_key() {
    let harness = Harness::start_with_pin(
        Duration::from_millis(800),
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let mut client = harness
        .sign_command("message")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    eventually("the token is asked", || {
        harness.token.busy.load(Ordering::SeqCst)
    })
    .await;
    client.kill().await.unwrap();

    // The "PIN prompt" closes after the client is gone: the token must stop there.
    eventually("the token is released", || {
        !harness.token.busy.load(Ordering::SeqCst)
    })
    .await;
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert!(harness.dialogs().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn key_without_touch_shows_no_dialog() {
    let harness = Harness::start(
        TouchPolicy::Never,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(harness.dialogs().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_touch_policy_shows_the_dialog_only_when_signing_is_slow() {
    let fast = Harness::start(TouchPolicy::Unknown, Duration::ZERO, DialogBehaviour::Stay).await;
    std::fs::write(
        fast.path("key.pub"),
        fast.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();
    run(&mut fast.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert!(
        fast.dialogs().is_empty(),
        "an instant signature needs no dialog"
    );

    let slow = Harness::start(
        TouchPolicy::Unknown,
        Duration::from_millis(700),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        slow.path("key.pub"),
        slow.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();
    run(&mut slow.sign_command("message"))
        .await
        .expect("signing succeeds");
    assert_eq!(
        slow.dialogs().len(),
        1,
        "a signature that waits gets a dialog"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn signatures_are_made_one_at_a_time() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(500),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let mut first = harness.sign_command("first");
    let mut second = harness.sign_command("second");
    let (a, b) = tokio::join!(run(&mut first), run(&mut second));
    a.expect("first signature");
    b.expect("second signature");
    assert!(harness.signature_is_valid("first").await);
    assert!(harness.signature_is_valid("second").await);
    assert_eq!(harness.token.overlaps.load(Ordering::SeqCst), 0);
    assert_eq!(harness.dialogs().len(), 2);
}

/// A throwaway `sshd` that accepts the test key, for login scenarios.
struct Server {
    port: u16,
    _process: tokio::process::Child,
}

impl Server {
    async fn start(harness: &Harness) -> Option<Self> {
        let sshd = Path::new("/usr/sbin/sshd");
        if !sshd.exists() {
            eprintln!("SKIPPED: {} is not installed", sshd.display());
            return None;
        }
        let dir = harness.dir.path().display();
        run(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(harness.path("host_key")))
        .await
        .unwrap();
        std::fs::write(
            harness.path("authorized_keys"),
            harness.token.key.public_key().to_openssh().unwrap(),
        )
        .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        std::fs::write(
            harness.path("sshd_config"),
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {dir}/host_key\n\
                 AuthorizedKeysFile {dir}/authorized_keys\nStrictModes no\nUsePAM no\n\
                 PidFile {dir}/sshd.pid\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            ),
        )
        .unwrap();
        // Everything the client needs is in a config file: the process that
        // `-J` starts for the jump host inherits `-F` but not `-o` options.
        std::fs::write(
            harness.path("ssh_config"),
            format!(
                "Host *\n  IdentityAgent {}\n  UserKnownHostsFile {dir}/known_hosts\n\
                 \x20 GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking accept-new\n\
                 \x20 HashKnownHosts yes\n  BatchMode yes\n  PreferredAuthentications publickey\n\
                 \x20 IdentityFile none\n  LogLevel ERROR\n",
                harness.socket.display()
            ),
        )
        .unwrap();
        let process = Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(harness.path("sshd_config"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let address = format!("127.0.0.1:{port}");
        eventually("sshd accepts connections", || {
            std::net::TcpStream::connect(&address).is_ok()
        })
        .await;
        Some(Self {
            port,
            _process: process,
        })
    }
}

fn current_user() -> String {
    std::env::var("USER").expect("USER is set")
}

#[tokio::test(flavor = "multi_thread")]
async fn login_dialog_names_the_user_and_the_verified_host() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();

    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-p",
        &port,
        "localhost",
        "echo",
        "logged-in",
    ]))
    .await
    .expect("login succeeds");
    assert!(output.contains("logged-in"), "{output}");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1);
    let text = &dialogs[0].1;
    // `known_hosts` is hashed here: the name can only come from confirming
    // the command line against the hash.
    let expected = format!("Куда: {}@[localhost]:{port}", current_user());
    assert!(
        text.contains(&expected),
        "expected {expected:?} in:\n{text}"
    );
    assert!(text.contains("есть в known_hosts"), "{text}");
    assert!(!text.contains("хост назван клиентом"), "{text}");
    assert!(
        text.contains(&format!("Кто:  ssh -F ssh_config -p {port} localhost")),
        "{text}"
    );
    // No warning lines; the ancestors' command lines are not ours to judge.
    let warnings: Vec<&str> = text
        .lines()
        .filter(|line| line.trim_start().starts_with("ВНИМАНИЕ"))
        .collect();
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_through_a_jump_host_asks_twice_and_needs_no_clicks() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();

    // The same server plays both roles under two names.
    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-J",
        &format!("localhost:{port}"),
        "-p",
        &port,
        "127.0.0.1",
        "echo",
        "logged-in",
    ]))
    .await
    .expect("login through the jump host succeeds");
    assert!(output.contains("logged-in"), "{output}");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2, "one dialog per hop");
    let user = current_user();
    let texts: Vec<&str> = dialogs.iter().map(|(_, text)| text.as_str()).collect();
    assert!(
        texts
            .iter()
            .any(|t| t.contains(&format!("Куда: {user}@[localhost]:{port}"))),
        "a dialog for the jump host: {texts:#?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains(&format!("Куда: {user}@[127.0.0.1]:{port}"))),
        "a dialog for the destination: {texts:#?}"
    );
    for (pid, _) in &dialogs {
        eventually("the dialog is closed", || !process_is_alive(*pid)).await;
    }
    assert_eq!(harness.token.overlaps.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn host_missing_from_known_hosts_is_called_out() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();

    // The client accepts the host key without recording it anywhere.
    run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "StrictHostKeyChecking=no",
        "-p",
        &port,
        "localhost",
        "true",
    ]))
    .await
    .expect("login succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1);
    let text = &dialogs[0].1;
    assert!(text.contains("<неизвестный хост>"), "{text}");
    assert!(text.contains("ВНИМАНИЕ: host key"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_certificate_of_a_trusted_authority_names_the_host() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    // Reuse the server setup for its keys and configuration files.
    let Some(_plain) = Server::start(&harness).await else {
        return;
    };
    // Issue a certificate for the host key and start a server that presents it.
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(harness.path("ca")))
    .await
    .unwrap();
    run(harness.command("ssh-keygen").args([
        "-q",
        "-s",
        "ca",
        "-h",
        "-I",
        "test-host",
        "-n",
        "localhost,db.example.com",
        "host_key.pub",
    ]))
    .await
    .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = harness.dir.path().display().to_string();
    let config = std::fs::read_to_string(harness.path("sshd_config")).unwrap();
    let config = config
        .lines()
        .filter(|line| !line.starts_with("Port ") && !line.starts_with("PidFile "))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(
        harness.path("sshd_cert_config"),
        format!(
            "{config}\nPort {port}\nPidFile {dir}/sshd-cert.pid\n\
             HostCertificate {dir}/host_key-cert.pub\n"
        ),
    )
    .unwrap();
    let _server = Command::new("/usr/sbin/sshd")
        .args(["-D", "-e", "-f"])
        .arg(harness.path("sshd_cert_config"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let address = format!("127.0.0.1:{port}");
    eventually("sshd accepts connections", || {
        std::net::TcpStream::connect(&address).is_ok()
    })
    .await;

    // The client trusts the authority, not the host key itself.
    let ca = std::fs::read_to_string(harness.path("ca.pub")).unwrap();
    std::fs::write(
        harness.path("known_hosts"),
        format!("@cert-authority * {ca}"),
    )
    .unwrap();

    let port = port.to_string();
    run(harness
        .command("ssh")
        .args(["-F", "ssh_config", "-p", &port, "localhost", "true"]))
    .await
    .expect("login succeeds");

    let text = only_dialog(&harness);
    let expected = format!("Куда: {}@localhost, db.example.com", current_user());
    assert!(
        text.contains(&expected),
        "expected {expected:?} in:\n{text}"
    );
    assert!(
        text.contains("сертификат хоста подписан доверенным CA SHA256:"),
        "{text}"
    );
    assert!(!text.contains("хост назван клиентом"), "{text}");
}

/// Speaks the agent protocol directly, to say things no honest client says.
struct RawClient {
    stream: tokio::net::UnixStream,
}

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_EXTENSION: u8 = 27;
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn key_blob(key: &KeyData) -> Vec<u8> {
    use ssh_agent_lib::ssh_encoding::Encode;
    let mut blob = Vec::new();
    key.encode(&mut blob).unwrap();
    blob
}

/// A session announcement for `host`, signed with `signer` as a server would.
fn bind_message(
    host: &PrivateKey,
    signer: &PrivateKey,
    session_id: &[u8],
    forwarding: bool,
) -> Vec<u8> {
    use ssh_agent_lib::ssh_encoding::Encode;
    let signature: Signature = signer.try_sign(session_id).unwrap();
    let mut signature_blob = Vec::new();
    signature.encode(&mut signature_blob).unwrap();

    let mut message = vec![SSH_AGENTC_EXTENSION];
    put_string(&mut message, b"session-bind@openssh.com");
    put_string(&mut message, &key_blob(host.public_key().key_data()));
    put_string(&mut message, session_id);
    put_string(&mut message, &signature_blob);
    message.push(forwarding as u8);
    message
}

impl RawClient {
    async fn connect(harness: &Harness) -> Self {
        Self {
            stream: tokio::net::UnixStream::connect(&harness.socket)
                .await
                .unwrap(),
        }
    }

    /// Sends one message and returns the type of the reply.
    async fn request(&mut self, message: &[u8]) -> u8 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut frame = Vec::new();
        put_string(&mut frame, message);
        self.stream.write_all(&frame).await.unwrap();
        let len = self.stream.read_u32().await.unwrap() as usize;
        let mut reply = vec![0; len];
        self.stream.read_exact(&mut reply).await.unwrap();
        reply[0]
    }

    async fn bind(&mut self, host: &PrivateKey, session_id: &[u8], forwarding: bool) -> u8 {
        self.request(&bind_message(host, host, session_id, forwarding))
            .await
    }

    /// Asks for a login signature; `host` makes it a host-bound request.
    async fn sign_login(
        &mut self,
        harness: &Harness,
        session_id: &[u8],
        host: Option<&PrivateKey>,
    ) -> u8 {
        let key = key_blob(harness.token.key.public_key().key_data());
        let method: &[u8] = match host {
            Some(_) => b"publickey-hostbound-v00@openssh.com",
            None => b"publickey",
        };
        let mut data = Vec::new();
        put_string(&mut data, session_id);
        data.push(SSH_MSG_USERAUTH_REQUEST);
        put_string(&mut data, b"root");
        put_string(&mut data, b"ssh-connection");
        put_string(&mut data, method);
        data.push(1);
        put_string(&mut data, b"ssh-ed25519");
        put_string(&mut data, &key);
        if let Some(host) = host {
            put_string(&mut data, &key_blob(host.public_key().key_data()));
        }

        let mut message = vec![SSH_AGENTC_SIGN_REQUEST];
        put_string(&mut message, &key);
        put_string(&mut message, &data);
        message.extend_from_slice(&0u32.to_be_bytes());
        self.request(&message).await
    }
}

/// A host the user trusts: its key is in `known_hosts` under `name`.
async fn trusted_host(harness: &Harness, name: &str) -> PrivateKey {
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(harness.path(name)))
    .await
    .unwrap();
    let public = std::fs::read_to_string(harness.path(&format!("{name}.pub"))).unwrap();
    let mut known = std::fs::read_to_string(harness.path("known_hosts")).unwrap_or_default();
    known.push_str(&format!("{name} {public}"));
    std::fs::write(harness.path("known_hosts"), known).unwrap();
    PrivateKey::read_openssh_file(&harness.path(name)).unwrap()
}

fn only_dialog(harness: &Harness) -> String {
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1, "{dialogs:#?}");
    dialogs[0].1.clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_login_without_host_in_the_signature_is_marked_as_client_claim() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await;
    let server = trusted_host(&harness, "db.example.com").await;
    let mut client = RawClient::connect(&harness).await;

    assert_eq!(
        client.bind(&server, b"session-1", false).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.sign_login(&harness, b"session-1", None).await,
        SSH_AGENT_SIGN_RESPONSE
    );

    let text = only_dialog(&harness);
    assert!(text.contains("Куда: root@db.example.com"), "{text}");
    assert!(
        text.contains("хост назван клиентом, в самой подписи его нет"),
        "{text}"
    );
}

/// A session announcement for a host that presented `host_blob`, a key or a
/// certificate, and proved the session with `signer`.
fn bind_message_for(host_blob: &[u8], signer: &PrivateKey, session_id: &[u8]) -> Vec<u8> {
    use ssh_agent_lib::ssh_encoding::Encode;
    let signature: Signature = signer.try_sign(session_id).unwrap();
    let mut signature_blob = Vec::new();
    signature.encode(&mut signature_blob).unwrap();

    let mut message = vec![SSH_AGENTC_EXTENSION];
    put_string(&mut message, b"session-bind@openssh.com");
    put_string(&mut message, host_blob);
    put_string(&mut message, session_id);
    put_string(&mut message, &signature_blob);
    message.push(0);
    message
}

fn base64_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for byte in text.bytes().filter(|b| *b != b'=') {
        let value = ALPHABET.iter().position(|a| *a == byte).unwrap() as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

/// A host whose key `name` has a certificate for `principals` from an
/// authority of its own, `name-ca`.
struct CertifiedHost {
    key: PrivateKey,
    /// The certificate as the host presents it.
    certificate: Vec<u8>,
    /// The public key of the host and of the authority, as `known_hosts` has them.
    public: String,
    authority: String,
}

async fn certified_host(harness: &Harness, name: &str, principals: &str) -> CertifiedHost {
    let authority = format!("{name}-ca");
    for file in [name, authority.as_str()] {
        run(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(harness.path(file)))
        .await
        .unwrap();
    }
    run(harness.command("ssh-keygen").args([
        "-q",
        "-s",
        &authority,
        "-h",
        "-I",
        "test-host",
        "-n",
        principals,
        &format!("{name}.pub"),
    ]))
    .await
    .unwrap();
    let read = |file: String| std::fs::read_to_string(harness.path(&file)).unwrap();
    let certificate = read(format!("{name}-cert.pub"));
    CertifiedHost {
        key: PrivateKey::read_openssh_file(&harness.path(name)).unwrap(),
        certificate: base64_decode(certificate.split_whitespace().nth(1).unwrap()),
        public: read(format!("{name}.pub")),
        authority: read(format!("{authority}.pub")),
    }
}

/// The dialog of a login that a direct client announced for `host_blob`.
async fn dialog_of_a_login_to(harness: &Harness, host_blob: &[u8], signer: &PrivateKey) -> String {
    let mut client = RawClient::connect(harness).await;
    assert_eq!(
        client
            .request(&bind_message_for(host_blob, signer, b"session-1"))
            .await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.sign_login(harness, b"session-1", None).await,
        SSH_AGENT_SIGN_RESPONSE
    );
    only_dialog(harness)
}

async fn host_trust_harness() -> Harness {
    Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await
}

/// `ssh` refuses a revoked host key even when an older line still lists it:
/// that is the key somebody may have stolen.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_host_key_is_called_out_though_known_hosts_also_lists_it() {
    let harness = host_trust_harness().await;
    let server = trusted_host(&harness, "db.example.com").await;
    let public = std::fs::read_to_string(harness.path("db.example.com.pub")).unwrap();
    let mut known = std::fs::read_to_string(harness.path("known_hosts")).unwrap();
    known.push_str(&format!("@revoked * {public}"));
    std::fs::write(harness.path("known_hosts"), known).unwrap();

    let blob = key_blob(server.public_key().key_data());
    let text = dialog_of_a_login_to(&harness, &blob, &server).await;
    let fingerprint = server.public_key().fingerprint(Default::default());
    assert!(
        text.contains(&format!("ключ {fingerprint} отозван в known_hosts")),
        "{text}"
    );
    assert!(text.contains("ВНИМАНИЕ"), "{text}");
    assert!(!text.contains("db.example.com"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_of_a_revoked_authority_names_no_host() {
    let harness = host_trust_harness().await;
    let host = certified_host(&harness, "db", "db.example.com").await;
    std::fs::write(
        harness.path("known_hosts"),
        format!("@cert-authority * {0}@revoked * {0}", host.authority),
    )
    .unwrap();

    let text = dialog_of_a_login_to(&harness, &host.certificate, &host.key).await;
    assert!(text.contains("отозван в known_hosts"), "{text}");
    assert!(text.contains("ВНИМАНИЕ"), "{text}");
    assert!(!text.contains("db.example.com"), "{text}");
}

/// An authority trusted for some hosts cannot vouch for others.
#[tokio::test(flavor = "multi_thread")]
async fn authority_names_only_the_hosts_it_is_trusted_for() {
    let harness = host_trust_harness().await;
    let host = certified_host(&harness, "db", "db.prod.example.com,db.dev.example.com").await;
    std::fs::write(
        harness.path("known_hosts"),
        format!("@cert-authority *.dev.example.com {}", host.authority),
    )
    .unwrap();

    let text = dialog_of_a_login_to(&harness, &host.certificate, &host.key).await;
    assert!(text.contains("Куда: root@db.dev.example.com\n"), "{text}");
    assert!(!text.contains("db.prod.example.com"), "{text}");
    assert!(text.contains("подписан доверенным CA SHA256:"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_for_hosts_outside_its_authority_is_not_trusted() {
    let harness = host_trust_harness().await;
    let host = certified_host(&harness, "db", "db.prod.example.com").await;
    std::fs::write(
        harness.path("known_hosts"),
        format!("@cert-authority *.dev.example.com {}", host.authority),
    )
    .unwrap();

    let text = dialog_of_a_login_to(&harness, &host.certificate, &host.key).await;
    assert!(text.contains("не прошёл проверку"), "{text}");
    assert!(text.contains("ВНИМАНИЕ"), "{text}");
    assert!(!text.contains("db.prod.example.com"), "{text}");
}

/// As `ssh` does: a certificate it has no authority for is no reason to
/// distrust a host whose key `known_hosts` lists.
#[tokio::test(flavor = "multi_thread")]
async fn host_with_a_certificate_of_an_unknown_authority_is_named_by_its_key() {
    let harness = host_trust_harness().await;
    let host = certified_host(&harness, "db", "db.internal").await;
    std::fs::write(
        harness.path("known_hosts"),
        format!("db.example.com {}", host.public),
    )
    .unwrap();

    let text = dialog_of_a_login_to(&harness, &host.certificate, &host.key).await;
    assert!(text.contains("Куда: root@db.example.com\n"), "{text}");
    assert!(text.contains("есть в known_hosts"), "{text}");
    assert!(!text.contains("ВНИМАНИЕ"), "{text}");
    assert!(!text.contains("db.internal"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarding_host_cannot_pass_itself_off_as_the_destination() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await;
    // The user forwarded the agent to `jump`, which they trust. `jump` is
    // compromised: it opened its own session to some victim server and now
    // announces that session under its own, trusted, host key.
    let jump = trusted_host(&harness, "jump.example.com").await;
    let mut client = RawClient::connect(&harness).await;
    assert_eq!(
        client.bind(&jump, b"session-to-jump", true).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.bind(&jump, b"session-to-victim", false).await,
        SSH_AGENT_SUCCESS
    );

    client
        .sign_login(&harness, b"session-to-victim", None)
        .await;

    let text = only_dialog(&harness);
    assert!(
        !text.contains("jump.example.com"),
        "the trusted name must not be shown:\n{text}"
    );
    assert!(text.contains("Куда: root@<хост не определён>"), "{text}");
    assert!(
        text.contains("ВНИМАНИЕ: клиент заявил другую сессию, чем подписывает"),
        "{text}"
    );
    assert!(
        text.contains("ВНИМАНИЕ: запрос пришёл через проброшенный агент"),
        "{text}"
    );
}

/// A request to sign `data`, which is no login and no SSH signature.
fn sign_message(harness: &Harness, data: &[u8]) -> Vec<u8> {
    let mut message = vec![SSH_AGENTC_SIGN_REQUEST];
    put_string(
        &mut message,
        &key_blob(harness.token.key.public_key().key_data()),
    );
    put_string(&mut message, data);
    message.extend_from_slice(&0u32.to_be_bytes());
    message
}

async fn harness_refusing(refuse: Vec<Refuse>) -> Harness {
    Harness::start_with(
        Duration::ZERO,
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
        refuse,
        true,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn data_that_is_no_login_and_no_signature_is_signed_unless_the_policy_refuses_it() {
    let lenient = harness_refusing(vec![Refuse::NoDialog]).await;
    let mut client = RawClient::connect(&lenient).await;
    assert_eq!(
        client.request(&sign_message(&lenient, b"anything")).await,
        SSH_AGENT_SIGN_RESPONSE
    );
    assert!(only_dialog(&lenient).contains("подпись произвольных данных, 8 байт"));

    let strict = harness_refusing(vec![Refuse::UnknownData]).await;
    let mut client = RawClient::connect(&strict).await;
    assert_eq!(
        client.request(&sign_message(&strict, b"anything")).await,
        SSH_AGENT_FAILURE
    );
    // Refused for what it is: the key was not asked, nothing was shown.
    assert!(strict.dialogs().is_empty());
    assert_eq!(strict.token.signatures.load(Ordering::SeqCst), 0);
    // A login is not that kind of data.
    let server = trusted_host(&strict, "db.example.com").await;
    assert_eq!(
        client.bind(&server, b"session-1", false).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client
            .sign_login(&strict, b"session-1", Some(&server))
            .await,
        SSH_AGENT_SIGN_RESPONSE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn login_to_an_undetermined_host_is_refused_when_the_policy_says_so() {
    let harness = harness_refusing(vec![Refuse::HostMismatch]).await;
    // As in the test above: a forwarding host announces a session of its
    // own choosing, and the signed data does not name the server.
    let jump = trusted_host(&harness, "jump.example.com").await;
    let mut client = RawClient::connect(&harness).await;
    assert_eq!(
        client.bind(&jump, b"session-to-jump", true).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.bind(&jump, b"session-to-victim", false).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client
            .sign_login(&harness, b"session-to-victim", None)
            .await,
        SSH_AGENT_FAILURE
    );
    assert!(harness.dialogs().is_empty());
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);

    // A login whose server the signed data names is served on the same
    // forwarded connection.
    assert_eq!(
        client
            .sign_login(&harness, b"session-to-victim", Some(&jump))
            .await,
        SSH_AGENT_SIGN_RESPONSE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn announced_host_must_agree_with_the_signed_one() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await;
    let trusted = trusted_host(&harness, "db.example.com").await;
    let other = trusted_host(&harness, "other.example.com").await;
    let mut client = RawClient::connect(&harness).await;

    // The announcement names one host, the data to be signed another.
    assert_eq!(
        client.bind(&trusted, b"session-1", false).await,
        SSH_AGENT_SUCCESS
    );
    client
        .sign_login(&harness, b"session-1", Some(&other))
        .await;

    let text = only_dialog(&harness);
    assert!(!text.contains("example.com"), "{text}");
    assert!(text.contains("Куда: root@<хост не определён>"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_or_misplaced_session_binds_are_refused() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(200),
        DialogBehaviour::Stay,
    )
    .await;
    let server = trusted_host(&harness, "db.example.com").await;
    let impostor = trusted_host(&harness, "other.example.com").await;

    // A signature made by another key does not bind the session.
    let mut client = RawClient::connect(&harness).await;
    let forged = bind_message(&server, &impostor, b"session-1", false);
    assert_eq!(client.request(&forged).await, SSH_AGENT_FAILURE);

    // A connection bound for authentication cannot be bound again.
    let mut client = RawClient::connect(&harness).await;
    assert_eq!(
        client.bind(&server, b"session-1", false).await,
        SSH_AGENT_SUCCESS
    );
    assert_eq!(
        client.bind(&server, b"session-2", false).await,
        SSH_AGENT_FAILURE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dialog_states_the_touch_timeout_and_learns_the_real_one() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(1300),
        DialogBehaviour::Stay,
    )
    .await;
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    // Nobody touches the key: the request fails when the key gives up.
    harness.token.never_touched.store(true, Ordering::SeqCst);
    assert!(run(&mut harness.sign_command("first")).await.is_err());
    harness.token.never_touched.store(false, Ordering::SeqCst);
    run(&mut harness.sign_command("second"))
        .await
        .expect("signing succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2);
    let stated: Vec<bool> = ["На касание около 15 с.", "На касание около 1 с."]
        .iter()
        .map(|line| {
            dialogs
                .iter()
                .filter(|(_, text)| text.contains(line))
                .count()
                == 1
        })
        .collect();
    assert_eq!(
        stated,
        [true, true],
        "the documented timeout first, the observed one afterwards: {dialogs:#?}"
    );
    for (_, text) in &dialogs {
        assert!(text.contains("После «Отмены» ключ занят"), "{text}");
    }
}

/// Adds the mark helper to the client configuration, the way a user would
/// in `~/.ssh/config`. `ending` is appended to the command line.
fn configure_marks(harness: &Harness, ending: &str) {
    std::fs::write(harness.path("empty.toml"), "").unwrap();
    let mut config = std::fs::read_to_string(harness.path("ssh_config")).unwrap();
    config.push_str(&format!(
        "Match exec \"{} --config {} tag --always --socket {} %h{ending}\"\n",
        env!("CARGO_BIN_EXE_yubihelper"),
        harness.path("empty.toml").display(),
        harness.socket.display(),
    ));
    std::fs::write(harness.path("ssh_config"), config).unwrap();
}

/// Marks that `ssh` printed, each with the label that followed it.
fn printed_marks(output: &str) -> Vec<(String, String)> {
    output
        .lines()
        .filter_map(|line| line.strip_prefix("yubihelper: "))
        .map(|rest| {
            let (mark, label) = rest.split_once("  ").expect("a mark and a label");
            (mark.to_string(), label.to_string())
        })
        .collect()
}

fn assert_is_a_mark(mark: &str) {
    let emoji: Vec<&str> = mark.split(' ').collect();
    assert_eq!(emoji.len(), 3, "{mark:?}");
    for one in emoji {
        let mut chars = one.chars();
        let known = chars
            .next()
            .is_some_and(|c| yubihelper::tags::ALPHABET.contains(&c));
        assert!(known && chars.next().is_none(), "{mark:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mark_printed_by_ssh_is_shown_in_its_dialog_and_in_no_other() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    // Nobody has asked for a mark yet: dialogs do not mention marks.
    run(&mut harness.sign_command("before"))
        .await
        .expect("signing succeeds");
    assert!(!only_dialog(&harness).contains("Метка"));

    configure_marks(&harness, "");
    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-p",
        &port,
        "localhost",
        "echo",
        "logged-in",
    ]))
    .await
    .expect("login succeeds");
    assert!(output.contains("logged-in"), "{output}");
    let printed = printed_marks(&output);
    assert_eq!(printed.len(), 1, "one mark per ssh process: {output}");
    let (mark, label) = &printed[0];
    assert_is_a_mark(mark);
    assert_eq!(label, "localhost");

    // A request from a program that showed no mark says so.
    run(&mut harness.sign_command("after"))
        .await
        .expect("signing succeeds");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 3);
    let with_mark: Vec<&String> = dialogs
        .iter()
        .map(|(_, text)| text)
        .filter(|text| text.contains(&format!("Метка: {mark}\n")))
        .collect();
    assert_eq!(with_mark.len(), 1, "{dialogs:#?}");
    assert!(
        with_mark[0].contains("Куда: "),
        "the login dialog: {dialogs:#?}"
    );
    let without: Vec<&String> = dialogs
        .iter()
        .map(|(_, text)| text)
        .filter(|text| text.contains("Метка: нет"))
        .collect();
    assert_eq!(without.len(), 1, "{dialogs:#?}");
    assert!(without[0].contains("namespace «test»"), "{dialogs:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_hop_of_a_jump_has_its_own_mark() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some(server) = Server::start(&harness).await else {
        return;
    };
    let port = server.port.to_string();
    // The shell cannot replace itself with the helper here: it stays as the
    // helper's parent, between it and ssh.
    configure_marks(&harness, "; true");

    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-J",
        &format!("localhost:{port}"),
        "-p",
        &port,
        "127.0.0.1",
        "echo",
        "logged-in",
    ]))
    .await
    .expect("login through the jump host succeeds");
    assert!(output.contains("logged-in"), "{output}");

    let printed = printed_marks(&output);
    assert_eq!(printed.len(), 2, "one mark per ssh process: {output}");
    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 2);
    let user = current_user();
    for (mark, host) in &printed {
        assert_is_a_mark(mark);
        let dialog = dialogs
            .iter()
            .map(|(_, text)| text)
            .find(|text| text.contains(&format!("Куда: {user}@[{host}]:{port}")))
            .unwrap_or_else(|| panic!("a dialog for {host}: {dialogs:#?}"));
        assert!(
            dialog.contains(&format!("Метка: {mark}\n")),
            "the dialog for {host} shows the mark printed for {host}: {mark}\n{dialog}"
        );
    }
}

/// Texts and process ids of the PIN dialogs shown so far.
fn pin_dialogs(harness: &Harness) -> Vec<(u32, String)> {
    std::fs::read_dir(harness.dir.path())
        .unwrap()
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let pid = path
                .file_name()?
                .to_str()?
                .strip_prefix("pin-shown.")?
                .parse()
                .ok()?;
            Some((pid, std::fs::read_to_string(path).ok()?))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn pin_dialog_says_what_the_pin_is_for_and_its_answer_reaches_the_key() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    run(&mut harness.sign_command("letter"))
        .await
        .expect("signing succeeds");
    assert!(harness.signature_is_valid("letter").await);

    assert_eq!(*harness.token.pins.lock().unwrap(), [TYPED_PIN]);
    let dialogs = pin_dialogs(&harness);
    assert_eq!(dialogs.len(), 1);
    let text = &dialogs[0].1;
    // What the key asks, then the same facts as in the touch dialog.
    assert!(text.starts_with(&format!("{PIN_REQUEST}\n\n")), "{text}");
    assert!(text.contains("Кто:  ssh-keygen -Y sign"), "{text}");
    assert!(
        text.contains("Что:  подпись данных, namespace «test»"),
        "{text}"
    );
    assert!(text.contains(&format!("Ключ: {KEY_COMMENT}")), "{text}");
    assert!(!text.contains("Коснись ключа"), "{text}");
    // The touch dialog comes after the PIN, not together with it.
    assert_eq!(harness.dialogs().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_hanging_up_closes_the_pin_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    std::fs::write(harness.path("pin-stay"), "").unwrap();
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    let mut client = harness.sign_command("letter").spawn().unwrap();
    eventually("the PIN dialog is shown", || {
        !pin_dialogs(&harness).is_empty()
    })
    .await;
    let dialog = pin_dialogs(&harness)[0].0;
    assert!(process_is_alive(dialog));

    client.kill().await.unwrap();
    eventually("the PIN dialog is closed", || !process_is_alive(dialog)).await;
    // The request is over: the next one is served, and nothing was signed
    // or even asked of the key for the abandoned one.
    std::fs::remove_file(harness.path("pin-stay")).unwrap();
    run(&mut harness.sign_command("second"))
        .await
        .expect("signing succeeds");
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 1);
    assert_eq!(
        harness.dialogs().len(),
        1,
        "one touch dialog, for the second"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_pin_dialog_refuses_the_request_without_a_touch_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    harness.token.asks_for_pin.store(true, Ordering::SeqCst);
    // The dialog exits the way a cancelled one does.
    std::fs::write(harness.path("pin-dialog"), "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::write(
        harness.path("key.pub"),
        harness.token.key.public_key().to_openssh().unwrap(),
    )
    .unwrap();

    assert!(run(&mut harness.sign_command("letter")).await.is_err());
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
    assert!(harness.token.pins.lock().unwrap().is_empty());
    assert!(harness.dialogs().is_empty());
}

/// Starts a throwaway `sshd` that accepts only user certificates signed by `user_ca.pub`
/// (not raw keys in `authorized_keys`).
async fn start_user_ca_server(harness: &Harness) -> Option<(Server, PathBuf)> {
    let sshd = Path::new("/usr/sbin/sshd");
    if !sshd.exists() {
        eprintln!("SKIPPED: {} is not installed", sshd.display());
        return None;
    }
    let dir = harness.dir.path().display();
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(harness.path("host_key")))
    .await
    .unwrap();
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(harness.path("user_ca")))
    .await
    .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::write(harness.path("authorized_keys"), "").unwrap();
    std::fs::write(
        harness.path("sshd_config"),
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {dir}/host_key\n\
             AuthorizedKeysFile {dir}/authorized_keys\n\
             TrustedUserCAKeys {dir}/user_ca.pub\n\
             StrictModes no\nUsePAM no\nPidFile {dir}/sshd.pid\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        ),
    )
    .unwrap();
    std::fs::write(
        harness.path("ssh_config"),
        format!(
            "Host *\n  IdentityAgent {}\n  UserKnownHostsFile {dir}/known_hosts\n\
             \x20 GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking accept-new\n\
             \x20 HashKnownHosts yes\n  BatchMode yes\n  PreferredAuthentications publickey\n\
             \x20 IdentityFile none\n  LogLevel ERROR\n",
            harness.socket.display()
        ),
    )
    .unwrap();
    let process = Command::new(sshd)
        .args(["-D", "-e", "-f"])
        .arg(harness.path("sshd_config"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let address = format!("127.0.0.1:{port}");
    eventually("sshd accepts connections", || {
        std::net::TcpStream::connect(&address).is_ok()
    })
    .await;
    Some((
        Server {
            port,
            _process: process,
        },
        harness.path("user_ca"),
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn login_with_user_certificate_via_certificate_file_succeeds() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some((server, ca)) = start_user_ca_server(&harness).await else {
        return;
    };
    let user = current_user();
    run(Command::new("ssh-keygen")
        .args(["-q", "-s"])
        .arg(&ca)
        .args(["-I", "test-user", "-n", &user, "-V", "-1m:+1h"])
        .arg(harness.path("key.pub")))
    .await
    .expect("issuing user certificate");

    let port = server.port.to_string();
    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-o",
        &format!("CertificateFile={}", harness.path("key-cert.pub").display()),
        "-p",
        &port,
        "localhost",
        "echo",
        "cert-ok",
    ]))
    .await
    .expect("login with CertificateFile succeeds");
    assert!(output.contains("cert-ok"), "{output}");

    let dialogs = harness.dialogs();
    assert_eq!(dialogs.len(), 1);
    assert!(
        dialogs[0]
            .1
            .contains(&format!("Куда: {user}@[localhost]:{port}")),
        "{}",
        dialogs[0].1
    );
    assert!(
        dialogs[0].1.contains(&format!("Cert:  {user} (")),
        "dialog should show user certificate principal and TTL: {}",
        dialogs[0].1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_user_certificate_is_refused_before_showing_dialog() {
    let harness = Harness::start(
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
    )
    .await;
    let Some((server, ca)) = start_user_ca_server(&harness).await else {
        return;
    };
    let user = current_user();
    run(Command::new("ssh-keygen")
        .args(["-q", "-s"])
        .arg(&ca)
        .args(["-I", "expired-user", "-n", &user, "-V", "20200101:20200102"])
        .arg(harness.path("key.pub")))
    .await
    .expect("issuing expired certificate");

    let port = server.port.to_string();
    let result = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-o",
        &format!("CertificateFile={}", harness.path("key-cert.pub").display()),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        &format!("IdentityFile={}", harness.path("key.pub").display()),
        "-p",
        &port,
        "localhost",
        "true",
    ]))
    .await;
    assert!(result.is_err(), "expired cert login must fail");
    assert!(
        harness.dialogs().is_empty(),
        "expired cert must be refused before showing touch dialog: {:?}",
        harness.dialogs()
    );
    assert_eq!(harness.token.signatures.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn require_touch_always_hides_non_always_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f"])
        .arg(path("key")))
    .await
    .unwrap();
    let token = Arc::new(SoftToken {
        key: PrivateKey::read_openssh_file(&path("key")).unwrap(),
        touch: TouchPolicy::Cached,
        pin_wait: Duration::ZERO,
        touch_wait: Duration::ZERO,
        never_touched: AtomicBool::new(false),
        asks_for_pin: AtomicBool::new(false),
        pins: std::sync::Mutex::new(Vec::new()),
        busy: AtomicBool::new(false),
        overlaps: AtomicUsize::new(0),
        signatures: AtomicUsize::new(0),
        touch_confirm_wait: None,
        touch_confirms: AtomicUsize::new(0),
    });
    std::fs::remove_file(path("key")).unwrap();
    let socket = path("agent.sock");
    let listener = agent::bind(&socket).unwrap();
    let settings = Settings {
        refuse: Vec::new(),
        require_touch_always: true,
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
        upstream: yubihelper::upstream::Upstream::off(),
    };
    tokio::spawn(Agent::new(token.clone(), settings).serve(listener));

    let out = Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &socket)
        .output()
        .await
        .unwrap();
    assert!(!out.status.success(), "cached key must be hidden");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("ssh-ed25519"),
        "no keys listed when require_touch_always hides Cached slot: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn static_deny_rule_and_snooze_block_background_git_fetch() {
    use ssh_agent_lib::proto::{Extension, PublicCredential, Request, Response, SignRequest};
    use ssh_agent_lib::ssh_encoding::{Decode, Encode};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream as StdUnixStream;

    fn roundtrip(stream: &mut StdUnixStream, req: &Request) -> Response {
        let mut payload = Vec::new();
        req.encode(&mut payload).unwrap();
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&payload).unwrap();
        stream.flush().unwrap();
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).unwrap();
        let mut reply = vec![0u8; u32::from_be_bytes(len) as usize];
        stream.read_exact(&mut reply).unwrap();
        Response::decode(&mut reply.as_slice()).unwrap()
    }

    fn fake_userauth_data(pub_key: &KeyData) -> Vec<u8> {
        let mut out = Vec::new();
        b"session-id".as_slice().encode(&mut out).unwrap();
        50u8.encode(&mut out).unwrap();
        "git".encode(&mut out).unwrap();
        "ssh-connection".encode(&mut out).unwrap();
        "publickey".encode(&mut out).unwrap();
        1u8.encode(&mut out).unwrap();
        "ssh-ed25519".encode(&mut out).unwrap();
        let mut key_blob = Vec::new();
        pub_key.encode(&mut key_blob).unwrap();
        key_blob.encode(&mut out).unwrap();
        out
    }

    fn encode_chain(ssh_cmd: &str, parent: &str) -> Vec<u8> {
        let mut out = Vec::new();
        2u32.encode(&mut out).unwrap();
        // ssh process
        100u32.encode(&mut out).unwrap();
        "ssh".encode(&mut out).unwrap();
        let words: Vec<&str> = ssh_cmd.split_whitespace().collect();
        (words.len() as u32).encode(&mut out).unwrap();
        for w in words {
            w.encode(&mut out).unwrap();
        }
        // parent app process
        50u32.encode(&mut out).unwrap();
        parent.encode(&mut out).unwrap();
        1u32.encode(&mut out).unwrap();
        parent.encode(&mut out).unwrap();
        out
    }

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f"])
        .arg(path("key")))
    .await
    .unwrap();
    let key = PrivateKey::read_openssh_file(&path("key")).unwrap();
    let pub_key = key.public_key().key_data().clone();
    std::fs::remove_file(path("key")).unwrap();

    let token = Arc::new(SoftToken {
        key,
        touch: TouchPolicy::Always,
        pin_wait: Duration::ZERO,
        touch_wait: Duration::from_millis(500),
        never_touched: AtomicBool::new(false),
        asks_for_pin: AtomicBool::new(false),
        pins: std::sync::Mutex::new(Vec::new()),
        busy: AtomicBool::new(false),
        overlaps: AtomicUsize::new(0),
        signatures: AtomicUsize::new(0),
        touch_confirm_wait: None,
        touch_confirms: AtomicUsize::new(0),
    });

    // Dialog returns EXIT_SNOOZE (2) and records each launch in `snooze-shown.<pid>`.
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{}/shown.'$$\nexit 2\n",
        dir.path().display()
    );
    std::fs::write(path("dialog"), script).unwrap();
    std::fs::set_permissions(path("dialog"), std::fs::Permissions::from_mode(0o755)).unwrap();

    let socket = path("agent.sock");
    let listener = agent::bind(&socket).unwrap();
    let settings = Settings {
        refuse: Vec::new(),
        require_touch_always: false,
        deny: vec![DenyRule {
            caller: Some("blocked-ide".to_owned()),
            git: Some(DenyGitOp::Fetch),
            repo: Some("org/*".to_owned()),
        }],
        dialog: Dialog::new(vec![path("dialog").to_string_lossy().into_owned()]),
        pin: PinEntry::builtin(),
        touch_delay: Duration::ZERO,
        known_hosts: Vec::new(),
        ssh_configs: Vec::new(),
        certificates: Vec::new(),
        auto_discover_certs: false,
        notice_dialog: None,
        resolve_with_ssh: false,
        lang: Lang::En,
        upstream: yubihelper::upstream::Upstream::off(),
    };
    tokio::spawn(Agent::new(token.clone(), settings).serve(listener));

    let socket_clone = socket.clone();
    let pub_key_clone = pub_key.clone();
    let dir_path = dir.path().to_path_buf();
    tokio::task::spawn_blocking(move || {
        let count_dialogs = || {
            std::fs::read_dir(&dir_path)
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .ok()
                        .and_then(|e| e.file_name().into_string().ok())
                        .is_some_and(|n| n.starts_with("shown."))
                })
                .count()
        };

        // 1. Static deny rule blocks `blocked-ide` fetch with zero dialogs.
        let mut s = StdUnixStream::connect(&socket_clone).unwrap();
        assert!(matches!(
            roundtrip(
                &mut s,
                &Request::Extension(Extension {
                    name: yubihelper::tags::CLIENT_INFO_EXTENSION.to_owned(),
                    details: encode_chain(
                        "ssh git@git.example.com git-upload-pack 'org/app.git'",
                        "blocked-ide"
                    )
                    .into(),
                })
            ),
            Response::Success
        ));
        let sign = Request::SignRequest(SignRequest {
            credential: PublicCredential::Key(pub_key_clone.clone()),
            data: fake_userauth_data(&pub_key_clone),
            flags: 0,
        });
        assert!(matches!(roundtrip(&mut s, &sign), Response::Failure));
        assert_eq!(count_dialogs(), 0, "denied fetch must not show dialog");

        // 2. First fetch from `other-ide` shows dialog, which returns EXIT_SNOOZE (2).
        let mut s2 = StdUnixStream::connect(&socket_clone).unwrap();
        assert!(matches!(
            roundtrip(
                &mut s2,
                &Request::Extension(Extension {
                    name: yubihelper::tags::CLIENT_INFO_EXTENSION.to_owned(),
                    details: encode_chain(
                        "ssh git@git.example.com git-upload-pack 'org/app.git'",
                        "other-ide"
                    )
                    .into(),
                })
            ),
            Response::Success
        ));
        assert!(matches!(roundtrip(&mut s2, &sign), Response::Failure));
        assert_eq!(count_dialogs(), 1, "first fetch showed dialog and snoozed");

        // 3. Second fetch from `other-ide` is snoozed silently with no new dialog.
        assert!(matches!(roundtrip(&mut s2, &sign), Response::Failure));
        assert_eq!(
            count_dialogs(),
            1,
            "snoozed caller must not show dialog again"
        );

        // 4. `ssh-add -D` clears snoozes, so the next fetch shows the dialog again.
        assert!(matches!(
            roundtrip(&mut s2, &Request::RemoveAllIdentities),
            Response::Success
        ));
        assert!(matches!(roundtrip(&mut s2, &sign), Response::Failure));
        assert_eq!(count_dialogs(), 2, "RemoveAllIdentities must clear snoozes");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn configured_user_certificates_are_offered_and_expired_ones_skipped() {
    let harness = Harness::start_full(
        Duration::ZERO,
        TouchPolicy::Always,
        Duration::from_millis(300),
        DialogBehaviour::Stay,
        vec![Refuse::NoDialog],
        true,
        vec!["key-cert.pub", "expired-cert.pub", "missing-cert.pub"],
    )
    .await;
    let Some((server, ca)) = start_user_ca_server(&harness).await else {
        return;
    };
    let user = current_user();
    run(Command::new("ssh-keygen")
        .args(["-q", "-s"])
        .arg(&ca)
        .args(["-I", "live-user", "-n", &user, "-V", "-1m:+1h"])
        .arg(harness.path("key.pub")))
    .await
    .expect("issuing live certificate");

    // Issue an expired certificate for the same key into `expired-cert.pub`.
    std::fs::copy(harness.path("key.pub"), harness.path("expired.pub")).unwrap();
    run(Command::new("ssh-keygen")
        .args(["-q", "-s"])
        .arg(&ca)
        .args(["-I", "old-user", "-n", &user, "-V", "20200101:20200102"])
        .arg(harness.path("expired.pub")))
    .await
    .expect("issuing expired certificate");

    let listed = run(harness.command("ssh-add").arg("-L")).await.unwrap();
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "live cert and plain key only (expired/missing skipped): {listed}"
    );
    assert!(
        lines[0].starts_with("ssh-ed25519-cert-v01@openssh.com "),
        "{listed}"
    );
    assert!(lines[1].starts_with("ssh-ed25519 "), "{listed}");

    // Login succeeds without `CertificateFile` because the agent offers the cert.
    let port = server.port.to_string();
    let output = run(harness.command("ssh").args([
        "-F",
        "ssh_config",
        "-p",
        &port,
        "localhost",
        "echo",
        "agent-cert-ok",
    ]))
    .await
    .expect("login with agent-offered certificate succeeds");
    assert!(output.contains("agent-cert-ok"), "{output}");
}

#[tokio::test(flavor = "multi_thread")]
async fn query_status_reload_and_unknown_extensions_work() {
    use ssh_agent_lib::proto::{Extension, Request, Response};
    use ssh_agent_lib::ssh_encoding::{Decode, Encode};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream as StdUnixStream;

    fn roundtrip(stream: &mut StdUnixStream, req: &Request) -> Response {
        let mut payload = Vec::new();
        req.encode(&mut payload).unwrap();
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&payload).unwrap();
        stream.flush().unwrap();
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).unwrap();
        let mut reply = vec![0u8; u32::from_be_bytes(len) as usize];
        stream.read_exact(&mut reply).unwrap();
        Response::decode(&mut reply.as_slice()).unwrap()
    }

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f"])
        .arg(path("key")))
    .await
    .unwrap();
    let key = PrivateKey::read_openssh_file(&path("key")).unwrap();
    std::fs::remove_file(path("key")).unwrap();
    let token = Arc::new(SoftToken {
        key,
        touch: TouchPolicy::Always,
        pin_wait: Duration::ZERO,
        touch_wait: Duration::ZERO,
        never_touched: AtomicBool::new(false),
        asks_for_pin: AtomicBool::new(false),
        pins: std::sync::Mutex::new(Vec::new()),
        busy: AtomicBool::new(false),
        overlaps: AtomicUsize::new(0),
        signatures: AtomicUsize::new(0),
        touch_confirm_wait: None,
        touch_confirms: AtomicUsize::new(0),
    });

    let cfg_path = path("config.toml");
    std::fs::write(&cfg_path, "[policy]\nrequire_touch_always = false\n").unwrap();
    let initial = Settings {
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
        upstream: yubihelper::upstream::Upstream::off(),
    };
    let cfg_for_reload = cfg_path.clone();
    let reloader = Arc::new(move || {
        let cfg = yubihelper::config::Config::load(Some(&cfg_for_reload))
            .map_err(|e| format!("{e:#}"))?;
        Ok(Settings {
            refuse: cfg.policy.refuse.clone(),
            require_touch_always: cfg.policy.require_touch_always,
            deny: cfg.policy.deny.clone(),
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
            upstream: yubihelper::upstream::Upstream::off(),
        })
    });

    let socket = path("agent.sock");
    let listener = agent::bind(&socket).unwrap();
    tokio::spawn(Agent::new_with_reloader(token, initial, Some(reloader)).serve(listener));

    let socket_clone = socket.clone();
    let cfg_clone = cfg_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut s = StdUnixStream::connect(&socket_clone).unwrap();

        // RFC 9987 `query` extension lists supported extensions.
        match roundtrip(
            &mut s,
            &Request::Extension(Extension {
                name: "query".to_owned(),
                details: Vec::new().into(),
            }),
        ) {
            Response::ExtensionResponse(ext) => {
                assert_eq!(ext.name, "query");
                let body = String::from_utf8_lossy(ext.details.as_ref());
                assert!(body.contains("session-bind@openssh.com"));
                assert!(body.contains("status@yubihelper"));
            }
            other => panic!("unexpected query response: {other:?}"),
        }

        // Unknown extension returns Failure.
        assert!(matches!(
            roundtrip(
                &mut s,
                &Request::Extension(Extension {
                    name: "unknown@example.com".to_owned(),
                    details: Vec::new().into(),
                })
            ),
            Response::Failure
        ));

        // Status reports active key and initial policy.
        let status = yubihelper::tags::request_status(&socket_clone).unwrap();
        assert!(status.contains("keys: 1 active"), "{status}");
        assert!(status.contains("require_touch_always=false"), "{status}");

        // Valid config update reloads live.
        std::fs::write(&cfg_clone, "[policy]\nrequire_touch_always = true\n").unwrap();
        let reloaded = yubihelper::tags::request_reload(&socket_clone).unwrap();
        assert!(reloaded.contains("require_touch_always=true"), "{reloaded}");

        // Broken config keeps previous valid settings intact.
        std::fs::write(&cfg_clone, "not valid toml = = =").unwrap();
        let err = yubihelper::tags::request_reload(&socket_clone).unwrap();
        assert!(err.starts_with("error:"), "{err}");
        let after = yubihelper::tags::request_status(&socket_clone).unwrap();
        assert!(after.contains("require_touch_always=true"), "{after}");

        // Forget succeeds cleanly.
        yubihelper::tags::request_forget(&socket_clone).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_agent_keys_are_listed_confirmed_and_forwarded() {
    use yubihelper::upstream::{Confirm, Source, Upstream};

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);

    // Generate two distinct keys: one on the YubiKey SoftToken, one in a real `ssh-agent`.
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "yubikey-key", "-f"])
        .arg(path("yk_key")))
    .await
    .unwrap();
    run(Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "other-agent-key",
            "-f",
        ])
        .arg(path("up_key")))
    .await
    .unwrap();

    let yk_priv = PrivateKey::read_openssh_file(&path("yk_key")).unwrap();
    std::fs::remove_file(path("yk_key")).unwrap();
    let token = Arc::new(SoftToken {
        key: yk_priv,
        touch: TouchPolicy::Never,
        pin_wait: Duration::ZERO,
        touch_wait: Duration::ZERO,
        never_touched: AtomicBool::new(false),
        asks_for_pin: AtomicBool::new(false),
        pins: std::sync::Mutex::new(Vec::new()),
        busy: AtomicBool::new(false),
        overlaps: AtomicUsize::new(0),
        signatures: AtomicUsize::new(0),
        touch_confirm_wait: None,
        touch_confirms: AtomicUsize::new(0),
    });

    // Start a real `ssh-agent` as the upstream agent.
    let up_sock = path("upstream.sock");
    let mut up_agent = Command::new("ssh-agent")
        .args(["-D", "-a"])
        .arg(&up_sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    eventually("upstream ssh-agent listens", || up_sock.exists()).await;

    // Stand-in confirmation dialog: allows unless `deny-confirm` file exists.
    let confirm_script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$YKH_TEXT\" > '{dir}/confirm.'$$\nif [ -e '{dir}/deny-confirm' ]; then exit 1; fi\nexit 0\n",
        dir = dir.path().display()
    );
    std::fs::write(path("confirm-dialog"), confirm_script).unwrap();
    std::fs::set_permissions(
        path("confirm-dialog"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    let socket = path("agent.sock");
    let listener = agent::bind(&socket).unwrap();
    let settings = Settings {
        refuse: vec![Refuse::NoDialog],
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
        upstream: Upstream {
            source: Source::Socket(up_sock.clone()),
            confirm: Confirm::Always,
            touch_confirm: false,
            own_socket: Some(socket.clone()),
            confirm_dialog: Dialog::new(vec![
                path("confirm-dialog").to_string_lossy().into_owned(),
            ]),
        },
    };
    tokio::spawn(Agent::new(token.clone(), settings).serve(listener));

    // `ssh-add` through yubihelper forwards transparently into upstream ssh-agent!
    run(Command::new("ssh-add")
        .arg(path("up_key"))
        .env("SSH_AUTH_SOCK", &socket))
    .await
    .expect("ssh-add forwards to upstream agent");

    // `ssh-add -L` lists YubiKey key first, then upstream key.
    let listed = run(Command::new("ssh-add")
        .arg("-L")
        .env("SSH_AUTH_SOCK", &socket))
    .await
    .unwrap();
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 2, "expected yubikey + upstream key: {listed}");
    assert!(lines[0].contains("software test key"), "{listed}");
    assert!(lines[1].contains("other-agent-key"), "{listed}");

    // Signing with the upstream key succeeds when confirmation dialog returns 0 (Allow).
    std::fs::write(path("payload"), b"hello upstream").unwrap();
    run(Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", "test", "-f"])
        .arg(path("up_key.pub"))
        .arg(path("payload"))
        .env("SSH_AUTH_SOCK", &socket))
    .await
    .expect("upstream signing allowed");
    assert_eq!(
        token.signatures.load(Ordering::SeqCst),
        0,
        "upstream signature must not touch YubiKey token"
    );

    // Signing with the upstream key fails when confirmation dialog returns 1 (Cancel).
    std::fs::write(path("deny-confirm"), b"").unwrap();
    let denied = run(Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", "test", "-f"])
        .arg(path("up_key.pub"))
        .arg(path("payload"))
        .env("SSH_AUTH_SOCK", &socket))
    .await;
    assert!(
        denied.is_err(),
        "cancelled confirm dialog must refuse upstream sign"
    );

    let _ = up_agent.kill().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_signature_can_be_approved_by_yubikey_touch() {
    use yubihelper::upstream::{Confirm, Source, Upstream};

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);

    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "yubikey-key", "-f"])
        .arg(path("yk_key")))
    .await
    .unwrap();
    run(Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "other-agent-key",
            "-f",
        ])
        .arg(path("up_key")))
    .await
    .unwrap();

    let yk_priv = PrivateKey::read_openssh_file(&path("yk_key")).unwrap();
    std::fs::remove_file(path("yk_key")).unwrap();
    let token = Arc::new(SoftToken {
        key: yk_priv,
        touch: TouchPolicy::Always,
        pin_wait: Duration::ZERO,
        touch_wait: Duration::ZERO,
        never_touched: AtomicBool::new(false),
        asks_for_pin: AtomicBool::new(false),
        pins: std::sync::Mutex::new(Vec::new()),
        busy: AtomicBool::new(false),
        overlaps: AtomicUsize::new(0),
        signatures: AtomicUsize::new(0),
        touch_confirm_wait: Some(Duration::from_millis(200)),
        touch_confirms: AtomicUsize::new(0),
    });

    let up_sock = path("upstream.sock");
    let mut up_agent = Command::new("ssh-agent")
        .args(["-D", "-a"])
        .arg(&up_sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    eventually("upstream ssh-agent listens", || up_sock.exists()).await;

    // Dialog stays open (user never clicks Allow); records YKH_TOUCH_CONFIRM and pid.
    let confirm_script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$YKH_TOUCH_CONFIRM\" > '{dir}/touch_flag.'$$\nexec sleep 60\n",
        dir = dir.path().display()
    );
    std::fs::write(path("confirm-dialog"), confirm_script).unwrap();
    std::fs::set_permissions(
        path("confirm-dialog"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    let socket = path("agent.sock");
    let listener = agent::bind(&socket).unwrap();
    let settings = Settings {
        refuse: vec![Refuse::NoDialog],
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
        upstream: Upstream {
            source: Source::Socket(up_sock.clone()),
            confirm: Confirm::Always,
            touch_confirm: true,
            own_socket: Some(socket.clone()),
            confirm_dialog: Dialog::new(vec![
                path("confirm-dialog").to_string_lossy().into_owned(),
            ]),
        },
    };
    tokio::spawn(Agent::new(token.clone(), settings).serve(listener));

    run(Command::new("ssh-add")
        .arg(path("up_key"))
        .env("SSH_AUTH_SOCK", &socket))
    .await
    .expect("ssh-add forwards to upstream agent");

    // Signing succeeds purely via YubiKey touch while the confirm dialog stays open.
    std::fs::write(path("payload"), b"touch approved upstream").unwrap();
    run(Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", "test", "-f"])
        .arg(path("up_key.pub"))
        .arg(path("payload"))
        .env("SSH_AUTH_SOCK", &socket))
    .await
    .expect("upstream signing approved by YubiKey touch");

    assert_eq!(token.touch_confirms.load(Ordering::SeqCst), 1);
    assert_eq!(token.signatures.load(Ordering::SeqCst), 0);

    // The dialog received YKH_TOUCH_CONFIRM=1 and was closed by the agent after touch.
    let mut recorded = Vec::new();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(pid_str) = name.strip_prefix("touch_flag.") {
            let pid: u32 = pid_str.parse().unwrap();
            let flag = std::fs::read_to_string(entry.path()).unwrap();
            recorded.push((pid, flag.trim().to_owned()));
        }
    }
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].1, "1");
    let dialog_pid = recorded[0].0;
    eventually("confirm dialog closed after touch", || {
        !process_is_alive(dialog_pid)
    })
    .await;

    let _ = up_agent.kill().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn relayed_confirm_records_and_enforces_git_fetch_snooze() {
    use yubihelper::prompt::Text;
    use yubihelper::tags::{
        CLIENT_INFO_EXTENSION, CONFIRM_EXTENSION, encode_confirm_request, request_status,
    };
    use yubihelper::upstream::{Confirm, Source, Upstream};

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);

    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "yubikey-key", "-f"])
        .arg(path("yk_key")))
    .await
    .unwrap();
    let yk_priv = PrivateKey::read_openssh_file(&path("yk_key")).unwrap();
    std::fs::remove_file(path("yk_key")).unwrap();
    let token = Arc::new(SoftToken {
        key: yk_priv,
        touch: TouchPolicy::Always,
        pin_wait: Duration::ZERO,
        touch_wait: Duration::ZERO,
        never_touched: AtomicBool::new(false),
        asks_for_pin: AtomicBool::new(false),
        pins: std::sync::Mutex::new(Vec::new()),
        busy: AtomicBool::new(false),
        overlaps: AtomicUsize::new(0),
        signatures: AtomicUsize::new(0),
        touch_confirm_wait: None,
        touch_confirms: AtomicUsize::new(0),
    });

    // Stand-in dialog that clicks "Mute 15m" (exit 2) and logs every invocation.
    let script = format!(
        "#!/bin/sh\necho shown >> '{dir}/invocations'\nexit {snooze}\n",
        dir = dir.path().display(),
        snooze = agent::EXIT_SNOOZE
    );
    std::fs::write(path("confirm-dialog"), script).unwrap();
    std::fs::set_permissions(
        path("confirm-dialog"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    let socket = path("agent.sock");
    let listener = agent::bind(&socket).unwrap();
    let settings = Settings {
        refuse: vec![Refuse::NoDialog],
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
        upstream: Upstream {
            source: Source::Off,
            confirm: Confirm::Always,
            touch_confirm: false,
            own_socket: Some(socket.clone()),
            confirm_dialog: Dialog::new(vec![
                path("confirm-dialog").to_string_lossy().into_owned(),
            ]),
        },
    };
    tokio::spawn(Agent::new(token, settings).serve(listener));

    let chain: &[(u32, &str, &[&str])] = &[
        (
            300,
            "ssh",
            &[
                "/usr/bin/ssh",
                "git@git.example.com",
                "git-upload-pack 'team/demo/repo.git'",
            ],
        ),
        (200, "git", &["git", "fetch"]),
        (100, "ide-helper", &["/usr/bin/ide-helper"]),
    ];
    let text = Text {
        title: "SSH key: confirm".to_owned(),
        body: "Allow this signature?".to_owned(),
        mark: None,
        lang: Lang::En,
    };

    let mut client_info_msg = vec![SSH_AGENTC_EXTENSION];
    put_string(&mut client_info_msg, CLIENT_INFO_EXTENSION.as_bytes());
    client_info_msg.extend_from_slice(&(chain.len() as u32).to_be_bytes());
    for (pid, name, args) in chain {
        client_info_msg.extend_from_slice(&pid.to_be_bytes());
        put_string(&mut client_info_msg, name.as_bytes());
        client_info_msg.extend_from_slice(&(args.len() as u32).to_be_bytes());
        for arg in *args {
            put_string(&mut client_info_msg, arg.as_bytes());
        }
    }

    let mut confirm_msg = vec![SSH_AGENTC_EXTENSION];
    put_string(&mut confirm_msg, CONFIRM_EXTENSION.as_bytes());
    confirm_msg.extend_from_slice(&encode_confirm_request(&text));

    // First connection: dialog pops up, user clicks "Mute 15m" (exit 2).
    let mut c1 = RawClient {
        stream: tokio::net::UnixStream::connect(&socket).await.unwrap(),
    };
    assert_eq!(c1.request(&client_info_msg).await, SSH_AGENT_SUCCESS);
    assert_eq!(c1.request(&confirm_msg).await, SSH_AGENT_FAILURE);

    // Status shows the snooze is recorded for `ide-helper`.
    let sock_for_status = socket.clone();
    let status = tokio::task::spawn_blocking(move || request_status(&sock_for_status))
        .await
        .unwrap()
        .unwrap();
    assert!(
        status.contains("ide-helper"),
        "expected snooze in status: {status}"
    );

    // Second connection from the same caller: refused silently WITHOUT spawning the dialog.
    let mut c2 = RawClient {
        stream: tokio::net::UnixStream::connect(&socket).await.unwrap(),
    };
    assert_eq!(c2.request(&client_info_msg).await, SSH_AGENT_SUCCESS);
    assert_eq!(c2.request(&confirm_msg).await, SSH_AGENT_FAILURE);

    let invocations = std::fs::read_to_string(path("invocations")).unwrap();
    assert_eq!(
        invocations.lines().count(),
        1,
        "second confirm must be silently denied while snoozed: {invocations:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_user_certificate_shows_notice_once_until_renewed() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);

    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", KEY_COMMENT, "-f"])
        .arg(path("key")))
    .await
    .unwrap();
    run(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path("ca")))
    .await
    .unwrap();
    // Issue an already-expired user certificate for `key.pub`.
    run(Command::new("ssh-keygen").args([
        "-q",
        "-s",
        &path("ca").to_string_lossy(),
        "-I",
        "expired-test",
        "-n",
        "alice",
        "-V",
        "20200101000000:20200102000000",
        &path("key.pub").to_string_lossy(),
    ]))
    .await
    .unwrap();

    let key = PrivateKey::read_openssh_file(&path("key")).unwrap();
    std::fs::remove_file(path("key")).unwrap();
    let token = Arc::new(SoftToken {
        key,
        touch: TouchPolicy::Always,
        pin_wait: Duration::ZERO,
        touch_wait: Duration::ZERO,
        never_touched: AtomicBool::new(false),
        asks_for_pin: AtomicBool::new(false),
        pins: std::sync::Mutex::new(Vec::new()),
        busy: AtomicBool::new(false),
        overlaps: AtomicUsize::new(0),
        signatures: AtomicUsize::new(0),
        touch_confirm_wait: None,
        touch_confirms: AtomicUsize::new(0),
    });

    let script = format!(
        "#!/bin/sh\nprintf '%s\\n---\\n' \"$YKH_TEXT\" >> '{dir}/notices'\n",
        dir = dir.path().display()
    );
    std::fs::write(path("notice-dialog"), script).unwrap();
    std::fs::set_permissions(
        path("notice-dialog"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    let socket = path("agent.sock");
    let listener = agent::bind(&socket).unwrap();
    let settings = Settings {
        refuse: vec![Refuse::NoDialog],
        require_touch_always: false,
        deny: Vec::new(),
        dialog: None,
        pin: PinEntry::builtin(),
        touch_delay: Duration::ZERO,
        known_hosts: Vec::new(),
        ssh_configs: Vec::new(),
        certificates: vec![path("key-cert.pub")],
        auto_discover_certs: false,
        notice_dialog: Dialog::new(vec![path("notice-dialog").to_string_lossy().into_owned()]),
        resolve_with_ssh: false,
        lang: Lang::En,
        upstream: yubihelper::upstream::Upstream::off(),
    };
    tokio::spawn(Agent::new(token, settings).serve(listener));

    // Listing keys twice must only emit the expired-cert notice once.
    for _ in 0..2 {
        let out = run(Command::new("ssh-add")
            .arg("-L")
            .env("SSH_AUTH_SOCK", &socket))
        .await
        .unwrap();
        assert_eq!(
            out.lines().count(),
            1,
            "expired cert must not be offered: {out}"
        );
    }

    eventually("expired cert notice is written", || {
        path("notices").exists()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let notices = std::fs::read_to_string(path("notices")).unwrap();
    assert_eq!(
        notices.matches("User certificate has expired.").count(),
        1,
        "notice should fire exactly once per expired cert file: {notices}"
    );
    assert!(notices.contains("Cert:  alice"), "{notices}");
}
