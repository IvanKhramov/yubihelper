use std::ffi::OsString;
use std::io::{IsTerminal, Write};
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use ssh_key::PublicKey;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};

use yubihelper::agent::{self, Agent, Settings};
use yubihelper::config::{Config, PinDialog};
#[cfg(unix)]
use yubihelper::daemon::Fork;
use yubihelper::daemon::{self, Shell};
use yubihelper::doctor;
use yubihelper::i18n::Lang;
use yubihelper::install::{self, InstallOptions};
use yubihelper::pin::{self, PinCache, PinEntry, PinLife};
use yubihelper::platform;
use yubihelper::probe;
use yubihelper::prompt::{self, Dialog};
use yubihelper::tags;
use yubihelper::token::piv::{PivToken, slot_name};
#[cfg(windows)]
use yubihelper::tray::{self, TrayCallbacks};
use yubihelper::ui;
use yubihelper::update::{self, UpdateOptions};
use yubihelper::upstream::{self, Upstream};

/// SSH agent for YubiKey PIV keys with a touch prompt that shows who is asking.
#[derive(Debug, Parser)]
#[command(version)]
struct Cli {
    /// Configuration file. Default: ~/.config/yubihelper/config.toml, if present.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the agent. Takes the options of `ssh-agent`:
    /// `eval $(yubihelper agent)` starts it in the background.
    Agent(AgentOptions),
    /// Print the public keys found on the YubiKey in authorized_keys format.
    Keys,
    /// Check configuration, running agent, YubiKey slots, certificates and known_hosts.
    Doctor,
    /// Query live status of the running agent (keys, PIN cache TTL, snoozes, policy).
    Status {
        /// Agent socket or named pipe; overrides the configuration file.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Reload the configuration file of the running agent without restarting.
    Reload {
        /// Agent socket or named pipe; overrides the configuration file.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Drop cached PINs and active background-fetch snoozes on the running agent.
    Forget {
        /// Agent socket or named pipe; overrides the configuration file.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Check for and install the latest prebuilt release (verified by SHA-256).
    Update {
        /// Check whether a newer release is available without modifying anything.
        #[arg(long)]
        check: bool,
        /// Reinstall even if already on the target version.
        #[arg(long)]
        force: bool,
        /// Install a specific release tag (e.g. `v0.8.0`).
        #[arg(long = "tag", alias = "target-version", value_name = "TAG")]
        target_version: Option<String>,
        /// GitHub repository (`owner/repo`) to download releases from.
        #[arg(long, default_value = update::DEFAULT_REPO, hide = true)]
        repo: String,
        /// Agent socket or named pipe to stop/restart during Windows updates.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Install an idempotent OS autostart entry (systemd, LaunchAgent, or Task Scheduler).
    Install {
        /// Preview the planned changes without modifying the system.
        #[arg(long)]
        dry_run: bool,
        /// Custom socket or named pipe path for the installed service.
        #[arg(short = 'a', long, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// On Linux/WSL2, install `yubihelper bridge` with the given relay command.
        #[arg(long = "bridge", num_args = 1.., value_name = "COMMAND")]
        bridge_relay: Vec<OsString>,
    },
    /// Remove yubihelper's own OS autostart entry.
    Uninstall {
        /// Preview the planned removal without modifying the system.
        #[arg(long)]
        dry_run: bool,
        /// On Linux/WSL2, remove the bridge service instead of the native agent service.
        #[arg(long)]
        bridge: bool,
    },
    /// Print the mark of the calling ssh; for `Match exec` in ssh_config.
    Tag {
        /// Shown after the mark, for example the host name (`%h`).
        label: Option<String>,
        /// Agent socket; overrides the configuration file.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Print the mark even when the output is not a terminal.
        #[arg(long)]
        always: bool,
    },
    /// Bridge a Unix socket (e.g. inside WSL2) to a relay command such as
    /// `npiperelay.exe`, forwarding the real calling process chain to the host agent.
    #[cfg(unix)]
    Bridge {
        /// Local Unix socket path to listen on; overrides the configuration file.
        #[arg(short = 'a', long, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// Optional local Unix SSH agent (e.g. `~/.ssh/agent.sock`) whose ordinary
        /// keys are offered alongside the host YubiKey, with confirmation dialogs
        /// shown natively on the host desktop.
        #[arg(long, value_name = "PATH")]
        fallback_agent: Option<PathBuf>,
        /// When to ask for confirmation before signing with a `--fallback-agent` key.
        #[arg(long, value_enum)]
        confirm: Option<upstream::Confirm>,
        /// Relay command and arguments (e.g. `-- npiperelay.exe -ei -s //./pipe/yubihelper-agent`).
        #[arg(required = true, trailing_var_arg = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Show one of the program's own dialogs; the agent runs this.
    #[command(hide = true)]
    Dialog { kind: DialogKind },
    /// Hardware experiments.
    Probe {
        #[command(subcommand)]
        command: probe::Command,
    },
}

#[derive(Debug, clap::Args)]
struct AgentOptions {
    /// Socket or named pipe path; overrides the configuration file.
    #[arg(short = 'a', long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Print Bourne shell commands. Default on Unix, unless $SHELL looks like a csh.
    #[arg(short = 's', conflicts_with = "csh")]
    sh: bool,
    /// Print C shell commands.
    #[arg(short = 'c')]
    csh: bool,
    /// Stay in the foreground.
    #[arg(short = 'D')]
    foreground: bool,
    /// Stay in the foreground and log in detail.
    #[arg(short = 'd')]
    debug: bool,
    /// Stop the agent named by $SSH_AGENT_PID.
    #[arg(short = 'k', conflicts_with_all = ["foreground", "debug", "command"])]
    kill: bool,
    /// How long the PIN stays in memory: seconds, a span such as 8h or
    /// 1h30m, or `forever`. Overrides `pin_cache_ttl` of the configuration
    /// file.
    #[arg(short = 't', value_name = "LIFE", value_parser = PinLife::parse)]
    life: Option<PinLife>,
    /// Accepted for compatibility with `ssh-agent`; has no effect.
    #[arg(short = 'E', value_name = "HASH", hide = true)]
    fingerprint_hash: Option<String>,
    /// Internal flag used when spawning the detached background agent on Windows.
    #[cfg(windows)]
    #[arg(long, hide = true)]
    background_child: bool,
    /// Disable the Windows system tray icon.
    #[cfg(windows)]
    #[arg(long)]
    no_tray: bool,
    /// Run this command with the agent in its environment; the agent stops
    /// when the command ends.
    #[arg(trailing_var_arg = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum DialogKind {
    Touch,
    Pin,
    Confirm,
    Notice,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let debug = matches!(&cli.command, Command::Agent(options) if options.debug);
    env_logger::Builder::new()
        .filter_level(if debug {
            log::LevelFilter::Debug
        } else {
            log::LevelFilter::Info
        })
        // The device library reports every connection it makes; what goes
        // wrong there is reported by this program in its own words.
        .filter_module("yubikey", log::LevelFilter::Off)
        .parse_default_env()
        .init();
    // The limits set here pass on to a command the agent is asked to run,
    // and that command is not ours to restrict: there the agent protects
    // itself once it is a process of its own.
    let runs_command = matches!(&cli.command, Command::Agent(o) if !o.command.is_empty());
    if !runs_command {
        platform::protect_memory().context("protecting the process memory")?;
    }
    let config = Config::load(cli.config.as_deref())?;
    match cli.command {
        Command::Agent(options) => run_agent(&config, cli.config.as_deref(), options),
        Command::Keys => print_keys(&config),
        Command::Doctor => run_doctor(&config, cli.config.as_deref()),
        Command::Status { socket } => {
            let path = socket.unwrap_or_else(|| config.socket_path());
            let status = tags::request_status(&path)
                .with_context(|| format!("querying agent status at {}", path.display()))?;
            print!("{status}");
            Ok(())
        }
        Command::Reload { socket } => {
            let path = socket.unwrap_or_else(|| config.socket_path());
            let reply = tags::request_reload(&path)
                .with_context(|| format!("reloading agent at {}", path.display()))?;
            println!("{reply}");
            if reply.starts_with("error:") {
                anyhow::bail!("{reply}");
            }
            Ok(())
        }
        Command::Forget { socket } => {
            let path = socket.unwrap_or_else(|| config.socket_path());
            tags::request_forget(&path)
                .with_context(|| format!("clearing cached PIN at {}", path.display()))?;
            println!("cached PINs and active snoozes cleared");
            Ok(())
        }
        Command::Update {
            check,
            force,
            target_version,
            repo,
            socket,
        } => {
            let output = update::run(&UpdateOptions {
                check_only: check,
                force,
                version: target_version,
                repo,
                socket: socket.unwrap_or_else(|| config.socket_path()),
            })?;
            print!("{output}");
            Ok(())
        }
        Command::Install {
            dry_run,
            socket,
            bridge_relay,
        } => {
            let output = install::install(&InstallOptions {
                dry_run,
                socket,
                bridge_relay,
            })?;
            print!("{output}");
            Ok(())
        }
        Command::Uninstall { dry_run, bridge } => {
            let output = install::uninstall(dry_run, bridge)?;
            print!("{output}");
            Ok(())
        }
        Command::Dialog { kind } => std::process::exit(show_dialog(kind)),
        Command::Tag {
            label,
            socket,
            always,
        } => {
            print_mark(
                &socket.unwrap_or_else(|| config.socket_path()),
                label.as_deref(),
                always,
            );
            Ok(())
        }
        #[cfg(unix)]
        Command::Bridge {
            socket,
            fallback_agent,
            confirm,
            command,
        } => run_bridge(&config, socket, fallback_agent, confirm, command),
        Command::Probe { command } => probe::run(command, config.serial),
    }
}

fn token(config: &Config, life: Option<PinLife>) -> anyhow::Result<PivToken> {
    let ttl = match life {
        Some(life) => life.ttl(),
        None => config.pin_cache_ttl(),
    };
    Ok(PivToken::new_multi(
        config.allowed_serials().as_deref(),
        config.slots.as_deref(),
        PinCache::new(ttl),
    )?
    .with_touch_confirm_slot(config.upstream.touch_confirm_slot.as_deref())?)
}

fn print_keys(config: &Config) -> anyhow::Result<()> {
    let keys = token(config, None)?.slot_keys()?;
    if keys.is_empty() {
        eprintln!("no PIV slot with a certificate and a supported key was found");
    }
    for key in keys {
        println!(
            "# slot {}: touch {:?}, PIN {:?}",
            slot_name(key.slot),
            key.touch,
            key.pin_policy
        );
        println!("{}", PublicKey::new(key.key, key.comment).to_openssh()?);
    }
    Ok(())
}

fn run_doctor(config: &Config, config_path: Option<&Path>) -> anyhow::Result<()> {
    print!("{}", doctor::report(config, config_path));
    Ok(())
}

/// Shows the dialog described by the environment and returns the exit status
/// that tells the agent how it ended.
fn show_dialog(kind: DialogKind) -> i32 {
    const FAILED: i32 = 3;
    let text = |name: &str| std::env::var(name).unwrap_or_default();
    let mark = Some(text("YKH_MARK")).filter(|mark| !mark.is_empty());
    let view = ui::View {
        title: text("YKH_TITLE"),
        kind: match kind {
            DialogKind::Touch => ui::Kind::Touch,
            DialogKind::Pin => ui::Kind::Pin,
            DialogKind::Confirm => ui::Kind::Confirm,
            DialogKind::Notice => ui::Kind::Notice,
        },
        // The mark is drawn large on its own; its line in the text is for
        // dialogs that cannot do that.
        body: prompt::Text::without_mark_line(
            &text("YKH_TEXT"),
            mark.as_deref().unwrap_or_default(),
        ),
        mark,
        // The language of the text when the agent names it; a dialog started
        // by hand goes by its own environment.
        lang: Lang::from_locale(&text("YKH_LANG")).unwrap_or_else(Lang::from_env),
        touch_confirm: text("YKH_TOUCH_CONFIRM") == "1",
    };
    match ui::run(&text("YKH_TITLE"), view) {
        Ok(ui::Outcome::Pin(pin)) => {
            #[cfg(unix)]
            let written = std::io::stdout()
                .as_fd()
                .try_clone_to_owned()
                .map(std::fs::File::from)
                .and_then(|mut out| out.write_all(pin.as_bytes()));
            #[cfg(windows)]
            let written = {
                let mut out = std::io::stdout().lock();
                out.write_all(pin.as_bytes()).and_then(|()| out.flush())
            };
            if written.is_ok() { 0 } else { FAILED }
        }
        Ok(ui::Outcome::Allowed) => 0,
        // For the touch and notice dialogs leaving is all there is to say.
        Ok(ui::Outcome::Cancelled) => match kind {
            DialogKind::Touch | DialogKind::Notice => 0,
            DialogKind::Pin | DialogKind::Confirm => pin::EXIT_CANCELLED,
        },
        Ok(ui::Outcome::Snoozed) => agent::EXIT_SNOOZE,
        Err(e) => {
            eprintln!("yubihelper: the dialog could not be shown: {e}");
            FAILED
        }
    }
}

/// Never fails: `ssh` goes on whether or not there is a mark to show.
fn print_mark(socket: &Path, label: Option<&str>, always: bool) {
    // Without a terminal nobody would see the mark; asking for it would
    // only make the dialog show emoji there is nothing to compare with.
    if !always && !std::io::stderr().is_terminal() {
        return;
    }
    match tags::request(socket) {
        // The configuration may be read more than once: print the mark once.
        Ok((mark, true)) => match label {
            Some(label) => eprintln!("yubihelper: {mark}  {label}"),
            None => eprintln!("yubihelper: {mark}"),
        },
        Ok((_, false)) => {}
        Err(e) => log::debug!("no mark from the agent at {}: {e}", socket.display()),
    }
}

fn agent_settings(config: &Config, lang: Lang, own_socket: Option<PathBuf>) -> Settings {
    Settings {
        refuse: config.policy.refuse.clone(),
        require_touch_always: config.policy.require_touch_always,
        deny: config.policy.deny.clone(),
        dialog: Dialog::new(config.dialog.command.clone()),
        pin: match config.dialog.pin {
            PinDialog::Builtin => PinEntry::builtin(),
            PinDialog::Pinentry => PinEntry::Pinentry,
        },
        touch_delay: Duration::from_millis(config.dialog.touch_delay_ms),
        known_hosts: config.known_hosts(),
        ssh_configs: config.ssh_configs(),
        certificates: config.certificates(),
        auto_discover_certs: true,
        notice_dialog: (!config.dialog.command.is_empty())
            .then(Dialog::builtin_notice)
            .flatten(),
        resolve_with_ssh: config.hosts.resolve_with_ssh,
        lang,
        upstream: Upstream {
            source: config.upstream_source(),
            confirm: config.upstream.confirm,
            touch_confirm: config.upstream.touch_confirm,
            own_socket,
            confirm_dialog: Dialog::builtin_confirm(),
        },
    }
}

fn make_reloader(
    config_path: Option<&Path>,
    lang: Lang,
    own_socket: PathBuf,
) -> Arc<dyn Fn() -> Result<Settings, String> + Send + Sync> {
    let path = config_path.map(Path::to_path_buf);
    Arc::new(move || {
        let cfg = Config::load(path.as_deref()).map_err(|e| format!("{e:#}"))?;
        Ok(agent_settings(&cfg, lang, Some(own_socket.clone())))
    })
}

fn previous_auth_sock(own_socket: &Path) -> Option<PathBuf> {
    let current = std::env::var_os("SSH_AUTH_SOCK").filter(|v| !v.is_empty())?;
    let path = PathBuf::from(current);
    let norm = platform::normalize_socket_path(&path).unwrap_or_else(|_| path.clone());
    (norm != own_socket).then_some(path)
}

#[cfg(unix)]
fn run_agent(
    config: &Config,
    config_path: Option<&Path>,
    options: AgentOptions,
) -> anyhow::Result<()> {
    let shell = if options.csh {
        Shell::Csh
    } else if options.sh {
        Shell::Sh
    } else {
        Shell::detect(std::env::var_os("SHELL").as_deref())
    };
    if options.kill {
        return kill_agent(shell);
    }
    // In the background the agent leaves the directory it was started in:
    // the path it announces and removes in the end must not depend on that.
    let path =
        platform::normalize_socket_path(&options.socket.unwrap_or_else(|| config.socket_path()))
            .context("resolving the socket path")?;
    let prev_sock = previous_auth_sock(&path);
    // The language of the terminal the agent is started from.
    let lang = Lang::from_env();
    let agent = Agent::new_with_reloader(
        Arc::new(token(config, options.life)?.with_language(lang)),
        agent_settings(config, lang, Some(path.clone())),
        Some(make_reloader(config_path, lang, path.clone())),
    );
    let for_lock = agent.clone();
    platform::watch_session_lock(Arc::new(move || for_lock.lock_session()));
    // Starting twice gives the same agent: a shell profile can start it
    // without asking whether another shell already has. A foreground agent
    // is what its supervisor watches, so there a second one is an error.
    if !options.foreground
        && !options.debug
        && let Some(Ok(pid)) = agent::running(&path)
    {
        if options.command.is_empty() {
            print!(
                "{}",
                shell.start_commands_with_other(&path, pid, prev_sock.as_deref())
            );
            return Ok(());
        }
        let mut cmd = std::process::Command::new(&options.command[0]);
        cmd.args(&options.command[1..])
            .env("SSH_AUTH_SOCK", &path)
            .env("SSH_AGENT_PID", pid.to_string());
        if let Some(prev) = &prev_sock {
            cmd.env(upstream::OTHER_AGENT_VARIABLE, prev);
        }
        let error = cmd.exec();
        return Err(error).with_context(|| format!("running {}", options.command[0].display()));
    }
    // Everything that can fail for a reason the user should read about
    // happens before the agent leaves the terminal.
    let listener = agent::bind_std(&path).with_context(|| format!("binding {}", path.display()))?;
    let socket_file =
        agent::SocketFile::at(&path).with_context(|| format!("looking at {}", path.display()))?;

    let mut watched_parent = None;
    if !options.command.is_empty() {
        // As ssh-agent does: this process becomes the command, the agent is
        // its child and stops when the command is gone.
        let parent = std::process::id();
        match daemon::fork().context("starting the agent process")? {
            Fork::Parent { child } => {
                drop(listener);
                let mut cmd = std::process::Command::new(&options.command[0]);
                cmd.args(&options.command[1..])
                    .env("SSH_AUTH_SOCK", &path)
                    .env("SSH_AGENT_PID", child.to_string());
                if let Some(prev) = &prev_sock {
                    cmd.env(upstream::OTHER_AGENT_VARIABLE, prev);
                }
                let error = cmd.exec();
                let _ = daemon::terminate(child);
                return Err(error)
                    .with_context(|| format!("running {}", options.command[0].display()));
            }
            Fork::Child => {
                platform::protect_memory().context("protecting the process memory")?;
                daemon::detach().context("detaching from the terminal")?;
                watched_parent = Some(parent);
            }
        }
    } else if options.foreground || options.debug {
        print!(
            "{}",
            shell.start_commands_with_other(&path, std::process::id(), prev_sock.as_deref())
        );
        std::io::stdout().flush()?;
    } else {
        match daemon::fork().context("going to the background")? {
            Fork::Parent { child } => {
                print!(
                    "{}",
                    shell.start_commands_with_other(&path, child, prev_sock.as_deref())
                );
                std::io::stdout().flush()?;
                // The socket and its file are the child's now.
                std::process::exit(0);
            }
            Fork::Child => daemon::detach().context("detaching from the terminal")?,
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(async {
        let listener = agent::listen(listener)?;
        log::info!("listening on {}", path.display());
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut hangup = signal(SignalKind::hangup())?;
        let reload_agent = agent.clone();
        let orphaned = async {
            match watched_parent {
                Some(parent) => {
                    while daemon::parent() == parent {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
                None => std::future::pending().await,
            }
        };
        let serve = agent.serve(listener);
        tokio::pin!(serve);
        tokio::pin!(orphaned);
        let result = loop {
            tokio::select! {
                result = &mut serve => break result.context("serving"),
                _ = terminate.recv() => break Ok(()),
                _ = interrupt.recv() => break Ok(()),
                _ = hangup.recv() => {
                    match reload_agent.reload() {
                        Ok(msg) => log::info!("SIGHUP: {msg}"),
                        Err(e) => log::warn!("SIGHUP reload failed, keeping previous config: {e}"),
                    }
                }
                () = &mut orphaned => break Ok(()),
            }
        };
        socket_file.remove(&path);
        result
    });
    // A signature may still be waiting for a touch on a blocking thread.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

#[cfg(unix)]
fn run_bridge(
    config: &Config,
    socket: Option<PathBuf>,
    fallback_agent: Option<PathBuf>,
    confirm: Option<upstream::Confirm>,
    command: Vec<OsString>,
) -> anyhow::Result<()> {
    let path = platform::normalize_socket_path(&socket.unwrap_or_else(|| config.socket_path()))
        .context("resolving the bridge socket path")?;
    let listener = agent::bind_std(&path).with_context(|| format!("binding {}", path.display()))?;
    let socket_file =
        agent::SocketFile::at(&path).with_context(|| format!("looking at {}", path.display()))?;
    let fallback_agent = fallback_agent.map(|p| match p.strip_prefix("~") {
        Ok(rest) => platform::home_dir().join(rest),
        Err(_) => p,
    });
    let bridge_opts = Arc::new(agent::BridgeOptions {
        relay: command,
        fallback_agent,
        confirm: confirm.unwrap_or(config.upstream.confirm),
        known_hosts: config.known_hosts(),
        ssh_configs: config.ssh_configs(),
        resolve_with_ssh: config.hosts.resolve_with_ssh,
        lang: Lang::from_env(),
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(async {
        let listener = agent::listen(listener)?;
        log::info!("bridge listening on {}", path.display());
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut hangup = signal(SignalKind::hangup())?;
        let result = tokio::select! {
            result = agent::serve_bridge(listener, bridge_opts) => result.context("bridging"),
            _ = terminate.recv() => Ok(()),
            _ = interrupt.recv() => Ok(()),
            _ = hangup.recv() => Ok(()),
        };
        socket_file.remove(&path);
        result
    });
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

#[cfg(windows)]
fn run_agent(
    config: &Config,
    config_path: Option<&Path>,
    options: AgentOptions,
) -> anyhow::Result<()> {
    let shell = if options.csh {
        Shell::Csh
    } else if options.sh {
        Shell::Sh
    } else {
        Shell::detect(std::env::var_os("SHELL").as_deref())
    };
    if options.kill {
        return kill_agent(shell);
    }
    let path =
        platform::normalize_socket_path(&options.socket.unwrap_or_else(|| config.socket_path()))
            .context("resolving the named pipe path")?;

    let prev_sock = previous_auth_sock(&path);
    if !options.foreground
        && !options.debug
        && let Some(Ok(pid)) = agent::running(&path)
    {
        if options.command.is_empty() {
            print!(
                "{}",
                shell.start_commands_with_other(&path, pid, prev_sock.as_deref())
            );
            return Ok(());
        }
        let mut cmd = std::process::Command::new(&options.command[0]);
        cmd.args(&options.command[1..])
            .env("SSH_AUTH_SOCK", &path)
            .env("SSH_AGENT_PID", pid.to_string());
        if let Some(prev) = &prev_sock {
            cmd.env(upstream::OTHER_AGENT_VARIABLE, prev);
        }
        let status = cmd
            .status()
            .with_context(|| format!("running {}", options.command[0].display()))?;
        std::process::exit(status.code().unwrap_or(1));
    }

    if !options.command.is_empty() {
        let child_pid = spawn_background_windows_agent(config_path, &path, options.life)?;
        let mut cmd = std::process::Command::new(&options.command[0]);
        cmd.args(&options.command[1..])
            .env("SSH_AUTH_SOCK", &path)
            .env("SSH_AGENT_PID", child_pid.to_string());
        if let Some(prev) = &prev_sock {
            cmd.env(upstream::OTHER_AGENT_VARIABLE, prev);
        }
        let status = cmd.status();
        let _ = daemon::terminate(child_pid);
        let status = status.with_context(|| format!("running {}", options.command[0].display()))?;
        std::process::exit(status.code().unwrap_or(1));
    }

    if !options.foreground && !options.debug {
        let pid = spawn_background_windows_agent(config_path, &path, options.life)?;
        print!(
            "{}",
            shell.start_commands_with_other(&path, pid, prev_sock.as_deref())
        );
        std::io::stdout().flush()?;
        return Ok(());
    }

    let lang = Lang::from_env();
    let agent = Agent::new_with_reloader(
        Arc::new(token(config, options.life)?.with_language(lang)),
        agent_settings(config, lang, Some(path.clone())),
        Some(make_reloader(config_path, lang, path.clone())),
    );
    let for_lock = agent.clone();
    platform::watch_session_lock(Arc::new(move || for_lock.lock_session()));
    let shutdown = tokio_util::sync::CancellationToken::new();
    if !options.no_tray {
        let on_forget_agent = agent.clone();
        let on_reload_agent = agent.clone();
        let on_quit_token = shutdown.clone();
        tray::start(TrayCallbacks {
            on_forget: Arc::new(move || on_forget_agent.lock_session()),
            on_reload: Arc::new(move || {
                if let Err(e) = on_reload_agent.reload() {
                    log::warn!("tray reload failed: {e}");
                }
            }),
            on_quit: Arc::new(move || on_quit_token.cancel()),
        });
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(async {
        let listener = agent::bind(&path).with_context(|| format!("binding {}", path.display()))?;
        if !options.background_child {
            print!("{}", shell.start_commands(&path, std::process::id()));
            std::io::stdout().flush()?;
        }
        log::info!("listening on {}", path.display());
        tokio::select! {
            result = agent.serve(listener) => result.context("serving"),
            _ = tokio::signal::ctrl_c() => Ok(()),
            _ = shutdown.cancelled() => Ok(()),
        }
    });
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

/// Spawns a detached, windowless background agent on Windows and waits until
/// it accepts connections on `path` (or exits with an error).
#[cfg(windows)]
fn spawn_background_windows_agent(
    config_path: Option<&Path>,
    path: &Path,
    life: Option<PinLife>,
) -> anyhow::Result<u32> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command as Process, Stdio};
    use windows_sys::Win32::Foundation::{
        GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        SetHandleInformation,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    if let Some(Err(e)) = agent::running(path) {
        anyhow::bail!("another agent is listening on {}: {e}", path.display());
    }

    let exe = std::env::current_exe().context("locating yubihelper executable")?;
    let mut command = Process::new(exe);
    if let Some(config_path) = config_path {
        command.arg("--config").arg(config_path);
    }
    command
        .args(["agent", "-D", "--background-child", "--socket"])
        .arg(path);
    if let Some(life) = life {
        let text = match life {
            PinLife::Forever => "forever".to_owned(),
            PinLife::For(duration) => duration.as_secs().to_string(),
        };
        command.args(["-t", &text]);
    }

    // Temporarily clear `HANDLE_FLAG_INHERIT` on this process's standard
    // handles so the background daemon does not keep the caller's piped
    // stdout/stderr open after we exit (e.g. `yubihelper agent | iex`).
    struct UninheritStdHandles(Vec<(HANDLE, u32)>);
    impl UninheritStdHandles {
        fn clear() -> Self {
            let mut saved = Vec::new();
            for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                // SAFETY: `GetStdHandle` / `GetHandleInformation` / `SetHandleInformation`
                // operate on standard handles owned by this process.
                unsafe {
                    let handle = GetStdHandle(which);
                    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                        continue;
                    }
                    let mut flags = 0u32;
                    if GetHandleInformation(handle, &raw mut flags) != 0
                        && (flags & HANDLE_FLAG_INHERIT) != 0
                        && SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) != 0
                    {
                        saved.push((handle, flags & HANDLE_FLAG_INHERIT));
                    }
                }
            }
            Self(saved)
        }
    }
    impl Drop for UninheritStdHandles {
        fn drop(&mut self) {
            for &(handle, flags) in &self.0 {
                // SAFETY: restores the exact inherit bit saved above.
                unsafe {
                    SetHandleInformation(handle, HANDLE_FLAG_INHERIT, flags);
                }
            }
        }
    }

    let mut child = {
        let _guard = UninheritStdHandles::clear();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .context("starting the background agent")?
    };

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Some(Ok(pid)) = agent::running(path) {
            return Ok(pid);
        }
        if let Some(status) = child.try_wait().context("checking the background agent")? {
            anyhow::bail!("background agent exited with {status}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
    anyhow::bail!("timed out waiting for agent on {}", path.display());
}

/// `ssh-agent -k`: stops the agent the environment names.
fn kill_agent(shell: Shell) -> anyhow::Result<()> {
    let pid = std::env::var("SSH_AGENT_PID")
        .ok()
        .context("SSH_AGENT_PID not set, cannot kill agent")?;
    let pid: u32 = pid
        .parse()
        .ok()
        .filter(|&pid| pid > 1)
        .with_context(|| format!("SSH_AGENT_PID=\"{pid}\", which is not a good PID"))?;
    daemon::terminate(pid).with_context(|| format!("stopping the process {pid}"))?;
    print!("{}", shell.kill_commands(pid));
    Ok(())
}
