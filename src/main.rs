use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand};
use ssh_key::PublicKey;
use tokio::signal::unix::{SignalKind, signal};

use yubikey_helper::agent::{self, Agent, Settings};
use yubikey_helper::config::Config;
use yubikey_helper::pin::PinCache;
use yubikey_helper::platform;
use yubikey_helper::probe;
use yubikey_helper::prompt::Dialog;
use yubikey_helper::token::piv::{PivToken, slot_name};

/// SSH agent for YubiKey PIV keys with a touch prompt that shows who is asking.
#[derive(Debug, Parser)]
#[command(version)]
struct Cli {
    /// Configuration file. Default: ~/.config/yubikey-helper/config.toml, if present.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the agent.
    Agent {
        /// Socket path; overrides the configuration file.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Print the public keys found on the YubiKey in authorized_keys format.
    Keys,
    /// Hardware experiments.
    Probe {
        #[command(subcommand)]
        command: probe::Command,
    },
}

fn main() -> anyhow::Result<()> {
    env_logger::Builder::new()
        .filter_level(log::LevelFilter::Info)
        // The device library reports every connection it makes; what goes
        // wrong there is reported by this program in its own words.
        .filter_module("yubikey", log::LevelFilter::Off)
        .parse_default_env()
        .init();
    let cli = Cli::parse();
    platform::protect_memory().context("protecting the process memory")?;
    let config = Config::load(cli.config.as_deref())?;
    match cli.command {
        Command::Agent { socket } => run_agent(&config, socket),
        Command::Keys => print_keys(&config),
        Command::Probe { command } => probe::run(command, config.serial),
    }
}

fn token(config: &Config) -> anyhow::Result<PivToken> {
    Ok(PivToken::new(
        config.serial,
        config.slots.as_deref(),
        PinCache::new(config.pin_cache_ttl()),
    )?)
}

fn print_keys(config: &Config) -> anyhow::Result<()> {
    let keys = token(config)?.slot_keys()?;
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

fn run_agent(config: &Config, socket: Option<PathBuf>) -> anyhow::Result<()> {
    let path = socket.unwrap_or_else(|| config.socket_path());
    let settings = Settings {
        dialog: Dialog::new(config.dialog.command.clone()),
        touch_delay: Duration::from_millis(config.dialog.touch_delay_ms),
        known_hosts: config.known_hosts(),
        resolve_with_ssh: config.hosts.resolve_with_ssh,
    };
    let agent = Agent::new(Arc::new(token(config)?), settings);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(async {
        let listener = agent::bind(&path).with_context(|| format!("binding {}", path.display()))?;
        log::info!("listening on {}", path.display());
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let result = tokio::select! {
            result = agent.serve(listener) => result.context("serving"),
            _ = terminate.recv() => Ok(()),
            _ = interrupt.recv() => Ok(()),
        };
        let _ = std::fs::remove_file(&path);
        result
    });
    // A signature may still be waiting for a touch on a blocking thread.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}
