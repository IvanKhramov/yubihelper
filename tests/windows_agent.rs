//! End-to-end checks for the Windows named pipe transport and CLI lifecycle.
#![cfg(windows)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use signature::Signer;
use ssh_agent_lib::proto::{PublicCredential, Request, Response, SignRequest};
use ssh_agent_lib::ssh_encoding::{Decode, Encode};
use ssh_key::public::KeyData;
use ssh_key::{PrivateKey, Signature};
use yubihelper::agent::{self, Agent, Settings};
use yubihelper::i18n::Lang;
use yubihelper::pin::PinEntry;
use yubihelper::token::{Attendant, KeyInfo, Stage, Token, TokenError, TouchPolicy};

const BIN: &str = env!("CARGO_BIN_EXE_yubihelper");

struct SoftToken {
    key: PrivateKey,
}

impl Token for SoftToken {
    fn keys(&self) -> Result<Vec<KeyInfo>, TokenError> {
        Ok(vec![KeyInfo {
            key: self.key.public_key().key_data().clone(),
            comment: "windows test key".to_string(),
            touch: TouchPolicy::Never,
        }])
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
        if !attendant.proceed(Stage::Touch) {
            return Err(TokenError::Abandoned);
        }
        self.key
            .try_sign(data)
            .map_err(|e| TokenError::Device(e.to_string()))
    }
}

fn send_request(pipe: &Path, request: &Request) -> Response {
    let mut stream = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pipe)
        .expect("connect to named pipe");
    let mut payload = Vec::new();
    request.encode(&mut payload).unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn named_pipe_lists_keys_and_signs() {
    let key = PrivateKey::random(&mut rand::rngs::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
    let public = key.public_key().key_data().clone();
    let token = Arc::new(SoftToken { key });
    let pipe = PathBuf::from(format!(
        r"\\.\pipe\yubihelper-win-sign-{}",
        std::process::id()
    ));
    let listener = agent::bind(&pipe).unwrap();
    let agent = Agent::new(
        token,
        Settings {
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
        },
    );
    let server = tokio::spawn(agent.serve(listener));

    let pipe_for_client = pipe.clone();
    let public_for_client = public.clone();
    tokio::task::spawn_blocking(move || {
        match send_request(&pipe_for_client, &Request::RequestIdentities) {
            Response::IdentitiesAnswer(ids) => {
                assert_eq!(ids.len(), 1);
                assert_eq!(
                    ids[0].credential,
                    PublicCredential::Key(public_for_client.clone())
                );
            }
            other => panic!("unexpected identities answer: {other:?}"),
        }
        let data = b"hello over windows named pipe".to_vec();
        let sign = Request::SignRequest(SignRequest {
            credential: PublicCredential::Key(public_for_client.clone()),
            data: data.clone(),
            flags: 0,
        });
        match send_request(&pipe_for_client, &sign) {
            Response::SignResponse(signature) => {
                use signature::Verifier;
                public_for_client
                    .verify(&data, &signature)
                    .expect("signature verifies");
            }
            other => panic!("unexpected sign response: {other:?}"),
        }
    })
    .await
    .unwrap();

    server.abort();
}

#[test]
fn background_agent_starts_reports_pid_and_stops() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "").unwrap();
    let pipe = format!(r"\\.\pipe\yubihelper-win-cli-{}", std::process::id());

    let output = Command::new(BIN)
        .arg("--config")
        .arg(&config)
        .args(["agent", "-a", &pipe])
        .env_remove("SHELL")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_AGENT_PID")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stdout.contains(&pipe), "{stdout}");
    let pid: u32 = stdout
        .lines()
        .find_map(|line| line.strip_prefix("$env:SSH_AGENT_PID = '"))
        .and_then(|rest| rest.split('\'').next())
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("no agent pid in {stdout:?}"));

    struct StopOnDrop(u32);
    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            let _ = yubihelper::daemon::terminate(self.0);
        }
    }
    let _guard = StopOnDrop(pid);

    // Starting a second time returns the same running agent.
    let second = Command::new(BIN)
        .arg("--config")
        .arg(&config)
        .args(["agent", "-a", &pipe])
        .env_remove("SHELL")
        .output()
        .unwrap();
    assert!(second.status.success());
    assert_eq!(String::from_utf8_lossy(&second.stdout), stdout);

    let killed = Command::new(BIN)
        .arg("--config")
        .arg(&config)
        .args(["agent", "-k"])
        .env_remove("SHELL")
        .env("SSH_AGENT_PID", pid.to_string())
        .output()
        .unwrap();
    assert!(
        killed.status.success(),
        "{}",
        String::from_utf8_lossy(&killed.stderr)
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while agent::running(Path::new(&pipe)).is_some() {
        assert!(Instant::now() < deadline, "agent did not stop");
        std::thread::sleep(Duration::from_millis(25));
    }
}
