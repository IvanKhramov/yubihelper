# yubikey-helper

An SSH agent for keys in the PIV applet of a YubiKey. When a signature needs a
touch, it shows a dialog that says who is asking and where the login goes:

```
Коснись ключа, чтобы разрешить подпись.
На касание около 14 с. После «Отмены» ключ занят, пока это время не выйдет.

Кто:  ssh db (pid 41202)
      ← bash (pid 40977)
Куда: root@db.example.com
      host key SHA256:… есть в known_hosts
Ключ: YubiKey #12345678 PIV 9a (SHA256:…)
```

Touching the key approves the request and the dialog disappears by itself. The
only button is "Отмена". There is nothing to click to approve: a click can be
made by malware, a touch cannot.

It replaces `ssh-add -c -s libykcs11.so`, where every signature takes a click
in askpass and then a touch, twice for a login through a jump host.

## How it works

- The agent talks to the PIV applet directly over PC/SC. `ssh-agent` and
  `libykcs11` are not involved.
- "Кто" is the process on the other end of the agent socket and its parents.
- "Куда" comes from the data being signed and from the `session-bind@openssh.com`
  message, not from the command line: the signature is only valid for that
  user and that server. The server is named by looking its host key up in
  `known_hosts`; with `HashKnownHosts yes` the names from the command line and
  from `ssh -G` are checked against the hashes. A server with a host
  certificate is named by the certificate's principals, if the certificate is
  valid and its authority is a `@cert-authority` in `known_hosts`.
- Through a forwarded agent the host in the middle relays the requests. The
  dialog says so, and names the destination only when the signed data itself
  carries the host key; what the relaying host merely claims is not shown.
- The device is opened for each operation. The PIN check and the signature are
  one PC/SC transaction that ends with a card reset: no other program can use
  the key between the two, and the verified PIN does not stay behind. The PIN
  is only sent to the device whose serial number it was entered for.
- The PIN stays in the agent's memory for `pin_cache_ttl` and is wiped
  afterwards. The process allows no core files and, on Linux, cannot be traced
  or have its memory read by other processes of the same user. Its memory is
  not locked against swapping.
- A request ends in one of three ways: the key is touched, the dialog is
  dismissed, or the client goes away (Ctrl-C in `ssh`). In the last two cases
  the client is refused at once.

Read the dialog before touching. If the key blinks and there is no dialog, do
not touch it: something is using the key behind the agent's back.

## Build

Needs Rust, `pkg-config` and the PC/SC development files:

```sh
sudo apt install pkg-config libpcsclite-dev
cargo install --path .
```

At run time: `pcscd`, a `pinentry` program (`pinentry-gnome3` on GNOME) and
`zenity` for the dialog.

## Run

```sh
yubikey-helper keys     # public keys found on the YubiKey, for authorized_keys
yubikey-helper agent    # listens on $XDG_RUNTIME_DIR/yubikey-helper/agent.sock
```

As a service of the graphical session:

```sh
install -Dm644 dist/yubikey-helper.service ~/.config/systemd/user/yubikey-helper.service
systemctl --user enable --now yubikey-helper.service
```

Point `ssh` at the agent in `~/.ssh/config`. This works no matter which agent
the desktop puts into `SSH_AUTH_SOCK`:

```
Host *
    IdentityAgent ${XDG_RUNTIME_DIR}/yubikey-helper/agent.sock
```

`ssh-add` and `ssh-keygen -Y sign` only look at `SSH_AUTH_SOCK`; set it to the
same path to use them with this agent. `ssh-add -D` makes the agent forget the
PIN and read the slots again; do that after changing keys or the PIN with
another tool. A remembered PIN that is no longer right costs one PIN retry.

## Configuration

`~/.config/yubikey-helper/config.toml`, every key is optional:

```toml
socket = "~/.yubikey-helper/agent.sock"
serial = 12345678        # which YubiKey, when several are connected
slots = ["9a"]           # default: every slot that has a certificate
pin_cache_ttl = 3600     # seconds since the PIN was typed; absent: until exit or `ssh-add -D`; 0: ask every time

[dialog]
# The process must stay alive while the dialog is shown and exit by itself only
# when the user dismisses it. {title} and {text} are substituted; the same
# values are in the YKH_TITLE and YKH_TEXT environment variables.
command = ["zenity", "--info", "--no-markup", "--title={title}", "--text={text}", "--ok-label=Отмена"]
touch_delay_ms = 250     # for keys with the "cached" touch policy

[hosts]
known_hosts = ["~/.ssh/known_hosts"]
resolve_with_ssh = true  # run `ssh -G` to resolve aliases from ssh_config
```

## Cancelling a touch wait

A key that waits for a touch cannot be interrupted from the host. Cancelling
is therefore soft: the client is refused at once, the key keeps blinking until
its own timeout, and a signature produced by a late touch is discarded. The
next request waits for that timeout.

The dialog states the timeout. The key does not report it, so the agent starts
with the 15 seconds Yubico documents and replaces them with what it measures
the first time a request is left untouched.

This was measured with `yubikey-helper probe cancel --strategy <name>` on a
YubiKey 5 with firmware 5.8.0 (Ubuntu 26.04, pcsc-lite). Each run starts a
signature, lets the key blink for three seconds and applies one strategy:

| Strategy | Result |
|---|---|
| `none` | the key gives up by itself after 14.4 s |
| `pcsc-reset`: reset the card through a second PC/SC connection | every call queues behind the pending command and returns only after the timeout |
| `kill`: sign in a child process and kill it | the key keeps blinking |
| `hid-poke`: CTAPHID packets to the FIDO interface | the interface answers, the PIV applet does not care |
| USB device reset | the pending command fails after 1.2 s, the key keeps blinking, and `pcscd` loses the card until the key is replugged |

The USB reset was removed from the code after that run. The other strategies
are harmless and stay in `probe` for checking another key or firmware.

## Limitations

- RSA 1024/2048 and ECDSA P-256/P-384 keys. RSA 3072/4096 and Ed25519 are not
  supported by the `yubikey` crate this is built on.
- RSA signatures are `rsa-sha2-256` and `rsa-sha2-512` only, no SHA-1.
- SSH user certificates are not offered.
- YubiKey 5 or newer: the serial number is read with a command older
  firmware does not have.
- Linux is what it is tested on. The macOS defaults (`osascript` dialog, socket
  under `~/.yubikey-helper`) are in `src/platform.rs` and have never been run.

## Tests

```sh
cargo test
```

`tests/agent.rs` runs the agent with a software token and a script in place of
the dialog against the real `ssh`, `ssh-add`, `ssh-keygen` and a throwaway
`sshd`. `tests/process.rs` starts the real binary and checks what the kernel
lets its parent do to it. The commands sent to the card are checked byte by
byte against a scripted card in `src/token/card.rs`. Nothing in the test suite
touches a YubiKey: the PC/SC connection and `probe` are only exercised by hand.
