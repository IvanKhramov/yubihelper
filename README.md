# yubihelper

**A cross-platform SSH agent for YubiKey PIV (and ordinary SSH keys) that asks
for a touch, not a click, and tells you exactly what you are approving.**

![Touch dialog showing emoji mark, live countdown, verified bastion host, jump destination, user certificate TTL, and key](assets/dialog.png)

Touch the YubiKey and you are in; the dialog closes by itself. For hardware
keys there is nothing to click to approve — a click can be forged by malware,
a physical touch cannot.

## Dialogs at a glance

| Background Git fetch (`Mute 15m`) | Upstream / ordinary SSH key (`Allow`) |
|---|---|
| ![Git fetch dialog with repository, parent process, and Mute 15m button](assets/dialog-git.png) | ![Confirmation dialog for an upstream SSH agent key with Allow and Cancel](assets/dialog-confirm.png) |

| YubiKey PIN prompt (with jump destination) |
|---|
| ![PIN entry dialog with masked dots and verified bastion + next hop](assets/dialog-pin.png) |

## Highlights

- **One touch per login.** No double prompts (`askpass` + touch) like
  `ssh-add -c -s libykcs11.so`. The hardware touch is the confirmation.
- **Verified host, jump destination, Git repo, and certificate TTL.** Shows the
  cryptographically verified server from the signed bytes and `known_hosts`
  (including hashed `known_hosts` resolved via `ssh_config`), the final target
  host (`-> target`) behind `ProxyJump` / `ProxyCommand -W`, Git repository and
  `fetch`/`push` direction, and OpenSSH user certificates (auto-discovered from
  `~/.ssh/*-cert.pub` plus explicit `certificates = [...]`) with principals,
  `< 10m` amber warning, and an expiry notice popup instead of silent
  `Permission denied`.
- **Terminal emoji marks (`yubihelper tag`).** `ssh` prints three random emoji
  in your terminal and the matching dialog shows the same three — works locally
  and across WSL2 via `yubihelper bridge`.
- **Ordinary SSH keys alongside YubiKey (`[upstream]` & WSL2 `--fallback-agent`).**
  Keep using keys from `ssh-agent`, macOS Keychain, GNOME Keyring, Windows
  `openssh-ssh-agent`, or a local WSL2 `ssh-agent` behind a single
  `SSH_AUTH_SOCK`. `ssh-add` forwards transparently (without decoding private
  keys), and software keys show a confirmation dialog
  (`confirm = "always" | "forwarded" | "never"`) that opens with **Cancel**
  focused (ignoring `Enter` for 500 ms against accidental keystrokes) and can
  be approved either by clicking **Allow** (`Tab` + `Enter`) or simply
  **touching the YubiKey** (`touch_confirm = true`, without stealing window
  focus). Optionally dedicate a pinless PIV slot (`touch_confirm_slot = "9e"`)
  so touch-to-confirm works even before your PIV PIN is cached.
- **Tames noisy IDE / background Git polls.** Silence repetitive background
  `git fetch` / `ls-remote` requests with `[[policy.deny]]` rules or click
  **Mute 15m** in the dialog (`ssh-add -D` clears mutes). Never applies to
  `git push`, `SSHSIG`, or forwarded connections, and never auto-approves.
- **Session-aware PIN security.** PINs are kept in page-locked RAM
  (`mlock` / `VirtualLock`) per YubiKey serial number, wiped after eight hours,
  and cleared immediately on screen lock, sleep, or unplugging the YubiKey
  (Windows, macOS, and Linux).
- **Primary and backup YubiKeys.** Plug in multiple YubiKeys simultaneously
  (`serials = [...]` or auto); each key keeps an isolated PIN cache so one
  key's PIN is never tried on another.
- **Modern PIV 5.7+ cryptography.** Supports RSA 1024/2048/3072/4096
  (`rsa-sha2-256` / `rsa-sha2-512`), ECDSA P-256/P-384, Ed25519 (YubiKey
  5.7+), and OpenSSH user certificates (`CertificateFile` or dynamic
  `certificates = [...]` in `config.toml`), with optional
  `require_touch_always = true`.
- **Single self-contained binary.** Built-in high-contrast dialogs (non-focus-stealing
  on touch prompts), procedural icon, Windows system tray, and English /
  Russian / Finnish UI.

Your keys stay where they are: the same PIV slots, the same public keys on
the servers.

## Install

You need a YubiKey 5 with an SSH key in a PIV slot. Prebuilt binaries and
`.sha256` checksums are on the
[releases page](https://github.com/IvanKhramov/yubihelper/releases).
Ready-to-use **Scoop**, **Homebrew**, and **WinGet** manifests are in
[packaging/](packaging/README.md).

### Windows (x86-64) and WSL2

```powershell
$dir = "$env:LOCALAPPDATA\Programs\yubihelper"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
curl.exe -fLo "$dir\yubihelper.exe" "https://github.com/IvanKhramov/yubihelper/releases/latest/download/yubihelper-x86_64-windows.exe"
```

Add `$env:LOCALAPPDATA\Programs\yubihelper` to your user `PATH`, then install
autostart:

```powershell
yubihelper.exe install
yubihelper.exe doctor
```

The Windows agent listens on the named pipe `\\.\pipe\yubihelper-agent`
(owner + LocalSystem DACL, remote SMB clients rejected), displays a system tray
icon with **Forget PIN & Snoozes**, **Reload configuration**, and **Quit**
(pass `--no-tray` to disable), and keeps the YubiKey free for Windows browsers
(FIDO2 / Passkeys).

To share the Windows agent with **WSL2** (with real Linux process chains,
terminal emoji marks, and optional merging of your local WSL `~/.ssh/agent.sock`
keys with Windows confirmation popups), run `yubihelper bridge` + `npiperelay.exe`
— see [USAGE.md](USAGE.md#windows-and-wsl2).

### macOS (Apple silicon and Intel, macOS 11+)

```sh
curl -fLo /tmp/yubihelper https://github.com/IvanKhramov/yubihelper/releases/latest/download/yubihelper-universal-macos
sudo install -m755 /tmp/yubihelper /usr/local/bin/yubihelper
rm -f /tmp/yubihelper
yubihelper install
```

Smart card support is built into macOS. If a browser download was quarantined:

```sh
xattr -d com.apple.quarantine /usr/local/bin/yubihelper
```

### Linux (x86-64)

```sh
curl -fLo /tmp/yubihelper https://github.com/IvanKhramov/yubihelper/releases/latest/download/yubihelper-x86_64-linux
install -Dm755 /tmp/yubihelper ~/.local/bin/yubihelper
rm -f /tmp/yubihelper
yubihelper install
```

The portable binary runs on any distribution with glibc 2.17 or newer. It needs
`pcscd` running (`sudo apt install pcscd`) and a graphical session (Wayland or
X11).

## Quick start

**1. Check health and public keys:**

```sh
yubihelper doctor
yubihelper keys
```

**2. Point `ssh` at `yubihelper`** in `~/.ssh/config`:

```sshconfig
Host *
    # Linux
    IdentityAgent ${XDG_RUNTIME_DIR}/yubihelper/agent.sock
    # macOS
    # IdentityAgent ~/.yubihelper/agent.sock
    # Windows (OpenSSH)
    # IdentityAgent //./pipe/yubihelper-agent

# Optional, at the very end of the file: terminal emoji mark.
Match exec "yubihelper tag %h"
```

**3. Everyday commands:**

```sh
yubihelper status     # live keys, cached PIN TTLs, active snoozes, policy
yubihelper reload     # hot-reload config.toml (keeps previous config on error)
yubihelper forget     # drop cached PINs and active snoozes (same as ssh-add -D)
yubihelper doctor     # full diagnostic check of config, YubiKey, certs, known_hosts
yubihelper update     # self-update from GitHub Releases with SHA-256 verification
```

## Good to know

- **Touch is enforced by the YubiKey, not the agent.** Generate keys with touch
  policy `always` (and optionally set `[policy] require_touch_always = true` to
  hide non-`always` slots).
- **A touch wait cannot be interrupted.** Clicking "Cancel" refuses the SSH
  client immediately, but the hardware stays busy for ~15 seconds.
- **The dialog informs, it does not authorise hardware signatures.** If your
  YubiKey blinks with no dialog on screen, do not touch it.

## More

- [USAGE.md](USAGE.md): full CLI reference, `config.toml`, Windows/WSL2 bridge
  setup, `[upstream]`, `[[policy.deny]]`, marks, languages, limitations.
- [HOW_IT_WORKS.md](HOW_IT_WORKS.md): request lifecycle, security model, why a
  touch wait cannot be cancelled.
- [BUILDING.md](BUILDING.md): building from source, portable Docker build,
  macOS, Windows, tests.
- [packaging/README.md](packaging/README.md): Scoop, Homebrew, WinGet, and CI
  code signing setup.

MIT licence.
