# yubihelper

**An SSH agent for YubiKey that asks for a touch, not a click, and tells you
what you are approving.**

![The touch dialog: a mark of three emoji, who asks, where the login goes, which key](assets/dialog.png)

Touch the key and you are in; the dialog closes by itself. The only button is
"Cancel". There is nothing to click to approve: a click can be made by
malware, a touch cannot.

## Why

- **One touch per login.** `ssh-add -c -s libykcs11.so` takes a click in
  askpass and then a touch, twice through a jump host. Here the touch is the
  confirmation.
- **You see who asks and where it goes.** The process and its parents, the
  user and the server. The server is taken from the data being signed and
  your `known_hosts`, not from a command line anyone can make up.
- **You can tell your `ssh` from someone else's.** `ssh` prints three emoji
  in the terminal, and the dialog of that very `ssh` shows the same three.
- **Works with a forwarded agent, without trusting the host in the middle.**
  The dialog says the request was relayed and names the destination only when
  the signature itself carries it.
- **One file, nothing to install around it.** The dialogs are built in: no
  askpass, no pinentry, no PKCS#11 module. English, Russian and Finnish.
- **Starts like `ssh-agent`.** `eval $(yubihelper agent)`, the options you
  know (`-a`, `-D`, `-k`, `-t`), and starting it twice is harmless.
- **Careful with the PIN.** It is stored in page-locked RAM (`mlock` /
  `VirtualLock`) per YubiKey serial number, wiped after eight hours, and cleared
  immediately on screen lock, sleep, or unplugging the YubiKey (Windows, macOS,
  and Linux).
- **Primary and backup YubiKeys, plus ordinary SSH keys.** Plug in one or
  multiple YubiKeys (each with an isolated PIN cache) and keep using ordinary
  keys from `ssh-agent`, macOS Keychain, GNOME Keyring, Windows
  `openssh-ssh-agent`, or a local WSL2 `ssh-agent` behind one `SSH_AUTH_SOCK`,
  with an **Allow / Cancel** confirmation dialog before software keys sign.
- **Tames noisy IDE / background Git polls.** Silence repetitive background
  `git fetch` / `ls-remote` calls with `[[policy.deny]]` rules or click
  "Mute 15m" in the touch dialog, without ever weakening physical touch
  approval for `git push` or SSH logins.

Your keys stay where they are: the same PIV slots, the same public keys on
the servers.

## Install

You need a YubiKey 5 with an SSH key in a PIV slot. The binaries are on the
[releases page](https://github.com/IvanKhramov/yubihelper/releases), each with
its sha256 next to it.

### Linux (x86-64)

```sh
curl -LO https://github.com/IvanKhramov/yubihelper/releases/latest/download/yubihelper-x86_64-linux
install -Dm755 yubihelper-x86_64-linux ~/.local/bin/yubihelper
```

The binary runs on any distribution with glibc 2.17 or newer. It needs
`pcscd` running (`sudo apt install pcscd`) and a graphical session, Wayland or
X11. If `pcscd` of your distribution refuses it, [build from
source](BUILDING.md).

### macOS (Apple silicon and Intel, macOS 11+)

```sh
curl -LO https://github.com/IvanKhramov/yubihelper/releases/latest/download/yubihelper-universal-macos
sudo mkdir -p /usr/local/bin
sudo install -m755 yubihelper-universal-macos /usr/local/bin/yubihelper
```

Nothing else is needed: smart card support is part of macOS. The binary is
not signed by Apple, so a copy downloaded with a browser is blocked; `curl`
avoids that, and for a blocked copy this helps:

```sh
xattr -d com.apple.quarantine yubihelper-universal-macos
```

### Windows (x86-64) and WSL2

```powershell
$dir = "$env:LOCALAPPDATA\Programs\yubihelper"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -Uri "https://github.com/IvanKhramov/yubihelper/releases/latest/download/yubihelper-x86_64-windows.exe" -OutFile "$dir\yubihelper.exe"
```

Add `$env:LOCALAPPDATA\Programs\yubihelper` to your user `PATH`. Smart card
support (WinSCard) is built into Windows.

The Windows agent listens on the named pipe `\\.\pipe\yubihelper-agent`
(accessible only to your user and LocalSystem) and shows the touch/PIN dialog
natively on your Windows desktop without stealing keyboard focus on touch
prompts. To share it with **WSL2** without `usbipd-win` (so the YubiKey stays
available to Windows browsers for FIDO2 / Passkeys) while keeping the real WSL
process chain and Git repository visible in the dialog, bridge the pipe with
`yubihelper bridge` and `npiperelay.exe` — see
[USAGE.md](USAGE.md#windows-and-wsl2).

## Set up

**1. Check that the key and configuration are healthy.**

```sh
yubihelper doctor
yubihelper keys
```

**2. Install autostart (or start manually).**

```sh
yubihelper install --dry-run   # preview systemd / LaunchAgent / Task Scheduler setup
yubihelper install             # install & start autostart service
yubihelper status              # inspect active keys, PIN TTL, snoozes and policy
```

Or put `eval $(yubihelper agent)` into `~/.bashrc` or `~/.zshrc`; starting it
twice is harmless. On Windows the agent also shows a system tray icon with
quick **Forget PIN & Snoozes**, **Reload configuration**, and **Quit** actions
(pass `--no-tray` to disable).

**3. Point `ssh` at it** in `~/.ssh/config`, whatever other agent the desktop
runs:

```
Host *
    # Linux
    IdentityAgent ${XDG_RUNTIME_DIR}/yubihelper/agent.sock
    # macOS
    # IdentityAgent ~/.yubihelper/agent.sock
    # Windows (OpenSSH)
    # IdentityAgent //./pipe/yubihelper-agent

# Optional, at the very end of the file: the emoji mark.
Match exec "yubihelper tag %h"
```

**4. Log in.**

```
$ ssh db
yubihelper: 🐢 🍌 🔑  db.example.com
```

The dialog with the same three emoji appears; read it and touch the key.

## Good to know

- **The touch is enforced by the key, not by the agent.** Generate the key
  with touch policy `always`; a key with policy `never` signs without a touch
  under any agent.
- **A touch wait cannot be interrupted.** After "Cancel" the client is refused
  at once, but the key stays busy for about 15 seconds.
- **Keys:** RSA 1024/2048/3072/4096, ECDSA P-256/P-384, and Ed25519 (YubiKey
  5.7+ PIV), plus OpenSSH user certificates backed by those keys
  (`CertificateFile` in `ssh_config` or `certificates` in `config.toml`).
- **Package manifests:** Scoop, Homebrew, and WinGet manifests live in
  [packaging/](packaging/README.md).
- **The dialog informs, it does not authorise.** If the key blinks and there
  is no dialog, do not touch it.

## More

- [USAGE.md](USAGE.md): options of the agent, the configuration file, marks,
  languages, limitations.
- [HOW_IT_WORKS.md](HOW_IT_WORKS.md): what happens to a request, the security
  model, why a touch wait cannot be cancelled.
- [BUILDING.md](BUILDING.md): building from source, the portable Docker
  build, macOS, tests.

MIT licence.
