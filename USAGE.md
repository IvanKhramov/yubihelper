# Using yubihelper

Options of the agent, the configuration file, marks, languages and
limitations. For installing see the [README](README.md).

## Running the agent

```sh
yubihelper doctor              # check config, running agent, YubiKey slots, certs, known_hosts
yubihelper status              # live status: active keys, PIN cache TTLs, snoozes, denied count
yubihelper reload              # hot-reload config.toml without restarting (or send SIGHUP on Unix)
yubihelper forget              # drop cached PINs and active snoozes (equivalent to ssh-add -D)
yubihelper install --dry-run   # preview OS autostart setup (systemd, LaunchAgent, Task Scheduler)
yubihelper keys                # public keys found on connected YubiKey(s), for authorized_keys
eval $(yubihelper agent)       # listens on $XDG_RUNTIME_DIR/yubihelper/agent.sock
```

`yubihelper agent` is started the way `ssh-agent` is: it goes to the
background and prints the shell commands that set `SSH_AUTH_SOCK` and
`SSH_AGENT_PID`.

| Option | Meaning |
|---|---|
| `-a PATH` (`--socket`) | Socket path. Unlike `ssh-agent`, the default is the fixed path above, not a new one for every start. |
| `-s`, `-c` | Print Bourne shell or C shell commands. Default: by `$SHELL`. |
| `-D` | Stay in the foreground. |
| `-d` | Stay in the foreground and log in detail. |
| `-k` | Stop the agent named by `$SSH_AGENT_PID` and print the commands that unset the variables: `eval $(yubihelper agent -k)`. |
| `-t LIFE` | How long the PIN stays in memory: seconds, `8h`, `1h30m`, or `forever`. Default: eight hours. The keys themselves never leave the agent's list, so this is what a lifetime means here. |
| `COMMAND [ARG...]` | Run the command with the agent in its environment; the agent stops when the command ends. |

Starting it again while it runs starts nothing: the command prints the
variables of the running agent, so a shell profile can have the `eval` line
as it is. Likewise a command is run with the agent that is already there,
which then stays when the command ends. With `-D` or `-d` a second agent is
an error, as is a socket some other program listens on. The only thing the
agent replaces at the socket path is a socket of yours that nobody listens on
any more; a file or a link there is an error and stays. In the background the
log goes nowhere; run with `-D` or `-d` to read it. A request takes one line
there: the program that asks, by name, where the login goes, and the key.
The whole text of the dialog, command lines included, is logged only with
`-d`.

As a service of the graphical session (the unit runs `agent -D` and expects
the binary in `~/.cargo/bin`, where `cargo install` puts it; change
`ExecStart` if it is elsewhere):

```sh
install -Dm644 dist/yubihelper.service ~/.config/systemd/user/yubihelper.service
systemctl --user enable --now yubihelper.service
```

Point `ssh` at the agent in `~/.ssh/config`. This works no matter which agent
the desktop puts into `SSH_AUTH_SOCK`:

```
Host *
    IdentityAgent ${XDG_RUNTIME_DIR}/yubihelper/agent.sock
```

`ssh-add` and `ssh-keygen -Y sign` only look at `SSH_AUTH_SOCK`; set it to the
same path to use them with this agent. `ssh-add -D` makes the agent forget the
PIN and read the slots again; do that after changing keys or the PIN with
another tool. A remembered PIN that is no longer right costs one PIN retry.
A PIN typed for a signature that is still waiting for the touch at that
moment is not remembered either.

## Windows and WSL2

On Windows the agent listens on the named pipe `\\.\pipe\yubihelper-agent` by
default (restricted by a protected DACL to the current user and LocalSystem,
with remote SMB clients rejected). Locking the workstation, disconnecting the
session, or suspending the machine immediately wipes the cached PIN and cancels
pending requests. Touch dialogs appear above other windows without stealing
keyboard focus (PIN dialogs still focus their input field).

Start the agent in the background from PowerShell (add to `$PROFILE`, or run
`yubihelper.exe agent` at login via Task Scheduler / Startup):

```powershell
yubihelper.exe agent | Out-String | Invoke-Expression
```

Point Windows OpenSSH at it in `%USERPROFILE%\.ssh\config`:

```
Host *
    IdentityAgent //./pipe/yubihelper-agent
```

To use the same Windows agent from **WSL2** while keeping the YubiKey
available to Windows (browsers, Passkeys, Windows SSH) and showing the real WSL
command chain (`git <- ide`, repository name, `fetch`/`push`) in the Windows
dialog:

1. Install `npiperelay` on Windows (`winget install albertony.npiperelay` or
   `scoop install npiperelay`) and download the Linux `yubihelper` binary into
   WSL (`~/.local/bin/yubihelper`).
2. Run `yubihelper bridge` as a `systemd --user` service in WSL:

```ini
# ~/.config/systemd/user/yubihelper-bridge.service
[Unit]
Description=yubihelper Windows named-pipe bridge

[Service]
ExecStart=%h/.local/bin/yubihelper bridge -a %h/.yubihelper/agent.sock --fallback-agent %h/.ssh/agent.sock -- /mnt/c/Users/<user>/AppData/Local/Microsoft/WinGet/Links/npiperelay.exe -ei -s //./pipe/yubihelper-agent
Restart=always
RestartSec=1

[Install]
WantedBy=default.target
```

Then enable it and export `SSH_AUTH_SOCK="$HOME/.yubihelper/agent.sock"` in
`~/.bashrc` or `~/.zshrc`.

3. Add your WSL `known_hosts` (and any user certificates) to
   `%USERPROFILE%\.config\yubihelper\config.toml` so the Windows touch dialog
   resolves host names, SSH `Host` aliases, and user certificate TTLs from WSL
   logins too:

```toml
certificates = [
    "~/.ssh/id_piv-cert.pub",
    "//wsl.localhost/Ubuntu/home/<user>/.ssh/id_piv-cert.pub",
]

[hosts]
known_hosts = [
    "~/.ssh/known_hosts",
    "//wsl.localhost/Ubuntu/home/<user>/.ssh/known_hosts",
]
```

## SSH user certificates

`yubihelper` signs requests for OpenSSH user certificates whose underlying
public key lives in a PIV slot on the YubiKey:

- **With `CertificateFile` in `~/.ssh/config`:** no extra agent configuration
  is required; `ssh` pairs the local `*-cert.pub` file with the YubiKey key
  and `yubihelper` signs it after showing the touch dialog.
- **Offered directly by the agent (`certificates` in `config.toml`):** list
  one or more `*-cert.pub` paths. The files are read on each key listing so
  short-lived certificates issued by a CA (such as HashiCorp Vault) are picked
  up immediately without restarting the agent; missing, expired or unrelated
  certificates are skipped.
- **Visible principals and TTL:** both the touch and PIN dialogs show the
  certificate's principals and remaining lifetime (`cert: alice (7h 45m)`), and
  expired user certificates are refused before the YubiKey blinks.

## Marks: which `ssh` is the dialog for

A dialog appears a moment after `ssh` is started, and so would the dialog of
a request that something else slipped in at that moment. To tell them apart,
let `ssh` show a mark. At the end of `~/.ssh/config`:

```
Match exec "yubihelper tag %h"
```

`ssh` then prints three emoji before it connects, and the dialogs for the
requests of that very `ssh` process show the same three:

```
$ ssh db
yubihelper: 🐢 🍌 🔑  db.example.com
```

- The agent picks the emoji at random and remembers them for the process that
  ran the command. A request from a process that did not ask for a mark
  shows, once marks are in use, a line saying that there is no mark.
- Through a jump host there are two `ssh` processes, two marks and two
  dialogs; the host name after the mark tells which is which.
- Nothing is printed when the output is not a terminal (`git`, `scp` in a
  script), and such requests have no mark.
- The `Match` line starts a block: put it last, so that no option ends up
  inside it. More than one `Match exec` in a file is fine. Add criteria in
  front to limit it, e.g. `Match host *.example.com exec "…"`.
- It raises the bar, it is not a proof: a program that reads the terminal and
  draws a window over the real dialog gets around it.

## Languages

The dialogs speak English, Russian and Finnish. The language is that of the
environment the agent is started in, read the way gettext reads it: `LC_ALL`,
then `LC_MESSAGES`, then `LANG`, and `LANGUAGE` as a list of preferences on
top (it is ignored in the `C` locale). Any other language, or none, is
English.

```sh
LANG=fi_FI.UTF-8 yubihelper agent -D
```

An agent started with `eval $(yubihelper agent)` takes the language of
that terminal and keeps it; a running agent does not follow the terminals of
the `ssh` commands that use it. Log messages and errors on the command line
are always in English. A dialog program of your own gets the language of the
text in `YKH_LANG` (`en`, `ru`, `fi`). The Finnish text has not been read by
a native speaker.

## Configuration

`~/.config/yubihelper/config.toml`, every key is optional:

```toml
socket = "~/.yubihelper/agent.sock"
serial = 12345678                  # optional: restrict to one YubiKey
serials = [12345678, 87654321]     # optional: allow primary + backup YubiKeys (omit to allow all connected)
slots = ["9a"]                     # the keys to offer; default: every slot that has a certificate
certificates = ["~/.ssh/id_piv-cert.pub"] # optional extra cert files (`~/.ssh/*-cert.pub` is also auto-discovered)
pin_cache_ttl = "8h"     # since the PIN was typed: seconds, a span, or "forever" (until exit or `ssh-add -D`); default "8h"; 0: ask every time

[dialog]
# The touch dialog. Default: the built-in one. Another program can be named
# instead, see below. An empty list shows no dialog at all.
command = ["my-touch-dialog", "--title={title}", "--text={text}"]
pin = "builtin"          # or "pinentry": the system pinentry program
touch_delay_ms = 250     # for keys with the "cached" touch policy

[hosts]
known_hosts = ["~/.ssh/known_hosts"]
resolve_with_ssh = true  # run `ssh -G` to resolve aliases from ssh_config

[policy]
# Requests that are refused, not signed with a warning in the dialog.
refuse = ["no-dialog"]        # default; also: "unknown-data", "host-mismatch"
require_touch_always = false  # when true, hide and refuse PIV slots without hardware touch=always

[upstream]
# Ordinary (non-YubiKey) keys from another SSH agent:
# "auto" (default: YKH_OTHER_AGENT / previous SSH_AUTH_SOCK / OS default),
# "none" (YubiKey keys only), or an explicit socket / Windows pipe path.
socket = "auto"
# Ask before signing with an upstream key: "always" (default), "forwarded", or "never".
confirm = "always"
# Allow approving upstream/fallback confirmation dialogs by physically touching
# the YubiKey (without switching window focus). Uses `touch_confirm_slot`, any
# pin=never + touch=always slot, or a touch=always slot whose PIN is already cached.
touch_confirm = true
# Optional dedicated PIV slot used solely as a pinless hardware touch button
# (hidden from SSH key listing and signing). Example: slot 9e initialized with
# `ykman piv keys generate --algorithm ECCP256 --pin-policy never --touch-policy always 9e pub.pem`
# and `ykman piv certificates generate -s "CN=TouchConfirm" 9e pub.pem`.
# touch_confirm_slot = "9e"

# Optional: silently refuse repetitive background Git fetches from noisy tools
# before prompting or blinking the YubiKey (never auto-approves anything).
[[policy.deny]]
caller = "code"               # calling app above git/ssh (case-insensitive)
git = "fetch"                 # "fetch" or "push"
repo = "org/*"                # optional glob matched against the remote repo path
```

When a background Git fetch appears in the touch dialog, you can also click
**Mute 15m** to suppress further background fetches from that calling
application for 15 minutes (`ssh-add -D` clears active mutes immediately).
Static `[[policy.deny]]` rules and temporary mutes only refuse requests and
never apply to `SSHSIG` commit signing or forwarded agent connections.

What `refuse` can list:

| Value | The request is refused when |
|---|---|
| `no-dialog` | the touch dialog was due and could not be shown. The key may have started to blink by then; do not touch it. On by default. |
| `unknown-data` | the data to sign is neither an SSH login nor a signature of `ssh-keygen -Y sign`. |
| `host-mismatch` | the server of a login cannot be determined: the client announced one session and signs another, or a forwarded agent relays a login that does not name the server in the signed data (an old `ssh` on the host in the middle does that). |

`refuse = []` lets everything through to the key, with the warning in the
dialog as the only notice.

A program named in `dialog.command` is started when the key begins to wait
for a touch and is killed when the wait is over. It must stay alive while it
shows the dialog and exit by itself only when the user dismisses it: that is
taken as "cancel". `{title}` and `{text}` in its arguments are replaced; the
same values are in the environment as `YKH_TITLE` and `YKH_TEXT`, with the
mark in `YKH_MARK` and the language of the text in `YKH_LANG`. If the program
cannot be started, or fails as it starts twice in a row, the request is
refused and the log says why; without `no-dialog` in `refuse` the signature
goes on without a dialog instead. An empty `command` is not a dialog that
failed: no dialog is wanted, and none is required.

## Limitations

- RSA 1024/2048/3072/4096, ECDSA P-256/P-384, and Ed25519 keys (RSA 3072/4096
  and Ed25519 require YubiKey firmware 5.7+).
- RSA signatures are `rsa-sha2-256` and `rsa-sha2-512` only, no SHA-1.
- YubiKey 5 or newer: the serial number is read with a command older
  firmware does not have.
- The built-in dialogs are ordinary windows. Unlike `pinentry-gnome3`, whose
  prompt belongs to the desktop shell, another program can imitate or cover
  them. Set `pin = "pinentry"` to have the PIN asked that way.
- The dialogs were tried in a real window on X11 and on GNOME with Wayland,
  nowhere else. The window is created with the size its text needs, and the buttons stay at its bottom edge whatever
  size the window system gives it. They have no frame of the window system: the
  title bar is drawn by the dialog and has only a close button.
- Emoji are in colour when the system has the Noto Color Emoji (Linux), Apple
  Color Emoji (macOS) or Segoe UI Emoji (Windows) font, otherwise in one
  colour from the font that comes with the program.
- On macOS the socket is `~/.yubihelper/agent.sock`, and on Windows the named
  pipe is `\\.\pipe\yubihelper-agent`. Process memory protection against
  same-user tracing (`PR_SET_DUMPABLE`) is Linux-only.
