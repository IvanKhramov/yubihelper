# How yubihelper works

What the agent does with a request, what it protects against and what it
does not. For installing and everyday use see the [README](README.md).

## A request, step by step

- The agent talks to the PIV applet directly over PC/SC. `ssh-agent` and
  `libykcs11` are not involved.
- "Who" is the process on the other end of the agent socket and its parents.
- "Where" comes from the data being signed and from the `session-bind@openssh.com`
  message, not from the command line: the signature is only valid for that
  user and that server. The server is named by looking its host key up in
  `known_hosts`; with `HashKnownHosts yes` the names from the command line and
  from `ssh -G` are checked against the hashes. A server with a host
  certificate is named by the certificate's principals, if the certificate is
  valid and its authority is a `@cert-authority` in `known_hosts`; only the
  principals that the hosts of that line cover are shown. A certificate that
  does not pass is set aside and the key in it is looked up like any other
  host key, which is what `ssh` does. A key that a `@revoked` line withdraws,
  of a host or of an authority, names nothing and is called out.
- Through a forwarded agent the host in the middle relays the requests. The
  dialog says so, and names the destination only when the signed data itself
  carries the host key; what the relaying host merely claims is not shown.
- The device is opened for each operation. The PIN check and the signature are
  one PC/SC transaction that ends with a card reset: no other program can use
  the key between the two, and the verified PIN does not stay behind. The PIN
  is only sent to the device whose serial number it was entered for.
- The PIN stays in the agent's memory for `pin_cache_ttl`, eight hours
  unless set otherwise, and is wiped when that time is over, whether or not
  anything asks for it. The time is counted from when the PIN was typed and
  goes on while the machine sleeps: after a night with the lid closed the PIN
  is gone. The process allows no core files and, on Linux, cannot be traced
  or have its memory read by other processes of the same user. Its memory is
  not locked against swapping.
- A request ends in one of three ways: the key is touched, the dialog is
  dismissed, or the client goes away (Ctrl-C in `ssh`). In the last two cases
  the client is refused at once.

Read the dialog before touching. If the key blinks and there is no dialog, do
not touch it: something is using the key behind the agent's back.

## Security model

What the agent sees to, whatever asks it:

- The private key stays on the YubiKey. The PIN goes only to the device
  whose serial number it was typed for, in one PC/SC transaction with the
  signature, and the card is reset after it.
- Only processes of the agent's own user, and root, can talk to it. The
  kernel is asked who connected; the mode of the socket file is not relied on.
- A signature for a request that was given up, with "Cancel" or by the
  client going away, is thrown away even if the key is touched afterwards.
- A signature for which the touch dialog was due and could not be shown is
  not handed out, unless the [policy](USAGE.md#configuration) is changed.
- What the client sends, command lines and user names included, cannot add
  lines to the dialog or push its text off the screen.

What it does not see to:

- **Whether a signature needs a touch is the key's own policy, not the
  agent's.** A key generated with touch policy `never` signs for any process
  of yours without a touch and without a dialog, as it would with any agent;
  the agent says so in its log when it finds such a key. With `cached` the
  key signs without a touch for 15 seconds after one. To offer only the keys
  you mean to, list their slots in `slots`.
- **The dialog informs, it does not authorise.** Another program of yours can
  draw a window over it or one that looks like it. "Who" is what the
  operating system says about the asking process, and a process chooses its
  own command line. "Where" is as good as your `known_hosts`.
- **The PIN is in the agent's memory** while it is remembered, and that
  memory can be swapped out. Other processes of yours cannot read it on
  Linux; root can.
- Malware that already runs as you can ask for signatures at the moment you
  expect a dialog. [Marks](USAGE.md#marks-which-ssh-is-the-dialog-for) make that
  harder, not impossible.

## Cancelling a touch wait

A key that waits for a touch cannot be interrupted from the host. Cancelling
is therefore soft: the client is refused at once, the key keeps blinking until
its own timeout, and a signature produced by a late touch is discarded. The
next request waits for that timeout.

The dialog states the timeout. The key does not report it, so the agent starts
with the 15 seconds Yubico documents and replaces them with what it measures
the first time a request is left untouched.

This was measured with `yubihelper probe cancel --strategy <name>` on a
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
