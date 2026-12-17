# Hushjar

**Your passwords, cards, SSH keys and secure notes from Bitwarden or
Vaultwarden, in one quick desktop app that keeps working offline.**

For Linux, Windows and macOS.

[![CI](https://github.com/lkarlslund/hushjar/actions/workflows/ci.yml/badge.svg)](https://github.com/lkarlslund/hushjar/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/lkarlslund/hushjar?label=release)](https://github.com/lkarlslund/hushjar/releases/latest)
[![MIT licence](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)

![Hushjar showing a card item from a demo vault, with the folder tree on the left](docs/screenshot.png)

## Highlights

- **A real desktop app.** Keyboard shortcuts, drag and drop and a tray icon,
  not a website in a window.
- **Works offline.** It unlocks from an encrypted copy on your computer.
  Changes go to the server as soon as you make them; changes made offline
  go up when you're back online.
- **All your accounts in one window.** bitwarden.com, bitwarden.eu and
  self-hosted Vaultwarden, side by side.
- **A built-in SSH agent.** Use the SSH keys in your vault for `ssh` and `git`.
  Per key: always allow, ask the first time, or ask every time, showing which
  program is asking.
- **On the command line too.** The `huja` command reads, adds and edits items
  from a terminal or a script, in the style of `rbw`, with or without the app
  running.
- **A PIN that is hard to guess offline.** The PIN is tied to your system
  keyring, so a copy of your data folder alone can't be used to guess it.
- **Stays out of your way.** It can live in the tray, locks when the screen locks
  or the computer sleeps, and clears copied passwords. Clipboard managers don't
  see them.

## Features

- **Everything in your vault:** logins, cards, identities, secure notes and
  SSH keys, with custom fields, attachments, passkeys, password history,
  favourites, archive and trash.
- **Organise:** nested folders with drag and drop, collections and
  organisations. Group the list by folder, collection or type, and find items
  instantly with the filter.
- **Sign in your way:** two-step login with an authenticator app, email,
  YubiKey or security key. You can also log in with another device and approve
  login requests from your other devices.
- **Unlock fast:** with the master password, a PIN, or your system login
  (polkit on Linux).
- **Handy tools:** verification codes (TOTP), a password, passphrase and
  username generator, Send for text and files, and import and export from
  Bitwarden and common browsers and password managers.
- **Always current:** live updates from the server, and your organisation's
  policies applied.

## Command line

`huja` comes with Hushjar and shares its unlocked accounts. It never opens
an editor, and asks questions only on a terminal (`huja unlock` and
`huja login` ask for your master password), so scripts and agents can use
it.

```sh
huja login --server vault.example.com --email sam@example.com   # adds an account; asks for what it needs
huja unlock                    # asks for the master password
huja get github.com            # the password of the login for github.com
huja get GitHub --field username
huja code GitHub               # the current verification code
huja list --fields name,user,folder
printf '%s\n' "$PASSWORD" | huja add Router admin --uri http://192.168.1.1 --password-stdin
huja add "Staging DB" deploy --folder Work --generate --length 24   # prints the new password
huja edit Router --generate --notes "rotated"
huja add Deploy --type ssh-key --generate   # an SSH key; prints its public key
huja archive Router                         # or remove, restore, purge … --yes
huja folder add Work/Code
huja settings set lock-after 1h
huja attachment get Router backup.cfg > backup.cfg
huja import chrome-passwords.csv
printf 'Guest network: honeycomb\n' | huja send add --text-stdin --name Wi-Fi   # prints the link
huja lock
huja login-requests            # other devices asking to log in; huja approve-login ID
huja configure                 # for people: accounts, settings and approvals on a full-screen terminal
```

When the app isn't running, `huja` starts a background service that keeps the
accounts unlocked until they lock after your "Lock after" time, or until
`huja lock`. You can turn command-line access off in Settings, or have
Hushjar ask in its window before `huja` reads or changes an item; a master
password typed into `huja unlock` skips the asking, so it also works over
SSH. `huja` cannot loosen those approvals itself: a settings change that
means fewer questions needs your OK in the window, or that master password.
Without the app, `huja configure` open in a terminal asks those questions
in its place, and those of the SSH agent.
It adds and edits every type of item, and handles the trash, the archive,
folders, organisations, attachments, exports, imports, Sends and the
settings. `huja export` takes the master password on standard input, as the
app asks for it before exporting. `huja help` lists every command, and
[docs/cli.md](docs/cli.md) describes them for scripts and agents.

The SSH agent works without the app too. `eval "$(huja ssh-agent)"` in your
shell's startup file points `ssh` at it (starting the background service if
needed), and the `huja` packages ship a systemd user unit
(`systemctl --user enable --now huja.service`) and, for macOS, a launchd
agent to have it running from login; see
[SSH agent without the app](docs/cli.md#ssh-agent-without-the-app). Keys
that ask for approval are refused when neither the app nor `huja configure`
is open to ask: set them to `never` with
`huja settings set ssh-key.NAME never`.

## Install

Builds are published on the [releases page](https://github.com/lkarlslund/hushjar/releases/latest)
twice a day whenever something has changed.

| System | Download | Install |
| --- | --- | --- |
| Arch Linux | `hushjar-<version>-1-x86_64.pkg.tar.zst` and `huja-<version>-1-x86_64.pkg.tar.zst` (or `aarch64`) | `sudo pacman -U <both files>` |
| Ubuntu 24.04 and 26.04 | `hushjar-<version>-ubuntu<release>-<arch>.deb` and `huja-<version>-ubuntu<release>-<arch>.deb` | `sudo apt install ./<both files>` |
| Other Linux | `hushjar-<version>-linux-<arch>.tar.gz` | Unpack it under a prefix such as `/usr/local` |
| Windows | `hushjar-<version>-windows-<arch>.zip` | Unpack it and run `hushjar.exe` |
| macOS | `hushjar-<version>-macos-<arch>.zip` | Unpack it and open `Hushjar.app`; approve it on first launch |

The app comes with `huja`. For a server or any machine without a desktop,
take only the `huja-…` file for your system: it needs no graphics libraries,
and runs the background service and SSH agent itself.

An early Android build can be built from source.

## Status

Hushjar is young but already complete enough for daily use. Every change is
built and tested on Linux, Windows and macOS (x86_64 and arm64), and end to
end against a real Vaultwarden server. Single sign-on and Duo
aren't supported yet. The [plan](docs/ui-plan.md) has the full feature
checklist and what has been tested so far.

Want to build it or help out? See [docs/development.md](docs/development.md).

## Licence

Hushjar is released under the [MIT licence](LICENSE). It is an independent
project, not made or endorsed by Bitwarden, Inc.

The passphrase word list is the EFF large word
list (CC BY 3.0 US, see `crates/hushjar-core/src/wordlist/NOTICE.md`).
