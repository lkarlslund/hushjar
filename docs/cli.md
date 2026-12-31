# huja: the command line

`huja` reads and changes the items of Hushjar's unlocked accounts, and adds
and signs in the accounts themselves. It is made for scripts and agents
(all but `huja configure`, a full-screen terminal UI for people):
every command takes all it needs from its arguments and standard input,
prints its result on standard output and its errors on standard error, and
never opens an editor. It asks questions only on a terminal, and only for
secrets: `huja unlock` for the master password (or PIN), `huja login` for
what the sign-in needs, `huja pin set` for the new PIN. Without a terminal
they never ask.

`huja usage` prints this guide, for the version installed.

## For agents

- **Check first:** `huja unlocked` exits 0 when an account is unlocked and 1
  (silently) when not. When it fails, ask the user to run `huja unlock` in
  a terminal (or `huja login` when `huja status` lists no account). Never
  ask for the master password yourself.
- **Exit codes:** 0 on success, 1 on any failure. A failure prints one
  message on standard error, starting with `huja: `.
- **Secrets go to standard output only.** `get` prints just the value with
  a line break, so `$(huja get …)` gives the password. A Send's link holds
  its key: treat it as a secret.
- **Never run `huja configure`.** It is for people at a terminal and
  refuses to start without one.
- **The app may ask.** When "Ask before huja uses an item" is on, `get`,
  `code`, `history`, every command that changes items or folders
  (`add`, `edit`, `clone`, `remove`, `restore`, `purge`, `archive`,
  `unarchive`, `move`, `collections` with `--collection`, `folder`), the
  attachment commands, `import`, `send add|edit|remove|link` and the
  account changes `logout`, `remove-account`, `pin set`, `pin remove`,
  `approve-login` and `deny-login` wait for the user's OK in Hushjar's
  window, or in `huja configure` when it is open in a terminal. `huja`
  prints
  `huja: waiting for your OK in Hushjar's window or huja configure` on
  standard error and waits up to about 75 seconds. A refusal fails with
  `huja: not allowed when asked`. Accounts unlocked or signed in
  with their master password in `huja` never ask; a PIN does not count.
- **Settings that loosen protection always ask** (see Settings below),
  unless every unlocked account was unlocked with `huja unlock`.
- **Signing in from a script** (`huja login … --password-stdin`) stops at
  each step it lacks, with one of the messages under
  [Signing in](#signing-in), and exits 1. Run it again with the flag the
  message names, within 10 minutes.
- **Secrets come from standard input**, one line for each `--…-stdin`
  option, in the order given; `--notes-stdin` and `--private-key-stdin`
  take the rest. `export --password-stdin` reads the master password, then
  the file password for `protected-json`; `send add --text-stdin` and
  `import -` read all of it. Never put a secret in the arguments: other
  programs can read them.
- **Nothing asks to confirm**, except `purge`, which needs `--yes`: it
  deletes for good.
- **No `sync` needed after a change.** A change goes to the server by
  itself within a second or two. Without a connection it is kept and sent
  once the server can be reached again; the command still succeeds.
- **Pick items by ID** once you know it (`huja list --fields id,name`): names
  can repeat, IDs cannot.
- **Several accounts:** narrow every command with `--account EMAIL`.
- **Exports need the master password,** as in the app: an agent cannot
  export unless the user gives it the password. Never ask for it yourself.

## Picking an item

Commands that take a NEEDLE look for, in order:

1. an item whose ID is NEEDLE;
2. items named exactly NEEDLE;
3. items with a URI on NEEDLE's host (`github.com`, `https://github.com/x`).

An optional USER argument and `--folder F` narrow names and hosts to items
with that username and folder. When more than one item is left, the
command fails and lists them, one per line after the first:

```
huja: several items match; narrow it with USER, --folder or --account:
  NAME<TAB>USER<TAB>FOLDER<TAB>ACCOUNT
```

Items in the archive are picked too; items in the trash only by
`restore` and `purge`, which look nowhere else.

`search` instead finds every item whose name, username, URI or folder
contains TERM, ignoring case.

## Commands

Options for every command: `--account A` (an email, local ID or server
name). `--` ends the options: `huja get -- --odd-name`.

### Accounts

| Command | Does | Prints |
|---|---|---|
| `status` | the accounts and their state | `EMAIL<TAB>SERVER<TAB>unlocked\|locked` per account |
| `unlocked` | exit 0 when an account is unlocked | nothing |
| `unlock` | asks for master passwords on the terminal (a person runs it); a logged-out account that needs a two-step code goes on to ask for it | nothing |
| `unlock --password-stdin` | unlocks the one locked account (or `--account`) with the master password from standard input | nothing |
| `unlock --pin-stdin`, `unlock --pin` | unlocks the one locked account with its PIN, from standard input or asked on the terminal | nothing |
| `lock` | locks the accounts | nothing |
| `login …` | adds an account, or signs one in again (below) | `EMAIL<TAB>SERVER<TAB>unlocked` |
| `logout` | locks the accounts and forgets their offline copies: the next unlock signs in online | nothing |
| `remove-account` | removes the account from this computer (needs `--account` when there are several) | nothing |
| `fingerprint` | | the unlocked account's fingerprint phrase |
| `pin set [--pin-stdin] [--persist]` | sets a PIN (4 characters or more) for unlocking the unlocked account; kept until the background service stops, or with `--persist` in the system keyring | nothing |
| `pin remove` | removes the account's PIN | nothing |
| `login-requests` | other devices' requests to log in with this device's approval | `ID<TAB>PHRASE<TAB>DEVICE<TAB>IP<TAB>CREATED<TAB>ACCOUNT` per request |
| `approve-login ID`, `deny-login ID` | answers a login request: approving gives that device the account | nothing |
| `sync` | syncs the unlocked accounts with their servers | nothing |
| `ssh-agent [-s\|-c\|-f]` | starts the background service when needed and prints the shell code that sets `SSH_AUTH_SOCK` to its SSH agent: `-s` sh (the default, also picked by `$SHELL`), `-c` csh, `-f` fish. Fails when the agent is switched off. See [SSH agent without the app](#ssh-agent-without-the-app) | `SSH_AUTH_SOCK='…'; export SSH_AUTH_SOCK;` |
| `stop-agent` | stops the background service, locking everything | nothing |
| `daemon` | runs the background service in the foreground | nothing |
| `configure` | a full-screen terminal UI for people, not scripts: see [huja configure](#huja-configure-for-people) | |
| `usage` | | this guide |
| `help` | | the short list of commands |

Commands for one account (`fingerprint`, `pin`, `unlock --pin…`,
`remove-account`) need `--account` when more than one would do.
Compare a login request's phrase with the one the other device shows
before approving it.

The background service starts by itself when needed. Without the app it
locks the accounts after the "Lock after" time of the settings without use.

### SSH agent without the app

The background service hosts the SSH agent, so the vault's SSH keys work
over SSH or on a server with `huja` alone. Point `ssh` at the agent with
the shell code `huja ssh-agent` prints, for example in `~/.bashrc` or
`~/.zshrc`:

```
eval "$(huja ssh-agent)"
```

(csh: `eval \`huja ssh-agent -c\``; fish: `huja ssh-agent -f | source`.)
This starts the service when none runs, so the socket exists afterwards.
The socket is `$XDG_RUNTIME_DIR/hushjar/ssh-agent.sock` (macOS:
`$TMPDIR/hushjar/ssh-agent.sock`). `huja ssh-agent` fails with a message
when the agent is switched off (`huja settings` shows `ssh-agent`).

Until an account is unlocked the agent offers no keys (`ssh-add -L` says so
and exits 1): run `huja unlock`. Without the app nothing can ask you, so
what asks for approval is refused, unless `huja configure` is open in a
terminal: it asks in place of the app, and offers to unlock an account
when `ssh` finds no keys. A key's mode is "first" (ask once) unless
changed, so the keys do not sign yet. Choose which keys sign unasked:

```
huja settings set ssh-key.NAME never    # one key (an item's name or ID)
huja settings set ssh-ask never         # every key without a setting of its own
```

Loosening needs the app's OK or the master password typed into
`huja unlock`; both commands succeed without the app only after
`huja unlock`.

**To have the service already running after login** (so `ssh` works before
any `huja` command):

- **Linux (systemd).** The `huja` Arch and Ubuntu packages install
  `/usr/lib/systemd/user/huja.service`; it is not enabled for you:

  ```
  systemctl --user enable --now huja.service
  ```

  From a tarball, copy `share/doc/huja/huja.service` to
  `~/.config/systemd/user/`, set `ExecStart` to your `huja` and run the same
  command. To use another data folder, `systemctl --user edit huja.service`
  and add `[Service]` `Environment=HUSHJAR_DATA_DIR=/path`.
  The unit restarts the service only after a crash (`Restart=on-failure`).
  Quitting the app, `huja stop-agent` and an upgrade that replaces the
  service are stops it asked for and end with exit 0, so they stay stopped
  until the next login; the next `huja` command starts a service of its own,
  outside the unit. Starting the unit while a service already runs (started
  by `huja` or the app) does nothing and ends at once with exit 0. After an
  upgrade, a newer `huja` replaces the old service itself; `systemctl --user
  restart huja.service` does the same through systemd.
- **macOS (launchd).** The `huja-…-macos` zip holds
  `io.github.lkarlslund.huja.plist`. Put `huja` where it will stay (for
  example `~/.local/bin`, or `/Applications/Hushjar.app/Contents/MacOS/huja`
  inside the app) and install the agent with its path:

  ```
  sed "s|@HUJA@|$HOME/.local/bin/huja|" io.github.lkarlslund.huja.plist \
    > ~/Library/LaunchAgents/io.github.lkarlslund.huja.plist
  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.github.lkarlslund.huja.plist
  ```

  It starts at each login and restarts the service only after a crash.
  Remove it with `launchctl bootout gui/$(id -u)/io.github.lkarlslund.huja`.
  Move `huja` and the path inside the plist stops matching.
- **Windows.** The agent is the named pipe `\\.\pipe\openssh-ssh-agent`,
  which Windows OpenSSH uses without `SSH_AUTH_SOCK`, so `huja ssh-agent`
  only starts the service and sets nothing. Nothing starts the service at
  login yet: run `huja ssh-agent` (or any `huja` command) after logging in.
  The pipe is also the one of the Windows "OpenSSH Authentication Agent"
  service; stop that service, or set `HUSHJAR_SSH_AGENT_PIPE` for the
  service, if they collide.

### huja configure (for people)

`huja configure` is a full-screen terminal UI, for a person at a terminal
(over SSH too), not for scripts or agents: it refuses to start unless
standard input and output are terminals. It shows:

- **Accounts:** each account's email, server and whether it is unlocked.
  `u` unlocks with the master password (on an unlocked account it checks
  the password, which vouches for the account as `huja unlock` does), `l`
  locks, `n` signs in to an account (with two-step login, a new-device code
  or another device's approval, as `huja login` does), `o` signs out and
  `x` removes the account, both after a question.
- **Settings:** the keys of `huja settings`, each chosen from a list: the
  SSH agent, when SSH keys ask (also each key by name), command-line
  access, when huja asks, the lock time, and forgetting "first time"
  approvals. They follow the same rules as `huja settings set`: a change
  that loosens the protection needs the OK in Hushjar's window, or the
  master password typed in (`u`), and a refusal is shown as a message.
- **Approvals:** while it is open it answers in place of the app: when a
  program wants an SSH key, or `huja` wants an item, a box with the
  question, the program and the time left comes up over the rest; `a`
  allows and `d` denies (keys pressed in the first moment after it appears
  do not count). When `ssh` finds no keys while an account is locked, it
  offers to unlock one; the waiting `ssh` goes on once its keys are there.
  It never answers questions about its own requests.

Arrows (or `j`/`k`) move, Tab switches between Accounts and Settings, Enter
picks, Esc goes back, `q` or Ctrl-C quits; the bottom line lists the keys.
It is not the app: a background service it started still locks after the
"Lock after" time, and starting the app while it is open opens the app's
window.

### Signing in

```
huja login --server S --email E [--password-stdin]
           [--code CODE [--method authenticator|email|yubikey]] [--remember]
           [--new-device-code CODE] [--security-key] [--approve-from-device]
huja login --account A [same options]     # an account added before
```

`--server` is `bitwarden.com`, `bitwarden.eu` or a self-hosted server's
address (`vault.example.com`, `https://vault.example.com/`; plain `http`
only for this computer). A login for a server and email already added (or
`--account`) signs that account in again: after `logout`, or when its
session ended ("sign in again: run huja login"). It also unlocks the
account. On success it prints the account's `status` line.

- `--password-stdin`: the master password, first line of standard input.
  Without it huja asks on a terminal.
- `--code CODE` with `--method` (`authenticator` when left out): the
  two-step login code. `--remember`: the server may skip two-step login
  for this device next time.
- `--method email` without `--code`: has the code emailed, then asks for it
  on a terminal, or stops so that a second run passes it with `--code`.
- `--new-device-code CODE`: the code the server emailed to confirm a new
  device.
- `--security-key`: prints `huja: touch your security key` on standard
  error and waits up to 3 minutes for a USB security key.
- `--approve-from-device`: needs no password. Prints the fingerprint phrase
  on standard error and waits up to 5 minutes until a device signed in to
  the account approves (in Hushjar: `huja approve-login`, or the app). The
  server may accept this only from a computer that signed in before (with
  `--account` after a `logout`, for example).

On a terminal, huja asks for what is missing: the password, the code of
the best method the account has (YubiKey, authenticator app, email; choose
with `--method`), the new-device code. Without a terminal it never asks;
it stops with one of these messages, which name what to add:

| Message | Then |
|---|---|
| `huja: login needs the master password: add --password-stdin and pipe it in` | pipe the password in |
| `huja: login needs --server and --email, or --account for an account added before` | |
| `huja: two-step login needed: add --code CODE --method authenticator\|email (…), or --security-key` | lists only the account's methods |
| `huja: a two-step login code was emailed to a***@example.com: run again within 10 minutes with --code CODE --method email` | |
| `huja: new device: a code to confirm it was emailed to EMAIL: run again within 10 minutes with --new-device-code CODE` | |
| `huja: this account has no METHOD two-step login; it has …` | choose another `--method` |
| `huja: the two-step login code was not accepted`, `huja: the new-device code was not accepted` | (some servers answer with their own message instead) |
| `huja: Command-line access is turned off in Hushjar's settings` | |

A second run within 10 minutes signs in as the same device as the first
(the background service keeps it), so the code the first run had sent
still counts. Ctrl-C stops a wait for a security key or another device.

### Reading

| Command | Prints |
|---|---|
| `list [--fields F,..] [--archived]` | one line per item, fields separated by tabs, sorted by name; with `--archived` the archived items instead of the others |
| `search TERM [--fields F,..] [--folder F] [--archived]` | as `list`, the matching items |
| `trash [--fields F,..]` | as `list`, the items in the trash |
| `get NEEDLE [USER] [--folder F]` | the main value: a login's password, a note's text, a card's number, an SSH key's private key, an identity's name |
| `get … --field NAME` | one field (below) |
| `get … --full` | the main value, then `Label: value` lines, then the notes after a blank line |
| `get … --raw` | the whole item as JSON (below) |
| `code NEEDLE [USER] [--folder F]` | the current verification code |
| `history NEEDLE [USER] [--folder F]` | `DATE: PASSWORD` per earlier password |
| `generate [LEN] [--no-symbols] [--only-numbers] [--nonconfusables] [--diceware]` | a new password (16 characters; LEN words with `--diceware`, 5 by default). Needs no account. |

`list` fields: `name` (the default), `user`, `folder`, `id`, `uri` (all
URIs, space-separated), `type` (`login`, `note`, `card`, `identity`,
`ssh-key`, `other`), `account` (its email), `organization` (its name,
empty for a personal item), `favorite` (`yes` or `no`). Tabs and line
breaks in values become spaces. `list` shows no secrets. As in the app,
archived items and items in the trash are listed apart.

`--field` names (case, spaces, dashes and underscores ignored): `name`,
`notes`; logins: `username`, `password`, `totp` (the current code), `uri`
(one per line); cards: `cardholder`, `brand`, `number`, `exp-month`,
`exp-year`, `code`; SSH keys: `private-key`, `public-key`, `fingerprint`;
identities: their field names (`first-name`, `email`, `phone`, …). Any
other name is looked up among the item's custom fields.

`--raw` JSON: `id`, `account`, `type`, `name`, `folder` (or `null`),
`organization_id`, `notes`, `favorite`, `reprompt`, `created`, `revised`,
`fields` (`name`, `value`, `type`), `history` (`last_used`, `password`),
and by type `login` (`username`, `password`, `totp`, `uris`), `card`,
`identity` or `ssh_key`.

An item whose organisation hides passwords from its members fails with
`huja: the organisation hides this item's password` for its password.

### Changing items

| Command | Does |
|---|---|
| `add NAME [USER] [--type T] [--folder F] [--organization O --collection C..] [VALUES]` | adds an item; prints its ID (with `--generate`: the password or public key instead) |
| `edit NEEDLE [USER] [--folder F] [--name N] [--to-folder F] [VALUES]` | changes an item: what is given, nothing else |
| `clone NEEDLE [USER] [--folder F] [--name N] [--to-folder F]` | makes a copy of an item as a new one; prints the new item's ID |
| `remove NEEDLE [USER] [--folder F]` | moves the item to the trash |

`--type` is `login` (the default), `note`, `card`, `identity` or
`ssh-key`. USER, for `add`, is a login's username. In `edit`, `--folder`
and USER pick the item; `--to-folder F` moves it into the folder F
(`--to-folder ""`: no folder). `add --folder` puts the new item in F.
`add --organization O --collection C` (once per collection, at least one)
adds it to an organisation instead of your own vault; with `--collection`
alone the organisation is found from the collections, and must be the one
they all belong to. Folders,
organisations and collections are named by their name or ID.

`clone` copies the type, name, values, favourite, re-prompt, notes,
custom fields and folder, as the app's item menu does; `--name N` sets the
copy's name instead of `NAME (copy)` and `--to-folder F` puts the copy in F
(`--to-folder ""`: no folder). Attachments, passkeys and the password
history are not copied. An item that cannot be copied (in the trash,
unreadable, or its organisation hides its password) fails with a message.

VALUES are options for the item's type; others fail. For every type:

| Option | Sets |
|---|---|
| `--notes TEXT`, `--notes-stdin` | the notes (`--notes ""` clears them); `--notes-stdin` takes all of standard input that is left |
| `--favorite`, `--no-favorite` | whether it is a favourite (`--no-…` in `edit` only) |
| `--reprompt`, `--no-reprompt` | "Ask for master password" in the app |
| `--field NAME=VALUE` | a text field, added or changed |
| `--hidden-field NAME` | a hidden field; its value is a line of standard input |
| `--bool-field NAME=true\|false` | a checkbox field |
| `--remove-field NAME` | removes a custom field (`edit` only) |

| Type | Options |
|---|---|
| login | `--username U`, `--uri URI` (each; replaces all URIs), `--totp-stdin` (the verification code's secret), `--no-totp` (`edit`: removes it), PASSWORD; `edit` only: `--add-uri URI` (each; appends one that is not there yet) and `--remove-uri URI` (each; removes the URI equal to it, or fails) — neither with `--uri` |
| note | only the options for every type |
| card | `--cardholder NAME`, `--brand B`, `--exp-month M`, `--exp-year Y`, `--number-stdin`, `--code-stdin` |
| identity | `--title`, `--first-name`, `--middle-name`, `--last-name`, `--username`, `--company`, `--email`, `--phone`, `--address1`, `--address2`, `--address3`, `--city`, `--state`, `--postal-code`, `--country` (each with a value; `""` clears it), `--ssn-stdin`, `--passport-number-stdin`, `--license-number-stdin` |
| ssh-key | `--generate [--key-type ed25519\|ecdsa-256\|ecdsa-384\|ecdsa-521\|rsa-2048\|rsa-3072\|rsa-4096]` (a new key, Ed25519 by default, `ecdsa` is `ecdsa-256`; its public key is printed), or `--private-key-stdin [--passphrase-stdin]` (a private key: OpenSSH; PEM as PKCS#8, PKCS#1 `RSA PRIVATE KEY`, `EC PRIVATE KEY` or `DSA PRIVATE KEY`, including OpenSSL's older encrypted forms; or PuTTY `.ppk`, versions 2 and 3. RSA of 1024 bits or more, ECDSA P-256, P-384 or P-521, Ed25519, or 1024-bit DSA; security-key `sk-` keys are not supported yet. It is stored unencrypted in OpenSSH form, and the public key and fingerprint follow from it) |

A new SSH key needs `--generate` or `--private-key-stdin`.

PASSWORD is one of:

- `--password-stdin`: a line of standard input.
- `--generate [--length N] [--no-symbols] [--only-numbers]
  [--nonconfusables] [--diceware]`: a new password, as `generate` makes it,
  printed on standard output.

The ID `add` and `clone` print is the server's: they wait up to 5 seconds
for the daemon to upload the new item, which it does at once when it can.
When it cannot (offline, say), they print the ID the item has on this
computer until then. That one keeps working with huja here after the
upload too, for `get`, `edit` and every command that picks an item.

Without PASSWORD, `add` makes a login without a password and `edit` keeps
the password. A changed password goes into the item's password history.

Standard input: each `--…-stdin` option and each `--hidden-field` takes the
next line, in the order the options are given. `--notes-stdin` and
`--private-key-stdin` (only one of them) take all that is left after
those lines, so `--passphrase-stdin` comes first, then the key. Standard
input must be piped, and hold a non-empty line for each.

`add` needs one unlocked account (or `--account`).

### Trash and archive

| Command | Does |
|---|---|
| `restore NEEDLE [USER] [--folder F]` | takes an item out of the trash |
| `purge NEEDLE [USER] [--folder F] --yes` | deletes an item in the trash for good; without `--yes` it fails |
| `archive NEEDLE [USER] [--folder F]` | moves an item into the archive |
| `unarchive NEEDLE [USER] [--folder F]` | takes it out of the archive |

`remove` moves an item to the trash; `trash` lists it. `restore` and
`purge` pick among the items in the trash only, `archive` among those not
archived, `unarchive` among the archived.

### Organisations

| Command | Does | Prints |
|---|---|---|
| `organizations` | lists the organisations | `NAME<TAB>ID<TAB>ACCOUNT` |
| `collections [--organization O]` | lists the collections (of one organisation) | `NAME<TAB>ORGANIZATION<TAB>ID<TAB>ACCOUNT<TAB>writable\|read-only` |
| `collections NEEDLE [USER] [--folder F]` | lists an item's collections | as above |
| `collections NEEDLE [USER] [--folder F] --collection C..` | puts an organisation's item in these collections | nothing |
| `move NEEDLE [USER] [--folder F] [--to-folder F] [--organization O --collection C..]` | moves an item to the folder F (an organisation's items too; `--to-folder ""`: no folder), or a personal item into an organisation; the two may be combined | nothing |

Collections must be writable for you. As in the app, read-only collections
an item is in stay. A moved item cannot be moved back. With `--collection`
alone (no `--organization`) the organisation is found from the collections,
which must all belong to one; `move` and `add` then fail and say so when
the name fits collections of several organisations.

### Folders

| Command | Does | Prints |
|---|---|---|
| `folders` | lists the folders | `NAME<TAB>ID<TAB>ACCOUNT` |
| `folder add NAME` | adds a folder (`a/b` nests it in `a`) | nothing |
| `folder rename OLD NEW` | renames a folder, with the folders nested in it | nothing |
| `folder remove NAME` | removes a folder; its items move to no folder, nested folders stay | nothing |

A parent that exists only through nested names (`Work` of `Work/Code`) can
be renamed, not removed.

### Settings

The settings the background service uses, as the app's Settings has them.

| Command | Does |
|---|---|
| `settings` | prints them, `KEY<TAB>VALUE` per line |
| `settings set KEY VALUE` | changes one |
| `settings forget-approvals` | every "first time" SSH key asks again |

| KEY | VALUE |
|---|---|
| `cli-access` | `on`, `off`: whether `huja` may use the vault |
| `cli-ask` | `never`, `first`, `every`: when Hushjar asks before `huja` reads or changes an item |
| `lock-after` | `1m`, `5m`, `15m`, `30m`, `1h`, `4h`, `never`: lock after this long unused |
| `ssh-agent` | `on`, `off`: the SSH agent |
| `ssh-ask` | `never`, `first`, `every`: when SSH keys without their own setting ask |
| `ssh-key.NEEDLE` | `off` (not offered), `never`, `first`, `every`, or `default` (follow `ssh-ask`); `settings` prints `ssh-key.ITEM-ID` |

A change that loosens the protection (fewer questions, a longer lock time,
the agent or a key switched on) needs the user's OK in Hushjar's window
(or in `huja configure`), even when `cli-ask` is `never`, unless every
unlocked account was unlocked with `huja unlock`. Without either it fails. Turning `cli-access` off
cannot be undone from `huja`.

### Attachments

| Command | Does |
|---|---|
| `attachments NEEDLE [USER] [--folder F]` | prints `ID<TAB>NAME<TAB>SIZE` per attachment (SIZE: bytes stored on the server, a little more than the file) |
| `attachment get NEEDLE [USER] ATTACHMENT [--folder F] [--output PATH\|-]` | writes the attachment to PATH, or to standard output without `--output` or with `-` |
| `attachment add NEEDLE [USER] FILE [--folder F]` | attaches FILE, under its own name |
| `attachment remove NEEDLE [USER] ATTACHMENT [--folder F]` | deletes the attachment |

ATTACHMENT is an attachment's ID or name; names can repeat, IDs cannot.
Files are written readable by their owner only.

### Export and import

| Command | Does |
|---|---|
| `export [--format F] [--scope S] [--output PATH\|-] --password-stdin` | exports the account's vault; prints the path written |
| `import FILE\|- [--format F] [--folder NAME \| --no-folder] [--password-stdin]` | imports the items of a file; prints what it did |

`export` needs the master password as the first line of standard input
(`--password-stdin`), as the app asks for it: the file may hold every
password readable by anyone. `--format`:

- `json` (the default) and `csv`: unencrypted. CSV leaves out cards,
  identities and SSH keys.
- `encrypted-json`: encrypted with the account's key; only this account can
  import it.
- `protected-json`: encrypted with a file password, given as the second
  line of standard input.

`--scope personal` (the default) exports the personal vault; `--scope ORG`
an organisation's items, by its name or ID. Without `--output` the file is
`hushjar-export-DATE.json` (or `.csv`) in the current folder; `-` writes to
standard output. Files are written readable by their owner only. An
organisation's policy can forbid exporting the personal vault.

`import` reads FILE (`-`: standard input, at most 64 MB) and finds its
format by itself, or takes `--format`: `bitwarden-json` (or `json`;
unencrypted, account-encrypted from the same account, or password-protected),
`bitwarden-csv` (or `csv`), `chrome-csv` (Chrome, Chromium, Edge),
`firefox-csv`, `safari-csv`, `keepassxc-csv`, `lastpass-csv`,
`1password-csv` (logins and notes; other types become notes). A
password-protected file takes its password from `--password-stdin`. Items
keep the file's folders, created when missing (folders of the same name
are reused); `--folder NAME` puts all of them into one folder, `--no-folder`
into none. It prints, for example,
`Imported 9 items, and created 4 folders.`, and says how many entries of
types Hushjar cannot make were left out.

### Sends

| Command | Does |
|---|---|
| `sends` | one line per Send (below) |
| `send add --text-stdin --name N [OPTION]..` | shares the text on standard input; prints the link |
| `send add --file PATH [--name N] [OPTION]..` | shares a file (named after it by default); prints the link |
| `send edit SEND [OPTION].. [--text-stdin] [--show-text] [--show-email] [--enable] [--remove-password]` | changes what is given; prints the link |
| `send remove SEND` | deletes the Send |
| `send link SEND` | prints the link |

SEND is a Send's ID or name. OPTIONs: `--name N`, `--notes TEXT`,
`--max-access N` (views; `none` in `edit` for no limit), `--expires TIME`
(the link stops working; `never`, the default), `--delete-after TIME`
(the server deletes the Send; 7 days by default), `--hide-text` (the
recipient clicks to see the text), `--hide-email` (hide your email from
the recipient), `--disable` (nobody can open it), `--password-stdin` (an
access password, from the first line of standard input). TIME is days
(`7`, `7d`) or hours (`12h`), at most 31 days. `--text-stdin` and
`--password-stdin` cannot both read standard input: set the password with
`send edit` afterwards. The text is all of standard input, less one line
break at its end.

`sends` prints `ID TYPE NAME VIEWS DELETION EXPIRATION FLAGS ACCOUNT`,
separated by tabs: TYPE is `text` or `file`, VIEWS `3` or `3/10` (with a
limit), the dates as the server gives them (EXPIRATION `never` without
one), FLAGS `disabled`, `password` and `hide-email` separated by commas
(`-` for none). The link holds the Send's key, so anyone who has it can
open the Send: it goes to standard output only. An organisation's policy
can forbid Sends, or hiding the email. Files of up to 60 MB can be sent
from `huja`.

## Examples

```sh
huja unlocked || { echo "ask the user to run: huja unlock" >&2; exit 1; }

# Adding an account from a script, with an authenticator code.
printf '%s\n' "$MASTER" | huja login --server vault.example.com --email sam@example.com \
    --password-stdin --code "$(totp-tool)" --method authenticator
# Email two-step login: the first run has the code sent and stops.
printf '%s\n' "$MASTER" | huja login --server bitwarden.eu --email sam@example.com \
    --password-stdin --method email
printf '%s\n' "$MASTER" | huja login --server bitwarden.eu --email sam@example.com \
    --password-stdin --method email --code 123456
huja login --account sam@example.com --approve-from-device   # prints the phrase, waits

huja login-requests                          # on a device that is signed in
huja approve-login 3f1c…-id
printf '%s\n' "$PIN" | huja pin set --pin-stdin
printf '%s\n' "$PIN" | huja unlock --pin-stdin --account sam@example.com

huja get github.com                          # the password
huja get GitHub --field username
huja get 3f1c…-id --raw | jq -r .login.uris[]
huja code GitHub                             # the verification code now
huja list --fields id,name,user,folder

printf '%s\n' "$PASSWORD" | huja add "Router" admin --uri http://192.168.1.1 --password-stdin
huja add "Staging DB" deploy --folder Work --notes "rotated monthly" --generate --length 24
huja edit "Staging DB" --generate --no-symbols   # prints the new password
huja edit Router --uri http://192.168.1.2 --notes ""
huja remove Router
huja restore Router
printf '%s\n%s\n' "$NUMBER" "$CVV" | huja add Visa --type card --cardholder "Sam Example" \
    --exp-month 4 --exp-year 2031 --number-stdin --code-stdin
huja add Deploy --type ssh-key --generate >> ~/.ssh/authorized_keys.new   # the public key
printf '%s\n' "$PIN" | huja edit Router --hidden-field PIN --field Model=RT-AX58U
huja edit Router --to-folder Home --favorite
huja move Router --organization Acme --collection Network
huja clone "Staging DB" --name "Staging DB (test)" --to-folder Home   # prints the new item's ID
huja folder add Work/Code
huja remove "Old DB" && huja purge "Old DB" --yes   # gone for good
huja settings set cli-ask every
huja attachment add Router ./router-backup.cfg
huja attachments Router                          # ID, name, size
huja attachment get Router router-backup.cfg > restored.cfg
printf '%s\n' "$MASTER" | huja export --format csv --output vault.csv --password-stdin
printf '%s\n%s\n' "$MASTER" "$FILE_PASSWORD" | huja export --format protected-json --password-stdin
huja import chrome-passwords.csv --folder "From Chrome"
printf 'Guest network: honeycomb\n' | huja send add --text-stdin --name Wi-Fi --max-access 3 --expires 1
huja send add --file ./invoice.pdf --delete-after 12h   # prints the link
huja sends
huja send remove Wi-Fi
```
