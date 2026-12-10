# huja: the command line

`huja` reads and changes the items of Hushjar's unlocked accounts, and adds
and signs in the accounts themselves. It is made for scripts and agents:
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
  a line break, so `$(huja get …)` gives the password.
- **The app may ask.** When "Ask before huja uses an item" is on, `get`,
  `code`, `history`, `add`, `edit`, `remove`, `logout`, `remove-account`,
  `pin set`, `pin remove`, `approve-login` and `deny-login` wait for the
  user's OK in Hushjar's window. `huja` prints
  `huja: waiting for your OK in Hushjar's window` on standard error and
  waits up to about 75 seconds. A refusal fails with
  `huja: not allowed in Hushjar's window`. Accounts unlocked or signed in
  with their master password in `huja` never ask; a PIN does not count.
- **Signing in from a script** (`huja login … --password-stdin`) stops at
  each step it lacks, with one of the messages under
  [Signing in](#signing-in), and exits 1. Run it again with the flag the
  message names, within 10 minutes.
- **Pick items by ID** once you know it (`huja list --fields id,name`): names
  can repeat, IDs cannot.
- **Several accounts:** narrow every command with `--account EMAIL`.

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
| `stop-agent` | stops the background service, locking everything | nothing |
| `daemon` | runs the background service in the foreground | nothing |
| `usage` | | this guide |
| `help` | | the short list of commands |

Commands for one account (`fingerprint`, `pin`, `unlock --pin…`,
`remove-account`) need `--account` when more than one would do.
Compare a login request's phrase with the one the other device shows
before approving it.

The background service starts by itself when needed. Without the app it
locks the accounts after the "Lock after" time of the settings without use.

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
| `list [--fields F,..]` | one line per item, fields separated by tabs, sorted by name |
| `search TERM [--fields F,..] [--folder F]` | as `list`, the matching items |
| `get NEEDLE [USER] [--folder F]` | the main value: a login's password, a note's text, a card's number, an SSH key's private key, an identity's name |
| `get … --field NAME` | one field (below) |
| `get … --full` | the main value, then `Label: value` lines, then the notes after a blank line |
| `get … --raw` | the whole item as JSON (below) |
| `code NEEDLE [USER] [--folder F]` | the current verification code |
| `history NEEDLE [USER] [--folder F]` | `DATE: PASSWORD` per earlier password |
| `generate [LEN] [--no-symbols] [--only-numbers] [--nonconfusables] [--diceware]` | a new password (16 characters; LEN words with `--diceware`, 5 by default). Needs no account. |

`list` fields: `name` (the default), `user`, `folder`, `id`, `uri` (all
URIs, space-separated), `type` (`login`, `note`, `card`, `identity`,
`ssh-key`, `other`), `account` (its email). Tabs and line breaks in values
become spaces. `list` shows no secrets.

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

### Changing

| Command | Does |
|---|---|
| `add NAME [USER] [--uri URI].. [--folder F] [--notes TEXT] [PASSWORD]` | adds a login |
| `edit NEEDLE [USER] [--folder F] [--name N] [--username U] [--uri URI].. [--notes TEXT] [PASSWORD]` | changes an item: what is given, nothing else |
| `remove NEEDLE [USER] [--folder F]` | moves the item to the trash |

PASSWORD is one of:

- `--password-stdin`: the first line of standard input. Standard input must
  be piped, and not empty.
- `--generate [--length N] [--no-symbols] [--only-numbers]
  [--nonconfusables] [--diceware]`: a new password, as `generate` makes it,
  printed on standard output.

Without PASSWORD, `add` makes a login without a password and `edit` keeps
the password. Never put a password in the arguments: other programs can
read them.

In `edit`, `--folder` and USER pick the item; `--username` sets the new
username. `--uri` replaces all URIs; `--notes ""` clears the notes. For
items other than logins only `--name` and `--notes` apply. A changed
password goes into the item's password history. `add` needs one unlocked
account (or `--account`), and `--folder` must name an existing folder.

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
```
