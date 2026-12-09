# huja: the command line

`huja` reads and changes the items of Hushjar's unlocked accounts. It is
made for scripts and agents: every command takes all it needs from its
arguments, prints its result on standard output and its errors on standard
error, and never opens an editor or asks a question. The one exception is
`huja unlock`, which asks for the master password on the terminal: a
person runs it.

`huja usage` prints this guide, for the version installed.

## For agents

- **Check first:** `huja unlocked` exits 0 when an account is unlocked and 1
  (silently) when not. When it fails, ask the user to run `huja unlock` in
  a terminal. Never ask for the master password yourself.
- **Exit codes:** 0 on success, 1 on any failure. A failure prints one
  message on standard error, starting with `huja: `.
- **Secrets go to standard output only.** `get` prints just the value with
  a line break, so `$(huja get …)` gives the password.
- **The app may ask.** When "Ask before huja uses an item" is on, `get`,
  `code`, `history`, `add`, `edit` and `remove` wait for the user's OK in
  Hushjar's window. `huja` prints
  `huja: waiting for your OK in Hushjar's window` on standard error and
  waits up to about 75 seconds. A refusal fails with
  `huja: not allowed in Hushjar's window`. Accounts unlocked with
  `huja unlock` never ask.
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
| `unlock` | asks for master passwords on the terminal (a person runs it) | nothing |
| `lock` | locks the accounts | nothing |
| `sync` | syncs the unlocked accounts with their servers | nothing |
| `stop-agent` | stops the background service, locking everything | nothing |
| `daemon` | runs the background service in the foreground | nothing |
| `usage` | | this guide |
| `help` | | the short list of commands |

The background service starts by itself when needed. Without the app it
locks the accounts after the "Lock after" time of the settings without use.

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
