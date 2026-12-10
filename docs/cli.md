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
  a line break, so `$(huja get …)` gives the password. A Send's link holds
  its key: treat it as a secret.
- **The app may ask.** When "Ask before huja uses an item" is on, `get`,
  `code`, `history`, `add`, `edit`, `remove`, the attachment commands,
  `import`, `send add|edit|remove|link` wait for the user's OK in
  Hushjar's window. `huja` prints
  `huja: waiting for your OK in Hushjar's window` on standard error and
  waits up to about 75 seconds. A refusal fails with
  `huja: not allowed in Hushjar's window`. Accounts unlocked with
  `huja unlock` never ask.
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
