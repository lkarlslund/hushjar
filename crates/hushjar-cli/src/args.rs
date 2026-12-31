//! The command line, parsed by hand: a command, its arguments and its
//! options. `--account A` is accepted before or after the command.

use hushjar_core::vault::ItemKind;

use crate::Error;
use crate::files::{self, FilesCmd};
pub use crate::item_args::{FieldChange, SettingsCmd, StdinRest, StdinValue, Values};

/// A column of `huja list` and `huja search`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Name,
    User,
    Folder,
    Id,
    Uri,
    Type,
    Account,
    Organization,
    Favorite,
}

impl Field {
    fn parse(name: &str) -> Result<Field, Error> {
        Ok(match name.trim() {
            "name" => Field::Name,
            "user" | "username" => Field::User,
            "folder" => Field::Folder,
            "id" => Field::Id,
            "uri" | "url" => Field::Uri,
            "type" => Field::Type,
            "account" => Field::Account,
            "organization" | "organisation" | "org" => Field::Organization,
            "favorite" | "favourite" => Field::Favorite,
            other => return Err(Error::msg(format!("unknown field '{other}'"))),
        })
    }

    fn parse_list(list: &str) -> Result<Vec<Field>, Error> {
        list.split(',')
            .filter(|f| !f.trim().is_empty())
            .map(Field::parse)
            .collect()
    }
}

/// What picks one item: a name, ID or address, and optionally the user
/// name and folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Needle {
    pub needle: String,
    pub user: Option<String>,
    pub folder: Option<String>,
}

/// How to make a new password (`huja generate`, `--generate`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Generate {
    /// Characters, or words with `diceware`.
    pub len: Option<u8>,
    pub no_symbols: bool,
    pub only_numbers: bool,
    pub nonconfusables: bool,
    pub diceware: bool,
}

/// `huja folder …`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderCmd {
    Add { name: String },
    Rename { old: String, new: String },
    Remove { name: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    Help,
    /// The full guide (docs/cli.md).
    Usage,
    Version,
    Daemon,
    Status,
    Unlocked,
    Unlock,
    Lock,
    Sync,
    StopAgent,
    /// The full-screen terminal UI.
    Configure,
    /// Prints the shell code that points `SSH_AUTH_SOCK` at the agent.
    SshAgent {
        shell: Option<crate::ssh_agent::Shell>,
    },
    List {
        fields: Vec<Field>,
        /// The archived items instead of the others.
        archived: bool,
    },
    Get {
        needle: Needle,
        field: Option<String>,
        full: bool,
        raw: bool,
    },
    Search {
        term: String,
        fields: Vec<Field>,
        folder: Option<String>,
        archived: bool,
    },
    Code {
        needle: Needle,
    },
    History {
        needle: Needle,
    },
    Generate(Generate),
    Add {
        kind: ItemKind,
        values: Values,
    },
    Edit {
        needle: Needle,
        values: Values,
    },
    /// Makes a copy of an item as a new one; prints its ID.
    Clone {
        needle: Needle,
        /// `--name`: the copy's name, instead of "NAME (copy)".
        name: Option<String>,
        /// `--to-folder`: the copy's folder; empty for no folder.
        to_folder: Option<String>,
    },
    Remove {
        needle: Needle,
    },
    /// The items in the trash.
    Trash {
        fields: Vec<Field>,
    },
    Restore {
        needle: Needle,
    },
    /// Deletes an item in the trash for good; `yes` confirms it.
    Purge {
        needle: Needle,
        yes: bool,
    },
    Archive {
        needle: Needle,
    },
    Unarchive {
        needle: Needle,
    },
    Move {
        needle: Needle,
        /// `--to-folder`: the folder to move the item into; empty for none.
        to_folder: Option<String>,
        organization: Option<String>,
        collections: Vec<String>,
    },
    /// Lists collections, an item's collections, or sets them.
    Collections {
        needle: Option<Needle>,
        organization: Option<String>,
        collections: Vec<String>,
    },
    Organizations,
    Folders,
    Folder(FolderCmd),
    Settings(SettingsCmd),
    /// Attachments, export and import, Sends.
    Files(FilesCmd),
    /// Signing in, logging out, PINs and login requests (see `accounts`).
    Account(crate::accounts::AccountCmd),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    /// `--account`: an email, local ID or server name.
    pub account: Option<String>,
    pub cmd: Cmd,
}

pub const USAGE: &str = "\
Usage: huja <command> [options]

Commands:
  status                      list the accounts and whether they are unlocked
  unlocked                    exit 0 if an account is unlocked, 1 if not
  unlock [--password-stdin | --pin-stdin | --pin]
                              unlock the locked accounts (with a PIN: one account)
  login [--server S --email E] [--password-stdin] [--code C --method M]
      [--remember] [--new-device-code C] [--security-key] [--approve-from-device]
                              add an account, or sign one in again (--account A)
  logout                      log out: lock and forget the offline copy
  remove-account              remove an account from this computer (--account A)
  fingerprint                 print the account's fingerprint phrase
  pin set [--pin-stdin] [--persist] | pin remove
                              set or remove the account's PIN for unlocking
  login-requests              list other devices' login requests
  approve-login ID | deny-login ID
                              answer another device's login request
  lock                        lock the accounts
  sync                        sync the unlocked accounts with their servers
  list [--fields F,..] [--archived]
                              list the items, or the archived ones (fields:
                              name,user,folder,id,uri,type,account,organization,favorite)
  get NEEDLE [USER]           print an item's password (or note, card number, SSH key)
      [--folder F] [--field F] [--full] [--raw]
  search TERM [--fields F,..] [--folder F] [--archived]
                              list the items whose name, user, URI or folder contain TERM
  code NEEDLE [USER] [--folder F]
                              print the item's current verification code
  history NEEDLE [USER] [--folder F]
                              print the item's password history
  generate [LEN] [--no-symbols] [--only-numbers] [--nonconfusables] [--diceware]
                              print a new password (LEN words with --diceware)
  add NAME [USER] [--type T] [--folder F] [VALUES]
                              add a login, note, card, identity or ssh-key;
                              prints its ID
  edit NEEDLE [USER] [--folder F] [--name N] [--to-folder F] [VALUES]
                              change an item; --uri replaces all its URIs,
                              --add-uri and --remove-uri change single ones
  clone NEEDLE [USER] [--folder F] [--name N] [--to-folder F]
                              make a copy of an item as a new one; prints its ID
  remove NEEDLE [USER] [--folder F]
                              move an item to the trash
  trash [--fields F,..]       list the items in the trash
  restore NEEDLE [USER] [--folder F]
                              take an item out of the trash
  purge NEEDLE [USER] [--folder F] --yes
                              delete an item in the trash for good
  archive NEEDLE [USER] [--folder F], unarchive …
                              move an item into or out of the archive
  move NEEDLE [USER] [--folder F] [--to-folder F] [--organization O --collection C..]
                              move an item to a folder (--to-folder \"\": none),
                              or a personal item into an organisation; --collection
                              alone names the organisation by its collections
  organizations               list the organisations
  collections [--organization O]
                              list the collections
  collections NEEDLE [USER] [--folder F] [--collection C..]
                              print an item's collections, or set them
  folders                     list the folders
  folder add NAME, folder rename OLD NEW, folder remove NAME
                              add, rename (with the folders inside) or remove a folder
  settings                    print the settings the background service uses
  settings set KEY VALUE      change one (see huja usage)
  settings forget-approvals   make every SSH key ask again before its next use
  attachments NEEDLE [USER]   list an item's attachments (ID, name, size)
  attachment get NEEDLE [USER] ATTACHMENT [--output PATH|-]
                              save an attachment (to standard output by default)
  attachment add NEEDLE [USER] FILE
  attachment remove NEEDLE [USER] ATTACHMENT
  export [--format json|csv|encrypted-json|protected-json] [--scope personal|ORG]
      [--output PATH|-] --password-stdin
                              export the vault; stdin: the master password,
                              then the file password for protected-json
  import FILE|- [--format F] [--folder NAME|--no-folder] [--password-stdin]
                              import items (formats: huja usage)
  sends                       list the Sends
  send add (--text-stdin --name N | --file PATH) [SEND OPTIONS]
                              make a Send and print its link
  send edit SEND [SEND OPTIONS] [--text-stdin] [--show-text] [--show-email]
      [--enable] [--remove-password]
                              change a Send and print its link
  send remove SEND            delete a Send
  send link SEND              print a Send's link
  ssh-agent [-s | -c | -f]    print shell code that sets SSH_AUTH_SOCK (sh, csh or fish);
                              use eval \"$(huja ssh-agent)\"
  configure                   accounts, settings and approvals on a full-screen
                              terminal (for people, not scripts)
  stop-agent                  stop the Hushjar daemon
  daemon                      run the daemon in the foreground
  help, --help                show this text
  usage                       print the full guide, for scripts and agents
  --version                   show the version

Options for every command:
  --account A                 only the account with this email, ID or server name

VALUES, for add and edit (only those of the item's type apply):
  every type: --notes TEXT | --notes-stdin, --favorite, --reprompt,
      --field NAME=VALUE, --hidden-field NAME, --bool-field NAME=true|false,
      edit only: --remove-field NAME, --no-favorite, --no-reprompt
  login: --username U, --uri URI.., --totp-stdin (edit: --no-totp,
      --add-uri URI.., --remove-uri URI..), PASSWORD:
      --password-stdin, or --generate [--length N] [--no-symbols]
      [--only-numbers] [--nonconfusables] [--diceware] (printed)
  card: --cardholder N, --brand B, --exp-month M, --exp-year Y,
      --number-stdin, --code-stdin
  identity: --title, --first-name, --middle-name, --last-name, --username,
      --company, --email, --phone, --address1..3, --city, --state,
      --postal-code, --country, --ssn-stdin, --passport-number-stdin,
      --license-number-stdin
  ssh-key: --generate [--key-type ed25519|ecdsa-256|ecdsa-384|ecdsa-521|
      rsa-2048|rsa-3072|rsa-4096] (prints the public key), or
      --private-key-stdin [--passphrase-stdin] (OpenSSH, PEM, PKCS#8 or
      PuTTY; RSA, ECDSA, Ed25519 or DSA)
  add only: --organization O --collection C.. (with --collection alone the
      organisation is found from the collections)
Each --…-stdin option takes the next line of standard input, in the order
given; --notes-stdin and --private-key-stdin take all that is left.

SEND OPTIONS: --name N, --notes TEXT, --max-access N, --expires DAYS|12h|never,
  --delete-after DAYS|12h (7 days by default), --hide-text, --hide-email,
  --disable, --password-stdin (the access password)

NEEDLE is an item's ID, its name, or an address whose host matches a URI.
ATTACHMENT and SEND are an ID or a name.
";

/// The options a command takes: those with a value and plain flags.
pub(crate) struct Spec {
    pub values: &'static [&'static str],
    pub flags: &'static [&'static str],
    /// Smallest and largest number of plain arguments.
    pub args: (usize, usize),
}

#[derive(Default)]
pub(crate) struct Parsed {
    pub args: Vec<String>,
    values: Vec<(&'static str, String)>,
    flags: Vec<&'static str>,
    /// Every option given, in order.
    pub order: Vec<&'static str>,
}

impl Parsed {
    pub fn value(&self, name: &str) -> Option<String> {
        self.values
            .iter()
            .rev()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    }

    pub fn all(&self, name: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }

    fn needle(&self) -> Needle {
        Needle {
            needle: self.args[0].clone(),
            user: self.args.get(1).cloned(),
            folder: self.value("folder"),
        }
    }
}

fn spec(command: &str) -> Option<Spec> {
    let none: &'static [&'static str] = &[];
    let plain = |args| Spec {
        values: none,
        flags: none,
        args,
    };
    let needle = Spec {
        values: &["folder"],
        flags: none,
        args: (1, 2),
    };
    const GENERATE: [&str; 4] = ["no-symbols", "only-numbers", "nonconfusables", "diceware"];
    Some(match command {
        "help" | "usage" | "version" | "daemon" | "status" | "unlocked" | "lock" | "sync"
        | "stop-agent" | "configure" => plain((0, 0)),
        "ssh-agent" => Spec {
            values: none,
            flags: &["sh", "csh", "fish"],
            args: (0, 0),
        },
        "list" => Spec {
            values: &["fields"],
            flags: &["archived"],
            args: (0, 0),
        },
        "get" => Spec {
            values: &["folder", "field"],
            flags: &["full", "raw"],
            args: (1, 2),
        },
        "search" => Spec {
            values: &["fields", "folder"],
            flags: &["archived"],
            args: (1, 1),
        },
        "code" | "history" | "remove" | "restore" | "archive" | "unarchive" => needle,
        "purge" => Spec {
            values: &["folder"],
            flags: &["yes"],
            args: (1, 2),
        },
        "trash" => Spec {
            values: &["fields"],
            flags: none,
            args: (0, 0),
        },
        "move" => Spec {
            values: &["folder", "to-folder", "organization", "collection"],
            flags: none,
            args: (1, 2),
        },
        "clone" => Spec {
            values: &["folder", "name", "to-folder"],
            flags: none,
            args: (1, 2),
        },
        "collections" => Spec {
            values: &["folder", "organization", "collection"],
            flags: none,
            args: (0, 2),
        },
        "organizations" | "folders" => plain((0, 0)),
        "folder" => plain((2, 3)),
        "settings" => plain((0, 3)),
        "generate" => Spec {
            values: none,
            flags: &GENERATE,
            args: (0, 1),
        },
        "add" => crate::item_args::ADD,
        "edit" => crate::item_args::EDIT,
        other => return crate::accounts::spec(other),
    })
}

/// The command's real name for an alias.
fn canonical(command: &str) -> &str {
    match command {
        "ls" => "list",
        "rm" => "remove",
        "gen" => "generate",
        "totp" => "code",
        "stop" => "stop-agent",
        "orgs" | "organisations" => "organizations",
        other => other,
    }
}

pub(crate) fn parse_options(
    command: &str,
    spec: &Spec,
    tokens: &[String],
    account: &mut Option<String>,
) -> Result<Parsed, Error> {
    let mut parsed = Parsed::default();
    let mut tokens = tokens.iter();
    let mut only_args = false;
    while let Some(token) = tokens.next() {
        if only_args || token == "-" || !token.starts_with('-') {
            parsed.args.push(token.clone());
            continue;
        }
        if token == "--" {
            only_args = true;
            continue;
        }
        let (name, inline) = match token.trim_start_matches('-').split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (token.trim_start_matches('-'), None),
        };
        if !token.starts_with("--") {
            return Err(Error::msg(format!(
                "unknown option '{token}' for {command}"
            )));
        }
        let mut value = |name: &str| -> Result<String, Error> {
            match &inline {
                Some(v) => Ok(v.clone()),
                None => tokens
                    .next()
                    .cloned()
                    .ok_or_else(|| Error::msg(format!("--{name} needs a value"))),
            }
        };
        if name == "account" {
            *account = Some(value(name)?);
        } else if let Some(known) = spec.values.iter().find(|v| **v == name) {
            let v = value(name)?;
            parsed.values.push((known, v));
            parsed.order.push(known);
        } else if let Some(known) = spec.flags.iter().find(|f| **f == name) {
            if inline.is_some() {
                return Err(Error::msg(format!("--{name} takes no value")));
            }
            parsed.flags.push(known);
            parsed.order.push(known);
        } else {
            return Err(Error::msg(format!(
                "unknown option '--{name}' for {command}"
            )));
        }
    }
    let (least, most) = spec.args;
    if parsed.args.len() < least {
        return Err(Error::msg(format!(
            "{command} needs more arguments; see huja help"
        )));
    }
    if parsed.args.len() > most {
        return Err(Error::msg(format!(
            "too many arguments for {command}; see huja help"
        )));
    }
    Ok(parsed)
}

fn generate_options(p: &Parsed, len: Option<String>) -> Result<Generate, Error> {
    Ok(Generate {
        len: len
            .map(|s| {
                s.parse::<u8>()
                    .map_err(|_| Error::msg(format!("'{s}' is not a length")))
            })
            .transpose()?,
        no_symbols: p.flag("no-symbols"),
        only_numbers: p.flag("only-numbers"),
        nonconfusables: p.flag("nonconfusables"),
        diceware: p.flag("diceware"),
    })
}

/// `--generate` and its options, or `None`.
pub(crate) fn generate_flag(p: &Parsed) -> Result<Option<Generate>, Error> {
    let generating = p.flag("generate");
    let options = [
        "length",
        "no-symbols",
        "only-numbers",
        "nonconfusables",
        "diceware",
    ];
    if !generating && options.iter().any(|o| p.flag(o) || p.value(o).is_some()) {
        return Err(Error::msg("password options need --generate"));
    }
    if !generating {
        return Ok(None);
    }
    generate_options(p, p.value("length")).map(Some)
}

fn folder_command(args: &[String]) -> Result<FolderCmd, Error> {
    let arg = |i: usize| args[i].clone();
    Ok(match (args[0].as_str(), args.len()) {
        ("add" | "new", 2) => FolderCmd::Add { name: arg(1) },
        ("rename" | "mv", 3) => FolderCmd::Rename {
            old: arg(1),
            new: arg(2),
        },
        ("remove" | "rm", 2) => FolderCmd::Remove { name: arg(1) },
        _ => {
            return Err(Error::msg(
                "use huja folder add NAME, folder rename OLD NEW or folder remove NAME",
            ));
        }
    })
}

/// Parses the arguments after the program's name.
pub fn parse(tokens: &[String]) -> Result<Args, Error> {
    let mut account = None;
    let mut rest = tokens;
    // Options before the command.
    let command = loop {
        let Some((first, tail)) = rest.split_first() else {
            break None;
        };
        match first.as_str() {
            "-h" | "--help" => {
                rest = tail;
                break Some("help".to_string());
            }
            "-V" | "--version" => {
                rest = tail;
                break Some("version".to_string());
            }
            "--account" => {
                let (value, tail) = tail
                    .split_first()
                    .ok_or_else(|| Error::msg("--account needs a value"))?;
                account = Some(value.clone());
                rest = tail;
            }
            s if s.starts_with("--account=") => {
                account = Some(s["--account=".len()..].to_string());
                rest = tail;
            }
            s if s.starts_with('-') => {
                return Err(Error::msg(format!("unknown option '{s}'; see huja help")));
            }
            s => {
                rest = tail;
                break Some(s.to_string());
            }
        }
    };
    let Some(command) = command else {
        return Ok(Args {
            account,
            cmd: Cmd::Help,
        });
    };
    let command = canonical(&command).to_string();
    if let Some(cmd) = files::parse(&command, rest, &mut account)? {
        return Ok(Args { account, cmd });
    }
    let Some(spec) = spec(&command) else {
        return Err(Error::msg(format!(
            "unknown command '{command}'; see huja help"
        )));
    };
    if command == "help" || rest.iter().any(|t| t == "--help" || t == "-h") {
        return Ok(Args {
            account,
            cmd: Cmd::Help,
        });
    }
    // ssh-agent's own short options, as `ssh-agent -s` and `-c` have them.
    let short: Vec<String>;
    let rest = if command == "ssh-agent" {
        short = rest
            .iter()
            .map(|t| match t.as_str() {
                "-s" => "--sh".to_string(),
                "-c" => "--csh".to_string(),
                "-f" => "--fish".to_string(),
                other => other.to_string(),
            })
            .collect();
        &short[..]
    } else {
        rest
    };
    let p = parse_options(&command, &spec, rest, &mut account)?;
    let fields = |default: Field| -> Result<Vec<Field>, Error> {
        match p.value("fields") {
            Some(list) => {
                let fields = Field::parse_list(&list)?;
                if fields.is_empty() {
                    return Err(Error::msg("--fields needs at least one field"));
                }
                Ok(fields)
            }
            None => Ok(vec![default]),
        }
    };
    let cmd = match command.as_str() {
        "usage" => Cmd::Usage,
        "version" => Cmd::Version,
        "daemon" => Cmd::Daemon,
        "status" => Cmd::Status,
        "unlocked" => Cmd::Unlocked,
        "lock" => Cmd::Lock,
        "sync" => Cmd::Sync,
        "stop-agent" => Cmd::StopAgent,
        "configure" => Cmd::Configure,
        "ssh-agent" => {
            let chosen: Vec<_> = [
                (p.flag("sh"), crate::ssh_agent::Shell::Sh),
                (p.flag("csh"), crate::ssh_agent::Shell::Csh),
                (p.flag("fish"), crate::ssh_agent::Shell::Fish),
            ]
            .into_iter()
            .filter(|(on, _)| *on)
            .collect();
            if chosen.len() > 1 {
                return Err(Error::msg("ssh-agent takes only one of -s, -c and -f"));
            }
            Cmd::SshAgent {
                shell: chosen.first().map(|(_, shell)| *shell),
            }
        }
        "list" => Cmd::List {
            fields: fields(Field::Name)?,
            archived: p.flag("archived"),
        },
        "get" => Cmd::Get {
            needle: p.needle(),
            field: p.value("field"),
            full: p.flag("full"),
            raw: p.flag("raw"),
        },
        "search" => Cmd::Search {
            term: p.args[0].clone(),
            fields: fields(Field::Name)?,
            folder: p.value("folder"),
            archived: p.flag("archived"),
        },
        "code" => Cmd::Code { needle: p.needle() },
        "history" => Cmd::History { needle: p.needle() },
        "edit" => {
            let values = Values::parse(&p, false)?;
            if values.given.iter().all(|o| *o == "folder") {
                return Err(Error::msg("nothing to change; see huja help"));
            }
            Cmd::Edit {
                needle: p.needle(),
                values,
            }
        }
        "clone" => Cmd::Clone {
            needle: p.needle(),
            name: p.value("name"),
            to_folder: p.value("to-folder"),
        },
        "remove" => Cmd::Remove { needle: p.needle() },
        "trash" => Cmd::Trash {
            fields: fields(Field::Name)?,
        },
        "restore" => Cmd::Restore { needle: p.needle() },
        "purge" => Cmd::Purge {
            needle: p.needle(),
            yes: p.flag("yes"),
        },
        "archive" => Cmd::Archive { needle: p.needle() },
        "unarchive" => Cmd::Unarchive { needle: p.needle() },
        "move" => {
            let organization = p.value("organization");
            let collections = p.all("collection");
            let to_folder = p.value("to-folder");
            if organization.is_some() && collections.is_empty() {
                return Err(Error::msg("move needs at least one --collection"));
            }
            if organization.is_none() && collections.is_empty() && to_folder.is_none() {
                return Err(Error::msg(
                    "move needs --to-folder F, or --organization O with at least one --collection",
                ));
            }
            Cmd::Move {
                needle: p.needle(),
                to_folder,
                organization,
                collections,
            }
        }
        "collections" => {
            let collections = p.all("collection");
            let needle = (!p.args.is_empty()).then(|| p.needle());
            if needle.is_none() && (!collections.is_empty() || p.value("folder").is_some()) {
                return Err(Error::msg(
                    "--collection and --folder need the item: huja collections NEEDLE …",
                ));
            }
            if needle.is_some() && p.value("organization").is_some() {
                return Err(Error::msg(
                    "an item stays in its organisation; use huja move to change it",
                ));
            }
            Cmd::Collections {
                needle,
                organization: p.value("organization"),
                collections,
            }
        }
        "organizations" => Cmd::Organizations,
        "folders" => Cmd::Folders,
        "folder" => Cmd::Folder(folder_command(&p.args)?),
        "settings" => Cmd::Settings(SettingsCmd::parse(&p.args)?),
        "generate" => Cmd::Generate(generate_options(&p, p.args.first().cloned())?),
        "add" => {
            let kind = match p.value("type") {
                Some(name) => crate::item_args::parse_kind(&name)?,
                None => ItemKind::Login,
            };
            let mut values = Values::parse(&p, true)?;
            values.name = Some(p.args[0].clone());
            if let Some(user) = p.args.get(1) {
                if kind != ItemKind::Login {
                    return Err(Error::msg(
                        "USER is for logins; use --username for an identity",
                    ));
                }
                values.username = Some(user.clone());
            }
            Cmd::Add { kind, values }
        }
        other => crate::accounts::parse(other, &p)?,
    };
    Ok(Args { account, cmd })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hushjar_core::sshkey::Algorithm;
    use hushjar_core::vault::FieldType;

    fn args(line: &str) -> Result<Args, Error> {
        let tokens: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse(&tokens)
    }

    fn cmd(line: &str) -> Cmd {
        args(line).unwrap().cmd
    }

    #[test]
    fn no_arguments_and_help_show_the_usage() {
        assert_eq!(cmd(""), Cmd::Help);
        assert_eq!(cmd("--help"), Cmd::Help);
        assert_eq!(cmd("help"), Cmd::Help);
        assert_eq!(cmd("get --help"), Cmd::Help);
        assert_eq!(cmd("--version"), Cmd::Version);
        assert_eq!(cmd("usage"), Cmd::Usage);
    }

    #[test]
    fn account_goes_before_or_after_the_command() {
        let a = args("--account sam@example.com list").unwrap();
        assert_eq!(a.account.as_deref(), Some("sam@example.com"));
        let b = args("list --account=example.com").unwrap();
        assert_eq!(b.account.as_deref(), Some("example.com"));
        assert!(args("--account").is_err());
    }

    #[test]
    fn get_takes_a_needle_a_user_and_options() {
        assert_eq!(
            cmd("get Mail sam --folder Work --field totp --full"),
            Cmd::Get {
                needle: Needle {
                    needle: "Mail".into(),
                    user: Some("sam".into()),
                    folder: Some("Work".into()),
                },
                field: Some("totp".into()),
                full: true,
                raw: false,
            }
        );
        assert!(args("get").is_err());
        assert!(args("get a b c").is_err());
        assert!(args("get a --bogus").is_err());
        assert!(args("get a --full=yes").is_err());
        assert!(args("get a --field").is_err());
        // After `--` everything is an argument.
        assert!(matches!(cmd("get -- --odd"), Cmd::Get { needle, .. } if needle.needle == "--odd"));
    }

    #[test]
    fn list_fields_are_checked() {
        assert_eq!(
            cmd("list"),
            Cmd::List {
                fields: vec![Field::Name],
                archived: false,
            }
        );
        assert_eq!(
            cmd(
                "ls --fields name,user,folder,id,uri,type,account,organization,favorite --archived"
            ),
            Cmd::List {
                fields: vec![
                    Field::Name,
                    Field::User,
                    Field::Folder,
                    Field::Id,
                    Field::Uri,
                    Field::Type,
                    Field::Account,
                    Field::Organization,
                    Field::Favorite,
                ],
                archived: true,
            }
        );
        assert!(args("list --fields name,colour").is_err());
        assert!(args("list --fields ,").is_err());
        assert!(args("list extra").is_err());
    }

    fn values(line: &str) -> Values {
        match cmd(line) {
            Cmd::Add { values, .. } | Cmd::Edit { values, .. } => values,
            other => panic!("not add or edit: {other:?}"),
        }
    }

    #[test]
    fn add_collects_every_uri() {
        let line = "add Mail sam --uri https://a.example.com --uri b.example.com --folder Work";
        assert!(matches!(
            cmd(line),
            Cmd::Add {
                kind: ItemKind::Login,
                ..
            }
        ));
        let v = values(line);
        assert_eq!(v.name.as_deref(), Some("Mail"));
        assert_eq!(v.username.as_deref(), Some("sam"));
        assert_eq!(v.folder.as_deref(), Some("Work"));
        assert_eq!(
            v.uris,
            Some(vec!["https://a.example.com".into(), "b.example.com".into()])
        );
        assert_eq!(v.notes, None);
        assert!(v.stdin.is_empty() && v.generate.is_none());
    }

    #[test]
    fn add_and_edit_take_the_password_from_stdin_or_generate_it() {
        assert_eq!(
            values("add Mail --password-stdin").stdin,
            [StdinValue::Password]
        );
        assert_eq!(
            values("add Mail --generate --length 24 --no-symbols").generate,
            Some(Generate {
                len: Some(24),
                no_symbols: true,
                ..Generate::default()
            })
        );
        assert!(args("add Mail --password-stdin --generate").is_err());
        assert!(args("add Mail --length 24").is_err());
        let edit = cmd("edit Mail sam --username sam2 --uri a.example --uri b.example --notes hi");
        let Cmd::Edit { needle, values } = edit else {
            panic!("not edit");
        };
        assert_eq!(
            needle,
            Needle {
                needle: "Mail".into(),
                user: Some("sam".into()),
                folder: None,
            }
        );
        assert_eq!(values.username.as_deref(), Some("sam2"));
        assert_eq!(
            values.uris,
            Some(vec!["a.example".into(), "b.example".into()])
        );
        assert_eq!(values.notes.as_deref(), Some("hi"));
        assert_eq!(values.folder, None, "--folder of edit picks the item");
        assert!(args("edit Mail").is_err());
        assert!(args("edit Mail --folder Work").is_err());
    }

    #[test]
    fn add_takes_every_type() {
        assert!(matches!(
            cmd("add Memo --type note --notes-stdin"),
            Cmd::Add {
                kind: ItemKind::SecureNote,
                ..
            }
        ));
        let card = values(
            "add Visa --type card --cardholder Sam --brand Visa --exp-month 4 --exp-year 2031 \
             --code-stdin --number-stdin",
        );
        assert_eq!(
            card.plain,
            [
                ("cardholder", "Sam".to_string()),
                ("brand", "Visa".to_string()),
                ("exp-month", "4".to_string()),
                ("exp-year", "2031".to_string()),
            ]
        );
        // Standard input is read in the order the options are given.
        assert_eq!(card.stdin, [StdinValue::CardCode, StdinValue::CardNumber]);
        let identity = values("add Me --type identity --first-name Sam --ssn-stdin --email s@x");
        assert_eq!(
            identity.plain,
            [
                ("first-name", "Sam".to_string()),
                ("email", "s@x".to_string())
            ]
        );
        assert_eq!(identity.stdin, [StdinValue::Identity("ssn")]);
        let key = values("add Deploy --type ssh-key --generate --key-type rsa-4096");
        assert_eq!(key.key_type, Some(Algorithm::Rsa4096));
        for (name, alg) in [
            ("ecdsa", Algorithm::EcdsaP256),
            ("ecdsa-256", Algorithm::EcdsaP256),
            ("ecdsa-384", Algorithm::EcdsaP384),
            ("ecdsa-521", Algorithm::EcdsaP521),
        ] {
            let key = values(&format!(
                "add D --type ssh-key --generate --key-type {name}"
            ));
            assert_eq!(key.key_type, Some(alg), "{name}");
        }
        let import = values("add Old --type ssh-key --private-key-stdin --passphrase-stdin");
        assert_eq!(import.stdin, [StdinValue::Passphrase]);
        assert_eq!(import.rest, Some(StdinRest::PrivateKey));
        assert!(args("add X --type spaceship").is_err());
        assert!(args("add X --type card sam").is_err());
        assert!(args("add X --key-type ed25519").is_err());
        assert!(args("add X --type ssh-key --generate --key-type dsa").is_err());
        assert!(args("add X --type note --notes hi --notes-stdin").is_err());
        assert!(
            args("add X --type note --notes-stdin --type ssh-key --private-key-stdin").is_err()
        );
        assert!(args("add X --passphrase-stdin").is_err());
        // --organization alone is refused; --collection alone names the
        // organisation by its collections.
        assert!(args("add X --organization Acme").is_err());
        let solo = values("add X --collection Team");
        assert_eq!(solo.organization, None);
        assert_eq!(solo.collections, ["Team"]);
        let org = values("add X --organization Acme --collection Team --collection Ops");
        assert_eq!(org.organization.as_deref(), Some("Acme"));
        assert_eq!(org.collections, ["Team", "Ops"]);
    }

    #[test]
    fn custom_fields_and_flags_in_order() {
        let v = values(
            "edit Mail --field Pin=12=34 --hidden-field Secret --bool-field Admin=yes \
             --remove-field Old --totp-stdin --favorite --no-reprompt --to-folder Home",
        );
        assert_eq!(
            v.fields,
            [
                FieldChange::Set {
                    name: "Pin".into(),
                    value: Some("12=34".into()),
                    kind: FieldType::Text
                },
                FieldChange::Set {
                    name: "Secret".into(),
                    value: None,
                    kind: FieldType::Hidden
                },
                FieldChange::Set {
                    name: "Admin".into(),
                    value: Some("true".into()),
                    kind: FieldType::Boolean
                },
                FieldChange::Remove("Old".into()),
            ]
        );
        assert_eq!(
            v.stdin,
            [StdinValue::HiddenField("Secret".into()), StdinValue::Totp]
        );
        assert_eq!((v.favorite, v.reprompt), (Some(true), Some(false)));
        assert_eq!(v.to_folder.as_deref(), Some("Home"));
        assert!(args("edit Mail --field NoValue").is_err());
        assert!(args("edit Mail --bool-field A=maybe").is_err());
        assert!(args("edit Mail --favorite --no-favorite").is_err());
        assert!(args("edit Mail --totp-stdin --no-totp").is_err());
        assert!(args("add Mail --no-totp").is_err(), "only edit clears");
        assert!(args("add Mail --to-folder Home").is_err());
    }

    #[test]
    fn clone_takes_a_name_and_a_folder() {
        assert_eq!(
            cmd("clone Mail sam --folder Work --name Copy --to-folder Home"),
            Cmd::Clone {
                needle: Needle {
                    needle: "Mail".into(),
                    user: Some("sam".into()),
                    folder: Some("Work".into()),
                },
                name: Some("Copy".into()),
                to_folder: Some("Home".into()),
            }
        );
        assert!(matches!(
            cmd("clone Mail"),
            Cmd::Clone {
                name: None,
                to_folder: None,
                ..
            }
        ));
        assert!(args("clone").is_err());
        assert!(args("clone Mail a b").is_err());
        assert!(args("clone Mail --generate").is_err());
    }

    #[test]
    fn uris_can_be_added_and_removed() {
        let v = values("edit Mail --add-uri a.example --add-uri b.example --remove-uri c.example");
        assert_eq!(
            v.add_uris,
            ["a.example".to_string(), "b.example".to_string()]
        );
        assert_eq!(v.remove_uris, ["c.example".to_string()]);
        assert_eq!(v.uris, None, "no --uri given");
        assert!(v.given.contains(&"add-uri") && v.given.contains(&"remove-uri"));
        // --uri cannot be combined with them.
        assert!(args("edit Mail --uri a.example --add-uri b.example").is_err());
        assert!(args("edit Mail --uri a.example --remove-uri b.example").is_err());
        assert!(args("edit Mail --uri a.example").is_ok());
        // Only edit takes them; add does not.
        assert!(args("add Mail --add-uri a.example").is_err());
        // And only for logins.
        use crate::item_args::check_applies;
        let uri = values("edit Memo --add-uri a");
        assert_eq!(
            check_applies(&uri, ItemKind::SecureNote, "Memo"),
            Err(Error::msg("--add-uri does not apply to Memo, a note"))
        );
    }

    #[test]
    fn values_fit_their_type() {
        use crate::item_args::check_applies;
        let card = values("edit Visa --cardholder Sam --notes x");
        assert!(check_applies(&card, ItemKind::Card, "Visa").is_ok());
        assert_eq!(
            check_applies(&card, ItemKind::Login, "Visa"),
            Err(Error::msg("--cardholder does not apply to Visa, a login"))
        );
        let login = values("edit Mail --username u --generate");
        assert!(check_applies(&login, ItemKind::Login, "Mail").is_ok());
        assert!(check_applies(&login, ItemKind::Identity, "Me").is_err());
        let generate = values("edit Key --generate");
        assert!(check_applies(&generate, ItemKind::SshKey, "Key").is_ok());
        assert!(check_applies(&generate, ItemKind::SecureNote, "Memo").is_err());
        let identity = values("edit Me --username u --postal-code 1234 --license-number-stdin");
        assert!(check_applies(&identity, ItemKind::Identity, "Me").is_ok());
        assert_eq!(
            check_applies(&identity, ItemKind::SshKey, "Key"),
            Err(Error::msg("--username does not apply to Key, an ssh-key"))
        );
    }

    #[test]
    fn trash_archive_and_organisations() {
        assert!(matches!(cmd("trash --fields id,name"), Cmd::Trash { .. }));
        assert!(matches!(cmd("restore Mail sam"), Cmd::Restore { .. }));
        assert_eq!(
            cmd("purge Mail --yes"),
            Cmd::Purge {
                needle: Needle {
                    needle: "Mail".into(),
                    ..Needle::default()
                },
                yes: true
            }
        );
        assert!(matches!(cmd("purge Mail"), Cmd::Purge { yes: false, .. }));
        assert!(matches!(cmd("archive Mail"), Cmd::Archive { .. }));
        assert!(matches!(cmd("unarchive Mail"), Cmd::Unarchive { .. }));
        assert_eq!(
            cmd("move Mail --organization Acme --collection Team --collection Ops"),
            Cmd::Move {
                needle: Needle {
                    needle: "Mail".into(),
                    ..Needle::default()
                },
                to_folder: None,
                organization: Some("Acme".into()),
                collections: vec!["Team".into(), "Ops".into()],
            }
        );
        // A folder move, which also works for an organisation's item.
        assert_eq!(
            cmd("move Mail --to-folder Home"),
            Cmd::Move {
                needle: Needle {
                    needle: "Mail".into(),
                    ..Needle::default()
                },
                to_folder: Some("Home".into()),
                organization: None,
                collections: vec![],
            }
        );
        // Both at once.
        assert_eq!(
            cmd("move Mail sam --to-folder Home --organization Acme --collection Team"),
            Cmd::Move {
                needle: Needle {
                    needle: "Mail".into(),
                    user: Some("sam".into()),
                    folder: None,
                },
                to_folder: Some("Home".into()),
                organization: Some("Acme".into()),
                collections: vec!["Team".into()],
            }
        );
        // --collection alone names the organisation by its collections.
        assert!(matches!(
            cmd("move Mail --collection Team"),
            Cmd::Move {
                to_folder: None,
                organization: None,
                ref collections,
                ..
            } if *collections == ["Team"]
        ));
        assert!(args("move Mail").is_err());
        assert!(args("move Mail --organization Acme").is_err());
        assert_eq!(
            cmd("collections --organization Acme"),
            Cmd::Collections {
                needle: None,
                organization: Some("Acme".into()),
                collections: vec![],
            }
        );
        assert!(matches!(
            cmd("collections Mail --collection Team"),
            Cmd::Collections {
                needle: Some(_),
                ..
            }
        ));
        assert!(args("collections --collection Team").is_err());
        assert!(args("collections Mail --organization Acme").is_err());
        assert_eq!(cmd("organizations"), Cmd::Organizations);
        assert_eq!(cmd("orgs"), Cmd::Organizations);
    }

    #[test]
    fn folders_and_settings() {
        assert_eq!(cmd("folders"), Cmd::Folders);
        assert_eq!(
            cmd("folder add Work/Code"),
            Cmd::Folder(FolderCmd::Add {
                name: "Work/Code".into()
            })
        );
        assert_eq!(
            cmd("folder rename Work Job"),
            Cmd::Folder(FolderCmd::Rename {
                old: "Work".into(),
                new: "Job".into()
            })
        );
        assert_eq!(
            cmd("folder rm Work"),
            Cmd::Folder(FolderCmd::Remove {
                name: "Work".into()
            })
        );
        assert!(args("folder").is_err());
        assert!(args("folder add").is_err());
        assert!(args("folder rename Work").is_err());
        assert!(args("folder paint Work").is_err());
        assert_eq!(cmd("settings"), Cmd::Settings(SettingsCmd::Show));
        assert_eq!(
            cmd("settings set cli-ask every"),
            Cmd::Settings(SettingsCmd::Set {
                key: "cli-ask".into(),
                value: "every".into()
            })
        );
        assert_eq!(
            cmd("settings forget-approvals"),
            Cmd::Settings(SettingsCmd::ForgetApprovals)
        );
        assert!(args("settings set cli-ask").is_err());
        assert!(args("settings show").is_err());
    }

    #[test]
    fn generate_flags() {
        assert_eq!(
            cmd("gen 20 --no-symbols --nonconfusables"),
            Cmd::Generate(Generate {
                len: Some(20),
                no_symbols: true,
                only_numbers: false,
                nonconfusables: true,
                diceware: false,
            })
        );
        assert!(args("generate lots").is_err());
    }

    #[test]
    fn aliases_and_unknown_commands() {
        assert!(matches!(cmd("rm x"), Cmd::Remove { .. }));
        assert!(matches!(cmd("totp x"), Cmd::Code { .. }));
        assert_eq!(cmd("stop-agent"), Cmd::StopAgent);
        assert_eq!(cmd("configure"), Cmd::Configure);
        assert_eq!(cmd("stop"), Cmd::StopAgent);
        assert_eq!(cmd("ssh-agent"), Cmd::SshAgent { shell: None });
        assert_eq!(
            cmd("ssh-agent -c"),
            Cmd::SshAgent {
                shell: Some(crate::ssh_agent::Shell::Csh)
            }
        );
        assert!(args("ssh-agent -c -f").is_err());
        assert!(args("ssh-agent -x").is_err());
        assert!(args("frobnicate").is_err());
        assert!(args("-x list").is_err());
        assert!(args("status extra").is_err());
    }
}
