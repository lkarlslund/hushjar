//! The command line, parsed by hand: a command, its arguments and its
//! options. `--account A` is accepted before or after the command.

use crate::Error;
use crate::files::{self, FilesCmd};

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

/// Where a new password comes from (`huja add`, `huja edit`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NewPassword {
    /// The first line of standard input (`--password-stdin`).
    Stdin,
    /// A new one, printed (`--generate`).
    Generate(Generate),
}

/// What `huja edit` changes; `None` leaves it as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub password: Option<NewPassword>,
    pub name: Option<String>,
    pub username: Option<String>,
    /// Replaces every URI.
    pub uris: Option<Vec<String>>,
    pub notes: Option<String>,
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
    List {
        fields: Vec<Field>,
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
    },
    Code {
        needle: Needle,
    },
    History {
        needle: Needle,
    },
    Generate(Generate),
    Add {
        name: String,
        user: Option<String>,
        uris: Vec<String>,
        folder: Option<String>,
        notes: Option<String>,
        password: Option<NewPassword>,
    },
    Edit {
        needle: Needle,
        changes: Changes,
    },
    Remove {
        needle: Needle,
    },
    /// Attachments, export and import, Sends.
    Files(FilesCmd),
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
  unlock                      unlock the locked accounts
  lock                        lock the accounts
  sync                        sync the unlocked accounts with their servers
  list [--fields F,..]        list the items (fields: name,user,folder,id,uri,type,account)
  get NEEDLE [USER]           print an item's password (or note, card number, SSH key)
      [--folder F] [--field F] [--full] [--raw]
  search TERM [--fields F,..] [--folder F]
                              list the items whose name, user, URI or folder contain TERM
  code NEEDLE [USER] [--folder F]
                              print the item's current verification code
  history NEEDLE [USER] [--folder F]
                              print the item's password history
  generate [LEN] [--no-symbols] [--only-numbers] [--nonconfusables] [--diceware]
                              print a new password (LEN words with --diceware)
  add NAME [USER] [--uri URI].. [--folder F] [--notes TEXT] [PASSWORD]
                              add a login
  edit NEEDLE [USER] [--folder F] [--name N] [--username U] [--uri URI]..
      [--notes TEXT] [PASSWORD]
                              change an item; --uri replaces all its URIs
  remove NEEDLE [USER] [--folder F]
                              move an item to the trash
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
  stop-agent                  stop the Hushjar daemon
  daemon                      run the daemon in the foreground
  help, --help                show this text
  usage                       print the full guide, for scripts and agents
  --version                   show the version

Options for every command:
  --account A                 only the account with this email, ID or server name

PASSWORD, for add and edit, is one of:
  --password-stdin            read it from the first line of standard input
  --generate [--length N] [--no-symbols] [--only-numbers] [--nonconfusables]
      [--diceware]            make a new one, as generate does, and print it

SEND OPTIONS: --name N, --notes TEXT, --max-access N, --expires DAYS|12h|never,
  --delete-after DAYS|12h (7 days by default), --hide-text, --hide-email,
  --disable, --password-stdin (the access password)

NEEDLE is an item's ID, its name, or an address whose host matches a URI.
ATTACHMENT and SEND are an ID or a name.
";

/// The options a command takes: those with a value and plain flags.
pub(crate) struct Spec {
    pub(crate) values: &'static [&'static str],
    pub(crate) flags: &'static [&'static str],
    /// Smallest and largest number of plain arguments.
    pub(crate) args: (usize, usize),
}

#[derive(Default)]
pub(crate) struct Parsed {
    pub(crate) args: Vec<String>,
    values: Vec<(&'static str, String)>,
    flags: Vec<&'static str>,
}

impl Parsed {
    pub(crate) fn value(&self, name: &str) -> Option<String> {
        self.values
            .iter()
            .rev()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub(crate) fn flag(&self, name: &str) -> bool {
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
        "help" | "usage" | "version" | "daemon" | "status" | "unlocked" | "unlock" | "lock"
        | "sync" | "stop-agent" => plain((0, 0)),
        "list" => Spec {
            values: &["fields"],
            flags: none,
            args: (0, 0),
        },
        "get" => Spec {
            values: &["folder", "field"],
            flags: &["full", "raw"],
            args: (1, 2),
        },
        "search" => Spec {
            values: &["fields", "folder"],
            flags: none,
            args: (1, 1),
        },
        "code" | "history" | "remove" => needle,
        "generate" => Spec {
            values: none,
            flags: &GENERATE,
            args: (0, 1),
        },
        "add" => Spec {
            values: &["uri", "folder", "notes", "length"],
            flags: &[
                "password-stdin",
                "generate",
                "no-symbols",
                "only-numbers",
                "nonconfusables",
                "diceware",
            ],
            args: (1, 2),
        },
        "edit" => Spec {
            values: &["folder", "name", "username", "uri", "notes", "length"],
            flags: &[
                "password-stdin",
                "generate",
                "no-symbols",
                "only-numbers",
                "nonconfusables",
                "diceware",
            ],
            args: (1, 2),
        },
        _ => return None,
    })
}

/// The command's real name for an alias.
fn canonical(command: &str) -> &str {
    match command {
        "ls" => "list",
        "rm" => "remove",
        "gen" => "generate",
        "totp" => "code",
        "purge" | "stop" => "stop-agent",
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
        } else if let Some(known) = spec.flags.iter().find(|f| **f == name) {
            if inline.is_some() {
                return Err(Error::msg(format!("--{name} takes no value")));
            }
            parsed.flags.push(known);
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

/// `--password-stdin` or `--generate` (with its options), or neither.
fn new_password(p: &Parsed) -> Result<Option<NewPassword>, Error> {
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
    match (p.flag("password-stdin"), generating) {
        (true, true) => Err(Error::msg(
            "use either --password-stdin or --generate, not both",
        )),
        (true, false) => Ok(Some(NewPassword::Stdin)),
        (false, true) => Ok(Some(NewPassword::Generate(generate_options(
            p,
            p.value("length"),
        )?))),
        (false, false) => Ok(None),
    }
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
        "unlock" => Cmd::Unlock,
        "lock" => Cmd::Lock,
        "sync" => Cmd::Sync,
        "stop-agent" => Cmd::StopAgent,
        "list" => Cmd::List {
            fields: fields(Field::Name)?,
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
        },
        "code" => Cmd::Code { needle: p.needle() },
        "history" => Cmd::History { needle: p.needle() },
        "edit" => {
            let uris = p.all("uri");
            let changes = Changes {
                password: new_password(&p)?,
                name: p.value("name"),
                username: p.value("username"),
                uris: (!uris.is_empty()).then_some(uris),
                notes: p.value("notes"),
            };
            if changes == Changes::default() {
                return Err(Error::msg("nothing to change; see huja help"));
            }
            Cmd::Edit {
                needle: p.needle(),
                changes,
            }
        }
        "remove" => Cmd::Remove { needle: p.needle() },
        "generate" => Cmd::Generate(generate_options(&p, p.args.first().cloned())?),
        "add" => Cmd::Add {
            name: p.args[0].clone(),
            user: p.args.get(1).cloned(),
            uris: p.all("uri"),
            folder: p.value("folder"),
            notes: p.value("notes"),
            password: new_password(&p)?,
        },
        _ => Cmd::Help,
    };
    Ok(Args { account, cmd })
}

#[cfg(test)]
mod tests {
    use super::*;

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
                fields: vec![Field::Name]
            }
        );
        assert_eq!(
            cmd("ls --fields name,user,folder,id,uri,type,account"),
            Cmd::List {
                fields: vec![
                    Field::Name,
                    Field::User,
                    Field::Folder,
                    Field::Id,
                    Field::Uri,
                    Field::Type,
                    Field::Account
                ]
            }
        );
        assert!(args("list --fields name,colour").is_err());
        assert!(args("list --fields ,").is_err());
        assert!(args("list extra").is_err());
    }

    #[test]
    fn add_collects_every_uri() {
        assert_eq!(
            cmd("add Mail sam --uri https://a.example.com --uri b.example.com --folder Work"),
            Cmd::Add {
                name: "Mail".into(),
                user: Some("sam".into()),
                uris: vec!["https://a.example.com".into(), "b.example.com".into()],
                folder: Some("Work".into()),
                notes: None,
                password: None,
            }
        );
    }

    #[test]
    fn add_and_edit_take_the_password_from_stdin_or_generate_it() {
        assert!(matches!(
            cmd("add Mail --password-stdin"),
            Cmd::Add {
                password: Some(NewPassword::Stdin),
                ..
            }
        ));
        assert!(matches!(
            cmd("add Mail --generate --length 24 --no-symbols"),
            Cmd::Add {
                password: Some(NewPassword::Generate(Generate {
                    len: Some(24),
                    no_symbols: true,
                    ..
                })),
                ..
            }
        ));
        assert!(args("add Mail --password-stdin --generate").is_err());
        assert!(args("add Mail --length 24").is_err());
        assert_eq!(
            cmd("edit Mail sam --username sam2 --uri a.example --uri b.example --notes hi"),
            Cmd::Edit {
                needle: Needle {
                    needle: "Mail".into(),
                    user: Some("sam".into()),
                    folder: None,
                },
                changes: Changes {
                    password: None,
                    name: None,
                    username: Some("sam2".into()),
                    uris: Some(vec!["a.example".into(), "b.example".into()]),
                    notes: Some("hi".into()),
                },
            }
        );
        assert!(args("edit Mail").is_err());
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
        assert!(args("frobnicate").is_err());
        assert!(args("-x list").is_err());
        assert!(args("status extra").is_err());
    }
}
