//! Attachments, export and import, and Sends: their command lines and how
//! they run.
//!
//! The daemon reads and writes the files, so every path is made absolute
//! here first: the daemon runs in another folder. Output for standard
//! output goes through a [`Handoff`] folder.

mod attachments;
mod sends;
mod transfer;

use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use hushjar_core::exchange::import::Format;
use hushjar_daemon::daemon::{Message, Request, SendSummary};
use hushjar_daemon::exchange::{ExportFormat, Target};
use zeroize::Zeroizing;

use crate::Error;
use crate::args::{Cmd, Needle, Parsed, Spec, parse_options};
use crate::commands::{Ctx, reading};
use crate::conn::{Conn, QUICK};

/// A command of this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesCmd {
    Attachments {
        needle: Needle,
    },
    AttachmentGet {
        needle: Needle,
        /// A name or ID.
        attachment: String,
        /// A path; `None` or `-` is standard output.
        output: Option<String>,
    },
    AttachmentAdd {
        needle: Needle,
        file: String,
    },
    AttachmentRemove {
        needle: Needle,
        attachment: String,
    },
    Export {
        format: ExportFormat,
        /// `None` or `personal`: the personal vault; else an organisation's
        /// name or ID.
        scope: Option<String>,
        /// A path, `-` for standard output; `None`: the app's file name in
        /// the current folder.
        output: Option<String>,
        password_stdin: bool,
    },
    Import {
        /// A path, or `-` for standard input.
        file: String,
        format: Option<Format>,
        target: Target,
        password_stdin: bool,
    },
    Sends,
    SendAdd {
        content: SendContent,
        options: SendOptions,
    },
    SendEdit {
        /// An ID or name.
        send: String,
        options: SendOptions,
    },
    SendRemove {
        send: String,
    },
    SendLink {
        send: String,
    },
}

/// What a new Send shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendContent {
    /// The text on standard input.
    Text,
    File(String),
}

/// The settings `send add` and `send edit` give; `None` leaves them be.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendOptions {
    pub name: Option<String>,
    pub notes: Option<String>,
    /// `send edit --text-stdin`: new text from standard input.
    pub text_stdin: bool,
    pub hide_text: Option<bool>,
    /// `Some(None)`: no limit.
    pub max_access: Option<Option<u64>>,
    /// Seconds from now; `Some(None)`: never.
    pub expires: Option<Option<i64>>,
    /// Seconds from now.
    pub delete_after: Option<i64>,
    pub hide_email: Option<bool>,
    pub disabled: Option<bool>,
    /// The access password from standard input.
    pub password_stdin: bool,
    pub remove_password: bool,
}

/// The import formats by their command-line names; `json` and `csv` are
/// short for the Bitwarden ones.
pub const IMPORT_FORMATS: [(&str, Format); 8] = [
    ("bitwarden-json", Format::BitwardenJson),
    ("bitwarden-csv", Format::BitwardenCsv),
    ("chrome-csv", Format::ChromeCsv),
    ("firefox-csv", Format::FirefoxCsv),
    ("safari-csv", Format::SafariCsv),
    ("keepassxc-csv", Format::KeePassXcCsv),
    ("lastpass-csv", Format::LastPassCsv),
    ("1password-csv", Format::OnePasswordCsv),
];

/// The longest a Send may live: Vaultwarden and Bitwarden take up to 31 days.
const LONGEST: i64 = 31 * 86_400;

fn spec(command: &str) -> Option<Spec> {
    let none: &'static [&'static str] = &[];
    let attachment = Spec {
        values: &["folder"],
        flags: none,
        args: (2, 3),
    };
    Some(match command {
        "attachments" => Spec {
            values: &["folder"],
            flags: none,
            args: (1, 2),
        },
        "attachment get" => Spec {
            values: &["folder", "output"],
            flags: none,
            args: (2, 3),
        },
        "attachment add" | "attachment remove" => attachment,
        "export" => Spec {
            values: &["format", "scope", "output"],
            flags: &["password-stdin"],
            args: (0, 0),
        },
        "import" => Spec {
            values: &["format", "folder"],
            flags: &["no-folder", "password-stdin"],
            args: (1, 1),
        },
        "sends" => Spec {
            values: none,
            flags: none,
            args: (0, 0),
        },
        "send add" => Spec {
            values: &[
                "file",
                "name",
                "notes",
                "max-access",
                "expires",
                "delete-after",
            ],
            flags: &[
                "text-stdin",
                "hide-text",
                "hide-email",
                "disable",
                "password-stdin",
            ],
            args: (0, 0),
        },
        "send edit" => Spec {
            values: &["name", "notes", "max-access", "expires", "delete-after"],
            flags: &[
                "text-stdin",
                "hide-text",
                "show-text",
                "hide-email",
                "show-email",
                "disable",
                "enable",
                "password-stdin",
                "remove-password",
            ],
            args: (1, 1),
        },
        "send remove" | "send link" => Spec {
            values: none,
            flags: none,
            args: (1, 1),
        },
        _ => return None,
    })
}

/// Parses the commands of this module; `None` for any other command.
pub fn parse(
    command: &str,
    rest: &[String],
    account: &mut Option<String>,
) -> Result<Option<Cmd>, Error> {
    let (name, rest) = match command {
        "attachment" | "send" => {
            let Some((sub, tail)) = rest.split_first() else {
                return Err(Error::msg(format!(
                    "{command} needs a subcommand; see huja help"
                )));
            };
            let sub = match sub.as_str() {
                "-h" | "--help" => return Ok(Some(Cmd::Help)),
                "rm" | "delete" => "remove",
                "new" => "add",
                other => other,
            };
            (format!("{command} {sub}"), tail)
        }
        "attachments" | "export" | "import" | "sends" => (command.to_string(), rest),
        _ => return Ok(None),
    };
    if rest.iter().any(|t| t == "--help" || t == "-h") {
        return Ok(Some(Cmd::Help));
    }
    let Some(spec) = spec(&name) else {
        return Err(Error::msg(format!(
            "unknown command '{name}'; see huja help"
        )));
    };
    let p = parse_options(&name, &spec, rest, account)?;
    let cmd = match name.as_str() {
        "attachments" => FilesCmd::Attachments {
            needle: needle(&p, 1),
        },
        "attachment get" => FilesCmd::AttachmentGet {
            needle: needle(&p, 2),
            attachment: last(&p),
            output: p.value("output"),
        },
        "attachment add" => FilesCmd::AttachmentAdd {
            needle: needle(&p, 2),
            file: last(&p),
        },
        "attachment remove" => FilesCmd::AttachmentRemove {
            needle: needle(&p, 2),
            attachment: last(&p),
        },
        "export" => FilesCmd::Export {
            format: match p.value("format") {
                None => ExportFormat::Json,
                Some(f) => export_format(&f)?,
            },
            scope: p.value("scope"),
            output: p.value("output"),
            password_stdin: p.flag("password-stdin"),
        },
        "import" => {
            let target = match (p.value("folder"), p.flag("no-folder")) {
                (Some(_), true) => {
                    return Err(Error::msg("use either --folder or --no-folder, not both"));
                }
                (Some(folder), false) if folder.trim().is_empty() => {
                    return Err(Error::msg("--folder needs a folder name"));
                }
                (Some(folder), false) => Target::Folder(folder),
                (None, true) => Target::Nowhere,
                (None, false) => Target::FileFolders,
            };
            let file = p.args[0].clone();
            let password_stdin = p.flag("password-stdin");
            if file == "-" && password_stdin {
                return Err(Error::msg(
                    "the file and --password-stdin cannot both come from standard input",
                ));
            }
            FilesCmd::Import {
                file,
                format: p.value("format").map(|f| import_format(&f)).transpose()?,
                target,
                password_stdin,
            }
        }
        "sends" => FilesCmd::Sends,
        "send add" => {
            let content = match (p.value("file"), p.flag("text-stdin")) {
                (Some(_), true) => {
                    return Err(Error::msg("use either --text-stdin or --file, not both"));
                }
                (Some(file), false) => SendContent::File(file),
                (None, true) => SendContent::Text,
                (None, false) => {
                    return Err(Error::msg(
                        "send add needs --text-stdin or --file PATH; see huja help",
                    ));
                }
            };
            let options = send_options(&p)?;
            if content == SendContent::Text && options.name.is_none() {
                return Err(Error::msg("a text Send needs --name"));
            }
            FilesCmd::SendAdd { content, options }
        }
        "send edit" => {
            let options = send_options(&p)?;
            if options == SendOptions::default() {
                return Err(Error::msg("nothing to change; see huja help"));
            }
            FilesCmd::SendEdit {
                send: p.args[0].clone(),
                options,
            }
        }
        "send remove" => FilesCmd::SendRemove {
            send: p.args[0].clone(),
        },
        "send link" => FilesCmd::SendLink {
            send: p.args[0].clone(),
        },
        _ => return Ok(None),
    };
    Ok(Some(Cmd::Files(cmd)))
}

/// NEEDLE and, when there are more than `fixed` arguments, USER after it.
fn needle(p: &Parsed, fixed: usize) -> Needle {
    Needle {
        needle: p.args[0].clone(),
        user: (p.args.len() > fixed).then(|| p.args[1].clone()),
        folder: p.value("folder"),
    }
}

fn last(p: &Parsed) -> String {
    p.args.last().cloned().unwrap_or_default()
}

fn export_format(name: &str) -> Result<ExportFormat, Error> {
    Ok(match name {
        "json" => ExportFormat::Json,
        "csv" => ExportFormat::Csv,
        "encrypted-json" => ExportFormat::EncryptedJson,
        "protected-json" | "password-protected-json" => ExportFormat::PasswordProtectedJson,
        other => {
            return Err(Error::msg(format!(
                "unknown export format '{other}' (json, csv, encrypted-json, protected-json)"
            )));
        }
    })
}

fn import_format(name: &str) -> Result<Format, Error> {
    let name = match name {
        "json" => "bitwarden-json",
        "csv" => "bitwarden-csv",
        other => other,
    };
    IMPORT_FORMATS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, f)| *f)
        .ok_or_else(|| {
            let names: Vec<&str> = IMPORT_FORMATS.iter().map(|(n, _)| *n).collect();
            Error::msg(format!(
                "unknown import format '{name}' ({})",
                names.join(", ")
            ))
        })
}

/// A time from now: days (`7`, `7d`) or hours (`12h`), up to 31 days;
/// `never` when allowed.
fn span(option: &str, text: &str, never: bool) -> Result<Option<i64>, Error> {
    if never && text == "never" {
        return Ok(None);
    }
    let (number, unit) = match text.strip_suffix('h') {
        Some(hours) => (hours, 3_600),
        None => (text.strip_suffix('d').unwrap_or(text), 86_400),
    };
    let seconds = number
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .map(|n| n.saturating_mul(unit));
    match seconds {
        Some(s) if s <= LONGEST => Ok(Some(s)),
        Some(_) => Err(Error::msg(format!("--{option} is at most 31 days"))),
        None => Err(Error::msg(format!(
            "--{option} takes days (7) or hours (12h){}",
            if never { ", or never" } else { "" }
        ))),
    }
}

/// One of two opposite flags, or neither.
fn either(p: &Parsed, yes: &str, no: &str) -> Result<Option<bool>, Error> {
    match (p.flag(yes), p.flag(no)) {
        (true, true) => Err(Error::msg(format!(
            "use either --{yes} or --{no}, not both"
        ))),
        (true, false) => Ok(Some(true)),
        (false, true) => Ok(Some(false)),
        (false, false) => Ok(None),
    }
}

fn send_options(p: &Parsed) -> Result<SendOptions, Error> {
    let text_stdin = p.flag("text-stdin");
    let password_stdin = p.flag("password-stdin");
    if text_stdin && password_stdin {
        return Err(Error::msg(
            "--text-stdin and --password-stdin both read standard input; use one",
        ));
    }
    let remove_password = p.flag("remove-password");
    if remove_password && password_stdin {
        return Err(Error::msg(
            "use either --password-stdin or --remove-password, not both",
        ));
    }
    let max_access = match p.value("max-access") {
        None => None,
        Some(text) if text == "none" => Some(None),
        Some(text) => match text.parse::<u64>() {
            Ok(n) if (1..=i32::MAX as u64).contains(&n) => Some(Some(n)),
            _ => {
                return Err(Error::msg(format!(
                    "--max-access takes a number of views, not '{text}'"
                )));
            }
        },
    };
    Ok(SendOptions {
        name: p.value("name"),
        notes: p.value("notes"),
        text_stdin,
        hide_text: either(p, "hide-text", "show-text")?,
        max_access,
        expires: p
            .value("expires")
            .map(|t| span("expires", &t, true))
            .transpose()?,
        delete_after: p
            .value("delete-after")
            .map(|t| span("delete-after", &t, false))
            .transpose()?
            .flatten(),
        hide_email: either(p, "hide-email", "show-email")?,
        disabled: either(p, "disable", "enable")?,
        password_stdin,
        remove_password,
    })
}

pub fn run(ctx: &Ctx, cmd: &FilesCmd, out: &mut impl Write) -> Result<(), Error> {
    match cmd {
        FilesCmd::Attachments { needle } => attachments::list(ctx, needle, out),
        FilesCmd::AttachmentGet {
            needle,
            attachment,
            output,
        } => attachments::get(ctx, needle, attachment, output.as_deref(), out),
        FilesCmd::AttachmentAdd { needle, file } => attachments::add(ctx, needle, file),
        FilesCmd::AttachmentRemove { needle, attachment } => {
            attachments::remove(ctx, needle, attachment)
        }
        FilesCmd::Export {
            format,
            scope,
            output,
            password_stdin,
        } => transfer::export(
            ctx,
            out,
            *format,
            scope.as_deref(),
            output.as_deref(),
            *password_stdin,
        ),
        FilesCmd::Import {
            file,
            format,
            target,
            password_stdin,
        } => transfer::import(ctx, out, file, *format, target, *password_stdin),
        FilesCmd::Sends => sends::list(ctx, out),
        FilesCmd::SendAdd { content, options } => sends::add(ctx, out, content, options),
        FilesCmd::SendEdit { send, options } => sends::edit(ctx, out, send, options),
        FilesCmd::SendRemove { send } => sends::remove(ctx, send),
        FilesCmd::SendLink { send } => sends::link(ctx, out, send),
    }
}

/// The one unlocked account a command that makes something works on.
fn one_account(ctx: &Ctx) -> Result<(Conn, String), Error> {
    let (conn, open) = reading(ctx)?;
    match open.as_slice() {
        [one] => {
            let one = one.clone();
            Ok((conn, one))
        }
        _ => Err(Error::msg(
            "several accounts are unlocked; choose one with --account",
        )),
    }
}

/// All of standard input, which must be piped and not empty; `flag` is
/// the option that wants it.
fn piped_stdin(ctx: &Ctx, flag: &str) -> Result<Zeroizing<String>, Error> {
    if ctx.interactive {
        return Err(Error::msg(format!("{flag} needs standard input piped in")));
    }
    let text = (ctx.stdin)()?;
    if text.is_empty() {
        return Err(Error::msg("nothing on standard input"));
    }
    Ok(text)
}

/// The first line of standard input, for `--password-stdin`.
fn stdin_password(ctx: &Ctx) -> Result<Zeroizing<String>, Error> {
    let text = piped_stdin(ctx, "--password-stdin")?;
    let line = text.lines().next().unwrap_or_default();
    if line.is_empty() {
        return Err(Error::msg("no password on standard input"));
    }
    Ok(Zeroizing::new(line.to_string()))
}

/// A path as given to huja, made absolute: the daemon opens it, from
/// another folder.
fn absolute(path: &str) -> Result<PathBuf, Error> {
    std::path::absolute(path).map_err(|e| Error::msg(format!("cannot use the path '{path}': {e}")))
}

/// A private folder for a file the daemon writes and huja copies to
/// standard output, then removes with the folder.
///
/// On Unix it sits in the folder of the daemon's socket, which only the
/// user can open (`$XDG_RUNTIME_DIR/hushjar`, in memory on most Linux
/// systems); elsewhere in the user's temporary folder. The folder is
/// created for this one file (mode 0700) and the daemon writes the file
/// readable by its owner only. This keeps the daemon's way of writing
/// files: the socket's messages are JSON with a size limit, and an
/// attachment of hundreds of megabytes would not fit.
struct Handoff {
    dir: PathBuf,
}

impl Handoff {
    fn new(ctx: &Ctx) -> Result<Handoff, Error> {
        #[cfg(unix)]
        let base = ctx
            .socket()?
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        #[cfg(not(unix))]
        let base = {
            let _ = ctx;
            std::env::temp_dir()
        };
        let tag: String = hushjar_core::crypto::random_bytes::<8>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dir = base.join(format!("huja-{}-{tag}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| Error::msg(format!("cannot make a folder in {}: {e}", base.display())))?;
        Ok(Handoff { dir })
    }

    fn file(&self) -> PathBuf {
        self.dir.join("file")
    }

    /// Copies the file the daemon wrote to `out`.
    fn pass_on(&self, out: &mut impl Write) -> Result<(), Error> {
        let mut file = std::fs::File::open(self.file())?;
        std::io::copy(&mut file, out)?;
        Ok(())
    }
}

impl Drop for Handoff {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Conn {
    /// The Sends of the unlocked accounts, without their secrets.
    fn sends(&self) -> Result<Vec<SendSummary>, Error> {
        self.send(Request::Sends);
        let mut deadline = Instant::now() + QUICK;
        loop {
            if let Message::Sends { sends } = self.next(&mut deadline, "list the Sends")? {
                return Ok(sends);
            }
        }
    }

    /// One Send, its text and key included.
    fn get_send(
        &self,
        account: &str,
        id: &str,
    ) -> Result<Box<hushjar_core::send::SendEntry>, Error> {
        self.send(Request::GetSend {
            account: account.to_string(),
            id: id.to_string(),
        });
        let mut deadline = Instant::now() + QUICK;
        loop {
            if let Message::Send { send, .. } = self.next(&mut deadline, "fetch the Send")? {
                return Ok(send);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Args, parse as parse_line};

    fn args(line: &str) -> Result<Args, Error> {
        let tokens: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse_line(&tokens)
    }

    fn cmd(line: &str) -> FilesCmd {
        match args(line).unwrap().cmd {
            Cmd::Files(cmd) => cmd,
            other => panic!("not a files command: {other:?}"),
        }
    }

    fn err(line: &str) -> String {
        match args(line) {
            Err(Error::Msg(m)) => m,
            other => panic!("{line}: expected an error, got {other:?}"),
        }
    }

    fn needle(name: &str, user: Option<&str>) -> Needle {
        Needle {
            needle: name.into(),
            user: user.map(String::from),
            folder: None,
        }
    }

    #[test]
    fn attachments_take_a_needle_an_optional_user_and_a_name() {
        assert_eq!(
            cmd("attachments GitHub sam"),
            FilesCmd::Attachments {
                needle: needle("GitHub", Some("sam"))
            }
        );
        assert_eq!(
            cmd("attachment get GitHub notes.txt --output -"),
            FilesCmd::AttachmentGet {
                needle: needle("GitHub", None),
                attachment: "notes.txt".into(),
                output: Some("-".into()),
            }
        );
        assert_eq!(
            cmd("attachment get GitHub sam notes.txt --folder Work"),
            FilesCmd::AttachmentGet {
                needle: Needle {
                    folder: Some("Work".into()),
                    ..needle("GitHub", Some("sam"))
                },
                attachment: "notes.txt".into(),
                output: None,
            }
        );
        assert_eq!(
            cmd("attachment add GitHub ./a.pdf"),
            FilesCmd::AttachmentAdd {
                needle: needle("GitHub", None),
                file: "./a.pdf".into(),
            }
        );
        assert!(matches!(
            cmd("attachment rm GitHub a.pdf"),
            FilesCmd::AttachmentRemove { .. }
        ));
        assert!(err("attachment").contains("subcommand"));
        assert!(err("attachment get GitHub").contains("more arguments"));
        assert!(err("attachment frob x y").contains("unknown command"));
        assert!(err("attachment add GitHub a b c").contains("too many"));
        assert_eq!(args("attachment get --help").unwrap().cmd, Cmd::Help);
    }

    #[test]
    fn export_formats_and_options() {
        assert_eq!(
            cmd("export --password-stdin"),
            FilesCmd::Export {
                format: ExportFormat::Json,
                scope: None,
                output: None,
                password_stdin: true,
            }
        );
        assert_eq!(
            cmd("export --format protected-json --scope Acme --output x.json"),
            FilesCmd::Export {
                format: ExportFormat::PasswordProtectedJson,
                scope: Some("Acme".into()),
                output: Some("x.json".into()),
                password_stdin: false,
            }
        );
        for (name, format) in [
            ("csv", ExportFormat::Csv),
            ("encrypted-json", ExportFormat::EncryptedJson),
        ] {
            assert!(matches!(
                cmd(&format!("export --format {name}")),
                FilesCmd::Export { format: f, .. } if f == format
            ));
        }
        assert!(err("export --format xml").contains("unknown export format"));
        assert!(err("export extra").contains("too many"));
    }

    #[test]
    fn import_formats_folders_and_stdin() {
        assert_eq!(
            cmd("import ./e.csv --format keepassxc-csv --folder Old"),
            FilesCmd::Import {
                file: "./e.csv".into(),
                format: Some(Format::KeePassXcCsv),
                target: Target::Folder("Old".into()),
                password_stdin: false,
            }
        );
        assert!(matches!(
            cmd("import e.json --format json --no-folder --password-stdin"),
            FilesCmd::Import {
                format: Some(Format::BitwardenJson),
                target: Target::Nowhere,
                password_stdin: true,
                ..
            }
        ));
        for (name, format) in IMPORT_FORMATS {
            assert!(matches!(
                cmd(&format!("import f --format {name}")),
                FilesCmd::Import { format: Some(f), .. } if f == format
            ));
        }
        assert!(err("import f --format word").contains("unknown import format"));
        assert!(err("import f --folder A --no-folder").contains("not both"));
        assert!(err("import - --password-stdin").contains("standard input"));
        assert!(err("import").contains("more arguments"));
    }

    #[test]
    fn send_add_needs_one_source_and_one_reader_of_stdin() {
        assert_eq!(
            cmd(
                "send add --text-stdin --name Note --max-access 3 --expires 12h --delete-after 2 --hide-email"
            ),
            FilesCmd::SendAdd {
                content: SendContent::Text,
                options: SendOptions {
                    name: Some("Note".into()),
                    text_stdin: true,
                    max_access: Some(Some(3)),
                    expires: Some(Some(12 * 3_600)),
                    delete_after: Some(2 * 86_400),
                    hide_email: Some(true),
                    ..SendOptions::default()
                },
            }
        );
        assert!(matches!(
            cmd("send new --file ./a.pdf --password-stdin"),
            FilesCmd::SendAdd {
                content: SendContent::File(f),
                options: SendOptions { password_stdin: true, name: None, .. },
            } if f == "./a.pdf"
        ));
        assert!(err("send add --text-stdin --password-stdin --name x").contains("both read"));
        assert!(err("send add --text-stdin").contains("--name"));
        assert!(err("send add --name x").contains("--text-stdin or --file"));
        assert!(err("send add --file a --text-stdin").contains("not both"));
        assert!(err("send add --file a --delete-after 32").contains("31 days"));
        assert!(err("send add --file a --delete-after never").contains("days"));
        assert!(err("send add --file a --max-access 0").contains("views"));
        assert!(err("send add --file a --show-email").contains("unknown option"));
    }

    #[test]
    fn send_edit_remove_and_link() {
        assert_eq!(
            cmd(
                "send edit abc --expires never --max-access none --show-email --enable --remove-password"
            ),
            FilesCmd::SendEdit {
                send: "abc".into(),
                options: SendOptions {
                    expires: Some(None),
                    max_access: Some(None),
                    hide_email: Some(false),
                    disabled: Some(false),
                    remove_password: true,
                    ..SendOptions::default()
                },
            }
        );
        assert!(err("send edit abc").contains("nothing to change"));
        assert!(err("send edit abc --hide-email --show-email").contains("not both"));
        assert!(err("send edit abc --password-stdin --remove-password").contains("not both"));
        assert_eq!(
            cmd("send rm abc"),
            FilesCmd::SendRemove { send: "abc".into() }
        );
        assert_eq!(
            cmd("send link abc"),
            FilesCmd::SendLink { send: "abc".into() }
        );
        assert_eq!(cmd("sends"), FilesCmd::Sends);
        assert!(err("send").contains("subcommand"));
    }

    #[test]
    fn spans_read_days_and_hours() {
        assert_eq!(span("x", "7", false).unwrap(), Some(7 * 86_400));
        assert_eq!(span("x", "7d", false).unwrap(), Some(7 * 86_400));
        assert_eq!(span("x", "1h", false).unwrap(), Some(3_600));
        assert_eq!(span("x", "never", true).unwrap(), None);
        assert!(span("x", "0", false).is_err());
        assert!(span("x", "745h", false).is_err());
        assert!(span("x", "-1", false).is_err());
    }
}
