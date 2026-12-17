//! `huja`: Hushjar on the command line, in the style of rbw. It talks to the
//! Hushjar daemon, starting it when needed; `huja daemon` runs the daemon
//! itself, so it works with and without the desktop app.

mod accounts;
mod args;
mod commands;
mod configure;
mod conn;
mod files;
mod item_args;
mod items;
mod matching;
mod organize;
mod output;
mod settings;
mod ssh_agent;

use std::io::{ErrorKind, IsTerminal, Write};
use std::process::ExitCode;

/// Why a command failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Printed as `huja: <message>`.
    Msg(String),
    /// Exit 1 without a word (`huja unlocked`, a closed pipe, or a failure
    /// already reported).
    Quiet,
}

impl Error {
    pub fn msg(message: impl Into<String>) -> Error {
        Error::Msg(message.into())
    }

    /// Whether an app of another version holds the daemon.
    pub fn is_other_version(&self) -> bool {
        matches!(self, Error::Msg(m) if m.ends_with(conn::RESTART_APP))
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Error {
        if error.kind() == ErrorKind::BrokenPipe {
            Error::Quiet
        } else {
            Error::Msg(error.to_string())
        }
    }
}

fn run() -> Result<(), Error> {
    let tokens = std::env::args_os()
        .skip(1)
        .map(|a| {
            a.into_string()
                .map_err(|_| Error::msg("arguments must be UTF-8 text"))
        })
        .collect::<Result<Vec<String>, Error>>()?;
    let args = args::parse(&tokens)?;
    let ctx = commands::Ctx {
        location: conn::locate().map_err(|e| match e {
            Error::Msg(m) => m,
            Error::Quiet => String::new(),
        }),
        account: args.account,
        interactive: std::io::stdin().is_terminal(),
        prompt: commands::ask_password,
        stdin: commands::read_stdin,
    };
    let mut out = std::io::stdout().lock();
    commands::run(&ctx, &args.cmd, &mut out)?;
    out.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Error::Quiet) => ExitCode::FAILURE,
        Err(Error::Msg(message)) => {
            eprintln!("huja: {message}");
            ExitCode::FAILURE
        }
    }
}
