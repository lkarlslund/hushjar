//! `huja ssh-agent`: prints the shell code that points `SSH_AUTH_SOCK` at
//! the daemon's SSH agent, as `ssh-agent -s` does for its own, after making
//! sure the daemon runs.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use hushjar_daemon::settings::Current;
use hushjar_daemon::ssh;

use crate::Error;
use crate::commands::Ctx;
use crate::conn::{self, Conn};

/// How long the agent has after the daemon answers to create its socket.
const LISTEN_WAIT: Duration = Duration::from_secs(3);

/// The syntax of the code printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Sh,
    Csh,
    Fish,
}

impl Shell {
    /// The shell `$SHELL` names; sh syntax for any other.
    fn from_environment() -> Shell {
        let shell = std::env::var("SHELL").unwrap_or_default();
        match shell.rsplit('/').next().unwrap_or_default() {
            "csh" | "tcsh" => Shell::Csh,
            "fish" => Shell::Fish,
            _ => Shell::Sh,
        }
    }
}

/// The code that sets `SSH_AUTH_SOCK` to `path` in `shell`.
fn code(shell: Shell, path: &str) -> String {
    match shell {
        Shell::Sh => format!(
            "SSH_AUTH_SOCK='{}'; export SSH_AUTH_SOCK;\n",
            path.replace('\'', r"'\''")
        ),
        // csh has no way to quote a `!` inside single quotes.
        Shell::Csh => format!(
            "setenv SSH_AUTH_SOCK '{}';\n",
            path.replace('\'', r"'\''").replace('!', r"\!")
        ),
        Shell::Fish => format!(
            "set -x SSH_AUTH_SOCK '{}';\n",
            path.replace('\\', r"\\").replace('\'', r"\'")
        ),
    }
}

/// Waits for the agent's socket to appear.
fn wait_for_socket(path: &Path) -> Result<(), Error> {
    let deadline = Instant::now() + LISTEN_WAIT;
    while std::fs::symlink_metadata(path).is_err() {
        if Instant::now() >= deadline {
            return Err(Error::msg(format!(
                "the daemon runs but its SSH agent does not listen on {}; \
                 see huja status in the app's SSH agent settings",
                path.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

pub fn run(ctx: &Ctx, shell: Option<Shell>, out: &mut impl Write) -> Result<(), Error> {
    let path = ssh::agent_socket_path()
        .ok_or_else(|| Error::msg("no SSH agent socket is available on this system"))?;
    let root = ctx.root()?;
    let settings = if root.is_dir() {
        conn::open_store(root.to_path_buf())
            .map_err(|e| Error::msg(format!("cannot open the data folder: {e}")))?
            .read_settings()
    } else {
        serde_json::Value::Null
    };
    if !Current::read(&settings).ssh_agent {
        return Err(Error::msg(
            "the SSH agent is switched off; turn it on with: huja settings set ssh-agent on",
        ));
    }
    // The daemon hosts the agent, so it must run for the socket to exist.
    Conn::open_or_start(ctx.socket()?)?;
    if cfg!(windows) {
        // OpenSSH on Windows finds the agent on its pipe without a variable.
        eprintln!(
            "huja: the SSH agent listens on {}, which OpenSSH uses by default; nothing to set",
            path.display()
        );
        return Ok(());
    }
    wait_for_socket(&path)?;
    let shell = shell.unwrap_or_else(Shell::from_environment);
    out.write_all(code(shell, &path.to_string_lossy()).as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_fits_each_shell() {
        let path = "/run/user/1000/hushjar/ssh-agent.sock";
        assert_eq!(
            code(Shell::Sh, path),
            "SSH_AUTH_SOCK='/run/user/1000/hushjar/ssh-agent.sock'; export SSH_AUTH_SOCK;\n"
        );
        assert_eq!(
            code(Shell::Csh, path),
            "setenv SSH_AUTH_SOCK '/run/user/1000/hushjar/ssh-agent.sock';\n"
        );
        assert_eq!(
            code(Shell::Fish, path),
            "set -x SSH_AUTH_SOCK '/run/user/1000/hushjar/ssh-agent.sock';\n"
        );
    }

    #[test]
    fn code_quotes_odd_paths() {
        assert_eq!(
            code(Shell::Sh, "/a b/it's"),
            "SSH_AUTH_SOCK='/a b/it'\\''s'; export SSH_AUTH_SOCK;\n"
        );
        assert_eq!(code(Shell::Csh, "/a!b"), "setenv SSH_AUTH_SOCK '/a\\!b';\n");
        assert_eq!(
            code(Shell::Fish, "/a\\b'c"),
            "set -x SSH_AUTH_SOCK '/a\\\\b\\'c';\n"
        );
    }
}
