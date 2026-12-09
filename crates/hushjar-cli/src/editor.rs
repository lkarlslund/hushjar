//! Editing a password and notes in the user's editor, as rbw does: the first
//! line of the file is the password and the rest is the notes.
//!
//! The file lives in a fresh folder only its owner can open; its contents
//! are overwritten before it is removed.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use zeroize::Zeroizing;

use crate::Error;

/// The file's text for a password and notes.
pub fn format(password: &str, notes: &str) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(password.len() + notes.len() + 2));
    text.push_str(password);
    text.push('\n');
    if !notes.is_empty() {
        text.push_str(notes);
        if !notes.ends_with('\n') {
            text.push('\n');
        }
    }
    text
}

/// The password and notes in the file's text. Trailing blank lines are
/// not part of the notes.
pub fn parse(text: &str) -> (Zeroizing<String>, Zeroizing<String>) {
    let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
    let password = first.strip_suffix('\r').unwrap_or(first);
    let notes = rest.trim_end_matches(['\n', '\r']);
    (
        Zeroizing::new(password.to_string()),
        Zeroizing::new(notes.to_string()),
    )
}

/// The editor command: `$VISUAL`, else `$EDITOR`, split at spaces.
fn editor_command() -> Vec<String> {
    let chosen = ["VISUAL", "EDITOR"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|v| !v.trim().is_empty());
    match chosen {
        Some(line) => line.split_whitespace().map(String::from).collect(),
        None if cfg!(windows) => vec!["notepad".into()],
        None => vec!["vi".into()],
    }
}

/// A private folder with one file in it, wiped and removed when dropped.
struct Scratch {
    dir: PathBuf,
    file: PathBuf,
}

impl Scratch {
    fn create() -> Result<Scratch, Error> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|e| Error::msg(format!("no randomness: {e}")))?;
        let tag: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("huja-{tag}"));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        // Not recursive: the folder must be new, so nobody else made it.
        builder
            .create(&dir)
            .map_err(|e| Error::msg(format!("cannot make a temporary folder: {e}")))?;
        Ok(Scratch {
            file: dir.join("huja-edit.txt"),
            dir,
        })
    }

    fn write(&self, text: &str) -> Result<(), Error> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&self.file)
            .map_err(|e| Error::msg(format!("cannot write the temporary file: {e}")))?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| Error::msg(format!("cannot write the temporary file: {e}")))
    }

    fn read(&self) -> Result<Zeroizing<String>, Error> {
        let mut bytes = Zeroizing::new(Vec::new());
        fs::File::open(&self.file)
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .map_err(|e| Error::msg(format!("cannot read the edited file: {e}")))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::msg("the edited file is not UTF-8 text"))?;
        Ok(Zeroizing::new(text.to_string()))
    }
}

/// Overwrites a file's contents with zeros before it goes.
fn wipe(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
        && let Ok(mut file) = fs::OpenOptions::new().write(true).open(path)
    {
        let zeros = vec![0u8; usize::try_from(meta.len()).unwrap_or(0)];
        let _ = file.write_all(&zeros).and_then(|()| file.sync_all());
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Editors may leave backup or swap files next to it: wipe them too.
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                wipe(&path);
                let _ = fs::remove_file(&path);
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Opens the editor on `initial` and returns what the user saved.
pub fn edit(initial: &str) -> Result<Zeroizing<String>, Error> {
    let scratch = Scratch::create()?;
    scratch.write(initial)?;
    let command = editor_command();
    let (program, args) = command
        .split_first()
        .ok_or_else(|| Error::msg("no editor; set $EDITOR"))?;
    let status = Command::new(program)
        .args(args)
        .arg(&scratch.file)
        .status()
        .map_err(|e| Error::msg(format!("cannot run the editor '{program}': {e}")))?;
    if !status.success() {
        return Err(Error::msg("the editor failed; nothing was saved"));
    }
    scratch.read()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_and_notes_round_trip() {
        for (password, notes) in [
            ("hunter2", "line one\nline two"),
            ("  spaced  ", ""),
            ("", "only notes"),
            ("p", "\nstarts with a blank line"),
        ] {
            let text = format(password, notes);
            let (p, n) = parse(&text);
            assert_eq!((p.as_str(), n.as_str()), (password, notes));
        }
    }

    #[test]
    fn parsing_is_forgiving() {
        let (p, n) = parse("secret\r\nnote\r\n\r\n");
        assert_eq!((p.as_str(), n.as_str()), ("secret", "note"));
        let (p, n) = parse("no newline");
        assert_eq!((p.as_str(), n.as_str()), ("no newline", ""));
        let (p, n) = parse("");
        assert_eq!((p.as_str(), n.as_str()), ("", ""));
        assert_eq!(format("x", "").as_str(), "x\n");
    }

    #[test]
    fn the_scratch_file_is_private_and_goes_away() {
        let scratch = Scratch::create().unwrap();
        scratch.write("secret\nnotes\n").unwrap();
        assert_eq!(scratch.read().unwrap().as_str(), "secret\nnotes\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&scratch.dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
            let mode = fs::metadata(&scratch.file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let dir = scratch.dir.clone();
        drop(scratch);
        assert!(!dir.exists());
    }
}
