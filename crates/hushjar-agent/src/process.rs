//! What the approval prompt shows about the process that connected: its
//! program, command line and folder, and the programs that started it, so
//! that "ssh" can be told apart from "ssh started by git push". Read through
//! sysinfo, which uses `/proc` on Linux, libproc on macOS and the process
//! list on Windows.

use std::path::{Path, PathBuf};

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::{PeerInfo, ProcessInfo};

/// How many programs above the connecting one are looked at.
const MAX_ANCESTORS: usize = 3;

/// Longest command line kept, in characters.
const MAX_CMDLINE: usize = 4096;

/// Fills in what can be read about process `pid` and its ancestors. Missing
/// details (a process that has exited, or that the system will not show)
/// stay empty.
pub(crate) fn fill(peer: &mut PeerInfo, pid: u32) {
    let Ok(mut system) = System::new() else {
        return;
    };
    let Some((process, cwd, mut parent)) = read(&mut system, Pid::from_u32(pid)) else {
        return;
    };
    peer.exe = process.exe;
    peer.cmdline = process.cmdline;
    peer.cwd = cwd;
    while let Some(pid) = parent {
        if peer.ancestors.len() == MAX_ANCESTORS || pid.as_u32() <= 1 {
            break;
        }
        let Some((process, _, next)) = read(&mut system, pid) else {
            break;
        };
        // The shell the user typed into, or the desktop session, says
        // nothing more about the request.
        if is_session(&process) {
            break;
        }
        peer.ancestors.push(process);
        parent = next;
    }
}

/// One process's details, its folder and its parent.
fn read(system: &mut System, pid: Pid) -> Option<(ProcessInfo, Option<PathBuf>, Option<Pid>)> {
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always),
    );
    let process = system.process(pid)?;
    let args: Vec<String> = process
        .cmd()
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let cmdline = crate::proto::display_text(args.join(" ").as_bytes(), MAX_CMDLINE);
    let info = ProcessInfo {
        pid: pid.as_u32(),
        exe: process.exe().map(Path::to_path_buf),
        cmdline: Some(cmdline).filter(|c| !c.is_empty()),
    };
    Some((info, process.cwd().map(Path::to_path_buf), process.parent()))
}

/// Programs that only start other programs for the user: an interactive
/// shell (one with no script or command to run), a terminal, a desktop
/// session or service manager.
fn is_session(process: &ProcessInfo) -> bool {
    const SHELLS: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "fish",
        "dash",
        "ksh",
        "tcsh",
        "csh",
        "nu",
        "elvish",
        "xonsh",
        "pwsh",
        "powershell",
        "cmd",
    ];
    const SESSIONS: &[&str] = &[
        "systemd",
        "launchd",
        "init",
        "explorer",
        "sshd",
        "login",
        "tmux",
        "screen",
        "konsole",
        "gnome-terminal-server",
        "kitty",
        "alacritty",
        "wezterm-gui",
        "foot",
        "xterm",
        "terminal",
        "iterm2",
        "windowsterminal",
        "openconsole",
        "conhost",
        "plasmashell",
        "kwin_wayland",
        "kwin_x11",
        "gnome-shell",
        "krunner",
    ];
    let name = process
        .exe
        .as_deref()
        .and_then(Path::file_stem)
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if SESSIONS.contains(&name.as_str()) {
        return true;
    }
    if !SHELLS.contains(&name.as_str()) {
        return false;
    }
    // A shell with only options (such as "-zsh" or "bash -l") is
    // interactive; one with a script or "-c" runs something.
    let args = process.cmdline.as_deref().unwrap_or_default();
    args.split(' ')
        .skip(1)
        .all(|arg| arg.starts_with('-') && arg != "-c")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(exe: &str, cmdline: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 2,
            exe: Some(exe.into()),
            cmdline: Some(cmdline.into()),
        }
    }

    #[test]
    fn stops_at_interactive_shells_and_sessions() {
        assert!(is_session(&process("/usr/bin/zsh", "-zsh")));
        assert!(is_session(&process("/bin/bash", "bash -l")));
        assert!(is_session(&process("/usr/bin/zsh", "zsh")));
        assert!(is_session(&process(
            "/usr/lib/systemd/systemd",
            "/usr/lib/systemd/systemd --user"
        )));
        assert!(!is_session(&process("/bin/bash", "bash ./deploy.sh")));
        assert!(!is_session(&process("/bin/sh", "sh -c git push")));
        assert!(!is_session(&process(
            "/usr/bin/git",
            "git push origin main"
        )));
    }

    #[test]
    fn reads_this_process() {
        let mut peer = PeerInfo::default();
        fill(&mut peer, std::process::id());
        assert_eq!(
            peer.exe
                .as_deref()
                .map(std::fs::canonicalize)
                .and_then(Result::ok),
            std::env::current_exe()
                .ok()
                .map(std::fs::canonicalize)
                .and_then(Result::ok)
        );
        assert!(peer.cmdline.is_some());
        assert_eq!(peer.cwd, std::env::current_dir().ok());
        assert!(peer.ancestors.len() <= MAX_ANCESTORS);
    }
}
