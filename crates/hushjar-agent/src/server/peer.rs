//! Peer credentials of a connected Unix socket.

use std::io;
use std::os::unix::net::UnixStream;

use crate::PeerInfo;

/// The effective user ID of this process.
pub(crate) fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Reads the connecting process's credentials from the kernel, then what
/// the system shows about the process.
#[cfg(target_os = "linux")]
pub(crate) fn peer_info(stream: &UnixStream) -> io::Result<PeerInfo> {
    let cred = rustix::net::sockopt::socket_peercred(stream)?;
    Ok(with_details(
        u32::try_from(cred.pid.as_raw_pid()).ok(),
        cred.uid.as_raw(),
    ))
}

/// Reads the connecting process's credentials from the kernel, then what
/// the system shows about the process.
#[cfg(target_os = "macos")]
pub(crate) fn peer_info(stream: &UnixStream) -> io::Result<PeerInfo> {
    use nix::sys::socket::{getsockopt, sockopt::LocalPeerPid};

    let (uid, _gid) = nix::unistd::getpeereid(stream)?;
    let pid = getsockopt(stream, LocalPeerPid)
        .ok()
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|&pid| pid != 0);
    Ok(with_details(pid, uid.as_raw()))
}

fn with_details(pid: Option<u32>, uid: u32) -> PeerInfo {
    let mut peer = PeerInfo {
        pid,
        uid,
        ..PeerInfo::default()
    };
    if let Some(pid) = pid {
        crate::process::fill(&mut peer, pid);
    }
    peer
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_own_credentials() {
        let (a, _b) = UnixStream::pair().unwrap();
        let peer = peer_info(&a).unwrap();
        assert_eq!(peer.uid, current_uid());
        assert_eq!(peer.pid, Some(std::process::id()));
        assert!(peer.exe.is_some());
        assert!(peer.cmdline.is_some());
    }
}
