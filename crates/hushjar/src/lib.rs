//! The Hushjar app. It is a library so that the desktop binary (`main.rs`)
//! and the Android shared library (`android.rs`) run the same code; each
//! picks its Slint backend and data folder, then calls [`run`].

slint::include_modules!();

#[cfg(target_os = "android")]
mod android;
mod app;
mod clipboard;
mod desktop;
mod dialogs;
#[cfg(test)]
mod layout_tests;
#[cfg(test)]
mod mock;
mod model;
mod platform;
mod prefs;
#[cfg(feature = "snapshot")]
mod snapshot;
mod tree;
mod worker;

use hushjar_daemon::exchange;

/// The application ID: the Wayland app ID and X11 window class, matching
/// the desktop entry and icon names in `packaging/linux`.
pub const APP_ID: &str = hushjar_daemon::APP_ID;

/// Opens the account store in `root`, shows the window and runs the event
/// loop until the app quits. The Slint backend must already be selected.
///
/// The accounts live in the daemon. When one is already running for this
/// data folder (started by `huja`, or by another launch of the app), the app
/// connects to it; otherwise it hosts the daemon itself and serves it on
/// the socket for `huja`. A second launch of the app brings up the first
/// one's window and ends, unless the first is another version (see
/// `hushjar_daemon::transport`).
pub fn run(root: std::path::PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    use hushjar_daemon::daemon::{Daemon, Message, Request};
    use hushjar_daemon::transport;

    let mut store = hushjar_core::store::Store::open(root.clone())?;
    if let Some(keyring) = desktop::keyring::system() {
        store = store.with_keyring(keyring);
    }
    // Android, and snapshot runs, keep the daemon to themselves.
    let shared =
        cfg!(not(target_os = "android")) && std::env::var_os("HUSHJAR_SNAPSHOT_DIR").is_none();
    let socket = shared
        .then(|| {
            let default = hushjar_core::store::default_root().is_some_and(|d| d == root);
            transport::socket_path(&root, default)
        })
        .flatten();
    let mut _hosted = None;
    // An app of this version takes over from any other version: after an
    // upgrade, the old app (or background daemon) stops, locking its
    // accounts, and this one starts the daemon afresh.
    let connected = socket
        .as_deref()
        .map(|path| transport::connect(path, transport::Replace::Always));
    if let (Some(Err(transport::ConnectError::OtherVersion { .. })), Some(path)) =
        (&connected, socket.as_deref())
    {
        transport::wait_gone(path);
    }
    let (client, messages) = match connected {
        Some(Ok(connection)) => connection,
        _ => {
            // Snapshot runs leave the SSH agent alone.
            let ssh_agent = std::env::var_os("HUSHJAR_SNAPSHOT_DIR").is_none();
            let daemon = Daemon::start_with(std::sync::Arc::new(store.clone()), ssh_agent);
            let listener = socket.as_deref().and_then(|path| {
                transport::listen(&daemon, path)
                    .map_err(|e| eprintln!("hushjar: no socket for huja: {e}"))
                    .ok()
            });
            let connection = daemon.connect();
            _hosted = Some((daemon, listener));
            connection
        }
    };
    let (accounts, app_running) = match messages.recv() {
        Ok(Message::Welcome {
            accounts,
            app_running,
        }) => (accounts, app_running),
        _ => return Err("the Hushjar daemon did not answer".into()),
    };
    if app_running {
        if !desktop::autostart::started_hidden() {
            client.send(Request::Show);
        }
        return Ok(());
    }
    let profiles = accounts.into_iter().map(|a| a.profile).collect();
    let app = app::App::new(store, client.clone(), profiles, messages)?;

    match std::env::var("HUSHJAR_COLOR_SCHEME").as_deref() {
        Ok("light") => app
            .window
            .global::<Palette>()
            .set_color_scheme(slint::language::ColorScheme::Light),
        Ok("dark") => app
            .window
            .global::<Palette>()
            .set_color_scheme(slint::language::ColorScheme::Dark),
        _ => {}
    }

    #[cfg(feature = "snapshot")]
    let _snapshots =
        std::env::var_os("HUSHJAR_SNAPSHOT_DIR").map(|dir| snapshot::run(&app.window, dir.into()));

    // Start in the tray only when there is a tray to come back from.
    let hidden = desktop::autostart::started_hidden() && app.starts_in_tray();
    if hidden {
        app.note_hidden();
    } else {
        app.window.show()?;
    }
    slint::run_event_loop_until_quit()?;
    app.forget_opened_files();
    // Quitting the app locks everything and stops the daemon, wherever it
    // runs; `huja` starts a fresh one when it needs it.
    client.send(Request::Shutdown);
    Ok(())
}
