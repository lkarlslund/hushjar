//! `huja configure`: a full-screen terminal UI for people, not scripts:
//! the accounts, the settings, and, while it is open, the questions the
//! app would ask (SSH keys, huja's requests, unlocking for SSH).
//!
//! It subscribes to the daemon as a terminal approver
//! ([`Request::SubscribeApprover`](hushjar_daemon::daemon::Request)): it
//! hears the accounts' state without vaults and may answer questions, but
//! is held to the command line's rules for its own requests.

mod sign_in;
pub(crate) mod state;
mod view;

use std::io::IsTerminal;
use std::path::Path;
use std::sync::mpsc::TryRecvError;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event as TermEvent, KeyEventKind};
use hushjar_daemon::settings::Current;

use crate::Error;
use crate::commands::Ctx;
use crate::conn::{self, Conn};
use state::{App, Effect};

/// How often the screen is drawn while nothing happens, for the time left
/// on questions.
const FRAME: Duration = Duration::from_millis(250);

fn read_settings(root: &Path) -> Current {
    let settings = conn::open_store(root.to_path_buf())
        .map(|store| store.read_settings())
        .unwrap_or(serde_json::Value::Null);
    Current::read(&settings)
}

pub fn run(ctx: &Ctx) -> Result<(), Error> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(Error::msg(
            "huja configure is for people at a terminal; scripts use huja settings and the other commands",
        ));
    }
    let root = ctx.root()?.to_path_buf();
    let (client, messages, accounts) = Conn::open_or_start(ctx.socket()?)?.into_parts();
    let mut app = App::new(accounts, read_settings(&root));
    let mut terminal = ratatui::init();
    let result = (|| -> Result<(), Error> {
        loop {
            let now = Instant::now();
            app.tick(now);
            for effect in app.take_effects() {
                match effect {
                    Effect::Send(request) => client.send(request),
                    Effect::ReloadSettings => app.set_settings(read_settings(&root)),
                }
            }
            if app.quit {
                return Ok(());
            }
            if let Some(why) = &app.closed {
                return Err(Error::msg(why.clone()));
            }
            terminal.draw(|frame| view::draw(frame, &app, Instant::now()))?;
            if event::poll(FRAME)? {
                match event::read()? {
                    TermEvent::Key(key) if key.kind != KeyEventKind::Release => {
                        app.key(key, Instant::now());
                    }
                    // The next draw fits the new size.
                    _ => {}
                }
            }
            loop {
                match messages.try_recv() {
                    Ok(message) => app.message(message, Instant::now()),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        app.closed = Some("lost the connection to the Hushjar daemon".into());
                        break;
                    }
                }
            }
        }
    })();
    ratatui::restore();
    result
}
