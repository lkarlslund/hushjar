//! Website icons for logins, fetched from each account's server (see
//! `hushjar_core::icons`) when the "Show website icons" setting is on. They
//! are kept in memory only, per account, and forgotten when it locks.

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use hushjar_core::icons;
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

use super::*;

/// How many icons are fetched at once.
const FETCHERS: usize = 4;
/// Icons are kept at most this many pixels across.
const SIZE: u32 = 32;

enum Entry {
    Loading,
    Missing,
    Ready(Image),
}

struct Job {
    account: String,
    icons: String,
    website: String,
}

/// What a fetch found: decoded pixels, an SVG for the UI thread to load,
/// or nothing.
enum Found {
    Pixels(SharedPixelBuffer<Rgba8Pixel>),
    Svg(Vec<u8>),
    Nothing,
}

#[derive(Default)]
pub(super) struct Favicons {
    /// Per account (profile ID) and website.
    entries: HashMap<(String, String), Entry>,
    jobs: Option<Sender<Job>>,
    /// Gathers icons that arrive close together into one refresh.
    refresh: Option<Rc<Timer>>,
}

impl Favicons {
    /// Forgets the icons of an account that locked or was removed.
    pub(super) fn forget(&mut self, account: &str) {
        self.entries.retain(|(a, _), _| a != account);
    }

    /// Forgets every icon: the setting was turned off.
    pub(super) fn forget_all(&mut self) {
        self.entries.clear();
    }
}

/// The login website of an item, if it is one icons are shown for.
fn website(state: &State, account: usize, id: &str) -> Option<String> {
    let item = state.core_item(account, id)?;
    item.login
        .uris
        .iter()
        .find_map(|uri| icons::website(&uri.uri))
}

/// The icon to show for an item, if there is one yet. Asks for it when it
/// hasn't been yet.
pub(super) fn icon(state: &mut State, account: usize, id: &str) -> Option<Image> {
    if !state.prefs.website_icons {
        return None;
    }
    let website = website(state, account, id)?;
    let profile = &state.accounts.get(account)?.profile;
    let key = (profile.id.clone(), website);
    match state.favicons.entries.get(&key) {
        Some(Entry::Ready(image)) => return Some(image.clone()),
        Some(_) => return None,
        None => {}
    }
    let job = Job {
        account: key.0.clone(),
        icons: profile.server.icons(),
        website: key.1.clone(),
    };
    state.favicons.entries.insert(key, Entry::Loading);
    let jobs = state.favicons.jobs.get_or_insert_with(start_fetchers);
    let _ = jobs.send(job);
    None
}

fn start_fetchers() -> Sender<Job> {
    let (tx, rx) = mpsc::channel::<Job>();
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..FETCHERS {
        let rx = rx.clone();
        std::thread::Builder::new()
            .name("favicons".into())
            .spawn(move || fetch_loop(&rx))
            .ok();
    }
    tx
}

fn fetch_loop(rx: &Mutex<Receiver<Job>>) {
    loop {
        let job = match rx.lock() {
            Ok(rx) => match rx.recv() {
                Ok(job) => job,
                Err(_) => return,
            },
            Err(_) => return,
        };
        let found = match icons::fetch(&job.icons, &job.website) {
            Ok(Some(bytes)) => decode(bytes),
            _ => Found::Nothing,
        };
        let _ = slint::invoke_from_event_loop(move || {
            CONTEXT.with(|c| {
                if let Some((weak, st)) = &*c.borrow()
                    && let Some(win) = weak.upgrade()
                {
                    arrived(&win, st, job, found);
                }
            });
        });
    }
}

fn decode(bytes: Vec<u8>) -> Found {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_ascii_lowercase();
    if head.trim_start().starts_with("<svg") || head.trim_start().starts_with("<?xml") {
        return Found::Svg(bytes);
    }
    let Ok(image) = image::load_from_memory(&bytes) else {
        return Found::Nothing;
    };
    // Keeps the shape: a wide icon stays wide.
    let image = if image.width() > SIZE || image.height() > SIZE {
        image.thumbnail(SIZE, SIZE)
    } else {
        image
    };
    let rgba = image.to_rgba8();
    if rgba.width() == 0 || rgba.height() == 0 {
        return Found::Nothing;
    }
    Found::Pixels(SharedPixelBuffer::clone_from_slice(
        rgba.as_raw(),
        rgba.width(),
        rgba.height(),
    ))
}

fn arrived(win: &AppWindow, st: &Shared, job: Job, found: Found) {
    let image = match found {
        Found::Pixels(pixels) => Some(Image::from_rgba8(pixels)),
        Found::Svg(bytes) => Image::load_from_svg_data(&bytes).ok(),
        Found::Nothing => None,
    };
    let mut state = st.borrow_mut();
    let key = (job.account, job.website);
    // Forgotten meanwhile: the account locked.
    let Some(entry) = state.favicons.entries.get_mut(&key) else {
        return;
    };
    let shown = image.is_some();
    *entry = image.map_or(Entry::Missing, Entry::Ready);
    if !shown {
        return;
    }
    let timer = state
        .favicons
        .refresh
        .get_or_insert_with(|| Rc::new(Timer::default()))
        .clone();
    drop(state);
    if timer.running() {
        return;
    }
    let weak = win.as_weak();
    let st = st.clone();
    timer.start(
        slint::TimerMode::SingleShot,
        Duration::from_millis(150),
        move || {
            if let Some(win) = weak.upgrade() {
                refresh_tree(&win, &st);
                render_header(&win, &st);
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_and_shrinks_icons() {
        let mut png = Vec::new();
        image::RgbaImage::from_pixel(64, 48, image::Rgba([200, 10, 10, 255]))
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        match decode(png) {
            Found::Pixels(p) => assert_eq!((p.width(), p.height()), (32, 24)),
            _ => panic!("not decoded"),
        }
        let mut ico = Vec::new();
        image::RgbaImage::from_pixel(16, 16, image::Rgba([10, 10, 200, 255]))
            .write_to(&mut std::io::Cursor::new(&mut ico), image::ImageFormat::Ico)
            .unwrap();
        match decode(ico) {
            Found::Pixels(p) => assert_eq!((p.width(), p.height()), (16, 16)),
            _ => panic!("ICO not decoded"),
        }
        assert!(matches!(
            decode(b"<svg xmlns='http://www.w3.org/2000/svg'/>".to_vec()),
            Found::Svg(_)
        ));
        assert!(matches!(decode(b"not an image".to_vec()), Found::Nothing));
    }
}
