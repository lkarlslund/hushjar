//! The settings pane: app preferences and per-account unlock options.

use super::*;
use crate::prefs::{self, LockAction, ThemeChoice};
use crate::{AccountSecurity, SettingsData};

pub(super) fn show_settings(win: &AppWindow, st: &Shared) {
    if !leave_to(win, st, Pending::Settings) {
        return;
    }
    {
        let mut state = st.borrow_mut();
        state.shown = Shown::Settings;
        state.selected = None;
    }
    win.set_selected_key(SharedString::new());
    win.set_selected_index(-1);
    render(win, st);
}

/// Fills the settings pane from the current preferences and accounts.
pub(super) fn render_settings(win: &AppWindow, st: &Shared) {
    let state = st.borrow();
    let data = win.global::<SettingsData>();
    // Options first, so the boxes can show the chosen entry.
    let options = |list: &[(&str, Option<u64>)]| -> ModelRc<SharedString> {
        ModelRc::new(VecModel::from(
            list.iter().map(|(label, _)| s(label)).collect::<Vec<_>>(),
        ))
    };
    data.set_lock_after_options(options(&prefs::LOCK_AFTER));
    data.set_clear_after_options(options(&prefs::CLEAR_AFTER));
    let p = &state.prefs;
    data.set_theme(match p.theme {
        ThemeChoice::System => 0,
        ThemeChoice::Light => 1,
        ThemeChoice::Dark => 2,
    });
    data.set_lock_after(p.lock_after as i32);
    data.set_lock_on_screen_lock(p.lock_on_screen_lock);
    data.set_lock_on_sleep(p.lock_on_sleep);
    data.set_lock_action(i32::from(p.lock_action == LockAction::LogOut));
    data.set_clear_after(p.clear_after as i32);
    data.set_ssh_default(p.ssh_default.index());
    data.set_ssh_agent_enabled(p.ssh_agent_enabled);
    data.set_agent_running(state.agent.is_ok());
    data.set_tray(p.tray);
    data.set_close_to_tray(p.close_to_tray);
    data.set_website_icons(p.website_icons);
    data.set_cli_access(p.cli_access);
    data.set_cli_ask(p.cli_ask.index());
    data.set_start_in_tray(p.start_in_tray);
    data.set_start_on_login(state.desktop.start_on_login());
    data.set_desktop_available(state.desktop.available());
    data.set_system_auth_available(state.desktop.system_auth_available());
    data.set_system_auth_note(state.desktop.system_auth_note().into());
    data.set_agent_status(
        match &state.agent {
            Ok(path) => format!(
                "Listening on {} and offering {} {}.",
                path,
                state.agent_keys,
                if state.agent_keys == 1 { "key" } else { "keys" }
            ),
            Err(e) => format!("The SSH agent is not running: {e}"),
        }
        .into(),
    );
    data.set_policy_note(policy_note(&state).into());
    data.set_version(hushjar_core::VERSION.into());
    data.set_platform(platform().into());
    data.set_data_folder(hushjar_daemon::ssh::home_relative(state.store.root()).into());
    data.set_release_url(release_url(hushjar_core::VERSION).into());
    let accounts: Vec<AccountSecurity> = state
        .accounts
        .iter()
        .enumerate()
        .map(|(index, a)| AccountSecurity {
            email: s(&a.profile.email),
            tint: color(a.view.tint),
            initials: s(&a.view.initials),
            unlocked: a.vault.is_some(),
            pin: a.unlock.pin,
            pin_in_memory: a.unlock.pin_in_memory,
            pin_disabled: pin_disabled(&state, index),
            system_auth: a.unlock.system_auth,
        })
        .collect();
    data.set_accounts(ModelRc::new(VecModel::from(accounts)));
}

/// Explains limits that organisation policies put on the timeout.
fn policy_note(state: &State) -> String {
    state
        .policy_idle_limit()
        .map(timeout_note)
        .unwrap_or_default()
}

/// Reads the pane back into the preferences, saves and applies them.
fn settings_changed(win: &AppWindow, st: &Shared) {
    let data = win.global::<SettingsData>();
    let start_on_login = data.get_start_on_login();
    {
        let mut state = st.borrow_mut();
        if state.prefs.ssh_agent_enabled != data.get_ssh_agent_enabled() {
            state.prefs.ssh_agent_enabled = data.get_ssh_agent_enabled();
            for prompt in state.prompts.drain(..) {
                prompt.answer(false);
            }
        }
        let p = &mut state.prefs;
        p.theme = match data.get_theme() {
            1 => ThemeChoice::Light,
            2 => ThemeChoice::Dark,
            _ => ThemeChoice::System,
        };
        p.lock_after = (data.get_lock_after().max(0) as usize).min(prefs::LOCK_AFTER.len() - 1);
        p.lock_on_screen_lock = data.get_lock_on_screen_lock();
        p.lock_on_sleep = data.get_lock_on_sleep();
        p.lock_action = if data.get_lock_action() == 1 {
            LockAction::LogOut
        } else {
            LockAction::Lock
        };
        p.clear_after = (data.get_clear_after().max(0) as usize).min(prefs::CLEAR_AFTER.len() - 1);
        p.ssh_default = AskMode::from_index(data.get_ssh_default());
        p.tray = data.get_tray();
        p.close_to_tray = p.tray && data.get_close_to_tray();
        p.start_in_tray = p.tray && data.get_start_in_tray();
        p.website_icons = data.get_website_icons();
        p.cli_access = data.get_cli_access();
        p.cli_ask = AskMode::from_index(data.get_cli_ask());
        let mut settings = state.store.read_settings();
        state.prefs.store_into(&mut settings);
        let _ = state.store.write_settings(&settings);
    }
    let autostart = st.borrow_mut().desktop.set_start_on_login(start_on_login);
    if let Err(message) = autostart {
        toast(win, st, &message);
    }
    apply_prefs(win, st);
    // The daemon reads the SSH agent's settings from the file.
    st.borrow().client.send(Request::ReloadSettings);
    render_prompt(win, st);
    render_settings(win, st);
    if !st.borrow().prefs.website_icons {
        st.borrow_mut().favicons.forget_all();
    }
    refresh_tree(win, st);
}

/// Another client (`huja settings set`) changed the settings file through
/// the daemon: read it again, so a later save here keeps the change.
pub(super) fn reload_settings(win: &AppWindow, st: &Shared) {
    {
        let mut state = st.borrow_mut();
        let settings = state.store.read_settings();
        state.prefs = prefs::Prefs::from_settings(&settings);
        state.ssh_settings = hushjar_daemon::ssh::key_settings(&settings);
    }
    apply_prefs(win, st);
    render_ssh_settings(win, st);
    if st.borrow().shown == Shown::Settings {
        render_settings(win, st);
    }
}

/// Puts the preferences into effect.
pub(super) fn apply_prefs(win: &AppWindow, st: &Shared) {
    use slint::language::ColorScheme;
    let theme = st.borrow().prefs.theme;
    // "System" leaves the scheme alone unless a forced one has to be undone;
    // setting it to Unknown would leave the standard widgets unstyled.
    let scheme = match theme {
        ThemeChoice::Light => Some(ColorScheme::Light),
        ThemeChoice::Dark => Some(ColorScheme::Dark),
        ThemeChoice::System if st.borrow().scheme_forced => {
            Some(crate::platform::system_scheme(win))
        }
        ThemeChoice::System => None,
    };
    if let Some(scheme) = scheme {
        win.global::<crate::Palette>().set_color_scheme(scheme);
    }
    st.borrow_mut().scheme_forced = theme != ThemeChoice::System;
    let state = st.borrow();
    state.clipboard.borrow_mut().clear_after = state.prefs.clear_delay();
    let tray = state.prefs.tray;
    drop(state);
    st.borrow_mut().desktop.show_tray(tray);
}

pub(super) fn wire_settings(w: &AppWindow, state: &Shared) {
    let data = w.global::<SettingsData>();
    let weak = w.as_weak();
    macro_rules! on {
        ($setter:ident, |$win:ident, $st:ident $(, $arg:ident : $ty:ty)*| $body:block) => {{
            let weak = weak.clone();
            let state = state.clone();
            data.$setter(move |$($arg: $ty),*| {
                let Some($win) = weak.upgrade() else { return };
                let $st = &state;
                $st.borrow_mut().last_activity = Instant::now();
                $body
            });
        }};
    }
    on!(on_changed, |win, st| {
        settings_changed(&win, st);
    });
    on!(on_copy_agent_line, |win, st| {
        let path = {
            let state = st.borrow();
            state.agent.clone()
        };
        match path {
            Ok(path) => copy_plain(&win, st, &format!("export SSH_AUTH_SOCK={path}")),
            Err(e) => toast(&win, st, &format!("The SSH agent is not running: {e}")),
        }
    });
    on!(on_open_link, |win, st, url: SharedString| {
        super::open_url(&win, st, &url);
    });
    on!(on_copy_version_info, |win, st| {
        let info = format!("Hushjar {} on {}", hushjar_core::VERSION, platform());
        super::copy_plain(&win, st, &info);
    });
    on!(on_forget_approvals, |win, st| {
        st.borrow().client.send(Request::ForgetSshApprovals);
        toast(&win, st, "Every key asks again before its next use");
    });
    on!(on_set_pin, |win, st, index: i32, pin: SharedString| {
        set_pin(&win, st, index as usize, &pin);
    });
    on!(on_remove_pin, |win, st, index: i32| {
        remove_pin(&win, st, index as usize);
    });
    on!(on_system_auth, |win, st, index: i32, on: bool| {
        sysunlock::set_system_auth(&win, st, index as usize, on);
        render_settings(&win, st);
    });
}

/// "Linux x86_64", for the About dialog and version reports.
fn platform() -> String {
    let os = match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "macOS",
        "windows" => "Windows",
        "android" => "Android",
        other => other,
    };
    format!("{os} {}", std::env::consts::ARCH)
}

/// The release page of a published version ("r0081"), or the list of
/// releases for a local or development build.
fn release_url(version: &str) -> String {
    const RELEASES: &str = "https://github.com/lkarlslund/hushjar/releases";
    let published = version.len() > 1
        && version.starts_with('r')
        && version[1..].bytes().all(|b| b.is_ascii_digit());
    if published {
        format!("{RELEASES}/tag/{version}")
    } else {
        RELEASES.into()
    }
}

#[cfg(test)]
mod about_tests {
    use super::release_url;

    #[test]
    fn links_published_versions_to_their_release() {
        assert_eq!(
            release_url("r0081"),
            "https://github.com/lkarlslund/hushjar/releases/tag/r0081"
        );
        for local in ["r0081-local", "r0081-local-dirty", "dev", "r"] {
            assert_eq!(
                release_url(local),
                "https://github.com/lkarlslund/hushjar/releases"
            );
        }
    }
}
