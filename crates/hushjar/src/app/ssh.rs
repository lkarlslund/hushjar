//! The SSH agent's per-key settings and approval prompts. The agent runs
//! in the daemon; the app shows its state and asks the user.

use super::*;

/// A program waiting for the user to allow the use of an SSH key.
pub(super) struct Prompt {
    pub(super) id: u64,
    pub text: String,
    pub details: String,
    pub deadline: Instant,
    client: Client,
}

impl Prompt {
    pub fn answer(&self, allow: bool) {
        self.client.send(Request::Answer { id: self.id, allow });
    }
}

pub(super) fn ssh_key_id(account: &AccountState, item: &str) -> String {
    format!("{}/{}", account.profile.id, item)
}

pub(super) fn load_ssh_settings(store: &Store) -> HashMap<String, (bool, AskMode)> {
    hushjar_daemon::ssh::key_settings(&store.read_settings())
}

pub(super) fn save_ssh_settings(st: &Shared) {
    let state = st.borrow();
    let mut settings = state.store.read_settings();
    if !settings.is_object() {
        settings = serde_json::json!({});
    }
    let keys: serde_json::Map<String, serde_json::Value> = state
        .ssh_settings
        .iter()
        .map(|(id, (enabled, mode))| {
            (
                id.clone(),
                serde_json::json!({ "enabled": enabled, "ask": mode.as_str() }),
            )
        })
        .collect();
    settings["ssh_keys"] = serde_json::Value::Object(keys);
    let _ = state.store.write_settings(&settings);
    state.client.send(Request::ReloadSettings);
}

/// The daemon's agent changed: running or not, and how many keys it offers.
pub(super) fn ssh_status(win: &AppWindow, st: &Shared, status: SshStatus) {
    {
        let mut state = st.borrow_mut();
        state.agent = status.socket;
        state.agent_keys = status.keys;
    }
    win.set_agent_running(st.borrow().agent.is_ok());
    win.set_agent_keys(status.keys as i32);
    render_ssh_settings(win, st);
    if st.borrow().shown == Shown::Settings {
        render(win, st);
    }
}

pub(super) fn render_ssh_settings(win: &AppWindow, st: &Shared) {
    let state = st.borrow();
    let shown = match &state.shown {
        Shown::Item { account, id } => state
            .item(*account, id)
            .filter(|i| i.kind == ItemType::SshKey && !i.id.starts_with("new-"))
            .map(|_| ssh_key_id(&state.accounts[*account], id)),
        _ => None,
    };
    win.set_ssh_visible(shown.is_some() && state.agent.is_ok());
    let (enabled, mode) = shown
        .and_then(|id| state.ssh_settings.get(&id).copied())
        .unwrap_or((true, state.prefs.ssh_default));
    win.set_ssh_enabled(enabled);
    win.set_ssh_mode(mode.index());
}

pub(super) fn change_ssh_setting(
    win: &AppWindow,
    st: &Shared,
    change: impl FnOnce(&mut (bool, AskMode)),
) {
    {
        let mut state = st.borrow_mut();
        let Shown::Item { account, id } = state.shown.clone() else {
            return;
        };
        let key = ssh_key_id(&state.accounts[account], &id);
        let default = state.prefs.ssh_default;
        let setting = state.ssh_settings.entry(key).or_insert((true, default));
        change(setting);
    }
    save_ssh_settings(st);
    render_ssh_settings(win, st);
}

fn present(win: &AppWindow, st: &Shared) {
    integration::set_window_visible(win, st, true);
    crate::platform::request_attention(win);
}

pub(super) fn show_ssh_unlock(win: &AppWindow, st: &Shared, id: u64) {
    st.borrow_mut().ssh_unlock = Some(id);
    win.global::<crate::UnlockData>().set_ssh_waiting(true);
    present(win, st);
    sync_prompt_note(win, st);
    update_tray_status(st);
    // Changing panes would discard work in progress.
    let editing = {
        let state = st.borrow();
        state.draft.is_some()
            || state.sends.has_draft()
            || state.transfer.is_active()
            || state.shown == Shown::SignIn
    };
    if editing {
        toast(
            win,
            st,
            "SSH is waiting. Select a locked account to unlock it.",
        );
        return;
    }
    // Keep the user's choice when a locked account is already selected.
    let key = {
        let state = st.borrow();
        state
            .rows
            .iter()
            .find(|r| r.locked && Some(&r.key) == state.selected.as_ref())
            .or_else(|| state.rows.iter().find(|r| r.locked))
            .map(|r| r.key.clone())
    };
    if let Some(key) = key {
        activate(win, st, &key);
    }
}

/// The daemon asks whether a program may use an SSH key.
pub(super) fn show_prompt(win: &AppWindow, st: &Shared, id: u64, text: String, details: String) {
    let client = st.borrow().client.clone();
    st.borrow_mut().prompts.push_back(Prompt {
        id,
        text,
        details,
        deadline: Instant::now() + PROMPT_TIMEOUT,
        client,
    });
    present(win, st);
    render_prompt(win, st);
}

/// The prompt was answered elsewhere or timed out.
pub(super) fn prompt_done(win: &AppWindow, st: &Shared, id: u64) {
    if st.borrow().ssh_unlock == Some(id) {
        st.borrow_mut().ssh_unlock = None;
        win.global::<crate::UnlockData>().set_ssh_waiting(false);
        sync_prompt_note(win, st);
        update_tray_status(st);
        return;
    }
    st.borrow_mut().prompts.retain(|p| p.id != id);
    render_prompt(win, st);
}

pub(super) fn render_prompt(win: &AppWindow, st: &Shared) {
    let (text, details) = st
        .borrow()
        .prompts
        .front()
        .map(|p| (p.text.clone(), p.details.clone()))
        .unwrap_or_default();
    win.set_ssh_prompt(text.into());
    win.set_ssh_prompt_details(details.into());
    sync_prompt_note(win, st);
    update_tray_status(st);
}
