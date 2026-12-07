//! Dragging rows of the tree onto folders: an item onto a folder or "No
//! folder" files it there, and a folder onto another folder nests it (onto
//! "No folder", it moves to the top). Both stay within one account.

use slint::DataTransfer;

use super::extras::{folder_target, rename_folder_at};
use super::*;
use crate::TreeDrag;

/// What a dragged row is.
enum Source {
    Item { account: usize, id: String },
    Folder { account: usize, path: String },
}

/// Where a row would put what is dropped on it.
struct Target {
    account: usize,
    /// The folder ID for items; `None` is "No folder" (or, for a parent
    /// that exists only through nested names, no ID to file items in).
    folder: Option<String>,
    /// The full folder name; empty for "No folder".
    path: String,
    no_folder: bool,
}

/// Whether the row can be dragged: an item that can be changed, or a real
/// folder.
pub(super) fn draggable(state: &State, row: &tree::Row) -> bool {
    source(state, &row.key).is_some()
}

/// Whether the row takes drops.
pub(super) fn drop_target(state: &State, row: &tree::Row) -> bool {
    target(state, &row.key).is_some()
}

fn source(state: &State, key: &str) -> Option<Source> {
    let row = state.row(key)?;
    let account = state.accounts.get(row.account)?;
    match row.kind {
        RowKind::Item => {
            let id = row.item.clone()?;
            let item = state.item(row.account, &id)?;
            let editing = state.draft.as_ref().is_some_and(|d| d.item.id == id);
            (item.editable && !item.deleted && !editing && account.vault.is_some()).then_some(
                Source::Item {
                    account: row.account,
                    id,
                },
            )
        }
        RowKind::Group => {
            let t = folder_target(state, key)?;
            account.vault.is_some().then_some(Source::Folder {
                account: t.account,
                path: t.path,
            })
        }
        RowKind::Account => None,
    }
}

fn target(state: &State, key: &str) -> Option<Target> {
    let row = state.row(key)?;
    let account = state.accounts.get(row.account)?;
    account.vault.as_ref()?;
    if key == format!("{}/nofolder", account.profile.id) {
        return Some(Target {
            account: row.account,
            folder: None,
            path: String::new(),
            no_folder: true,
        });
    }
    let t = folder_target(state, key)?;
    Some(Target {
        account: t.account,
        folder: t.id,
        path: t.path,
        no_folder: false,
    })
}

/// Whether `source` may be dropped on `target`, and the change if so.
fn plan(state: &State, source: &Source, target: &Target) -> Option<Plan> {
    match source {
        Source::Item { account, id } => {
            if *account != target.account || (!target.no_folder && target.folder.is_none()) {
                return None;
            }
            let item = state.core_item(*account, id)?;
            (item.folder_id != target.folder).then(|| Plan::File {
                account: *account,
                id: id.clone(),
                folder: target.folder.clone(),
            })
        }
        Source::Folder { account, path } => {
            if *account != target.account {
                return None;
            }
            let new = folder_destination(path, &target.path)?;
            Some(Plan::Rename {
                key: format!("{}/f/{path}", state.accounts[*account].profile.id),
                new,
            })
        }
    }
}

/// The new full name of folder `path` dropped on the folder `target` (empty
/// for "No folder"), or `None` when the drop changes nothing or would put
/// the folder inside itself.
fn folder_destination(path: &str, target: &str) -> Option<String> {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    let new = if target.is_empty() {
        leaf.to_string()
    } else {
        if target == path || target.starts_with(&format!("{path}/")) {
            return None;
        }
        format!("{target}/{leaf}")
    };
    (new != path).then_some(new)
}

enum Plan {
    File {
        account: usize,
        id: String,
        folder: Option<String>,
    },
    Rename {
        key: String,
        new: String,
    },
}

fn key_of(data: &DataTransfer) -> Option<String> {
    data.plain_text().ok().map(|text| text.to_string())
}

fn planned(st: &Shared, target_key: &str, data: &DataTransfer) -> Option<Plan> {
    let state = st.borrow();
    let source = source(&state, &key_of(data)?)?;
    let target = target(&state, target_key)?;
    plan(&state, &source, &target)
}

fn drop_on(win: &AppWindow, st: &Shared, target_key: &str, data: &DataTransfer) {
    match planned(st, target_key, data) {
        Some(Plan::File {
            account,
            id,
            folder,
        }) => {
            let core = {
                let state = st.borrow();
                state.core_item(account, &id).cloned()
            };
            let Some(mut core) = core else { return };
            core.folder_id = folder;
            let name = core.name.clone();
            let _ = st.borrow().accounts[account]
                .worker
                .tx
                .send(Command::Save(Box::new(core)));
            toast(win, st, &format!("Moving “{name}”…"));
        }
        Some(Plan::Rename { key, new }) if rename_folder_at(st, &key, &new, false) => {
            toast(win, st, "Moving the folder…");
        }
        _ => {}
    }
}

pub(super) fn wire_drag(w: &AppWindow, state: &Shared) {
    let drag = w.global::<TreeDrag>();
    drag.on_payload(DataTransfer::from);
    let shared = state.clone();
    drag.on_accepts(move |target, data| planned(&shared, &target, &data).is_some());
    let weak = w.as_weak();
    let shared = state.clone();
    drag.on_dropped(move |target, data| {
        let Some(win) = weak.upgrade() else { return };
        shared.borrow_mut().last_activity = Instant::now();
        drop_on(&win, &shared, &target, &data);
    });
}

#[cfg(test)]
mod tests {
    use super::folder_destination;

    #[test]
    fn folders_nest_under_the_target() {
        assert_eq!(
            folder_destination("Banking", "Work").as_deref(),
            Some("Work/Banking")
        );
        assert_eq!(
            folder_destination("Work/Projects", "Home").as_deref(),
            Some("Home/Projects")
        );
        // Onto "No folder": to the top.
        assert_eq!(
            folder_destination("Work/Projects", "").as_deref(),
            Some("Projects")
        );
    }

    #[test]
    fn refuses_drops_that_change_nothing_or_loop() {
        assert_eq!(folder_destination("Banking", ""), None);
        assert_eq!(folder_destination("Work/Projects", "Work"), None);
        assert_eq!(folder_destination("Work", "Work"), None);
        assert_eq!(folder_destination("Work", "Work/Projects"), None);
        // A sibling whose name only starts the same is fine.
        assert_eq!(
            folder_destination("Work", "Workshop").as_deref(),
            Some("Workshop/Work")
        );
    }
}
