//! Local vault changes. The encrypted cache contains the server snapshot and
//! the ordered changes together. Only Sync sends these requests.
use super::*;
use serde::{Deserialize, Serialize};

/// How many local-to-server ID replacements are remembered (see
/// [`Vault::aliases`]): plenty for anyone still holding a local ID.
const MAX_ALIASES: usize = 256;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
pub(super) enum Action {
    Save,
    Trash,
    Restore,
    Delete,
    Archive,
    Unarchive,
    Share,
    Collections,
    Folder,
    DeleteFolder,
    AddFile,
    DeleteFile,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Change {
    pub action: Action,
    pub id: String,
    pub before: Value,
    pub after: Value,
    pub body: Value,
    #[serde(default)]
    attempted: bool,
}

impl Change {
    pub(super) fn new(action: Action, id: &str, before: Value, after: Value, body: Value) -> Self {
        Self {
            action,
            id: id.into(),
            before,
            after,
            body,
            attempted: false,
        }
    }

    fn table(&self) -> &'static str {
        match self.action {
            Action::Folder | Action::DeleteFolder => "folders",
            _ => "ciphers",
        }
    }

    fn local(&self, snapshot: &mut Value) {
        replace(snapshot, self.table(), &self.id, &self.after);
        if self.action == Action::DeleteFolder
            && let Some(items) = snapshot["ciphers"].as_array_mut()
        {
            for item in items
                .iter_mut()
                .filter(|i| field_str(i, "folderId") == Some(&self.id))
            {
                item["folderId"] = Value::Null;
            }
        }
    }
}

fn replace(snapshot: &mut Value, table: &str, id: &str, row: &Value) {
    let key = snapshot
        .as_object()
        .and_then(|m| m.keys().find(|k| k.eq_ignore_ascii_case(table)))
        .cloned()
        .unwrap_or_else(|| table.into());
    if !snapshot[&key].is_array() {
        snapshot[&key] = json!([]);
    }
    let list = snapshot[&key].as_array_mut().unwrap();
    if let Some(index) = list.iter().position(|v| field_str(v, "id") == Some(id)) {
        if row.is_null() {
            list.remove(index);
        } else {
            list[index] = row.clone();
        }
    } else if !row.is_null() {
        list.push(row.clone());
    }
}

/// Remembers that the server gave the record created as `local` the ID
/// `server`, keeping the newest [`MAX_ALIASES`] replacements.
fn add_alias(aliases: &mut Vec<(String, String)>, local: &str, server: &str) {
    if local == server || local.is_empty() || server.is_empty() {
        return;
    }
    // Anything that pointed at the local ID now points at the server's.
    for (_, to) in aliases.iter_mut() {
        if to == local {
            *to = server.to_string();
        }
    }
    aliases.retain(|(from, _)| from != local);
    aliases.push((local.to_string(), server.to_string()));
    let extra = aliases.len().saturating_sub(MAX_ALIASES);
    aliases.drain(..extra);
}

fn row<'a>(snapshot: &'a Value, table: &str, id: &str) -> Option<&'a Value> {
    field(snapshot, table)?
        .as_array()?
        .iter()
        .find(|v| field_str(v, "id") == Some(id))
}

pub(super) fn merged(before: &Value, body: &Value) -> Value {
    let mut after = before.as_object().cloned().unwrap_or_default();
    for (k, v) in body.as_object().into_iter().flatten() {
        if k != "lastKnownRevisionDate" {
            after.retain(|old, _| !old.eq_ignore_ascii_case(k));
            after.insert(k.clone(), v.clone());
        }
    }
    Value::Object(after)
}

impl Session {
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub(super) fn local_snapshot(&self) -> Value {
        let mut snapshot = self.sync.clone();
        for change in &self.pending {
            change.local(&mut snapshot);
        }
        snapshot
    }

    pub(super) fn refresh_local(&mut self) {
        self.vault = vault::decrypt_sync(&self.local_snapshot(), &self.keys);
        self.vault.pending_changes = self.pending.len();
        self.vault.aliases = self.aliases.iter().cloned().collect();
    }

    pub(super) fn queue(&mut self, store: &Store, mut change: Change) -> Result<(), SessionError> {
        // Correct an unsent item in place, keeping its original server revision.
        // Never replace a request whose outcome is still unknown.
        let replacement = self.pending.last().is_some_and(|last| {
            last.action == Action::Save
                && change.action == Action::Save
                && last.id == change.id
                && !last.attempted
                && change.before == last.after
        });
        let previous = if replacement {
            self.pending.pop()
        } else {
            None
        };
        if let Some(old) = &previous {
            change.before = old.before.clone();
        }
        self.pending.push(change);
        if let Err(error) = self.persist(store) {
            self.pending.pop();
            if let Some(old) = previous {
                self.pending.push(old);
            }
            return Err(error);
        }
        self.conflict = None;
        self.refresh_local();
        Ok(())
    }

    pub(super) fn item_action(
        &mut self,
        store: &Store,
        id: &str,
        action: Action,
        patch: Value,
    ) -> Result<(), SessionError> {
        let item = self.vault.item(id).ok_or(SessionError::NotFound)?;
        if !item.editable {
            return Err(SessionError::ReadOnly);
        }
        let after = if action == Action::Delete {
            Value::Null
        } else {
            merged(&item.raw, &patch)
        };
        // The item's own ID: `id` may be a local one it has since lost.
        let change = Change::new(action, &item.id, item.raw.clone(), after, patch);
        self.queue(store, change)
    }

    pub(super) fn folder_action(
        &mut self,
        store: &Store,
        id: &str,
        action: Action,
        name: Option<&str>,
    ) -> Result<(), SessionError> {
        let snapshot = self.local_snapshot();
        let before = row(&snapshot, "folders", id).cloned().unwrap_or_default();
        if action == Action::DeleteFolder && before.is_null() {
            return Err(SessionError::NotFound);
        }
        let after = name
            .map(|n| json!({"id":id,"name":self.keys.user.encrypt_str(n)}))
            .unwrap_or_default();
        self.queue(store, Change::new(action, id, before, after.clone(), after))
    }

    // A lost acknowledgement must not create a second item or folder. Their
    // encrypted names include a random IV, kept unchanged across retries.
    fn applied(change: &Change, remote: &Value) -> Option<Value> {
        let current = row(remote, change.table(), &change.id);
        if change.before.is_null()
            || change.action == Action::Save
            || change.action == Action::Folder
        {
            let name = field_str(&change.after, "name")?;
            return field(remote, change.table())?
                .as_array()?
                .iter()
                .find(|v| {
                    (change.before.is_null() || field_str(v, "id") == Some(&change.id))
                        && field_str(v, "name") == Some(name)
                })
                .cloned();
        }
        match change.action {
            Action::Delete | Action::DeleteFolder if current.is_none() => Some(Value::Null),
            Action::Trash | Action::Restore | Action::Archive | Action::Unarchive => {
                let key = if matches!(change.action, Action::Trash | Action::Restore) {
                    "deletedDate"
                } else {
                    "archivedDate"
                };
                let current = current?;
                (field_str(current, key).is_some() == field_str(&change.after, key).is_some())
                    .then(|| current.clone())
            }
            Action::Share | Action::Collections
                if field(current?, "collectionIds") == field(&change.after, "collectionIds")
                    && field(current?, "organizationId")
                        == field(&change.after, "organizationId") =>
            {
                current.cloned()
            }
            Action::DeleteFile
                if !field(current?, "attachments")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .any(|a| field_str(a, "id") == change.body["attachmentId"].as_str()) =>
            {
                current.cloned()
            }
            _ => None,
        }
    }

    pub(super) fn flush(
        &mut self,
        store: &Store,
        mut remote: Value,
    ) -> Result<Value, SessionError> {
        while let Some(change) = self.pending.first().cloned() {
            let current = row(&remote, change.table(), &change.id);
            let recovered = change
                .attempted
                .then(|| Self::applied(&change, &remote))
                .flatten();
            let result = if let Some(confirmed) = recovered {
                confirmed
            } else {
                let uncertain = change.attempted
                    && (change.before.is_null() || change.action == Action::AddFile);
                let diverged = !change.before.is_null()
                    && current.is_none_or(|row| {
                        field(row, "revisionDate") != field(&change.before, "revisionDate")
                            || (change.table() == "folders"
                                && field(row, "name") != field(&change.before, "name"))
                    });
                // A definite rejection did not change the server record. Retry on
                // the next sync, including rejections saved by older versions.
                if uncertain || diverged {
                    let remote_row = current.cloned().unwrap_or_default();
                    let name = if change.table() == "folders" {
                        self.vault
                            .folders
                            .iter()
                            .find(|f| f.id == change.id)
                            .map(|f| f.name.as_str())
                    } else {
                        self.vault.item(&change.id).map(|i| i.name.as_str())
                    }
                    .unwrap_or("deleted record");
                    let server_name = if change.table() == "folders" {
                        field_str(&remote_row, "name")
                            .and_then(|n| self.keys.user.decrypt_str(n).ok())
                            .map(|n| n.to_string())
                    } else {
                        current.map(|v| vault::decrypt_item(v, &self.keys).name.clone())
                    };
                    let reason = if uncertain {
                        "The server did not confirm this write. Retrying may create a duplicate."
                    } else {
                        "The record changed on another device."
                    };
                    let message = format!(
                        "{reason} Local: {name}. Server: {}. Keeping the server version discards pending changes to this record.",
                        server_name.as_deref().unwrap_or("not present")
                    );
                    let token = uuid::Uuid::new_v4().to_string();
                    self.vault.conflict = message.clone();
                    self.vault.conflict_token = token.clone();
                    self.vault.can_keep_local = (uncertain && change.before.is_null())
                        || !remote_row.is_null()
                            && field(&remote_row, "key") == field(&change.before, "key")
                            && field(&remote_row, "organizationId")
                                == field(&change.before, "organizationId");
                    self.conflict = Some((token, remote_row));
                    return Err(SessionError::Invalid(message));
                }
                let token = self.token()?;
                self.pending[0].attempted = true;
                self.persist(store)?;
                let reply = self.push_change(store, &change, &token);
                if let Err(e) = reply {
                    if !matches!(
                        e,
                        SessionError::Api(ApiError::Network(_) | ApiError::Decode)
                            | SessionError::SaveUncertain
                    ) {
                        self.pending[0].attempted = false;
                        self.persist(store)?;
                    }
                    return Err(e);
                }
                let reply = reply?;
                remote = self.with_token(|c, t| c.sync(t))?;
                let id = field_str(&reply, "id").unwrap_or(&change.id);
                if matches!(change.action, Action::Delete | Action::DeleteFolder) {
                    Value::Null
                } else {
                    row(&remote, change.table(), id)
                        .cloned()
                        .ok_or(ApiError::Decode)?
                }
            };
            let old = self.pending.clone();
            let old_aliases = self.aliases.clone();
            self.pending.remove(0);
            self.rebase(&change, &result);
            if change.before.is_null()
                && let Some(id) = field_str(&result, "id")
            {
                add_alias(&mut self.aliases, &change.id, id);
            }
            let previous = std::mem::replace(&mut self.sync, remote.clone());
            if let Err(e) = self.persist(store) {
                self.pending = old;
                self.aliases = old_aliases;
                self.sync = previous;
                return Err(e);
            }
            self.refresh_local();
        }
        Ok(remote)
    }

    fn rebase(&mut self, done: &Change, result: &Value) {
        let id = field_str(result, "id").unwrap_or(&done.id);
        let mut first = true;
        for next in &mut self.pending {
            if done.table() == "folders" && done.id != id {
                for v in [&mut next.body, &mut next.before, &mut next.after] {
                    if field_str(v, "folderId") == Some(&done.id) {
                        v["folderId"] = json!(id);
                    }
                }
            }
            if next.table() != done.table() || next.id != done.id {
                continue;
            }
            next.id = id.to_owned();
            if done.action == Action::AddFile {
                let find_id = |item: &Value| {
                    field(item, "attachments")?
                        .as_array()?
                        .iter()
                        .find(|a| field(a, "fileName") == field(&done.body, "fileName"))
                        .and_then(|a| field_str(a, "id"))
                        .map(str::to_owned)
                };
                if let (Some(old), Some(new)) = (find_id(&done.after), find_id(result)) {
                    if next.body["attachmentId"] == old {
                        next.body["attachmentId"] = json!(new);
                    }
                    if let Some(files) = next
                        .body
                        .get_mut("cipher")
                        .and_then(|v| v.get_mut("attachments2"))
                        .and_then(Value::as_object_mut)
                        && let Some(meta) = files.remove(&old)
                    {
                        files.insert(new.clone(), meta);
                    }
                    for v in [&mut next.before, &mut next.after] {
                        if let Some(list) = v.get_mut("attachments").and_then(Value::as_array_mut) {
                            for a in list {
                                if a["id"] == old {
                                    a["id"] = json!(new);
                                }
                            }
                        }
                    }
                }
            }
            if !next.after.is_null() {
                next.after["id"] = json!(id);
                next.after["revisionDate"] = result["revisionDate"].clone();
            }
            if first {
                next.before = result.clone();
                next.body["lastKnownRevisionDate"] = result["revisionDate"].clone();
                if next.action == Action::Share {
                    next.body["cipher"]["lastKnownRevisionDate"] = result["revisionDate"].clone();
                }
                first = false;
            }
        }
    }

    /// Resolve only the conflict the user saw. A later remote change is
    /// checked again by Sync before sending the chosen write.
    pub fn resolve_conflict(
        &mut self,
        store: &Store,
        token: &str,
        keep_local: bool,
    ) -> Result<(), SessionError> {
        let Some((shown, remote)) = &self.conflict else {
            return Err(SessionError::Invalid(
                "Sync again to review the conflict".into(),
            ));
        };
        if token != shown || (keep_local && !self.vault.can_keep_local) {
            return Err(SessionError::Invalid(
                "Sync again to review the conflict".into(),
            ));
        }
        let remote = remote.clone();
        let change = self
            .pending
            .first()
            .cloned()
            .ok_or(SessionError::NotFound)?;
        let old = self.pending.clone();
        let previous = self.sync.clone();
        replace(&mut self.sync, change.table(), &change.id, &remote);
        if keep_local {
            self.pending[0].before = remote.clone();
            self.pending[0].attempted = false;
            self.pending[0].body["lastKnownRevisionDate"] = remote["revisionDate"].clone();
            if change.action == Action::Share {
                self.pending[0].body["cipher"]["lastKnownRevisionDate"] =
                    remote["revisionDate"].clone();
            }
        } else {
            self.pending
                .retain(|p| p.table() != change.table() || p.id != change.id);
            if change.table() == "folders" && remote.is_null() {
                for p in &mut self.pending {
                    for v in [&mut p.body, &mut p.after] {
                        if field_str(v, "folderId") == Some(&change.id) {
                            v["folderId"] = Value::Null;
                        }
                    }
                }
            }
        }
        if let Err(e) = self.persist(store) {
            self.pending = old;
            self.sync = previous;
            return Err(e);
        }
        self.conflict = None;
        self.refresh_local();
        Ok(())
    }

    fn push_change(&mut self, store: &Store, ch: &Change, t: &str) -> Result<Value, SessionError> {
        let c = &self.client;
        let id = &ch.id;
        let b = &ch.body;
        // Add the authenticated user's server ID at send time so edits queued
        // by older clients also satisfy Vaultwarden 1.37.5's cipher schema.
        match ch.action {
            Action::Save => {
                let mut cipher = b.clone();
                cipher["encryptedFor"] = json!(self.profile.user_id);
                if !ch.before.is_null() {
                    Ok(c.update_cipher(t, id, &cipher)?)
                } else if field_str(&cipher, "organizationId").is_some() {
                    let ids: Vec<String> =
                        serde_json::from_value(ch.after["collectionIds"].clone())
                            .map_err(|_| ApiError::Decode)?;
                    Ok(c.create_org_cipher(t, &cipher, &ids)?)
                } else {
                    Ok(c.create_cipher(t, &cipher)?)
                }
            }
            Action::Folder => {
                let name = field_str(b, "name").ok_or(ApiError::Decode)?;
                Ok(if ch.before.is_null() {
                    c.create_folder(t, name)?
                } else {
                    c.rename_folder(t, id, name)?
                })
            }
            Action::Share => {
                let mut share = b.clone();
                share["cipher"]["encryptedFor"] = json!(self.profile.user_id);
                Ok(c.share_cipher(t, id, &share)?)
            }
            Action::AddFile => self.push_file(store, ch, t),
            action => {
                match action {
                    Action::Trash => c.trash_cipher(t, id)?,
                    Action::Restore => c.restore_cipher(t, id)?,
                    Action::Delete => c.delete_cipher(t, id)?,
                    Action::Archive => c
                        .archive_cipher(t, id)
                        .map_err(|e| archive_error(e.into()))?,
                    Action::Unarchive => c
                        .unarchive_cipher(t, id)
                        .map_err(|e| archive_error(e.into()))?,
                    Action::DeleteFolder => c.delete_folder(t, id)?,
                    Action::DeleteFile => c.delete_attachment(
                        t,
                        id,
                        b["attachmentId"].as_str().ok_or(ApiError::Decode)?,
                    )?,
                    Action::Collections => {
                        let ids: Vec<String> = serde_json::from_value(b["collectionIds"].clone())
                            .map_err(|_| ApiError::Decode)?;
                        c.set_cipher_collections(t, id, &ids)?;
                    }
                    _ => unreachable!(),
                };
                Ok(Value::Null)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(String, String)]) -> Vec<(&str, &str)> {
        list.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
    }

    #[test]
    fn aliases_record_replacements_once_and_newest_last() {
        let mut list = Vec::new();
        add_alias(&mut list, "local-1", "server-1");
        add_alias(&mut list, "same", "same");
        add_alias(&mut list, "", "server-x");
        add_alias(&mut list, "local-2", "server-2");
        add_alias(&mut list, "local-1", "server-1b");
        assert_eq!(
            pairs(&list),
            [("local-2", "server-2"), ("local-1", "server-1b")]
        );
    }

    #[test]
    fn a_replaced_target_is_followed() {
        let mut list = Vec::new();
        add_alias(&mut list, "a", "b");
        add_alias(&mut list, "b", "c");
        assert_eq!(pairs(&list), [("a", "c"), ("b", "c")]);
    }

    #[test]
    fn only_the_newest_aliases_are_kept() {
        let mut list = Vec::new();
        for n in 0..MAX_ALIASES + 5 {
            add_alias(&mut list, &format!("l{n}"), &format!("s{n}"));
        }
        assert_eq!(list.len(), MAX_ALIASES);
        assert_eq!(list[0].0, "l5");
        assert_eq!(list.last().unwrap().0, format!("l{}", MAX_ALIASES + 4));
    }
}
