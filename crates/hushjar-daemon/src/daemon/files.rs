//! The command line's attachments, exports, imports and Sends: which of its
//! requests go through the "Ask before huja uses an item" gate, what the
//! app's question says about them, what the daemon refuses outright, and
//! the Send list `huja sends` reads.

use std::time::{Duration, Instant};

use hushjar_core::policy::Policies;
use hushjar_core::send::{SendEntry, SendKind};
use hushjar_core::vault::Vault;
use serde::{Deserialize, Serialize};

use super::{ClientId, Dispatcher};
use crate::exchange::{ExportFormat, ExportScope};
use crate::worker::Command;

/// How long after a command-line client typed the master password it may
/// start the export it was typed for.
pub(super) const EXPORT_WINDOW: Duration = Duration::from_secs(120);

/// Said to a command-line client that exports without typing the master
/// password first.
pub(super) const EXPORT_NEEDS_PASSWORD: &str =
    "an export needs the master password first; huja export asks for it";
const EXPORT_BLOCKED: &str = "Your organisation does not allow you to export your personal vault";
const SEND_BLOCKED: &str = "Your organisation does not allow you to make or change Sends";
const HIDE_EMAIL_BLOCKED: &str = "Your organisation does not allow Sends that hide your email";

/// A Send as `huja sends` lists it: no text, notes or key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendSummary {
    /// The account's local ID.
    pub account: String,
    pub id: String,
    pub kind: SendKind,
    pub name: String,
    /// The shared file's name, for file Sends.
    pub file_name: Option<String>,
    pub has_password: bool,
    pub max_access_count: Option<u64>,
    pub access_count: u64,
    pub expiration_date: Option<String>,
    pub deletion_date: String,
    pub disabled: bool,
    pub hide_email: bool,
}

impl SendSummary {
    fn new(account: &str, send: &SendEntry) -> Self {
        SendSummary {
            account: account.to_string(),
            id: send.id.clone(),
            kind: send.kind,
            name: send.name.clone(),
            file_name: send.file.as_ref().map(|f| f.file_name.clone()),
            has_password: send.has_password,
            max_access_count: send.max_access_count,
            access_count: send.access_count,
            expiration_date: send.expiration_date.clone(),
            deletion_date: send.deletion_date.clone(),
            disabled: send.disabled,
            hide_email: send.hide_email,
        }
    }
}

/// What "ask the first time" remembers for an account command of this
/// module: the item or Send it is about. `None` for other commands.
pub(super) fn gate_key(command: &Command) -> Option<String> {
    Some(match command {
        Command::DownloadAttachment { item, .. }
        | Command::AddAttachment { item, .. }
        | Command::DeleteAttachment { item, .. } => item.clone(),
        Command::SaveSend { send, .. } | Command::CreateFileSend { send, .. } => send.id.clone(),
        Command::DeleteSend(id) => id.clone(),
        // Not item IDs, so they never share an answer with an item.
        Command::Export { .. } => "export".into(),
        // Parsing opens account-encrypted exports with the account's key,
        // so it could decrypt anything taken from the offline copy: it
        // reads secrets. One answer covers parsing and importing.
        Command::ParseImport { .. } | Command::Import { .. } => "import".into(),
        _ => return None,
    })
}

fn quoted(text: &str) -> String {
    format!("\u{201c}{text}\u{201d}")
}

fn format_text(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Json => "unencrypted JSON",
        ExportFormat::Csv => "unencrypted CSV",
        ExportFormat::EncryptedJson => "encrypted JSON",
        ExportFormat::PasswordProtectedJson => "password-protected JSON",
    }
}

impl Dispatcher {
    fn vault_of(&self, account: &str) -> Option<&Vault> {
        self.accounts
            .iter()
            .find(|a| a.profile.id == account)
            .and_then(|a| a.known.vault.as_ref())
    }

    fn policies_of(&self, account: &str) -> Option<&Policies> {
        self.accounts
            .iter()
            .find(|a| a.profile.id == account)
            .and_then(|a| a.known.policies.as_ref())
    }

    fn send_name(&self, account: &str, id: &str) -> String {
        self.vault_of(account)
            .and_then(|v| v.send(id))
            .map(|s| format!("the Send {}", quoted(&s.name)))
            .unwrap_or_else(|| "a Send".into())
    }

    /// The question's "what" for an account command of this module.
    pub(super) fn describe_files(&self, account: &str, command: &Command) -> Option<String> {
        let vault = self.vault_of(account);
        let item = |id: &str| {
            vault
                .and_then(|v| v.item(id))
                .map(|i| quoted(&i.name))
                .unwrap_or_else(|| "an item".into())
        };
        let attachment = |id: &str, file: &str| {
            vault
                .and_then(|v| v.item(id))
                .and_then(|i| i.attachments.iter().find(|a| a.id == file))
                .map(|a| format!("the attachment {}", quoted(&a.file_name)))
                .unwrap_or_else(|| "an attachment".into())
        };
        Some(match command {
            Command::DownloadAttachment {
                item: id,
                attachment: file,
                ..
            } => format!("save {} of {}", attachment(id, file), item(id)),
            Command::AddAttachment { item: id, path } => {
                let name = path
                    .file_name()
                    .map(|n| quoted(&n.to_string_lossy()))
                    .unwrap_or_else(|| "a file".into());
                format!("attach {name} to {}", item(id))
            }
            Command::DeleteAttachment {
                item: id,
                attachment: file,
            } => format!("delete {} of {}", attachment(id, file), item(id)),
            Command::Export { scope, format, .. } => {
                let whose = match scope {
                    ExportScope::Personal => "the personal vault".to_string(),
                    ExportScope::Organization(org) => vault
                        .and_then(|v| {
                            v.organizations
                                .iter()
                                .find(|o| o.id == *org || o.name.eq_ignore_ascii_case(org))
                        })
                        .map(|o| format!("the organisation {}", quoted(&o.name)))
                        .unwrap_or_else(|| "an organisation".into()),
                };
                format!("export {whose} as {}", format_text(*format))
            }
            Command::ParseImport { .. } => "open a file to import".into(),
            Command::Import { parsed } => match parsed.items.len() {
                1 => "import 1 item".into(),
                n => format!("import {n} items"),
            },
            Command::SaveSend { send, .. } if send.is_new() => {
                format!("create the Send {}", quoted(&send.name))
            }
            Command::SaveSend { send, .. } => {
                format!("change {}", self.send_name(account, &send.id))
            }
            Command::CreateFileSend { file_name, .. } => {
                format!("share the file {} in a Send", quoted(file_name))
            }
            Command::DeleteSend(id) => format!("delete {}", self.send_name(account, id)),
            _ => return None,
        })
    }

    /// The question's "what" for [`super::Request::GetSend`].
    pub(super) fn describe_get_send(&self, account: &str, id: &str) -> String {
        format!("read {}", self.send_name(account, id))
    }

    /// Why the daemon turns down this command from a command-line client,
    /// whatever the user's settings: an export whose master password this
    /// client has not just typed, or what the organisation's policies
    /// forbid. An export uses up the password check.
    pub(super) fn refuse_files(
        &mut self,
        client: ClientId,
        account: &str,
        command: &Command,
    ) -> Option<&'static str> {
        match command {
            Command::Export { scope, .. } => {
                let typed = self
                    .export_verified
                    .remove(&(client, account.to_string()))
                    .is_some_and(|at| at.elapsed() < EXPORT_WINDOW);
                if !typed {
                    return Some(EXPORT_NEEDS_PASSWORD);
                }
                (*scope == ExportScope::Personal
                    && self
                        .policies_of(account)
                        .is_some_and(|p| p.personal_export_disabled))
                .then_some(EXPORT_BLOCKED)
            }
            Command::SaveSend { send, .. } | Command::CreateFileSend { send, .. } => {
                let policies = self.policies_of(account)?;
                if policies.send_disabled {
                    Some(SEND_BLOCKED)
                } else if send.hide_email && policies.send_hide_email_disabled {
                    Some(HIDE_EMAIL_BLOCKED)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// A command-line client typed the master password: it may export the
    /// account within [`EXPORT_WINDOW`].
    pub(super) fn note_password_typed(&mut self, client: ClientId, account: &str) {
        self.export_verified
            .insert((client, account.to_string()), Instant::now());
    }

    /// Forgets the password checks of a client that left, or of an account
    /// that locked.
    pub(super) fn forget_password_typed(
        &mut self,
        client: Option<ClientId>,
        account: Option<&str>,
    ) {
        self.export_verified.retain(|(c, a), _| {
            client.is_none_or(|gone| *c != gone) && account.is_none_or(|gone| a != gone)
        });
    }

    /// The Sends of the unlocked accounts, without their secrets.
    pub(super) fn list_sends(&self) -> Vec<SendSummary> {
        self.accounts
            .iter()
            .filter_map(|a| Some((a, a.known.vault.as_ref()?)))
            .flat_map(|(a, vault)| {
                vault
                    .sends
                    .iter()
                    .map(|s| SendSummary::new(&a.profile.id, s))
            })
            .collect()
    }

    pub(super) fn get_send(&self, account: &str, id: &str) -> Result<SendEntry, String> {
        let entry = self
            .accounts
            .iter()
            .find(|a| a.profile.id == account)
            .ok_or("No such account")?;
        let vault = entry.known.vault.as_ref().ok_or("The account is locked")?;
        vault.send(id).cloned().ok_or_else(|| "No such Send".into())
    }
}
