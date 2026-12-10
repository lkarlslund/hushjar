//! `huja add` and `huja edit` for every type of item: logins, notes,
//! cards, identities and SSH keys, with custom fields.

use std::io::Write;

use hushjar_core::sshkey::{self, Algorithm};
use hushjar_core::vault::{CustomField, FieldType, Item, ItemKind, Uri};
use hushjar_daemon::worker::{Command, Event};
use zeroize::Zeroizing;

use crate::Error;
use crate::args::{FieldChange, Needle, StdinRest, StdinValue, Values};
use crate::commands::{Ctx, SIGN_IN_AGAIN, make_password, pick, reading};
use crate::conn::{Conn, SLOW};
use crate::item_args::{IDENTITY_OPTIONS, check_applies};
use crate::{organize, output};

/// Saves an item and waits for the answer.
pub(crate) fn save(conn: &Conn, account: &str, item: Item) -> Result<(), Error> {
    conn.command(account, Command::Save(Box::new(item)));
    conn.wait(account, SLOW, "save the item", |event| match event {
        Event::Saved { .. } => Some(Ok(())),
        Event::Failed { message } | Event::SaveUncertain { message } => {
            Some(Err(Error::msg(message)))
        }
        Event::NeedsSignIn { .. } => Some(Err(Error::msg(format!("{SIGN_IN_AGAIN} to save")))),
        _ => None,
    })
}

/// What standard input held: a line for each one-line value, in order,
/// and the rest.
struct Inputs {
    lines: Vec<Zeroizing<String>>,
    rest: Option<Zeroizing<String>>,
}

impl Inputs {
    fn line(&self, values: &Values, wanted: &StdinValue) -> Option<&str> {
        let index = values.stdin.iter().position(|v| v == wanted)?;
        self.lines.get(index).map(|l| l.as_str())
    }
}

/// Reads the values `values` takes from standard input, if any.
fn read_inputs(ctx: &Ctx, values: &Values) -> Result<Inputs, Error> {
    let first = values
        .stdin
        .first()
        .map(StdinValue::option)
        .or_else(|| values.rest.map(|r| r.option().to_string()));
    let Some(first) = first else {
        return Ok(Inputs {
            lines: vec![],
            rest: None,
        });
    };
    if ctx.interactive {
        return Err(Error::msg(format!("{first} needs standard input piped in")));
    }
    let text = (ctx.stdin)()?;
    let mut left: &str = &text;
    let mut lines = Vec::new();
    for wanted in &values.stdin {
        let (line, tail) = left.split_once('\n').unwrap_or((left, ""));
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            return Err(Error::msg(match wanted {
                StdinValue::Password => "no password on standard input".to_string(),
                other => format!("no value for {} on standard input", other.option()),
            }));
        }
        lines.push(Zeroizing::new(line.to_string()));
        left = tail;
    }
    let rest = match values.rest {
        None => None,
        Some(what) => {
            let rest = left.trim_end_matches(['\n', '\r']);
            if rest.trim().is_empty() {
                return Err(Error::msg(format!(
                    "nothing left on standard input for {}",
                    what.option()
                )));
            }
            Some(Zeroizing::new(rest.to_string()))
        }
    };
    Ok(Inputs { lines, rest })
}

fn set_identity(item: &mut Item, key: &str, value: &str) {
    if value.is_empty() {
        item.identity.remove(key);
    } else {
        item.identity.insert(key.to_string(), value.to_string());
    }
}

fn set_ssh_key(item: &mut Item, key: &hushjar_core::vault::SshKey) {
    item.ssh_key.private_key = key.private_key.clone();
    item.ssh_key.public_key = key.public_key.clone();
    item.ssh_key.fingerprint = key.fingerprint.clone();
}

fn change_fields(item: &mut Item, values: &Values, inputs: &Inputs) -> Result<(), Error> {
    let mut hidden = values
        .stdin
        .iter()
        .zip(&inputs.lines)
        .filter(|(v, _)| matches!(v, StdinValue::HiddenField(_)))
        .map(|(_, line)| line.to_string());
    for change in &values.fields {
        match change {
            FieldChange::Set { name, value, kind } => {
                let value = match value {
                    Some(v) => v.clone(),
                    None => hidden.next().unwrap_or_default(),
                };
                match item.fields.iter_mut().find(|f| f.name == *name) {
                    Some(field) if field.kind == FieldType::Linked => {
                        return Err(Error::msg(format!(
                            "the field '{name}' is linked to another field; change it in the app"
                        )));
                    }
                    Some(field) => {
                        field.value = value;
                        field.kind = *kind;
                    }
                    None => item.fields.push(CustomField {
                        name: name.clone(),
                        value,
                        kind: *kind,
                        linked_id: None,
                    }),
                }
            }
            FieldChange::Remove(name) => {
                let Some(index) = item.fields.iter().position(|f| f.name == *name) else {
                    return Err(Error::msg(format!("{} has no field '{name}'", item.name)));
                };
                item.fields.remove(index);
            }
        }
    }
    Ok(())
}

/// Puts `values` into `item`. A generated password or the public key of a
/// generated SSH key is printed.
fn fill(
    out: &mut impl Write,
    item: &mut Item,
    values: &Values,
    inputs: &Inputs,
) -> Result<(), Error> {
    if let Some(name) = &values.name {
        if name.trim().is_empty() {
            return Err(Error::msg("give the item a name"));
        }
        item.name = name.clone();
    }
    if let Some(notes) = &values.notes {
        item.notes = notes.clone();
    }
    if values.rest == Some(StdinRest::Notes)
        && let Some(rest) = &inputs.rest
    {
        item.notes = rest.to_string();
    }
    if let Some(favorite) = values.favorite {
        item.favorite = favorite;
    }
    if let Some(reprompt) = values.reprompt {
        item.reprompt = reprompt;
    }
    for (wanted, line) in values.stdin.iter().zip(&inputs.lines) {
        let line = line.to_string();
        match wanted {
            StdinValue::Password => item.login.password = line,
            StdinValue::Totp => item.login.totp = line.trim().to_string(),
            StdinValue::CardNumber => item.card.number = line,
            StdinValue::CardCode => item.card.code = line,
            StdinValue::Identity(key) => set_identity(item, key, &line),
            StdinValue::HiddenField(_) | StdinValue::Passphrase => {}
        }
    }
    for (option, value) in &values.plain {
        match *option {
            "cardholder" => item.card.cardholder_name = value.clone(),
            "brand" => item.card.brand = value.clone(),
            "exp-month" => item.card.exp_month = value.clone(),
            "exp-year" => item.card.exp_year = value.clone(),
            other => {
                if let Some((_, key)) = IDENTITY_OPTIONS.iter().find(|(o, _)| *o == other) {
                    set_identity(item, key, value);
                }
            }
        }
    }
    match item.kind {
        ItemKind::Login => {
            if let Some(username) = &values.username {
                item.login.username = username.clone();
            }
            if let Some(uris) = &values.uris {
                item.login.uris = uris
                    .iter()
                    .map(|uri| Uri {
                        uri: uri.clone(),
                        match_type: None,
                    })
                    .collect();
            }
            if values.no_totp {
                item.login.totp.clear();
            }
            if let Some(options) = &values.generate {
                let password = make_password(options)?;
                writeln!(out, "{}", password.as_str())?;
                item.login.password = password.to_string();
            }
        }
        ItemKind::Identity => {
            if let Some(username) = &values.username {
                set_identity(item, "username", username);
            }
        }
        ItemKind::SshKey => {
            if let Some(options) = &values.generate {
                if *options != crate::args::Generate::default() {
                    return Err(Error::msg(
                        "password options do not apply to SSH keys; use --key-type",
                    ));
                }
                let key = sshkey::generate(values.key_type.unwrap_or(Algorithm::Ed25519))
                    .map_err(|e| Error::msg(e.to_string()))?;
                writeln!(out, "{}", key.public_key)?;
                set_ssh_key(item, &key);
            }
            if values.rest == Some(StdinRest::PrivateKey)
                && let Some(text) = &inputs.rest
            {
                let passphrase = inputs.line(values, &StdinValue::Passphrase);
                let key = sshkey::import(text, passphrase)
                    .map_err(|e| Error::msg(format!("the private key: {e}")))?;
                set_ssh_key(item, &key);
            }
        }
        ItemKind::SecureNote | ItemKind::Card | ItemKind::Other(_) => {}
    }
    change_fields(item, values, inputs)
}

/// Whether the values change a login's password.
fn changes_password(values: &Values) -> bool {
    values.generate.is_some() || values.stdin.contains(&StdinValue::Password)
}

pub fn add(ctx: &Ctx, out: &mut impl Write, kind: ItemKind, values: &Values) -> Result<(), Error> {
    let name = values.name.clone().unwrap_or_default();
    if name.trim().is_empty() {
        return Err(Error::msg("give the item a name"));
    }
    check_applies(values, kind, &name)?;
    if kind == ItemKind::SshKey
        && values.generate.is_none()
        && values.rest != Some(StdinRest::PrivateKey)
    {
        return Err(Error::msg(
            "an SSH key needs --generate or --private-key-stdin",
        ));
    }
    let (conn, open) = reading(ctx)?;
    let [account] = open.as_slice() else {
        return Err(Error::msg(
            "several accounts are unlocked; choose one with --account",
        ));
    };
    let listing = conn.listing()?;
    let folder_id = match &values.folder {
        None => None,
        Some(wanted) => organize::folder_id(&listing, account, wanted)?,
    };
    let (organization, collections) = match &values.organization {
        None => (None, vec![]),
        Some(wanted) => {
            let organization = organize::find_organization(&listing, account, wanted)?;
            let collections =
                organize::find_collections(&listing, account, &organization, &values.collections)?;
            (Some(organization), collections)
        }
    };
    let mut item = Item::new(kind, organization, folder_id);
    item.collection_ids = collections;
    let inputs = read_inputs(ctx, values)?;
    fill(out, &mut item, values, &inputs)?;
    save(&conn, account, item)
}

pub fn edit(
    ctx: &Ctx,
    out: &mut impl Write,
    needle: &Needle,
    values: &Values,
) -> Result<(), Error> {
    let (conn, found) = pick(ctx, needle)?;
    let item = conn.get(&found.account, &found.id)?;
    if !item.editable || !item.kind.editable() || item.unreadable > 0 {
        return Err(Error::msg(format!("{} cannot be changed", item.name)));
    }
    check_applies(values, item.kind, &item.name)?;
    if changes_password(values) && output::password_hidden(&item) {
        return Err(Error::msg(output::HIDDEN));
    }
    let mut edited = (*item).clone();
    if let Some(wanted) = &values.to_folder {
        let listing = conn.listing()?;
        edited.folder_id = organize::folder_id(&listing, &found.account, wanted)?;
    }
    let inputs = read_inputs(ctx, values)?;
    fill(out, &mut edited, values, &inputs)?;
    edited.note_password_change(&item);
    save(&conn, &found.account, edited)
}
