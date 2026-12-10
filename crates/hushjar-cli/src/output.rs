//! What the commands print: item lists and an item's values.

use std::io::Write;

use hushjar_core::vault::{FieldType, IDENTITY_FIELDS, Item, ItemKind};
use hushjar_daemon::daemon::{AccountInfo, ItemSummary, OrganizationSummary};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Error;
use crate::args::Field;

pub fn kind_name(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::SecureNote => "note",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
        ItemKind::SshKey => "ssh-key",
        ItemKind::Other(_) => "other",
    }
}

/// The email of the account with local ID `id`, or the ID itself.
pub fn account_name<'a>(accounts: &'a [AccountInfo], id: &'a str) -> &'a str {
    accounts
        .iter()
        .find(|a| a.profile.id == id)
        .map_or(id, |a| a.profile.email.as_str())
}

/// A value on one tab-separated line: tabs and line breaks become spaces.
pub fn cell(value: &str) -> String {
    value.replace(['\t', '\n', '\r'], " ")
}

/// Writes one line per item with the chosen fields, sorted by name.
/// `organizations` name the items' organisations.
pub fn write_list(
    out: &mut impl Write,
    items: &[&ItemSummary],
    fields: &[Field],
    accounts: &[AccountInfo],
    organizations: &[OrganizationSummary],
) -> Result<(), Error> {
    let mut items = items.to_vec();
    items.sort_by(|a, b| {
        (a.name.to_lowercase(), &a.name, &a.user, &a.folder, &a.id).cmp(&(
            b.name.to_lowercase(),
            &b.name,
            &b.user,
            &b.folder,
            &b.id,
        ))
    });
    for item in items {
        let line: Vec<String> = fields
            .iter()
            .map(|field| match field {
                Field::Name => cell(&item.name),
                Field::User => cell(&item.user),
                Field::Folder => cell(&item.folder),
                Field::Id => cell(&item.id),
                Field::Uri => cell(&item.uris.join(" ")),
                Field::Type => kind_name(item.kind).to_string(),
                Field::Account => cell(account_name(accounts, &item.account)),
                Field::Organization => cell(
                    item.organization
                        .as_deref()
                        .map(|id| {
                            organizations
                                .iter()
                                .find(|o| o.id == id && o.account == item.account)
                                .map_or(id, |o| o.name.as_str())
                        })
                        .unwrap_or_default(),
                ),
                Field::Favorite => if item.favorite { "yes" } else { "no" }.to_string(),
            })
            .collect();
        writeln!(out, "{}", line.join("\t"))?;
    }
    Ok(())
}

/// Writes a value and a line break, unless it already ends with one.
fn write_value(out: &mut impl Write, value: &str) -> Result<(), Error> {
    out.write_all(value.as_bytes())?;
    if !value.ends_with('\n') {
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// An identity's full name.
fn identity_name(item: &Item) -> Zeroizing<String> {
    let parts: Vec<&str> = ["title", "firstName", "middleName", "lastName"]
        .iter()
        .map(|k| item.identity_value(k))
        .filter(|v| !v.is_empty())
        .collect();
    Zeroizing::new(parts.join(" "))
}

/// What `huja get` prints by default: the password, a note's text, a card's
/// number, an SSH key's private key, an identity's name.
fn main_value(item: &Item) -> Result<Zeroizing<String>, Error> {
    Ok(Zeroizing::new(match item.kind {
        ItemKind::Login => password(item)?.to_string(),
        ItemKind::Card => item.card.number.clone(),
        ItemKind::SshKey => item.ssh_key.private_key.clone(),
        ItemKind::Identity => return Ok(identity_name(item)),
        ItemKind::SecureNote | ItemKind::Other(_) => item.notes.clone(),
    }))
}

/// Whether the item's organisation hides its password from its members,
/// as the app does.
pub fn password_hidden(item: &Item) -> bool {
    item.kind == ItemKind::Login && !item.view_password
}

pub const HIDDEN: &str = "the organisation hides this item's password";

/// A login's password, unless its organisation hides it.
fn password(item: &Item) -> Result<&str, Error> {
    if password_hidden(item) {
        return Err(Error::msg(HIDDEN));
    }
    Ok(&item.login.password)
}

/// Field names compared without case, spaces, dashes or underscores.
fn normal(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, ' ' | '_' | '-'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// The current verification code, or an error.
pub fn totp_code(item: &Item) -> Result<Zeroizing<String>, Error> {
    if item.login.totp.is_empty() {
        return Err(Error::msg(format!(
            "{} has no verification code",
            item.name
        )));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let code = hushjar_core::totp::generate(&item.login.totp, now)
        .map_err(|e| Error::msg(format!("{}: {e}", item.name)))?;
    Ok(Zeroizing::new(code.value.clone()))
}

/// One named value of an item: built-in fields first, then custom fields.
pub fn field_value(item: &Item, name: &str) -> Result<Zeroizing<String>, Error> {
    let wanted = normal(name);
    let builtin: Option<&str> = match (wanted.as_str(), item.kind) {
        ("name", _) => Some(item.name.as_str()),
        ("notes" | "note", _) => Some(item.notes.as_str()),
        ("username" | "user", ItemKind::Login) => Some(item.login.username.as_str()),
        ("password", ItemKind::Login) => Some(password(item)?),
        ("totp" | "code", ItemKind::Login) => return totp_code(item),
        ("uri" | "uris" | "url", ItemKind::Login) => {
            let uris: Vec<&str> = item.login.uris.iter().map(|u| u.uri.as_str()).collect();
            return Ok(Zeroizing::new(uris.join("\n")));
        }
        ("cardholder" | "cardholdername", ItemKind::Card) => {
            Some(item.card.cardholder_name.as_str())
        }
        ("brand", ItemKind::Card) => Some(item.card.brand.as_str()),
        ("number" | "cardnumber", ItemKind::Card) => Some(item.card.number.as_str()),
        ("expmonth", ItemKind::Card) => Some(item.card.exp_month.as_str()),
        ("expyear", ItemKind::Card) => Some(item.card.exp_year.as_str()),
        ("code" | "cvv" | "securitycode", ItemKind::Card) => Some(item.card.code.as_str()),
        ("privatekey", ItemKind::SshKey) => Some(item.ssh_key.private_key.as_str()),
        ("publickey", ItemKind::SshKey) => Some(item.ssh_key.public_key.as_str()),
        ("fingerprint", ItemKind::SshKey) => Some(item.ssh_key.fingerprint.as_str()),
        (key, ItemKind::Identity) => IDENTITY_FIELDS
            .iter()
            .find(|(json, label, _)| normal(json) == key || normal(label) == key)
            .map(|(json, _, _)| item.identity_value(json)),
        _ => None,
    };
    if let Some(value) = builtin {
        return Ok(Zeroizing::new(value.to_string()));
    }
    item.fields
        .iter()
        .find(|f| f.name == name)
        .or_else(|| item.fields.iter().find(|f| normal(&f.name) == wanted))
        .map(|f| Zeroizing::new(f.value.clone()))
        .ok_or_else(|| Error::msg(format!("{} has no field '{name}'", item.name)))
}

/// `huja get`: the main value, one field, or everything.
pub fn write_item(
    out: &mut impl Write,
    item: &Item,
    field: Option<&str>,
    full: bool,
) -> Result<(), Error> {
    if let Some(field) = field {
        return write_value(out, &field_value(item, field)?);
    }
    let main = main_value(item)?;
    write_value(out, &main)?;
    if !full {
        return Ok(());
    }
    let mut line = |label: &str, value: &str| -> Result<(), Error> {
        if !value.is_empty() {
            writeln!(out, "{label}: {}", value.replace('\n', " "))?;
        }
        Ok(())
    };
    match item.kind {
        ItemKind::Login => {
            line("Username", &item.login.username)?;
            for uri in &item.login.uris {
                line("URI", &uri.uri)?;
            }
        }
        ItemKind::Card => {
            line("Cardholder", &item.card.cardholder_name)?;
            line("Brand", &item.card.brand)?;
            if !item.card.exp_month.is_empty() || !item.card.exp_year.is_empty() {
                line(
                    "Expires",
                    &format!("{}/{}", item.card.exp_month, item.card.exp_year),
                )?;
            }
            line("Code", &item.card.code)?;
        }
        ItemKind::Identity => {
            for (json, label, _) in IDENTITY_FIELDS {
                line(label, item.identity_value(json))?;
            }
        }
        ItemKind::SshKey => {
            line("Public key", &item.ssh_key.public_key)?;
            line("Fingerprint", &item.ssh_key.fingerprint)?;
        }
        ItemKind::SecureNote | ItemKind::Other(_) => {}
    }
    for field in &item.fields {
        if field.kind != FieldType::Linked {
            line(&field.name, &field.value)?;
        }
    }
    let notes_shown = matches!(item.kind, ItemKind::SecureNote | ItemKind::Other(_));
    if !notes_shown && !item.notes.is_empty() {
        writeln!(out)?;
        write_value(out, &item.notes)?;
    }
    Ok(())
}

/// `huja get --raw`: the item's fields as a JSON object.
pub fn raw_json(item: &Item, folder: &str, account: &str) -> Value {
    let mut value = json!({
        "id": item.id,
        "account": account,
        "type": kind_name(item.kind),
        "name": item.name,
        "folder": if folder.is_empty() { Value::Null } else { json!(folder) },
        "organization_id": item.organization_id,
        "notes": item.notes,
        "favorite": item.favorite,
        "reprompt": item.reprompt,
        "created": item.created,
        "revised": item.revised,
        "fields": item.fields.iter().map(|f| json!({
            "name": f.name,
            "value": f.value,
            "type": match f.kind {
                FieldType::Text => "text",
                FieldType::Hidden => "hidden",
                FieldType::Boolean => "boolean",
                FieldType::Linked => "linked",
            },
        })).collect::<Vec<_>>(),
        "history": item.password_history.iter().filter(|_| !password_hidden(item)).map(|h| json!({
            "last_used": h.last_used,
            "password": h.password,
        })).collect::<Vec<_>>(),
    });
    let section = match item.kind {
        ItemKind::Login => Some((
            "login",
            json!({
                "username": item.login.username,
                "password": password(item).ok(),
                "totp": item.login.totp,
                "uris": item.login.uris.iter().map(|u| u.uri.clone()).collect::<Vec<_>>(),
            }),
        )),
        ItemKind::Card => Some((
            "card",
            json!({
                "cardholder_name": item.card.cardholder_name,
                "brand": item.card.brand,
                "number": item.card.number,
                "exp_month": item.card.exp_month,
                "exp_year": item.card.exp_year,
                "code": item.card.code,
            }),
        )),
        ItemKind::Identity => Some((
            "identity",
            Value::Object(
                IDENTITY_FIELDS
                    .iter()
                    .map(|(json, _, _)| (json.to_string(), json!(item.identity_value(json))))
                    .collect(),
            ),
        )),
        ItemKind::SshKey => Some((
            "ssh_key",
            json!({
                "private_key": item.ssh_key.private_key,
                "public_key": item.ssh_key.public_key,
                "fingerprint": item.ssh_key.fingerprint,
            }),
        )),
        ItemKind::SecureNote | ItemKind::Other(_) => None,
    };
    if let (Some((key, section)), Value::Object(map)) = (section, &mut value) {
        map.insert(key.to_string(), section);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matching::tests::sample;
    use hushjar_core::vault::{CustomField, Uri};

    fn login() -> Item {
        let mut item = Item::new(ItemKind::Login, None, None);
        item.id = "id-1".into();
        item.name = "Mail".into();
        item.login.username = "sam@example.com".into();
        item.login.password = "correct horse".into();
        item.login.uris = vec![Uri {
            uri: "https://mail.example.com".into(),
            match_type: None,
        }];
        item.notes = "first\nsecond".into();
        item.fields = vec![CustomField {
            name: "PIN code".into(),
            value: "1234".into(),
            kind: FieldType::Hidden,
            linked_id: None,
        }];
        item
    }

    fn text(f: impl FnOnce(&mut Vec<u8>) -> Result<(), Error>) -> String {
        let mut out = Vec::new();
        f(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn lists_are_sorted_by_name_with_the_chosen_fields() {
        let items = sample();
        let refs: Vec<&ItemSummary> = items.iter().rev().collect();
        let names = text(|o| write_list(o, &refs, &[Field::Name], &[], &[]));
        assert_eq!(names, "Mail\nMail\nNotes\nShop\n");
        let wide = text(|o| {
            write_list(
                o,
                &refs[..1],
                &[
                    Field::Id,
                    Field::Name,
                    Field::User,
                    Field::Folder,
                    Field::Type,
                    Field::Account,
                ],
                &[],
                &[],
            )
        });
        assert_eq!(wide, "id-4\tNotes\t\tWork\tlogin\tacct1\n");
        let uris = text(|o| write_list(o, &refs[3..], &[Field::Uri], &[], &[]));
        assert_eq!(uris, "https://mail.example.com/login\n");
    }

    #[test]
    fn get_prints_the_main_value_a_field_or_everything() {
        let item = login();
        assert_eq!(
            text(|o| write_item(o, &item, None, false)),
            "correct horse\n"
        );
        assert_eq!(
            text(|o| write_item(o, &item, Some("username"), false)),
            "sam@example.com\n"
        );
        assert_eq!(
            text(|o| write_item(o, &item, Some("pin code"), false)),
            "1234\n"
        );
        assert!(field_value(&item, "colour").is_err());
        assert!(field_value(&item, "totp").is_err());
        assert_eq!(
            text(|o| write_item(o, &item, None, true)),
            "correct horse\nUsername: sam@example.com\nURI: https://mail.example.com\n\
             PIN code: 1234\n\nfirst\nsecond\n"
        );
    }

    #[test]
    fn card_and_identity_fields_by_name() {
        let mut card = Item::new(ItemKind::Card, None, None);
        card.card.number = "4111111111111111".into();
        card.card.exp_month = "12".into();
        assert_eq!(field_value(&card, "exp_month").unwrap().as_str(), "12");
        assert_eq!(main_value(&card).unwrap().as_str(), "4111111111111111");
        let mut identity = Item::new(ItemKind::Identity, None, None);
        identity.identity.insert("firstName".into(), "Sam".into());
        identity
            .identity
            .insert("lastName".into(), "Example".into());
        assert_eq!(
            field_value(&identity, "First name").unwrap().as_str(),
            "Sam"
        );
        assert_eq!(
            field_value(&identity, "lastname").unwrap().as_str(),
            "Example"
        );
        assert_eq!(main_value(&identity).unwrap().as_str(), "Sam Example");
    }

    #[test]
    fn totp_codes_come_from_the_secret() {
        let mut item = login();
        item.login.totp = "JBSWY3DPEHPK3PXP".into();
        let code = totp_code(&item).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn raw_json_has_the_fields_not_the_server_copy() {
        let item = login();
        let value = raw_json(&item, "Work", "sam@example.com");
        assert_eq!(value["login"]["password"], "correct horse");
        assert_eq!(value["folder"], "Work");
        assert_eq!(value["fields"][0]["type"], "hidden");
        assert!(value.get("raw").is_none());
    }

    #[test]
    fn passwords_the_organisation_hides_stay_hidden() {
        let mut item = login();
        item.view_password = false;
        item.password_history = vec![hushjar_core::vault::PasswordEntry {
            password: "older".into(),
            last_used: "2026-01-01T00:00:00Z".into(),
        }];
        assert!(field_value(&item, "password").is_err());
        assert!(write_item(&mut Vec::new(), &item, None, false).is_err());
        assert_eq!(
            field_value(&item, "username").unwrap().as_str(),
            "sam@example.com"
        );
        let value = raw_json(&item, "", "sam@example.com");
        assert!(value["login"]["password"].is_null());
        assert_eq!(value["history"], json!([]));
    }
}
