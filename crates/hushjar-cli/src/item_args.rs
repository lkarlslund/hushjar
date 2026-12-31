//! The options of `huja add` and `huja edit` for every type of item, and
//! the arguments of `huja settings`.

use hushjar_core::sshkey::Algorithm;
use hushjar_core::vault::{FieldType, ItemKind};

use crate::Error;
use crate::args::{Generate, Parsed, Spec, generate_flag};

/// Plain identity options and the identity values they set.
pub const IDENTITY_OPTIONS: [(&str, &str); 14] = [
    ("title", "title"),
    ("first-name", "firstName"),
    ("middle-name", "middleName"),
    ("last-name", "lastName"),
    ("company", "company"),
    ("email", "email"),
    ("phone", "phone"),
    ("address1", "address1"),
    ("address2", "address2"),
    ("address3", "address3"),
    ("city", "city"),
    ("state", "state"),
    ("postal-code", "postalCode"),
    ("country", "country"),
];

/// Identity values that are secret, so they come from standard input.
const IDENTITY_SECRETS: [(&str, &str); 3] = [
    ("ssn-stdin", "ssn"),
    ("passport-number-stdin", "passportNumber"),
    ("license-number-stdin", "licenseNumber"),
];

pub const ADD: Spec = Spec {
    values: &[
        "type",
        "folder",
        "organization",
        "collection",
        "uri",
        "notes",
        "length",
        "username",
        "cardholder",
        "brand",
        "exp-month",
        "exp-year",
        "title",
        "first-name",
        "middle-name",
        "last-name",
        "company",
        "email",
        "phone",
        "address1",
        "address2",
        "address3",
        "city",
        "state",
        "postal-code",
        "country",
        "field",
        "hidden-field",
        "bool-field",
        "key-type",
    ],
    flags: &[
        "password-stdin",
        "generate",
        "no-symbols",
        "only-numbers",
        "nonconfusables",
        "diceware",
        "totp-stdin",
        "notes-stdin",
        "number-stdin",
        "code-stdin",
        "ssn-stdin",
        "passport-number-stdin",
        "license-number-stdin",
        "private-key-stdin",
        "passphrase-stdin",
        "favorite",
        "reprompt",
    ],
    args: (1, 2),
};

pub const EDIT: Spec = Spec {
    values: &[
        "folder",
        "name",
        "to-folder",
        "remove-field",
        "uri",
        "add-uri",
        "remove-uri",
        "notes",
        "length",
        "username",
        "cardholder",
        "brand",
        "exp-month",
        "exp-year",
        "title",
        "first-name",
        "middle-name",
        "last-name",
        "company",
        "email",
        "phone",
        "address1",
        "address2",
        "address3",
        "city",
        "state",
        "postal-code",
        "country",
        "field",
        "hidden-field",
        "bool-field",
        "key-type",
    ],
    flags: &[
        "password-stdin",
        "generate",
        "no-symbols",
        "only-numbers",
        "nonconfusables",
        "diceware",
        "totp-stdin",
        "no-totp",
        "notes-stdin",
        "number-stdin",
        "code-stdin",
        "ssn-stdin",
        "passport-number-stdin",
        "license-number-stdin",
        "private-key-stdin",
        "passphrase-stdin",
        "favorite",
        "no-favorite",
        "reprompt",
        "no-reprompt",
    ],
    args: (1, 2),
};

/// A one-line value read from standard input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StdinValue {
    Password,
    Totp,
    CardNumber,
    CardCode,
    /// An identity value, by its JSON name.
    Identity(&'static str),
    HiddenField(String),
    /// The passphrase of an encrypted private key.
    Passphrase,
}

impl StdinValue {
    /// The option that asks for it, for messages.
    pub fn option(&self) -> String {
        match self {
            StdinValue::Password => "--password-stdin".into(),
            StdinValue::Totp => "--totp-stdin".into(),
            StdinValue::CardNumber => "--number-stdin".into(),
            StdinValue::CardCode => "--code-stdin".into(),
            StdinValue::Identity(json) => IDENTITY_SECRETS
                .iter()
                .find(|(_, j)| j == json)
                .map_or("--stdin".into(), |(o, _)| format!("--{o}")),
            StdinValue::HiddenField(name) => format!("--hidden-field {name}"),
            StdinValue::Passphrase => "--passphrase-stdin".into(),
        }
    }
}

/// A value that takes the rest of standard input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdinRest {
    Notes,
    PrivateKey,
}

impl StdinRest {
    pub fn option(self) -> &'static str {
        match self {
            StdinRest::Notes => "--notes-stdin",
            StdinRest::PrivateKey => "--private-key-stdin",
        }
    }
}

/// A change to a custom field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldChange {
    /// Sets the field, adding it when missing; a hidden field's value
    /// comes from standard input (`None`).
    Set {
        name: String,
        value: Option<String>,
        kind: FieldType,
    },
    Remove(String),
}

/// What `huja add` sets or `huja edit` changes; `None` and empty leave a
/// value as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Values {
    /// The options given, in order, to check that they fit the item's type.
    pub given: Vec<&'static str>,
    pub name: Option<String>,
    /// `--folder` of `add`: the folder of the new item.
    pub folder: Option<String>,
    /// `--to-folder` of `edit`; empty for no folder.
    pub to_folder: Option<String>,
    pub organization: Option<String>,
    pub collections: Vec<String>,
    pub notes: Option<String>,
    pub favorite: Option<bool>,
    pub reprompt: Option<bool>,
    pub username: Option<String>,
    /// Replaces every URI.
    pub uris: Option<Vec<String>>,
    /// URIs to append to a login (`--add-uri`).
    pub add_uris: Vec<String>,
    /// URIs to drop from a login (`--remove-uri`).
    pub remove_uris: Vec<String>,
    /// A new password (or SSH key) to make.
    pub generate: Option<Generate>,
    pub key_type: Option<Algorithm>,
    pub no_totp: bool,
    /// Card and identity values given as text: (option, value).
    pub plain: Vec<(&'static str, String)>,
    pub fields: Vec<FieldChange>,
    /// The one-line values standard input holds, in order.
    pub stdin: Vec<StdinValue>,
    /// What takes the rest of standard input.
    pub rest: Option<StdinRest>,
}

/// The type `--type` names: as `list` shows them.
pub fn parse_kind(name: &str) -> Result<ItemKind, Error> {
    Ok(match name {
        "login" => ItemKind::Login,
        "note" | "secure-note" => ItemKind::SecureNote,
        "card" => ItemKind::Card,
        "identity" => ItemKind::Identity,
        "ssh-key" | "ssh" => ItemKind::SshKey,
        other => {
            return Err(Error::msg(format!(
                "unknown type '{other}' (login, note, card, identity, ssh-key)"
            )));
        }
    })
}

fn parse_algorithm(name: &str) -> Result<Algorithm, Error> {
    Ok(match name {
        "ed25519" => Algorithm::Ed25519,
        "ecdsa" | "ecdsa-256" | "ecdsa256" => Algorithm::EcdsaP256,
        "ecdsa-384" | "ecdsa384" => Algorithm::EcdsaP384,
        "ecdsa-521" | "ecdsa521" => Algorithm::EcdsaP521,
        "rsa-2048" | "rsa2048" => Algorithm::Rsa2048,
        "rsa-3072" | "rsa3072" | "rsa" => Algorithm::Rsa3072,
        "rsa-4096" | "rsa4096" => Algorithm::Rsa4096,
        other => {
            return Err(Error::msg(format!(
                "unknown key type '{other}' (ed25519, ecdsa-256, ecdsa-384, ecdsa-521, rsa-2048, \
                 rsa-3072, rsa-4096)"
            )));
        }
    })
}

/// Whether `option` means something for an item of `kind`.
pub fn applies(option: &str, kind: ItemKind) -> bool {
    use ItemKind as K;
    match option {
        "name" | "folder" | "to-folder" | "type" | "organization" | "collection" | "notes"
        | "notes-stdin" | "favorite" | "no-favorite" | "reprompt" | "no-reprompt" | "field"
        | "hidden-field" | "bool-field" | "remove-field" => true,
        "username" => matches!(kind, K::Login | K::Identity),
        "generate" => matches!(kind, K::Login | K::SshKey),
        "uri" | "add-uri" | "remove-uri" | "password-stdin" | "totp-stdin" | "no-totp"
        | "length" | "no-symbols" | "only-numbers" | "nonconfusables" | "diceware" => {
            kind == K::Login
        }
        "cardholder" | "brand" | "exp-month" | "exp-year" | "number-stdin" | "code-stdin" => {
            kind == K::Card
        }
        "key-type" | "private-key-stdin" | "passphrase-stdin" => kind == K::SshKey,
        other => {
            kind == K::Identity
                && (IDENTITY_OPTIONS.iter().any(|(o, _)| *o == other)
                    || IDENTITY_SECRETS.iter().any(|(o, _)| *o == other))
        }
    }
}

/// The options of `values` that do not fit `kind`, as an error about the
/// item `name`.
pub fn check_applies(values: &Values, kind: ItemKind, name: &str) -> Result<(), Error> {
    let Some(option) = values.given.iter().find(|o| !applies(o, kind)) else {
        return Ok(());
    };
    let kind = crate::output::kind_name(kind);
    let article = if kind.starts_with(['a', 'e', 'i', 'o', 'u', 's']) {
        "an"
    } else {
        "a"
    };
    Err(Error::msg(format!(
        "--{option} does not apply to {name}, {article} {kind}"
    )))
}

fn name_value(option: &str, text: &str) -> Result<(String, String), Error> {
    match text.split_once('=') {
        Some((name, value)) if !name.trim().is_empty() => Ok((name.to_string(), value.to_string())),
        _ => Err(Error::msg(format!("--{option} needs NAME=VALUE"))),
    }
}

impl Values {
    /// Reads the options of `add` (`adding`) or `edit`.
    pub(crate) fn parse(p: &Parsed, adding: bool) -> Result<Values, Error> {
        let mut given: Vec<&'static str> = Vec::new();
        for option in &p.order {
            if !given.contains(option) {
                given.push(option);
            }
        }
        let mut v = Values {
            name: p.value("name"),
            to_folder: p.value("to-folder"),
            organization: p.value("organization"),
            collections: p.all("collection"),
            notes: p.value("notes"),
            username: p.value("username"),
            generate: generate_flag(p)?,
            key_type: p
                .value("key-type")
                .map(|t| parse_algorithm(&t))
                .transpose()?,
            no_totp: p.flag("no-totp"),
            ..Values::default()
        };
        if adding {
            v.folder = p.value("folder");
        }
        let uris = p.all("uri");
        v.uris = (!uris.is_empty()).then_some(uris);
        v.add_uris = p.all("add-uri");
        v.remove_uris = p.all("remove-uri");
        if v.uris.is_some() && !(v.add_uris.is_empty() && v.remove_uris.is_empty()) {
            return Err(Error::msg(
                "--uri replaces all URIs; use it alone, not with --add-uri or --remove-uri",
            ));
        }
        let either = |yes: &str, no: &str| -> Result<Option<bool>, Error> {
            match (p.flag(yes), p.flag(no)) {
                (true, true) => Err(Error::msg(format!("use either --{yes} or --{no}"))),
                (true, false) => Ok(Some(true)),
                (false, true) => Ok(Some(false)),
                (false, false) => Ok(None),
            }
        };
        v.favorite = either("favorite", "no-favorite")?;
        v.reprompt = either("reprompt", "no-reprompt")?;
        if v.key_type.is_some() && v.generate.is_none() {
            return Err(Error::msg("--key-type needs --generate"));
        }
        if p.flag("totp-stdin") && v.no_totp {
            return Err(Error::msg("use either --totp-stdin or --no-totp"));
        }
        if p.flag("password-stdin") && v.generate.is_some() {
            return Err(Error::msg(
                "use either --password-stdin or --generate, not both",
            ));
        }
        if p.flag("private-key-stdin") && v.generate.is_some() {
            return Err(Error::msg(
                "use either --private-key-stdin or --generate, not both",
            ));
        }
        if p.flag("passphrase-stdin") && !p.flag("private-key-stdin") {
            return Err(Error::msg("--passphrase-stdin needs --private-key-stdin"));
        }
        if p.flag("notes-stdin") && v.notes.is_some() {
            return Err(Error::msg("use either --notes or --notes-stdin"));
        }
        if v.organization.is_some() && v.collections.is_empty() {
            return Err(Error::msg("--organization needs at least one --collection"));
        }
        // Values in order: card and identity text, custom fields, and what
        // standard input holds.
        let mut plain = std::collections::HashMap::<&str, std::vec::IntoIter<String>>::new();
        let mut next = |option: &'static str| -> String {
            plain
                .entry(option)
                .or_insert_with(|| p.all(option).into_iter())
                .next()
                .unwrap_or_default()
        };
        let mut seen_flags: Vec<&str> = Vec::new();
        for option in &p.order {
            let option: &'static str = option;
            let once = !seen_flags.contains(&option);
            seen_flags.push(option);
            match option {
                "cardholder" | "brand" | "exp-month" | "exp-year" => {
                    let value = next(option);
                    v.plain.push((option, value));
                }
                o if IDENTITY_OPTIONS.iter().any(|(i, _)| *i == o) => {
                    let value = next(option);
                    v.plain.push((option, value));
                }
                "field" => {
                    let (name, value) = name_value(option, &next(option))?;
                    v.fields.push(FieldChange::Set {
                        name,
                        value: Some(value),
                        kind: FieldType::Text,
                    });
                }
                "bool-field" => {
                    let (name, value) = name_value(option, &next(option))?;
                    let value = match value.as_str() {
                        "true" | "yes" | "on" => "true",
                        "false" | "no" | "off" => "false",
                        _ => return Err(Error::msg("--bool-field needs NAME=true or NAME=false")),
                    };
                    v.fields.push(FieldChange::Set {
                        name,
                        value: Some(value.into()),
                        kind: FieldType::Boolean,
                    });
                }
                "hidden-field" => {
                    let name = next(option);
                    if name.trim().is_empty() {
                        return Err(Error::msg("--hidden-field needs a NAME"));
                    }
                    v.fields.push(FieldChange::Set {
                        name: name.clone(),
                        value: None,
                        kind: FieldType::Hidden,
                    });
                    v.stdin.push(StdinValue::HiddenField(name));
                }
                "remove-field" => v.fields.push(FieldChange::Remove(next(option))),
                "password-stdin" if once => v.stdin.push(StdinValue::Password),
                "totp-stdin" if once => v.stdin.push(StdinValue::Totp),
                "number-stdin" if once => v.stdin.push(StdinValue::CardNumber),
                "code-stdin" if once => v.stdin.push(StdinValue::CardCode),
                "passphrase-stdin" if once => v.stdin.push(StdinValue::Passphrase),
                o if once && IDENTITY_SECRETS.iter().any(|(i, _)| *i == o) => {
                    let json = IDENTITY_SECRETS
                        .iter()
                        .find(|(i, _)| *i == o)
                        .map(|(_, j)| *j)
                        .unwrap_or_default();
                    v.stdin.push(StdinValue::Identity(json));
                }
                "notes-stdin" | "private-key-stdin" if once => {
                    let rest = if option == "notes-stdin" {
                        StdinRest::Notes
                    } else {
                        StdinRest::PrivateKey
                    };
                    if v.rest.is_some() {
                        return Err(Error::msg(
                            "only one of --notes-stdin and --private-key-stdin can read the rest of standard input",
                        ));
                    }
                    v.rest = Some(rest);
                }
                _ => {}
            }
        }
        v.given = given;
        Ok(v)
    }
}

/// `huja settings …`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsCmd {
    Show,
    Set { key: String, value: String },
    ForgetApprovals,
}

impl SettingsCmd {
    pub fn parse(args: &[String]) -> Result<SettingsCmd, Error> {
        match args {
            [] => Ok(SettingsCmd::Show),
            [set, key, value] if set == "set" => Ok(SettingsCmd::Set {
                key: key.clone(),
                value: value.clone(),
            }),
            [forget] if forget == "forget-approvals" => Ok(SettingsCmd::ForgetApprovals),
            _ => Err(Error::msg(
                "use huja settings, settings set KEY VALUE or settings forget-approvals",
            )),
        }
    }
}
