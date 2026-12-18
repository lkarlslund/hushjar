//! The account worker's payload types must survive JSON unchanged so a
//! daemon can hand a whole vault to a client on this machine. Every value
//! here is invented and lives only in this test.

use std::collections::BTreeMap;

use hushjar_core::api::{AuthRequest, Server, TwoFactorChallenge, TwoFactorProvider};
use hushjar_core::exchange::export::Scope;
use hushjar_core::exchange::import::{Format, ImportItem, ImportSummary, ParsedImport};
use hushjar_core::policy::{
    GeneratorPolicy, GeneratorType, MasterPasswordPolicy, Policies, RestrictedItemType,
    TimeoutAction, VaultTimeoutPolicy,
};
use hushjar_core::send::{SendEntry, SendFile, SendKey, SendKind};
use hushjar_core::vault::{
    Attachment, Card, Collection, CustomField, FieldType, Folder, Item, ItemKind, Login,
    Organization, Passkey, PasswordEntry, SshKey, Uri, Vault,
};
use serde_json::json;

fn round_trip<T>(value: &T) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let bytes = serde_json::to_vec(value).expect("serializes");
    serde_json::from_slice(&bytes).expect("deserializes")
}

fn login_item() -> Item {
    let mut item = Item::new(
        ItemKind::Login,
        Some("org-1".into()),
        Some("folder-1".into()),
    );
    item.id = "item-1".into();
    item.collection_ids = vec!["col-1".into()];
    item.name = "Mail".into();
    item.notes = "personal mail".into();
    item.favorite = true;
    item.reprompt = true;
    item.archived = true;
    item.view_password = false;
    item.created = "2026-01-01T00:00:00.000Z".into();
    item.revised = "2026-01-02T00:00:00.000Z".into();
    item.login = Login {
        username: "sam".into(),
        password: "hunter2".into(),
        totp: "otpauth://totp/Mail:sam?secret=ABC".into(),
        uris: vec![
            Uri {
                uri: "https://mail.example".into(),
                match_type: Some(2),
            },
            Uri {
                uri: "mail.example".into(),
                match_type: None,
            },
        ],
        passkeys: 1,
        passkey_details: vec![Passkey {
            credential_id: "cred-1".into(),
            rp_id: "mail.example".into(),
            rp_name: "Mail".into(),
            user_name: "sam".into(),
            user_display_name: "Sam Example".into(),
            created: "2026-02-03T04:05:06.789Z".into(),
        }],
    };
    item.fields = vec![
        CustomField {
            name: "PIN".into(),
            value: "1234".into(),
            kind: FieldType::Hidden,
            linked_id: None,
        },
        CustomField {
            name: "Newsletter".into(),
            value: "true".into(),
            kind: FieldType::Boolean,
            linked_id: Some(1006),
        },
        CustomField {
            name: "Plain".into(),
            value: String::new(),
            kind: FieldType::Text,
            linked_id: None,
        },
        CustomField {
            name: "Username".into(),
            value: "linked".into(),
            kind: FieldType::Linked,
            linked_id: Some(1000),
        },
    ];
    item.password_history = vec![PasswordEntry {
        password: "hunter1".into(),
        last_used: "2025-12-31T23:59:59.000Z".into(),
    }];
    item.attachments = vec![Attachment {
        id: "att-1".into(),
        file_name: "scan.pdf".into(),
        size: 1234,
        size_name: "1.21 KB".into(),
    }];
    item.raw = json!({
        "id": "item-1", "type": 1, "name": "2.x|y|z",
        "login": { "uris": [], "fido2Credentials": [{ "credentialId": "2.a|b|c" }] },
        "object": "cipher",
    });
    item
}

fn card_item() -> Item {
    let mut item = Item::new(ItemKind::Card, None, None);
    item.id = "item-2".into();
    item.name = "Bank card".into();
    item.card = Card {
        cardholder_name: "Sam Example".into(),
        brand: "Visa".into(),
        number: "4111111111111111".into(),
        exp_month: "12".into(),
        exp_year: "2030".into(),
        code: "123".into(),
    };
    item
}

fn ssh_item() -> Item {
    let mut item = Item::new(ItemKind::SshKey, None, None);
    item.id = "item-3".into();
    item.name = "Laptop key".into();
    item.ssh_key = SshKey {
        private_key: "2.enc|private|mac".into(),
        public_key: "ssh-ed25519 AAAA".into(),
        fingerprint: "SHA256:abc".into(),
    };
    item
}

fn send_entry() -> SendEntry {
    let mut send = SendEntry::new(SendKind::File);
    send.id = "send-1".into();
    send.access_id = "ct2APRQtJk".into();
    send.name = "Router setup".into();
    send.notes = "for guests".into();
    send.text = "honeycomb".into();
    send.hide_text = true;
    send.file = Some(SendFile {
        id: "file-1".into(),
        file_name: "router.pdf".into(),
        size: 4321,
        size_name: "4.21 KB".into(),
    });
    send.key = SendKey::from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    send.has_password = true;
    send.max_access_count = Some(5);
    send.access_count = 2;
    send.revision_date = "2026-01-05T00:00:00.000Z".into();
    send.expiration_date = Some("2026-02-05T00:00:00.000Z".into());
    send.deletion_date = "2026-03-05T00:00:00.000Z".into();
    send.hide_email = true;
    send.raw = json!({ "id": "send-1", "type": 1, "name": "2.x|y|z", "object": "send" });
    send
}

#[test]
fn vault_round_trips_byte_for_byte() {
    let login = login_item();
    let send = send_entry();
    let vault = Vault {
        pending_changes: 3,
        conflict: "the server has a newer copy".into(),
        conflict_token: "tok-1".into(),
        can_keep_local: true,
        user_id: "user-1".into(),
        email: "sam@example.invalid".into(),
        folders: vec![
            Folder {
                id: "folder-1".into(),
                name: "Personal".into(),
            },
            Folder {
                id: "folder-2".into(),
                name: "Work".into(),
            },
        ],
        collections: vec![Collection {
            id: "col-1".into(),
            organization_id: "org-1".into(),
            name: "Team".into(),
            read_only: true,
        }],
        organizations: vec![Organization {
            id: "org-1".into(),
            name: "Example".into(),
        }],
        items: vec![login.clone(), card_item(), ssh_item()],
        sends: vec![send.clone()],
        aliases: [("local-1".to_string(), "server-1".to_string())].into(),
    };
    let bytes = serde_json::to_vec(&vault).expect("serializes");
    let back: Vault = serde_json::from_slice(&bytes).expect("deserializes");
    // Vault has no PartialEq, so compare the re-serialized JSON bytes and
    // the items and sends, which do have PartialEq.
    assert_eq!(bytes, serde_json::to_vec(&back).expect("re-serializes"));
    assert_eq!(back.items[0], login);
    assert_eq!(back.sends[0], send);
}

#[test]
fn send_key_material_survives() {
    let send = send_entry();
    let back = round_trip(&send);
    assert_eq!(back, send);
    assert_eq!(
        back.key.as_ref().unwrap().material(),
        send.key.as_ref().unwrap().material()
    );
    assert_eq!(
        serde_json::to_value(back.key.as_ref().unwrap()).unwrap(),
        json!([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
    );
}

#[test]
fn policies_round_trip() {
    assert_eq!(round_trip(&Policies::default()), Policies::default());
    let policies = Policies {
        generator: Some(GeneratorPolicy {
            forced_type: Some(GeneratorType::Passphrase),
            min_length: 14,
            use_upper: true,
            use_lower: false,
            use_numbers: true,
            use_special: true,
            min_numbers: 2,
            min_special: 1,
            min_words: 4,
            capitalize: true,
            include_number: false,
        }),
        vault_timeout: Some(VaultTimeoutPolicy {
            immediately: false,
            max_minutes: Some(30),
            on_system_lock: true,
            on_app_restart: false,
            action: Some(TimeoutAction::LogOut),
        }),
        master_password: Some(MasterPasswordPolicy {
            min_complexity: 2,
            min_length: 12,
            require_upper: true,
            require_lower: true,
            require_numbers: true,
            require_special: false,
            enforce_on_login: true,
        }),
        personal_ownership_disabled: true,
        send_disabled: false,
        send_hide_email_disabled: true,
        personal_export_disabled: false,
        pin_unlock_disabled: true,
        restricted_item_types: vec![RestrictedItemType {
            item_type: 3,
            allowed_in: vec!["org-2".into()],
        }],
        enforced: BTreeMap::from([
            (9, vec!["org-1".to_string()]),
            (14, vec!["org-1".to_string(), "org-3".to_string()]),
        ]),
    };
    assert_eq!(round_trip(&policies), policies);
}

#[test]
fn two_factor_challenge_round_trips() {
    let challenge = TwoFactorChallenge::from_response(&json!({
        "error": "invalid_grant",
        "TwoFactorProviders2": {
            "0": null,
            "1": { "Email": "a***@example.invalid" },
            "3": { "Nfc": true },
            "7": { "challenge": "AAAA", "rpId": "vault.example.org", "allowCredentials": [] },
            "99": { "unknown": 1 },
        },
    }))
    .expect("a two-step request");
    assert_eq!(
        challenge.providers,
        vec![
            TwoFactorProvider::Authenticator,
            TwoFactorProvider::Email,
            TwoFactorProvider::YubiKey,
            TwoFactorProvider::WebAuthn,
            TwoFactorProvider::Other(99),
        ]
    );
    let back = round_trip(&challenge);
    assert_eq!(back, challenge);
    assert_eq!(back.email_hint(), Some("a***@example.invalid"));
    assert!(back.yubikey_nfc());
}

#[test]
fn server_round_trips() {
    for input in ["bitwarden.com", "bitwarden.eu", "vault.example.org/bw"] {
        let server = Server::parse(input).unwrap();
        assert_eq!(round_trip(&server), server);
    }
}

#[test]
fn auth_request_round_trips() {
    let request = AuthRequest {
        id: "0f8c2a51-1111-4c2e-9d55-6f1ad3b0c001".into(),
        public_key: "MIIBIjAN".into(),
        device_type: "Linux".into(),
        ip_address: "127.0.0.1".into(),
        created: "2026-11-26T10:00:00.000000Z".into(),
        key: Some("4.AAAA".into()),
        master_password_hash: None,
        approved: Some(true),
    };
    assert_eq!(round_trip(&request), request);
}

#[test]
fn import_types_round_trip() {
    let parsed = ParsedImport {
        format: Format::OnePasswordCsv,
        items: vec![ImportItem {
            item: login_item(),
            folder: Some(1),
            passkeys: vec![json!({ "credentialId": "2.a|b|c", "rpId": "2.d|e|f" })],
        }],
        folders: vec!["a".into(), "a/b".into()],
        skipped: 1,
    };
    let back = round_trip(&parsed);
    assert_eq!(back.format, parsed.format);
    assert_eq!(back.items[0].item, parsed.items[0].item);
    assert_eq!(back.items[0].folder, parsed.items[0].folder);
    assert_eq!(back.items[0].passkeys, parsed.items[0].passkeys);
    assert_eq!(back.folders, parsed.folders);
    assert_eq!(back.skipped, parsed.skipped);

    let summary = ImportSummary {
        items: 12,
        skipped: 2,
        folders_created: 3,
        folders_reused: 4,
    };
    assert_eq!(round_trip(&summary), summary);
}

#[test]
fn scope_round_trips() {
    // Scope borrows the organisation id, so it deserializes back onto the
    // JSON bytes rather than through the DeserializeOwned helper.
    for scope in [Scope::Personal, Scope::Organization("org-1")] {
        let bytes = serde_json::to_vec(&scope).expect("serializes");
        assert_eq!(serde_json::from_slice::<Scope>(&bytes).unwrap(), scope);
    }
}
