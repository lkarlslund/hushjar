//! Finding the item a command means, as rbw does: by ID, by name, or by the
//! host of an address, narrowed by user name and folder.

use hushjar_daemon::daemon::{IdAlias, ItemSummary};

use crate::args::Needle;

/// The host of an address: `https://user@Mail.Example.com:8443/x` and
/// `mail.example.com/login` both give `mail.example.com`. `None` when the
/// text does not look like an address.
pub fn host(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || text.chars().any(char::is_whitespace) {
        return None;
    }
    let (rest, has_scheme) = match text.split_once("://") {
        Some((scheme, rest)) if !scheme.is_empty() => (rest, true),
        _ => (text, false),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if authority.starts_with('[') {
        // An IPv6 address: keep the brackets, drop the port.
        authority
            .split_once(']')
            .map_or(authority.to_string(), |(h, _)| format!("{h}]"))
    } else {
        authority.split(':').next().unwrap_or_default().to_string()
    };
    let host = host.to_ascii_lowercase();
    // Without a scheme only a dotted name counts as an address.
    if host.is_empty() || (!has_scheme && !host.contains('.')) {
        return None;
    }
    Some(host)
}

fn narrowed<'a>(
    items: impl Iterator<Item = &'a ItemSummary>,
    needle: &Needle,
) -> Vec<&'a ItemSummary> {
    items
        .filter(|i| needle.user.as_deref().is_none_or(|u| i.user == u))
        .filter(|i| needle.folder.as_deref().is_none_or(|f| i.folder == f))
        .collect()
}

/// The items `needle` matches: an exact ID, else exact names, else items
/// with a URI on the needle's host. User and folder narrow names and hosts.
pub fn find<'a>(items: &'a [ItemSummary], needle: &Needle) -> Vec<&'a ItemSummary> {
    let by_id: Vec<_> = items.iter().filter(|i| i.id == needle.needle).collect();
    if !by_id.is_empty() {
        return by_id;
    }
    let by_name = narrowed(items.iter().filter(|i| i.name == needle.needle), needle);
    if !by_name.is_empty() {
        return by_name;
    }
    let Some(wanted) = host(&needle.needle) else {
        return vec![];
    };
    narrowed(
        items
            .iter()
            .filter(|i| i.uris.iter().any(|u| host(u).as_deref() == Some(&*wanted))),
        needle,
    )
}

/// `needle` with a local item ID that the server's ID has replaced (see
/// `huja add` and `huja clone`) swapped for that server ID.
pub fn current_id(aliases: &[IdAlias], needle: &Needle) -> Needle {
    let mut needle = needle.clone();
    if let Some(alias) = aliases.iter().find(|a| a.local == needle.needle) {
        needle.needle = alias.server.clone();
    }
    needle
}

/// The items whose name, user, URIs or folder contain `term`, ignoring case.
pub fn search<'a>(
    items: &'a [ItemSummary],
    term: &str,
    folder: Option<&str>,
) -> Vec<&'a ItemSummary> {
    let term = term.to_lowercase();
    let has = |s: &str| s.to_lowercase().contains(&term);
    items
        .iter()
        .filter(|i| folder.is_none_or(|f| i.folder == f))
        .filter(|i| has(&i.name) || has(&i.user) || has(&i.folder) || i.uris.iter().any(|u| has(u)))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hushjar_core::vault::ItemKind;

    pub fn summary(id: &str, name: &str, user: &str, folder: &str, uris: &[&str]) -> ItemSummary {
        ItemSummary {
            account: "acct1".into(),
            id: id.into(),
            kind: ItemKind::Login,
            name: name.into(),
            user: user.into(),
            folder: folder.into(),
            uris: uris.iter().map(|u| u.to_string()).collect(),
            has_totp: false,
            favorite: false,
            archived: false,
            deleted: false,
            organization: None,
            collections: vec![],
        }
    }

    pub fn sample() -> Vec<ItemSummary> {
        vec![
            summary(
                "id-1",
                "Mail",
                "sam",
                "",
                &["https://mail.example.com/login"],
            ),
            summary("id-2", "Mail", "kim", "Work", &["mail.example.com"]),
            summary(
                "id-3",
                "Shop",
                "sam",
                "",
                &["https://shop.example.invalid:8443/"],
            ),
            summary("id-4", "Notes", "", "Work", &[]),
        ]
    }

    fn ids(found: Vec<&ItemSummary>) -> Vec<&str> {
        found.iter().map(|i| i.id.as_str()).collect()
    }

    fn needle(text: &str, user: Option<&str>, folder: Option<&str>) -> Needle {
        Needle {
            needle: text.into(),
            user: user.map(String::from),
            folder: folder.map(String::from),
        }
    }

    #[test]
    fn hosts_of_addresses() {
        assert_eq!(
            host("https://user@Mail.Example.com:8443/x?y").as_deref(),
            Some("mail.example.com")
        );
        assert_eq!(
            host("mail.example.com/login").as_deref(),
            Some("mail.example.com")
        );
        assert_eq!(host("http://localhost:8080").as_deref(), Some("localhost"));
        assert_eq!(host("http://[::1]:8080/").as_deref(), Some("[::1]"));
        assert_eq!(host("Mail"), None);
        assert_eq!(host("two words.example.com"), None);
        assert_eq!(host(""), None);
    }

    #[test]
    fn an_id_matches_exactly() {
        let items = sample();
        assert_eq!(ids(find(&items, &needle("id-3", None, None))), ["id-3"]);
        // A local ID the server's has replaced finds the item too.
        let aliases = [IdAlias {
            account: "a".into(),
            local: "local-3".into(),
            server: "id-3".into(),
        }];
        let local = current_id(&aliases, &needle("local-3", None, None));
        assert_eq!(ids(find(&items, &local)), ["id-3"]);
        let other = current_id(&aliases, &needle("Mail", None, None));
        assert_eq!(other.needle, "Mail");
        // A user that does not fit does not hide an exact ID.
        assert_eq!(
            ids(find(&items, &needle("id-3", Some("kim"), None))),
            ["id-3"]
        );
    }

    #[test]
    fn names_match_exactly_and_narrow_by_user_and_folder() {
        let items = sample();
        assert_eq!(
            ids(find(&items, &needle("Mail", None, None))),
            ["id-1", "id-2"]
        );
        assert_eq!(
            ids(find(&items, &needle("Mail", Some("kim"), None))),
            ["id-2"]
        );
        assert_eq!(
            ids(find(&items, &needle("Mail", None, Some("Work")))),
            ["id-2"]
        );
        assert!(find(&items, &needle("mail", None, None)).is_empty());
        assert!(find(&items, &needle("Mail", Some("nobody"), None)).is_empty());
    }

    #[test]
    fn addresses_match_uri_hosts() {
        let items = sample();
        assert_eq!(
            ids(find(
                &items,
                &needle("https://mail.example.com/", None, None)
            )),
            ["id-1", "id-2"]
        );
        assert_eq!(
            ids(find(&items, &needle("mail.example.com", Some("sam"), None))),
            ["id-1"]
        );
        assert_eq!(
            ids(find(&items, &needle("shop.example.invalid", None, None))),
            ["id-3"]
        );
        assert!(find(&items, &needle("example.com", None, None)).is_empty());
    }

    #[test]
    fn search_looks_at_name_user_uri_and_folder() {
        let items = sample();
        assert_eq!(ids(search(&items, "MAIL", None)), ["id-1", "id-2"]);
        assert_eq!(ids(search(&items, "work", None)), ["id-2", "id-4"]);
        assert_eq!(ids(search(&items, "invalid", None)), ["id-3"]);
        assert_eq!(ids(search(&items, "sam", None)), ["id-1", "id-3"]);
        assert_eq!(ids(search(&items, "mail", Some("Work"))), ["id-2"]);
    }
}
