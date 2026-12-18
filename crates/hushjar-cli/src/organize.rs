//! Where items live: the trash, the archive, organisations and their
//! collections, and folders.

use std::io::Write;

use hushjar_daemon::daemon::{CollectionSummary, ItemSummary};
use hushjar_daemon::worker::{Command, Event};

use crate::Error;
use crate::args::{Field, FolderCmd, Needle};
use crate::commands::{Ctx, SIGN_IN_AGAIN, pick_where, reading};
use crate::conn::{Conn, Listing, SLOW};
use crate::output::{self, account_name, cell};

/// Sends an item or folder command and waits until it is done.
fn act(conn: &Conn, account: &str, command: Command, what: &str) -> Result<(), Error> {
    conn.command(account, command);
    conn.wait(account, SLOW, what, |event| match event {
        Event::Changed { .. } | Event::ItemActionDone { .. } => Some(Ok(())),
        Event::Failed { message } | Event::ItemActionFailed { message } if !message.is_empty() => {
            Some(Err(Error::msg(message)))
        }
        Event::NeedsSignIn { .. } => Some(Err(Error::msg(SIGN_IN_AGAIN))),
        _ => None,
    })
}

/// The one item `needle` means among those `keep` keeps. When none is
/// there but one item outside them matches, `elsewhere` says why.
fn pick_among(
    ctx: &Ctx,
    needle: &Needle,
    keep: impl Fn(&ItemSummary) -> bool,
    elsewhere: impl Fn(&ItemSummary) -> String,
) -> Result<(Conn, ItemSummary), Error> {
    match pick_where(ctx, needle, &keep) {
        Ok(found) => Ok(found),
        Err(e) => match pick_where(ctx, needle, |_| true) {
            Ok((_, other)) if !keep(&other) => Err(Error::msg(elsewhere(&other))),
            _ => Err(e),
        },
    }
}

pub fn trash(ctx: &Ctx, out: &mut impl Write, fields: &[Field]) -> Result<(), Error> {
    let (conn, open) = reading(ctx)?;
    let listing = conn.listing()?;
    let items: Vec<&ItemSummary> = listing
        .items
        .iter()
        .filter(|i| i.deleted && open.contains(&i.account))
        .collect();
    output::write_list(out, &items, fields, &conn.accounts, &listing.organizations)
}

pub fn restore(ctx: &Ctx, needle: &Needle) -> Result<(), Error> {
    let (conn, found) = pick_among(ctx, needle, |i| i.deleted, not_in_trash)?;
    act(
        &conn,
        &found.account,
        Command::Restore(found.id.clone()),
        "restore the item",
    )
}

fn not_in_trash(item: &ItemSummary) -> String {
    format!("{} is not in the trash", item.name)
}

pub fn purge(ctx: &Ctx, needle: &Needle, yes: bool) -> Result<(), Error> {
    if !yes {
        return Err(Error::msg(
            "purge deletes the item for good; add --yes to confirm",
        ));
    }
    let (conn, found) = pick_among(ctx, needle, |i| i.deleted, not_in_trash)?;
    act(
        &conn,
        &found.account,
        Command::Delete(found.id.clone()),
        "delete the item",
    )
}

/// `huja archive` (`into`) and `huja unarchive`.
pub fn archive(ctx: &Ctx, needle: &Needle, into: bool) -> Result<(), Error> {
    let (conn, found) = pick_among(
        ctx,
        needle,
        |i| !i.deleted && i.archived != into,
        |i| match (i.deleted, i.archived) {
            (true, _) => format!("{} is in the trash", i.name),
            (false, true) => format!("{} is in the archive already", i.name),
            (false, false) => format!("{} is not in the archive", i.name),
        },
    )?;
    let command = if into {
        Command::Archive(found.id.clone())
    } else {
        Command::Unarchive(found.id.clone())
    };
    act(&conn, &found.account, command, "archive the item")
}

/// The ID of an organisation of `account`, by ID or name.
pub(crate) fn find_organization(
    listing: &Listing,
    account: &str,
    wanted: &str,
) -> Result<String, Error> {
    let mine = || {
        listing
            .organizations
            .iter()
            .filter(|o| o.account == account)
    };
    mine()
        .find(|o| o.id == wanted)
        .or_else(|| mine().find(|o| o.name == wanted))
        .or_else(|| mine().find(|o| o.name.eq_ignore_ascii_case(wanted)))
        .map(|o| o.id.clone())
        .ok_or_else(|| {
            Error::msg(format!(
                "no organisation '{wanted}'; see huja organizations"
            ))
        })
}

/// The IDs of the collections `wanted` (IDs or names) of an organisation,
/// which must be writable.
pub(crate) fn find_collections(
    listing: &Listing,
    account: &str,
    organization: &str,
    wanted: &[String],
) -> Result<Vec<String>, Error> {
    let mut ids: Vec<String> = Vec::new();
    for name in wanted {
        let theirs: Vec<&CollectionSummary> = listing
            .collections
            .iter()
            .filter(|c| c.account == account && c.organization == organization)
            .collect();
        let by_id: Vec<&&CollectionSummary> = theirs.iter().filter(|c| c.id == *name).collect();
        let found: Vec<&&CollectionSummary> = if by_id.is_empty() {
            theirs.iter().filter(|c| c.name == *name).collect()
        } else {
            by_id
        };
        let collection = match found.as_slice() {
            [] => {
                return Err(Error::msg(format!(
                    "no collection '{name}' in the organisation; see huja collections"
                )));
            }
            [one] => one,
            _ => {
                return Err(Error::msg(format!(
                    "several collections are named '{name}'; give its ID"
                )));
            }
        };
        if collection.read_only {
            return Err(Error::msg(format!(
                "the collection '{}' is read-only for you",
                collection.name
            )));
        }
        if !ids.contains(&collection.id) {
            ids.push(collection.id.clone());
        }
    }
    Ok(ids)
}

/// The organisation the collections `wanted` (IDs or names) of `account`
/// belong to, for `--collection` without `--organization`. All of them must
/// lie in one organisation; a name that fits collections of several fails
/// and lists them.
pub(crate) fn organization_of_collections(
    listing: &Listing,
    account: &str,
    wanted: &[String],
) -> Result<String, Error> {
    let organization_name = |organization: &str| -> String {
        listing
            .organizations
            .iter()
            .find(|o| o.account == account && o.id == organization)
            .map_or_else(|| organization.to_string(), |o| o.name.clone())
    };
    let mut found: Option<String> = None;
    for name in wanted {
        let mine = || listing.collections.iter().filter(|c| c.account == account);
        let by_id: Vec<&CollectionSummary> = mine().filter(|c| c.id == *name).collect();
        let named: Vec<&CollectionSummary> = if by_id.is_empty() {
            mine().filter(|c| c.name == *name).collect()
        } else {
            by_id
        };
        // Several of that name in one organisation still name it; which
        // collection is meant is find_collections' question.
        let one_organization = named.iter().all(|c| {
            named
                .first()
                .is_some_and(|f| f.organization == c.organization)
        });
        let named = if one_organization && !named.is_empty() {
            &named[..1]
        } else {
            &named[..]
        };
        match named {
            [] => {
                return Err(Error::msg(format!(
                    "no collection '{name}'; see huja collections"
                )));
            }
            [one] => {
                let organization = &one.organization;
                match &found {
                    None => found = Some(organization.clone()),
                    Some(seen) if seen != organization => {
                        return Err(Error::msg(format!(
                            "'{name}' is in the organisation '{}', not in '{}'; give --organization",
                            organization_name(organization),
                            organization_name(seen),
                        )));
                    }
                    Some(_) => {}
                }
            }
            many => {
                let mut message =
                    format!("several collections are named '{name}'; give --organization:");
                for c in many {
                    message.push_str(&format!(
                        "\n  {}\t{}\t{}",
                        c.name,
                        organization_name(&c.organization),
                        c.id
                    ));
                }
                return Err(Error::msg(message));
            }
        }
    }
    found.ok_or_else(|| Error::msg("give at least one --collection"))
}

/// Moves an item into a folder (`to_folder`, empty for none), into an
/// organisation (`organization` with `collections`, which may name their
/// organisation themselves), or both.
pub fn move_to(
    ctx: &Ctx,
    needle: &Needle,
    to_folder: Option<&str>,
    organization: Option<&str>,
    collections: &[String],
) -> Result<(), Error> {
    let (conn, found) = pick_where(ctx, needle, |i| !i.deleted)?;
    let into_organization = organization.is_some() || !collections.is_empty();
    if into_organization && found.organization.is_some() {
        return Err(Error::msg(format!(
            "{} belongs to an organisation already; change its collections with huja collections",
            found.name
        )));
    }
    // The folder changes first, so a move into an organisation takes the
    // item with its new (personal) folder.
    if let Some(wanted) = to_folder {
        crate::items::move_to_folder(&conn, &found.account, &found.id, wanted)?;
    }
    if !into_organization {
        return Ok(());
    }
    let listing = conn.listing()?;
    let organization = match organization {
        Some(wanted) => find_organization(&listing, &found.account, wanted)?,
        None => organization_of_collections(&listing, &found.account, collections)?,
    };
    let collections = find_collections(&listing, &found.account, &organization, collections)?;
    act(
        &conn,
        &found.account,
        Command::MoveToOrganization {
            item: found.id.clone(),
            organization,
            collections,
        },
        "move the item",
    )
}

fn write_collections(
    out: &mut impl Write,
    conn: &Conn,
    listing: &Listing,
    collections: &[&CollectionSummary],
) -> Result<(), Error> {
    let mut collections = collections.to_vec();
    collections.sort_by_key(|c| (c.name.to_lowercase(), c.id.clone()));
    for c in collections {
        let organization = listing
            .organizations
            .iter()
            .find(|o| o.id == c.organization && o.account == c.account)
            .map_or(c.organization.as_str(), |o| o.name.as_str());
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            cell(&c.name),
            cell(organization),
            c.id,
            cell(account_name(&conn.accounts, &c.account)),
            if c.read_only { "read-only" } else { "writable" }
        )?;
    }
    Ok(())
}

/// `huja collections`: every collection (of one organisation), an item's
/// collections, or new collections for an item.
pub fn collections(
    ctx: &Ctx,
    out: &mut impl Write,
    needle: Option<&Needle>,
    organization: Option<&str>,
    wanted: &[String],
) -> Result<(), Error> {
    let Some(needle) = needle else {
        let (conn, open) = reading(ctx)?;
        let listing = conn.listing()?;
        let organizations: Option<Vec<String>> = match organization {
            None => None,
            Some(wanted) => {
                let ids: Vec<String> = open
                    .iter()
                    .filter_map(|a| find_organization(&listing, a, wanted).ok())
                    .collect();
                if ids.is_empty() {
                    return Err(Error::msg(format!(
                        "no organisation '{wanted}'; see huja organizations"
                    )));
                }
                Some(ids)
            }
        };
        let shown: Vec<&CollectionSummary> = listing
            .collections
            .iter()
            .filter(|c| open.contains(&c.account))
            .filter(|c| {
                organizations
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&c.organization))
            })
            .collect();
        return write_collections(out, &conn, &listing, &shown);
    };
    let (conn, found) = pick_where(ctx, needle, |i| !i.deleted)?;
    let listing = conn.listing()?;
    if wanted.is_empty() {
        let shown: Vec<&CollectionSummary> = listing
            .collections
            .iter()
            .filter(|c| c.account == found.account && found.collections.contains(&c.id))
            .collect();
        return write_collections(out, &conn, &listing, &shown);
    }
    let Some(organization) = &found.organization else {
        return Err(Error::msg(format!(
            "{} is personal; move it into an organisation with huja move",
            found.name
        )));
    };
    let mut ids = find_collections(&listing, &found.account, organization, wanted)?;
    // As in the app: the read-only collections it is in are not offered,
    // and must not be dropped.
    let read_only = listing
        .collections
        .iter()
        .filter(|c| c.account == found.account && c.read_only && found.collections.contains(&c.id));
    for c in read_only {
        if !ids.contains(&c.id) {
            ids.push(c.id.clone());
        }
    }
    act(
        &conn,
        &found.account,
        Command::SetCollections {
            item: found.id.clone(),
            collections: ids,
        },
        "change the collections",
    )
}

pub fn organizations(ctx: &Ctx, out: &mut impl Write) -> Result<(), Error> {
    let (conn, open) = reading(ctx)?;
    let listing = conn.listing()?;
    let mut shown: Vec<_> = listing
        .organizations
        .iter()
        .filter(|o| open.contains(&o.account))
        .collect();
    shown.sort_by_key(|o| (o.name.to_lowercase(), o.id.clone()));
    for o in shown {
        writeln!(
            out,
            "{}\t{}\t{}",
            cell(&o.name),
            o.id,
            cell(account_name(&conn.accounts, &o.account))
        )?;
    }
    Ok(())
}

pub fn folders(ctx: &Ctx, out: &mut impl Write) -> Result<(), Error> {
    let (conn, open) = reading(ctx)?;
    let listing = conn.listing()?;
    let mut shown: Vec<_> = listing
        .folders
        .iter()
        .filter(|f| open.contains(&f.account))
        .collect();
    shown.sort_by_key(|f| (f.name.to_lowercase(), f.id.clone()));
    for f in shown {
        writeln!(
            out,
            "{}\t{}\t{}",
            cell(&f.name),
            f.id,
            cell(account_name(&conn.accounts, &f.account))
        )?;
    }
    Ok(())
}

/// Trims each part of a nested folder name and drops empty parts, as the
/// app does.
fn clean_folder_name(name: &str) -> String {
    name.split('/')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// The ID of the folder `wanted` (a name or ID) of `account`; `None` for
/// the empty name, which means no folder.
pub(crate) fn folder_id(
    listing: &Listing,
    account: &str,
    wanted: &str,
) -> Result<Option<String>, Error> {
    if wanted.is_empty() {
        return Ok(None);
    }
    let mine = || listing.folders.iter().filter(|f| f.account == account);
    let clean = clean_folder_name(wanted);
    mine()
        .find(|f| f.id == wanted)
        .or_else(|| mine().find(|f| f.name == wanted || f.name == clean))
        .map(|f| Some(f.id.clone()))
        .ok_or_else(|| Error::msg(format!("no folder named '{wanted}'")))
}

/// A folder name in one account: whether it exists as a folder (its ID)
/// and whether folders are nested in it.
struct FolderAt {
    account: String,
    path: String,
    id: Option<String>,
    nested: bool,
}

/// Where the folder `wanted` (a name or ID) is, among the unlocked
/// accounts. A parent that exists only through nested names counts.
fn find_folder(listing: &Listing, open: &[String], wanted: &str) -> Result<FolderAt, Error> {
    let clean = clean_folder_name(wanted);
    let mut found: Vec<FolderAt> = Vec::new();
    for account in open {
        let mine: Vec<_> = listing
            .folders
            .iter()
            .filter(|f| f.account == *account)
            .collect();
        let path = match mine.iter().find(|f| f.id == wanted) {
            Some(f) => f.name.clone(),
            None => clean.clone(),
        };
        let inside = format!("{path}/");
        let id = mine.iter().find(|f| f.name == path).map(|f| f.id.clone());
        let nested = mine.iter().any(|f| f.name.starts_with(&inside));
        if id.is_some() || nested {
            found.push(FolderAt {
                account: account.clone(),
                path,
                id,
                nested,
            });
        }
    }
    match found.len() {
        0 => Err(Error::msg(format!("no folder named '{wanted}'"))),
        1 => Ok(found.remove(0)),
        _ => Err(Error::msg(format!(
            "several accounts have a folder '{wanted}'; choose one with --account"
        ))),
    }
}

/// Whether `account` has a folder `path`, or folders nested in it.
fn folder_exists(listing: &Listing, account: &str, path: &str) -> bool {
    let inside = format!("{path}/");
    listing
        .folders
        .iter()
        .any(|f| f.account == account && (f.name == path || f.name.starts_with(&inside)))
}

pub fn folder(ctx: &Ctx, command: &FolderCmd) -> Result<(), Error> {
    let (conn, open) = reading(ctx)?;
    let listing = conn.listing()?;
    match command {
        FolderCmd::Add { name } => {
            let name = clean_folder_name(name);
            if name.is_empty() {
                return Err(Error::msg("give the folder a name"));
            }
            let [account] = open.as_slice() else {
                return Err(Error::msg(
                    "several accounts are unlocked; choose one with --account",
                ));
            };
            if listing
                .folders
                .iter()
                .any(|f| f.account == *account && f.name == name)
            {
                return Err(Error::msg(format!(
                    "a folder named '{name}' exists already"
                )));
            }
            act(
                &conn,
                account,
                Command::CreateFolder(name),
                "create the folder",
            )
        }
        FolderCmd::Rename { old, new } => {
            let at = find_folder(&listing, &open, old)?;
            let new = clean_folder_name(new);
            if new.is_empty() {
                return Err(Error::msg("give the folder a name"));
            }
            if new == at.path {
                return Ok(());
            }
            if folder_exists(&listing, &at.account, &new) {
                return Err(Error::msg(format!("a folder named '{new}' exists already")));
            }
            // As in the app: a folder with folders inside it (or one that
            // exists only through them) is renamed with everything in it.
            let command = match at.id {
                Some(id) if !at.nested => Command::RenameFolder { id, name: new },
                _ => Command::RenameFolderTree { old: at.path, new },
            };
            act(&conn, &at.account, command, "rename the folder")
        }
        FolderCmd::Remove { name } => {
            let at = find_folder(&listing, &open, name)?;
            let Some(id) = at.id else {
                return Err(Error::msg(format!(
                    "'{}' exists only through the folders inside it; remove those",
                    at.path
                )));
            };
            act(
                &conn,
                &at.account,
                Command::DeleteFolder(id),
                "delete the folder",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hushjar_daemon::daemon::{FolderSummary, OrganizationSummary};

    fn listing() -> Listing {
        let folder = |account: &str, id: &str, name: &str| FolderSummary {
            account: account.into(),
            id: id.into(),
            name: name.into(),
        };
        Listing {
            items: vec![],
            folders: vec![
                folder("a", "f1", "Work"),
                folder("a", "f2", "Work/Code"),
                folder("a", "f3", "Home/Garden"),
                folder("b", "f4", "Work"),
            ],
            organizations: vec![],
            collections: vec![],
            aliases: vec![],
        }
    }

    #[test]
    fn folders_are_found_by_name_id_and_nesting() {
        let l = listing();
        let one = vec!["a".to_string()];
        let both = vec!["a".to_string(), "b".to_string()];
        let work = find_folder(&l, &one, "Work").unwrap();
        assert_eq!((work.id.as_deref(), work.nested), (Some("f1"), true));
        let code = find_folder(&l, &one, " Work / Code ").unwrap();
        assert_eq!((code.id.as_deref(), code.nested), (Some("f2"), false));
        let home = find_folder(&l, &one, "Home").unwrap();
        assert_eq!((home.id, home.nested), (None, true));
        assert_eq!(find_folder(&l, &one, "f2").unwrap().path, "Work/Code");
        assert!(find_folder(&l, &both, "Work").is_err());
        assert!(find_folder(&l, &one, "Garden").is_err());
        assert!(folder_exists(&l, "a", "Home"));
        assert!(!folder_exists(&l, "b", "Home"));
        assert_eq!(folder_id(&l, "a", "").unwrap(), None);
        assert_eq!(folder_id(&l, "b", "Work").unwrap().as_deref(), Some("f4"));
        assert!(folder_id(&l, "b", "Home/Garden").is_err());
    }

    #[test]
    fn collections_must_be_writable() {
        let mut l = listing();
        let collection = |id: &str, name: &str, read_only: bool| CollectionSummary {
            account: "a".into(),
            id: id.into(),
            organization: "o1".into(),
            name: name.into(),
            read_only,
        };
        l.collections = vec![
            collection("c1", "Team", false),
            collection("c2", "Board", true),
            collection("c3", "Twice", false),
            collection("c4", "Twice", false),
        ];
        let ids = |names: &[&str]| -> Result<Vec<String>, Error> {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            find_collections(&l, "a", "o1", &names)
        };
        assert_eq!(ids(&["Team", "c1"]).unwrap(), ["c1"]);
        assert_eq!(ids(&["c4"]).unwrap(), ["c4"]);
        assert!(ids(&["Board"]).is_err());
        assert!(ids(&["Twice"]).is_err());
        assert!(ids(&["Nope"]).is_err());
        assert!(find_collections(&l, "a", "o2", &["c1".to_string()]).is_err());
    }

    #[test]
    fn an_organisation_is_found_from_its_collections() {
        let mut l = listing();
        let collection = |id: &str, org: &str, name: &str| CollectionSummary {
            account: "a".into(),
            id: id.into(),
            organization: org.into(),
            name: name.into(),
            read_only: false,
        };
        l.organizations = vec![
            OrganizationSummary {
                account: "a".into(),
                id: "o1".into(),
                name: "Acme".into(),
            },
            OrganizationSummary {
                account: "a".into(),
                id: "o2".into(),
                name: "Beta".into(),
            },
        ];
        l.collections = vec![
            collection("c1", "o1", "Team"),
            collection("c2", "o1", "Ops"),
            collection("c3", "o2", "Board"),
            collection("c4", "o1", "Vault"),
            collection("c5", "o2", "Vault"),
        ];
        let one = |names: &[&str]| -> Result<String, Error> {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            organization_of_collections(&l, "a", &names)
        };
        assert_eq!(one(&["Team", "Ops"]).unwrap(), "o1");
        assert_eq!(one(&["c3"]).unwrap(), "o2");
        // Two collections of the same name in two organisations: list them.
        let Err(Error::Msg(message)) = one(&["Vault"]) else {
            panic!("two organisations have a 'Vault'");
        };
        assert!(
            message.starts_with("several collections are named 'Vault'")
                && message.contains("Acme")
                && message.contains("Beta"),
            "{message}"
        );
        // Collections of two different organisations.
        let Err(Error::Msg(message)) = one(&["Ops", "c3"]) else {
            panic!("'Ops' and 'c3' are in different organisations");
        };
        assert!(message.contains("organisation"), "{message}");
        assert!(one(&["Nope"]).is_err());
        // Two of a name in one organisation still name that organisation.
        l.collections.push(collection("c6", "o1", "Team"));
        let team = ["Team".to_string()];
        assert_eq!(organization_of_collections(&l, "a", &team).unwrap(), "o1");
    }
}
