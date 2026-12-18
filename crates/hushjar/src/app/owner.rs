//! The owner of an item that is not saved yet: the account's own vault or
//! one of its organisations, and which of that organisation's collections
//! it goes in. The editor offers this for new and cloned items only; saved
//! items change owner with "Move to organisation…" (see `extras.rs`).
//!
//! The draft keeps the choice in both its shown item (`organization`,
//! `collections`, for the header path) and its core item (what is saved).

use hushjar_core::vault::{Collection, Organization};

use super::*;
use crate::{CollectionChoice, ItemExtras};

/// One entry of the owner pick list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OwnerChoice {
    /// `None` is the account's own vault.
    pub organization: Option<String>,
    pub name: String,
}

/// The collections of `organization` the user can add items to, by name.
pub(super) fn writable_collections(
    collections: &[Collection],
    organization: &str,
) -> Vec<Collection> {
    let mut list: Vec<Collection> = collections
        .iter()
        .filter(|c| c.organization_id == organization && !c.read_only)
        .cloned()
        .collect();
    list.sort_by_key(|c| c.name.to_lowercase());
    list
}

/// Who can own a new item: the account's own vault unless a policy forbids
/// personal items, then each organisation with a collection the user can
/// add to.
pub(super) fn owner_choices(
    organizations: &[Organization],
    collections: &[Collection],
    personal_allowed: bool,
) -> Vec<OwnerChoice> {
    let mut list = Vec::new();
    if personal_allowed {
        list.push(OwnerChoice {
            organization: None,
            name: "My vault".into(),
        });
    }
    list.extend(
        organizations
            .iter()
            .filter(|o| !writable_collections(collections, &o.id).is_empty())
            .map(|o| OwnerChoice {
                organization: Some(o.id.clone()),
                name: o.name.clone(),
            }),
    );
    list
}

/// Whether the editor offers a choice of owner: only when an organisation
/// is among the choices.
pub(super) fn owner_offered(choices: &[OwnerChoice]) -> bool {
    choices.iter().any(|c| c.organization.is_some())
}

/// The collections ticked when an organisation is picked: its only one, if
/// it has just one, otherwise none.
pub(super) fn default_collections(writable: &[Collection]) -> Vec<String> {
    match writable {
        [only] => vec![only.id.clone()],
        _ => vec![],
    }
}

/// Keeps a new item's owner within what may be chosen: collections it cannot
/// be added to are dropped, and an owner that is not offered gives way to
/// the first choice. Returns the owner and its collections.
pub(super) fn settle_owner(
    organization: Option<String>,
    collections: &[String],
    choices: &[OwnerChoice],
    all: &[Collection],
) -> (Option<String>, Vec<String>) {
    let offered = choices.iter().any(|c| c.organization == organization);
    let organization = if offered || choices.is_empty() {
        organization
    } else {
        choices[0].organization.clone()
    };
    let Some(org) = organization else {
        return (None, vec![]);
    };
    let writable = writable_collections(all, &org);
    let kept: Vec<String> = collections
        .iter()
        .filter(|id| writable.iter().any(|c| &c.id == *id))
        .cloned()
        .collect();
    let kept = if kept.is_empty() && !offered {
        default_collections(&writable)
    } else {
        kept
    };
    (Some(org), kept)
}

/// The collection behind a tree row key (a collection, or an item listed
/// under one), for the default owner of a new item.
pub(super) fn row_collection(key: &str) -> Option<&str> {
    let (_, rest) = key.split_once("/c/")?;
    rest.split('/').next().filter(|id| !id.is_empty())
}

/// Whether a new item with this owner can be saved: an organisation item
/// needs at least one collection.
pub(super) fn owner_complete(organization: Option<&str>, collections: &[String]) -> bool {
    organization.is_none() || !collections.is_empty()
}

impl State {
    /// The owners a new item of `account` may have.
    pub(super) fn owner_choices(&self, account: usize) -> Vec<OwnerChoice> {
        let Some(vault) = self.accounts.get(account).and_then(|a| a.vault.as_ref()) else {
            return vec![];
        };
        let personal = !policies(self, account).is_some_and(|p| p.personal_ownership_disabled);
        owner_choices(&vault.organizations, &vault.collections, personal)
    }

    fn account_collections(&self, account: usize) -> &[Collection] {
        self.accounts
            .get(account)
            .and_then(|a| a.vault.as_ref())
            .map_or(&[][..], |v| &v.collections)
    }

    /// The draft being edited when it is a new item.
    fn new_draft(&self) -> Option<&Draft> {
        self.draft
            .as_ref()
            .filter(|d| d.is_new && self.editing_shown())
    }
}

impl Draft {
    /// Sets the owner of a new item, in what is shown and what is saved.
    fn set_owner(&mut self, organization: Option<String>, collections: Vec<String>) {
        self.item.organization = organization.clone();
        self.item.collections = collections.clone();
        self.core.organization_id = organization;
        self.core.collection_ids = collections;
    }
}

/// Brings a new draft's owner within the choices, for drafts made from
/// something else (a clone keeps the original's owner and collections).
pub(super) fn settle_draft_owner(state: &mut State) {
    let Some(d) = state.draft.as_ref().filter(|d| d.is_new) else {
        return;
    };
    let choices = state.owner_choices(d.account);
    let (org, collections) = settle_owner(
        d.core.organization_id.clone(),
        &d.core.collection_ids,
        &choices,
        state.account_collections(d.account),
    );
    if let Some(d) = state.draft.as_mut() {
        d.set_owner(org, collections);
    }
}

/// Whether saving the draft must wait for a collection to be ticked. Marks
/// the editor so it says so.
pub(super) fn refuse_incomplete_owner(state: &mut State) -> bool {
    let incomplete = state.draft.as_ref().is_some_and(|d| {
        d.is_new && !owner_complete(d.core.organization_id.as_deref(), &d.core.collection_ids)
    });
    state.extras.owner_error = incomplete;
    incomplete
}

/// Fills the owner rows of the editor.
pub(super) fn render_owner(data: &ItemExtras, state: &State) {
    let Some(d) = state.new_draft() else {
        data.set_owner_visible(false);
        data.set_owner_organization(false);
        data.set_owner_collections(ModelRc::new(VecModel::from(vec![])));
        data.set_owner_error(false);
        return;
    };
    let choices = state.owner_choices(d.account);
    let org = d.core.organization_id.clone();
    data.set_owner_visible(owner_offered(&choices));
    data.set_owners(ModelRc::new(VecModel::from(
        choices.iter().map(|c| s(&c.name)).collect::<Vec<_>>(),
    )));
    data.set_owner_index(
        choices
            .iter()
            .position(|c| c.organization == org)
            .unwrap_or(0) as i32,
    );
    data.set_owner_organization(org.is_some());
    let rows: Vec<CollectionChoice> = org
        .as_deref()
        .map(|o| writable_collections(state.account_collections(d.account), o))
        .unwrap_or_default()
        .iter()
        .map(|c| CollectionChoice {
            name: s(&c.name),
            checked: d.core.collection_ids.contains(&c.id),
        })
        .collect();
    data.set_owner_collections(ModelRc::new(VecModel::from(rows)));
    data.set_owner_error(
        state.extras.owner_error && !owner_complete(org.as_deref(), &d.core.collection_ids),
    );
}

fn redraw(win: &AppWindow, st: &Shared) {
    render_owner(&win.global::<ItemExtras>(), &st.borrow());
    render_header(win, st);
}

/// The editor's owner pick list.
pub(super) fn pick_owner(win: &AppWindow, st: &Shared, index: i32) {
    {
        let mut state = st.borrow_mut();
        let Some(d) = state.new_draft() else { return };
        let account = d.account;
        let current = d.core.organization_id.clone();
        let Some(choice) = state
            .owner_choices(account)
            .into_iter()
            .nth(index.max(0) as usize)
        else {
            return;
        };
        if choice.organization == current {
            return;
        }
        let collections = choice
            .organization
            .as_deref()
            .map(|o| {
                default_collections(&writable_collections(state.account_collections(account), o))
            })
            .unwrap_or_default();
        if let Some(d) = state.draft.as_mut() {
            d.set_owner(choice.organization, collections);
        }
    }
    redraw(win, st);
}

/// A collection switch in the editor's owner rows.
pub(super) fn toggle_owner_collection(win: &AppWindow, st: &Shared, index: i32, on: bool) {
    {
        let mut state = st.borrow_mut();
        let Some(d) = state.new_draft() else { return };
        let Some(org) = d.core.organization_id.clone() else {
            return;
        };
        let Some(id) = writable_collections(state.account_collections(d.account), &org)
            .get(index.max(0) as usize)
            .map(|c| c.id.clone())
        else {
            return;
        };
        let Some(d) = state.draft.as_mut() else {
            return;
        };
        let mut collections = d.core.collection_ids.clone();
        collections.retain(|c| *c != id);
        if on {
            collections.push(id);
        }
        d.set_owner(Some(org), collections);
    }
    redraw(win, st);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org(id: &str, name: &str) -> Organization {
        Organization {
            id: id.into(),
            name: name.into(),
        }
    }

    fn collection(id: &str, org: &str, name: &str, read_only: bool) -> Collection {
        Collection {
            id: id.into(),
            organization_id: org.into(),
            name: name.into(),
            read_only,
        }
    }

    fn sample() -> (Vec<Organization>, Vec<Collection>) {
        (
            vec![org("o1", "Acme"), org("o2", "Readers"), org("o3", "Solo")],
            vec![
                collection("c2", "o1", "Engineering/Backend", false),
                collection("c1", "o1", "Engineering", false),
                collection("c3", "o1", "Board", true),
                collection("c4", "o2", "Library", true),
                collection("c5", "o3", "Only", false),
            ],
        )
    }

    fn names(choices: &[OwnerChoice]) -> Vec<&str> {
        choices.iter().map(|c| c.name.as_str()).collect()
    }

    #[test]
    fn choices_are_my_vault_then_organisations_one_can_add_to() {
        let (orgs, cols) = sample();
        let choices = owner_choices(&orgs, &cols, true);
        assert_eq!(names(&choices), ["My vault", "Acme", "Solo"]);
        assert_eq!(choices[0].organization, None);
        assert_eq!(choices[1].organization.as_deref(), Some("o1"));
        assert!(owner_offered(&choices));
    }

    #[test]
    fn a_policy_against_personal_items_leaves_out_my_vault() {
        let (orgs, cols) = sample();
        assert_eq!(names(&owner_choices(&orgs, &cols, false)), ["Acme", "Solo"]);
    }

    #[test]
    fn nothing_is_offered_without_organisations() {
        let choices = owner_choices(&[], &[], true);
        assert_eq!(names(&choices), ["My vault"]);
        assert!(!owner_offered(&choices));
        // Organisations whose collections are all read-only count as none.
        let (orgs, cols) = sample();
        assert!(!owner_offered(&owner_choices(&orgs[1..2], &cols, true)));
    }

    #[test]
    fn writable_collections_are_sorted_with_nested_names_kept_whole() {
        let (_, cols) = sample();
        let list: Vec<String> = writable_collections(&cols, "o1")
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(list, ["Engineering", "Engineering/Backend"]);
    }

    #[test]
    fn picking_an_organisation_ticks_its_only_collection() {
        let (_, cols) = sample();
        assert!(default_collections(&writable_collections(&cols, "o1")).is_empty());
        assert_eq!(
            default_collections(&writable_collections(&cols, "o3")),
            ["c5"]
        );
    }

    #[test]
    fn the_selected_collection_row_gives_the_default_collection() {
        assert_eq!(row_collection("acc/c/c1"), Some("c1"));
        assert_eq!(row_collection("acc/c/c1/i/item-9"), Some("c1"));
        assert_eq!(row_collection("acc/f/work"), None);
        assert_eq!(row_collection("acc/o/Acme"), None);
        assert_eq!(row_collection("acc/my"), None);
    }

    #[test]
    fn an_organisation_item_needs_a_collection() {
        assert!(owner_complete(None, &[]));
        assert!(!owner_complete(Some("o1"), &[]));
        assert!(owner_complete(Some("o1"), &["c1".into()]));
    }

    #[test]
    fn settling_keeps_a_valid_owner_and_drops_read_only_collections() {
        let (orgs, cols) = sample();
        let choices = owner_choices(&orgs, &cols, true);
        // A collection row default: kept as it is.
        assert_eq!(
            settle_owner(Some("o1".into()), &["c2".into()], &choices, &cols),
            (Some("o1".into()), vec!["c2".to_string()])
        );
        // A clone from a read-only and a writable collection keeps the second.
        assert_eq!(
            settle_owner(
                Some("o1".into()),
                &["c3".into(), "c1".into()],
                &choices,
                &cols
            ),
            (Some("o1".into()), vec!["c1".to_string()])
        );
        // Personal stays personal.
        assert_eq!(settle_owner(None, &[], &choices, &cols), (None, vec![]));
    }

    #[test]
    fn settling_moves_an_owner_one_cannot_add_to() {
        let (orgs, cols) = sample();
        let choices = owner_choices(&orgs, &cols, true);
        // A clone of an item from an organisation with only read-only
        // collections goes to the first choice, the own vault.
        assert_eq!(
            settle_owner(Some("o2".into()), &["c4".into()], &choices, &cols),
            (None, vec![])
        );
        // Without personal items, to the first organisation; it has two
        // collections, so none is ticked.
        let strict = owner_choices(&orgs, &cols, false);
        assert_eq!(
            settle_owner(Some("o2".into()), &["c4".into()], &strict, &cols),
            (Some("o1".into()), vec![])
        );
        // A personal clone under the policy goes to the organisation too.
        let only_solo = owner_choices(&orgs[2..], &cols, false);
        assert_eq!(
            settle_owner(None, &[], &only_solo, &cols),
            (Some("o3".into()), vec!["c5".to_string()])
        );
    }
}
