//! Scanner SYS-NETWORK (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-X): network records a VPN or virtual
//! network app leaves behind. **Report-only** (I7, "network profiles"): Windows and the network stack
//! own these records; deleting one can disconnect the machine or lose a network's settings, so they are
//! listed for the user to look at and never removed by Purge.
//!
//! # What is looked at
//!
//! The direct entries of five lists (each listed once, each entry's values read once):
//!
//! - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\<GUID>`: a network
//!   profile, named by its `ProfileName` and `Description`;
//! - `...\NetworkList\Signatures\Managed\<hex>` and `...\Unmanaged\<hex>`: the signature that ties a
//!   network to its profile, named by its `Description`;
//! - `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\<rule>`: a Name
//!   Resolution Policy Table rule, named by its `DisplayName` and `Comment`; and the same rules set by
//!   policy below `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig` (such a row
//!   says it is managed by policy);
//! - `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\<NNNN>`: a
//!   network adapter's driver instance, named by its `DriverDesc`.
//!
//! An entry is the app's when one of its naming values (a `REG_SZ` of at most [`MAX_TEXT`] characters)
//! is the app's full name (`ExactFullName`, Tier B) or is its name with at most its vendor's words
//! around it (`NameTokenExact`, Tier C: `Vendor Tunnelvision`, not `Tunnelvision Tunnel Bridge`); a
//! short name never matches. A vendor's name alone is not used: a vendor makes many adapters and
//! networks. An entry whose name is not of its list's shape (a GUID, hex digits,
//! four digits, or a plain rule name) is not looked at.
//!
//! # What a candidate says
//!
//! `Target::RegKey` (the entry), **`Action::ReportOnly`**, `Category::System`, the common blockers,
//! and a `note` (and `managed = policy` for a policy rule) in every piece of its evidence. Never in a
//! plan. The five lists are structural (`purge_guard::containers::M4_VALUE_CONTAINERS`) and never
//! candidates.
//!
//! # Unknowns
//!
//! A list that cannot be read (anything but "not found"), or holds more than [`MAX_ENTRIES`] entries,
//! gives nothing and one scan warning; an entry that cannot be read gives nothing.

use purge_guard::prefix;
use purge_model::{Action, Candidate, Category, Target};
use purge_source::types::SourceError;

use crate::com_class::warn_unread;
use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::emit;
use crate::fs_prefetch::plain_name;
use crate::reg_exekeyed::is_guid;
use crate::sys_defender::note;

/// The scanner's catalog id.
pub const ID: &str = "SYS-NETWORK";

/// The most entries of one list looked at; a longer list is not looked at at all.
pub const MAX_ENTRIES: usize = 4096;

/// The longest naming text read.
pub const MAX_TEXT: usize = 256;

/// The network profiles.
pub const PROFILES: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles";
/// The signatures of managed networks.
pub const SIGNATURES_MANAGED: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed";
/// The signatures of unmanaged networks.
pub const SIGNATURES_UNMANAGED: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged";
/// The local NRPT rules.
pub const NRPT: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// The NRPT rules set by policy.
pub const NRPT_POLICY: &str =
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
/// The network adapters' driver instances.
pub const NET_CLASS: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

/// The detail fact a policy-managed row carries.
pub const MANAGED_KEY: &str = "managed";
/// See [`MANAGED_KEY`].
pub const MANAGED_VALUE: &str = "policy";

/// The shape of an entry's name in a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// A GUID, braced.
    Guid,
    /// Hex digits.
    Hex,
    /// A plain name (an NRPT rule: a GUID, or a name a tool chose).
    Plain,
    /// Four decimal digits (`0007`).
    Instance,
}

/// One list: its key, the shape of its entries, the values that name an entry, whether it is set by
/// policy, and the note its rows carry.
struct List {
    key: &'static str,
    shape: Shape,
    names: &'static [&'static str],
    policy: bool,
    note: &'static str,
}

const LISTS: [List; 6] = [
    List {
        key: PROFILES,
        shape: Shape::Guid,
        names: &["ProfileName", "Description"],
        policy: false,
        note: "A network profile the removed app's network left: Windows forgets it in Settings > \
               Network & internet (Manage known networks)",
    },
    List {
        key: SIGNATURES_MANAGED,
        shape: Shape::Hex,
        names: &["Description"],
        policy: false,
        note: "The signature of a network the removed app's network left; Windows keeps it with \
               its network profile",
    },
    List {
        key: SIGNATURES_UNMANAGED,
        shape: Shape::Hex,
        names: &["Description"],
        policy: false,
        note: "The signature of a network the removed app's network left; Windows keeps it with \
               its network profile",
    },
    List {
        key: NRPT,
        shape: Shape::Plain,
        names: &["DisplayName", "Comment"],
        policy: false,
        note: "A DNS rule (Name Resolution Policy Table) the removed app added: remove it with \
               Remove-DnsClientNrptRule if it still sends names to the app's servers",
    },
    List {
        key: NRPT_POLICY,
        shape: Shape::Plain,
        names: &["DisplayName", "Comment"],
        policy: true,
        note: "A DNS rule (Name Resolution Policy Table) managed by policy: only your \
               organisation's administrator can remove it",
    },
    List {
        key: NET_CLASS,
        shape: Shape::Instance,
        names: &["DriverDesc"],
        policy: false,
        note: "A network adapter driver of the removed app: remove the adapter in Device Manager",
    },
];

/// What the scanner reads: the five lists and their entries' values.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles",
        Some(1),
    ),
    RootSpec::reg(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed",
        Some(1),
    ),
    RootSpec::reg(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged",
        Some(1),
    ),
    RootSpec::reg(
        r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
        Some(1),
    ),
    RootSpec::reg(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
        Some(1),
    ),
    RootSpec::reg(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}",
        Some(1),
    ),
];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged",
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}",
];

/// The SYS-NETWORK scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SysNetwork;

impl Scanner for SysNetwork {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn value_containers(&self) -> &[&'static str] {
        VALUE_CONTAINERS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, app: &AppIdentityView) -> Vec<Candidate> {
        if app.identity.names().is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for list in &LISTS {
            let entries = match ctx.reg.subkeys(list.key) {
                Ok(entries) => entries,
                Err(SourceError::NotFound) => continue,
                Err(e) => {
                    warn_unread(ctx, ID, list.key, &e);
                    continue;
                }
            };
            if entries.len() > MAX_ENTRIES {
                ctx.ext.warn(
                    ID,
                    format!(
                        "{}: more than {MAX_ENTRIES} entries; none of them is looked at",
                        list.key
                    ),
                );
                continue;
            }
            for entry in entries {
                if !shaped(list.shape, &entry) {
                    continue;
                }
                let key = format!(r"{}\{entry}", list.key);
                let Ok(values) = ctx.reg.values(&key) else {
                    continue;
                };
                let texts: Vec<String> = values
                    .iter()
                    .filter(|v| list.names.iter().any(|n| prefix::eq_ci(n, &v.name)))
                    .filter(|v| v.data.is_complete() && !v.data.has_text_after_nul())
                    .filter_map(|v| v.data.sz())
                    .filter(|text| text.chars().count() <= MAX_TEXT)
                    .collect();
                let mut b = ctx.candidate(
                    ID,
                    Target::RegKey { path: key.clone() },
                    Action::ReportOnly,
                    Category::System,
                );
                let mut added = false;
                for text in texts.iter().map(|t| t.trim()) {
                    if text.is_empty() || text.chars().any(char::is_control) {
                        continue;
                    }
                    let m = app
                        .identity
                        .matches_full_name(text)
                        .or_else(|| app.identity.matches_name(text));
                    if let Some(m) = m
                        && b.name_match(&m)
                    {
                        added = true;
                        break;
                    }
                }
                if !added {
                    continue;
                }
                b.common_blockers();
                let mut notes = vec![("action", "report"), ("note", list.note)];
                if list.policy {
                    notes.push((MANAGED_KEY, MANAGED_VALUE));
                }
                let mut sealed = Vec::new();
                emit(&mut sealed, b);
                for mut candidate in sealed {
                    note(&mut candidate, &notes);
                    out.push(candidate);
                }
            }
        }
        out
    }
}

/// Whether an entry's name has its list's shape.
fn shaped(shape: Shape, name: &str) -> bool {
    match shape {
        Shape::Guid => name.starts_with('{') && is_guid(name),
        Shape::Hex => {
            !name.is_empty() && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_hexdigit())
        }
        Shape::Plain => {
            plain_name(name) && name.chars().count() <= 128 && !name.starts_with([' ', '.'])
        }
        Shape::Instance => name.len() == 4 && name.bytes().all(|b| b.is_ascii_digit()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed_and_the_lists_are_guard_containers() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
        for container in VALUE_CONTAINERS {
            assert!(
                purge_guard::containers::M4_VALUE_CONTAINERS.contains(container),
                "{container}"
            );
            assert!(ROOTS.iter().any(|r| r.pattern == *container), "{container}");
        }
        for list in &LISTS {
            assert!(VALUE_CONTAINERS.contains(&list.key), "{}", list.key);
        }
    }

    #[test]
    fn entry_shapes() {
        assert!(shaped(
            Shape::Guid,
            "{A1B2C3D4-0000-4000-8000-00000000A001}"
        ));
        assert!(!shaped(Shape::Guid, "A1B2C3D4-0000-4000-8000-00000000A001"));
        assert!(shaped(Shape::Hex, "010103000F0000F0080000000F0000F0"));
        assert!(!shaped(Shape::Hex, "01g1"));
        assert!(shaped(Shape::Instance, "0007"));
        assert!(!shaped(Shape::Instance, "Properties"));
        assert!(!shaped(Shape::Instance, "007"));
        assert!(shaped(Shape::Plain, "{0f3c-rule}"));
        for bad in ["..", " lead", "a\\b", "bell\u{7}", ""] {
            assert!(!shaped(Shape::Plain, bad), "{bad:?}");
        }
        assert!(!shaped(Shape::Plain, &"x".repeat(129)));
    }
}
