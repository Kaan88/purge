//! Rule T10 of `check-deps` (docs/M5_PLAN.md §3, invariant T10): only the broker can trace.
//!
//! - **The `etw` feature.** Only purge-broker asks for `purge-win/etw` (as a dependency feature,
//!   normal or dev, or through a feature of its own), and no other purge-win feature turns `etw` on,
//!   `default` included. That keeps the ETW session code out of every binary but the elevated broker.
//! - **purge-trace.** Under any feature, as any kind of dependency, the only package that depends on
//!   purge-trace is purge-broker (and since nothing depends on the broker, rule 4d, purge-trace is in no
//!   tree but the broker's). That is read from `cargo tree -i` and, so that leaving purge-trace out of
//!   the workspace hides nothing, from every member's manifest too; purge-trace missing from the
//!   workspace is itself a violation. purge-trace's own tree, under all its features and with dev
//!   edges, has no purge-win and no Windows API crate, so the parser of untrusted event bytes cannot
//!   reach a Win32 call.
//! - **No new outside crate** in the broker: rule 6 with [`super::BROKER_OUTSIDE`] unchanged.

use std::collections::BTreeSet;

use super::{BROKER, Member, WIN, expect_root, names};

/// The pure trace crate (M5-PARSE fills it).
pub(super) const TRACE: &str = "purge-trace";
/// purge-win's feature with the ETW session code (M5-ETW adds it).
pub(super) const ETW: &str = "etw";
/// The packages that may ask for `purge-win/etw`.
pub(super) const ETW_ASKERS: [&str; 1] = [BROKER];
/// Crates that call Win32, none of which purge-trace's tree may hold.
pub(super) const WIN32_CRATES: [&str; 5] =
    [WIN, "windows-sys", "windows", "windows-core", "winapi"];

/// Violations of T10 that need no `cargo tree`: purge-trace is a member, and no member but purge-broker
/// names it as a dependency of any kind (so a member that depends on a purge-trace left out of the
/// workspace is still caught).
pub(super) fn member_violations(members: &[Member]) -> Vec<String> {
    let mut out = Vec::new();
    if !members.iter().any(|m| m.name == TRACE) {
        out.push(format!(
            "{TRACE} is not a workspace member; T10 is checked on the workspace's own crate"
        ));
    }
    for m in members
        .iter()
        .filter(|m| m.name != BROKER && m.name != TRACE)
    {
        if m.deps.iter().any(|d| d.name == TRACE) {
            out.push(format!(
                "{}'s manifest depends on {TRACE}; only {BROKER} may",
                m.name
            ));
        }
    }
    out
}

/// Violations of T10 in purge-trace's own tree (`cargo tree -p purge-trace --all-features -f "{p}"`
/// with dev edges): no Win32 crate anywhere in it.
pub(super) fn tree_violations(tree: &str) -> Vec<String> {
    let mut out = Vec::new();
    if expect_root(tree, TRACE, "-p purge-trace", &mut out) {
        let found: BTreeSet<&str> = names(tree).into_iter().skip(1).collect();
        for name in found.into_iter().filter(|n| WIN32_CRATES.contains(n)) {
            out.push(format!(
                "{TRACE}'s tree holds {name}; the parser of event bytes reaches no Win32 call"
            ));
        }
    }
    out
}

/// Violations of T10 in the members' manifests: who asks for `purge-win/etw`, which purge-win features
/// turn it on, and whether purge-trace depends on purge-win.
pub(super) fn manifest_violations(members: &[Member]) -> Vec<String> {
    let mut out = Vec::new();
    for m in members {
        if m.name == WIN {
            for (feature, implied) in &m.features {
                if feature != ETW && implied.iter().any(|x| x == ETW) {
                    out.push(format!("purge-win feature `{feature}` turns on `{ETW}`"));
                }
            }
        }
        if m.name == TRACE {
            for d in m.deps.iter().filter(|d| d.name == WIN) {
                let kind = if d.dev { " as a dev-dependency" } else { "" };
                out.push(format!(
                    "{TRACE} depends on {WIN}{kind}; the parser of event bytes reaches no Win32 call"
                ));
            }
        }
        let win_keys: BTreeSet<&str> = m
            .deps
            .iter()
            .filter(|d| d.name == WIN)
            .map(|d| d.key.as_str())
            .collect();
        let asks = m
            .deps
            .iter()
            .any(|d| d.name == WIN && d.features.iter().any(|f| f == ETW))
            || m.features.values().flatten().any(|implied| {
                implied.split_once('/').is_some_and(|(key, feature)| {
                    feature == ETW && win_keys.contains(key.trim_end_matches('?'))
                })
            });
        if asks && !ETW_ASKERS.contains(&m.name.as_str()) {
            out.push(format!(
                "{} asks for purge-win/{ETW}; only {} may",
                m.name,
                ETW_ASKERS.join(" and ")
            ));
        }
    }
    out
}

/// Violations of T10 in `dependents`: `cargo tree --workspace --all-features -i purge-trace --depth 1
/// -f "{p}"` with dev edges. Every package but purge-trace itself must be purge-broker.
pub(super) fn dependents_violations(dependents: &str) -> Vec<String> {
    let mut out = Vec::new();
    if expect_root(dependents, TRACE, "-i purge-trace", &mut out) {
        let deps: BTreeSet<&str> = names(dependents).into_iter().skip(1).collect();
        for name in deps.into_iter().filter(|name| *name != BROKER) {
            out.push(format!(
                "{name} depends on {TRACE}; only {BROKER} may (under any feature, as any kind of \
                 dependency)"
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{Dep, ENGINE, EXEC, MCP};
    use super::*;

    fn member(name: &str, deps: &[(&str, bool, &[&str])], features: &[(&str, &[&str])]) -> Member {
        Member {
            name: name.to_owned(),
            features: features
                .iter()
                .map(|(f, implied)| {
                    (
                        (*f).to_owned(),
                        implied.iter().map(|s| (*s).to_owned()).collect(),
                    )
                })
                .collect(),
            deps: deps
                .iter()
                .map(|(dep, dev, features)| Dep {
                    name: (*dep).to_owned(),
                    key: (*dep).to_owned(),
                    dev: *dev,
                    features: features.iter().map(|s| (*s).to_owned()).collect(),
                    optional: false,
                })
                .collect(),
            ..Member::default()
        }
    }

    fn listing(names: &[&str]) -> String {
        names
            .iter()
            .map(|name| format!("{name} v0.1.0 (C:\\x\\{name})\n"))
            .collect()
    }

    /// The shape M5-ETW and M5-BROKER will give the workspace passes, and so does today's (no `etw`
    /// feature, nobody depending on purge-trace).
    #[test]
    fn a_member_naming_purge_trace_and_a_missing_purge_trace_are_violations() {
        let broker = || member(BROKER, &[(TRACE, false, &[])], &[]);
        let trace = || member(TRACE, &[], &[]);
        let engine = || member(ENGINE, &[(TRACE, true, &[])], &[]);
        assert!(member_violations(&[broker(), trace()]).is_empty());
        assert_eq!(
            member_violations(&[broker(), trace(), engine()]),
            vec![format!(
                "{ENGINE}'s manifest depends on {TRACE}; only {BROKER} may"
            )]
        );
        // purge-trace left out of the workspace: both the absence and the dependent are found.
        assert_eq!(
            member_violations(&[broker(), engine()]),
            vec![
                format!(
                    "{TRACE} is not a workspace member; T10 is checked on the workspace's own crate"
                ),
                format!("{ENGINE}'s manifest depends on {TRACE}; only {BROKER} may"),
            ]
        );
    }

    #[test]
    fn purge_traces_tree_holds_no_win32_crate() {
        assert!(tree_violations(&listing(&[TRACE, "serde", "serde_derive"])).is_empty());
        assert_eq!(
            tree_violations(&listing(&[TRACE, "helper", "windows-sys", WIN])),
            vec![
                format!(
                    "{TRACE}'s tree holds purge-win; the parser of event bytes reaches no Win32 call"
                ),
                format!(
                    "{TRACE}'s tree holds windows-sys; the parser of event bytes reaches no Win32 call"
                ),
            ]
        );
        assert!(!tree_violations(&listing(&["other", TRACE])).is_empty());
    }

    #[test]
    fn rule_t10_passes_on_the_planned_shape() {
        let planned = [
            member(
                WIN,
                &[],
                &[
                    ("default", &["read"]),
                    ("read", &[]),
                    ("write", &["read"]),
                    (ETW, &["read"]),
                ],
            ),
            member(
                BROKER,
                &[(WIN, false, &["write", ETW]), (TRACE, false, &[])],
                &[],
            ),
            member(TRACE, &[("purge-model", false, &[])], &[]),
            member(ENGINE, &[(WIN, false, &["read"])], &[]),
        ];
        assert_eq!(manifest_violations(&planned), Vec::<String>::new());
        assert!(dependents_violations(&listing(&[TRACE])).is_empty());
        assert!(dependents_violations(&listing(&[TRACE, BROKER])).is_empty());
    }

    /// Every way the plan's T10 can break is named: another package asks for `etw` (normal, dev, through
    /// a feature, renamed), a purge-win feature turns it on, purge-trace links purge-win, another
    /// package depends on purge-trace.
    #[test]
    fn rule_t10_fails_on_each_way_it_can_break() {
        let bad = [
            member(
                WIN,
                &[],
                &[("default", &["read", ETW]), ("all", &["write", ETW])],
            ),
            member(ENGINE, &[(WIN, false, &["read", ETW])], &[]),
            member(EXEC, &[(WIN, true, &[ETW])], &[]),
            member(MCP, &[(WIN, false, &[])], &[("trace", &["purge-win?/etw"])]),
            member(TRACE, &[(WIN, false, &[]), (WIN, true, &["read"])], &[]),
        ];
        assert_eq!(
            manifest_violations(&bad),
            [
                "purge-win feature `all` turns on `etw`",
                "purge-win feature `default` turns on `etw`",
                "purge-engine asks for purge-win/etw; only purge-broker may",
                "purge-exec asks for purge-win/etw; only purge-broker may",
                "purge-mcp asks for purge-win/etw; only purge-broker may",
                "purge-trace depends on purge-win; the parser of event bytes reaches no Win32 call",
                "purge-trace depends on purge-win as a dev-dependency; the parser of event bytes \
                 reaches no Win32 call",
            ]
        );
        // A renamed dependency is found by its key.
        let mut renamed = member("purge-x", &[(WIN, false, &[])], &[("f", &["win/etw"])]);
        renamed.deps[0].key = "win".to_owned();
        assert_eq!(
            manifest_violations(&[renamed]),
            ["purge-x asks for purge-win/etw; only purge-broker may"]
        );
        // A feature named like it on another crate is not purge-win's.
        let other = member("purge-y", &[("purge-z", false, &[ETW])], &[]);
        assert!(manifest_violations(&[other]).is_empty());

        assert_eq!(
            dependents_violations(&listing(&[TRACE, BROKER, "purge-scan", ENGINE])),
            [
                "purge-engine depends on purge-trace; only purge-broker may (under any feature, as \
                 any kind of dependency)",
                "purge-scan depends on purge-trace; only purge-broker may (under any feature, as \
                 any kind of dependency)",
            ]
        );
        assert_eq!(dependents_violations("").len(), 1);
        assert_eq!(dependents_violations(&listing(&[BROKER, TRACE])).len(), 1);
    }
}
