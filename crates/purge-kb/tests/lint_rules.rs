//! One accepted and one rejected sample per lint rule (docs/M4_PLAN.md §4.2 package 3).

use purge_guard::canon::GuardEnv;
use purge_guard::deny::DenyList;
use purge_kb::{BLOCKED_DOTFILES, LintError, Pack, TemplateError, lint_json};
use serde_json::{Value, json};

fn deny() -> DenyList {
    DenyList::compile(&GuardEnv::sample())
}

/// A pack that passes, with every list present.
fn base() -> Value {
    json!({
        "id": "sample-app",
        "version": 1,
        "title": "Sample App",
        "match": [{
            "program": "Sample App",
            "arp_name": "Sample App*",
            "publisher": ["Sample Vendor"],
            "signer": ["Sample Vendor Ltd"],
            "installer": ["Nsis"]
        }],
        "vendor_aliases": ["Sample Vendor"],
        "leftovers": [
            { "at": r"%APPDATA%\Sample App" },
            { "at": r"HKCU\Software\Sample Vendor\Sample App" },
            { "at": r"HKCU\Software\Sample Vendor\Sample App", "value": "LastRun" },
            { "at": r"%LOCALAPPDATA%\Sample Vendor\updates\{install_hash}" },
            { "at": r"%LOCALAPPDATA%\Sample Vendor\*\Cache" }
        ],
        "parent_if_empty": [r"%LOCALAPPDATA%\Sample Vendor"],
        "protect": [r"%APPDATA%\Sample App\Profiles"],
        "user_data": [r"%APPDATA%\Sample App\backup"],
        "file_assoc": [{ "progid_prefix": "SampleApp." }],
        "max_weight": 4
    })
}

fn run(pack: &Value) -> Result<Pack, Vec<LintError>> {
    lint_json(&pack.to_string(), &deny())
}

fn errors(pack: &Value) -> Vec<LintError> {
    match run(pack) {
        Ok(_) => panic!("accepted: {pack}"),
        Err(errors) => errors,
    }
}

fn with_leftover(at: &str) -> Value {
    let mut pack = base();
    pack["leftovers"] = json!([{ "at": at }]);
    pack
}

#[test]
fn the_base_pack_passes() {
    let pack = run(&base()).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(pack.id, "sample-app");
    assert_eq!(pack.programs(), vec!["Sample App".to_owned()]);
    assert_eq!(pack.leftovers.len(), 5);
}

// Rule 1: a raising template that resolves into a deny rule or a secrets store.

#[test]
fn a_leftover_into_a_deny_rule_is_rejected() {
    for at in [
        // kb/deny.json, [E]: the key itself.
        r"HKLM\SOFTWARE\Mozilla",
        // kb/deny.json, [S] below it.
        r"HKLM\SOFTWARE\Mozilla\NativeMessagingHosts\org.mozilla.firefox",
        // kb/deny.json, [E+A].
        r"%PROGRAMFILES%\Microsoft",
        // kb/deny.json: a CLSID reached through the {guid} placeholder.
        r"HKLM\SOFTWARE\Classes\CLSID\{guid}",
        // A built-in rule reached through the wildcard: a probe from the deny rules matches.
        r"%LOCALAPPDATA%\Microsoft\Windo*",
    ] {
        let errs = errors(&with_leftover(at));
        assert!(
            errs.iter().any(|e| matches!(
                e,
                LintError::DenyListed { .. } | LintError::SecretsStore { .. }
            )),
            "{at}: {errs:?}"
        );
    }
    // Their neighbours pass.
    for at in [
        r"HKLM\SOFTWARE\Mozilla\Mozilla Firefox",
        r"%PROGRAMFILES%\Microsoft\Sample",
        r"HKLM\SOFTWARE\Classes\SampleApp.Document",
    ] {
        run(&with_leftover(at)).unwrap_or_else(|e| panic!("{at}: {e:?}"));
    }
}

#[test]
fn a_leftover_into_a_secrets_store_is_rejected() {
    for at in [
        r"%APPDATA%\Microsoft\Credentials",
        r"%APPDATA%\Microsoft\Protect\{sid}",
        r"%LOCALAPPDATA%\Microsoft\Vau*",
        r"%APPDATA%\Microsoft\*",
    ] {
        let errs = errors(&with_leftover(at));
        assert!(
            errs.iter()
                .any(|e| matches!(e, LintError::SecretsStore { .. })
                    || matches!(e, LintError::DenyListed { .. })),
            "{at}: {errs:?}"
        );
    }
    let errs = errors(&with_leftover(r"%APPDATA%\Microsoft\Credentials"));
    assert!(
        matches!(&errs[..], [LintError::SecretsStore { rule, .. }] if rule == "fs.secrets"),
        "{errs:?}"
    );
}

#[test]
fn parent_if_empty_and_file_assoc_are_checked_too() {
    let mut pack = base();
    pack["parent_if_empty"] = json!([r"%APPDATA%\Microsoft"]);
    let errs = errors(&pack);
    assert!(
        errs.iter().any(|e| matches!(
            e,
            LintError::DenyListed { .. } | LintError::SecretsStore { .. }
        )),
        "{errs:?}"
    );

    for prefix in [
        "CLS",
        "CLSID",
        ".txt",
        "Microsoft.Sample",
        "Sample\\x",
        "Sa*",
        "ab",
    ] {
        let mut pack = base();
        pack["file_assoc"] = json!([{ "progid_prefix": prefix }]);
        let errs = errors(&pack);
        assert!(
            errs.iter()
                .any(|e| matches!(e, LintError::BadProgId { .. })),
            "{prefix}: {errs:?}"
        );
    }
}

#[test]
fn a_value_container_is_never_a_leftover_key() {
    let errs = errors(&with_leftover(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    ));
    assert!(
        errs.iter().any(|e| matches!(
            e,
            LintError::StructuralContainer { .. } | LintError::DenyListed { .. }
        )),
        "{errs:?}"
    );
}

#[test]
fn protective_rules_are_not_held_to_the_deny_list() {
    // Protecting a denied place is redundant, not dangerous: it can only lower.
    let mut pack = base();
    pack["protect"] = json!([r"%APPDATA%\Microsoft\Credentials"]);
    pack["user_data"] = json!([r"%USERPROFILE%\.ssh"]);
    run(&pack).unwrap_or_else(|e| panic!("{e:?}"));
}

// Rule 2: at most one wildcard segment, none above depth 2.

#[test]
fn wildcards_are_limited_in_number_and_depth() {
    run(&with_leftover(r"%APPDATA%\Sample Vendor\*\Logs")).unwrap();
    // A bare trailing `*` could match a folder a deny rule protects at any depth (`steamapps`).
    let errs = errors(&with_leftover(r"%APPDATA%\Sample Vendor\*"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LintError::DenyListed { rule, .. } if rule == "fs.steamapps")),
        "{errs:?}"
    );
    run(&with_leftover(r"%APPDATA%\Sample Vendor\App*\Logs")).unwrap();

    let errs = errors(&with_leftover(r"%APPDATA%\Sample Vendor\*\*"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LintError::TooManyWildcards { .. })),
        "{errs:?}"
    );
    let errs = errors(&with_leftover(r"%APPDATA%\Sample*\Logs"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LintError::WildcardTooHigh { depth: 1, .. })),
        "{errs:?}"
    );
    // The same for a protective rule.
    let mut pack = base();
    pack["user_data"] = json!([r"%APPDATA%\*"]);
    let errs = errors(&pack);
    assert!(
        errs.iter()
            .any(|e| matches!(e, LintError::WildcardTooHigh { .. })),
        "{errs:?}"
    );
}

// Rule 3: location tokens outside the whitelist.

#[test]
fn only_whitelisted_tokens_start_a_template() {
    for at in [
        r"%LOCALAPPDATA%\Sample App",
        r"%PROGRAMDATA%\Sample App",
        r"%PROGRAMFILES(X86)%\Sample App",
        r"%COMMONPROGRAMFILES%\Sample App",
        r"%PUBLIC%\Sample App",
        r"HKLM\SOFTWARE\WOW6432Node\Sample Vendor",
        r"HKCU\Software\Classes\SampleApp.Document",
    ] {
        run(&with_leftover(at)).unwrap_or_else(|e| panic!("{at}: {e:?}"));
    }
    for at in [
        r"%TEMP%\Sample App",
        r"<OTHER>\Sample App",
        r"<DRIVE:1>\Sample",
    ] {
        let errs = errors(&with_leftover(at));
        assert!(
            errs.iter()
                .any(|e| matches!(e, LintError::TokenNotAllowed { .. })),
            "{at}: {errs:?}"
        );
    }
    for at in [
        r"%WINDIR%\Sample",
        r"%SYSTEMROOT%\Sample",
        r"C:\Sample App",
        r"HKCR\SampleApp",
        r"HKU\S-1-5-18\Software\Sample",
        r"%AppData%\Sample App",
    ] {
        let errs = errors(&with_leftover(at));
        assert!(
            errs.iter().any(|e| matches!(
                e,
                LintError::Template {
                    error: TemplateError::UnknownToken(_),
                    ..
                }
            )),
            "{at}: {errs:?}"
        );
    }
}

// Rule 4: a leftovers rule naming a blocked dotfile.

#[test]
fn leftovers_never_name_a_blocked_dotfile() {
    run(&with_leftover(r"%USERPROFILE%\.sample-app")).unwrap();
    for name in BLOCKED_DOTFILES {
        for at in [
            format!(r"%USERPROFILE%\{name}"),
            format!(r"%APPDATA%\Sample App\{name}"),
            format!(r"%APPDATA%\Sample App\{}", name.to_uppercase()),
        ] {
            let errs = errors(&with_leftover(&at));
            assert!(
                errs.iter()
                    .any(|e| matches!(e, LintError::BlockedDotfile { name: n, .. } if n == &name)),
                "{at}: {errs:?}"
            );
        }
    }
    // A made-up rule that reaches one through a wildcard.
    let errs = errors(&with_leftover(r"%APPDATA%\Sample App\.s*h"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LintError::BlockedDotfile { name: ".ssh", .. })),
        "{errs:?}"
    );
    // U+212A (Kelvin sign) folds to 'k' under runtime `Segment::matches` (`to_lowercase()`), so
    // the lint must still reject `.\u{212A}ub*` as reaching `.kube`.
    let errs = errors(&with_leftover("%APPDATA%\\Sample App\\.\u{212A}ub*"));
    assert!(
        errs.iter()
            .any(|e| matches!(e, LintError::BlockedDotfile { name: ".kube", .. })),
        "{errs:?}"
    );
}

// Rule 5: unknown fields, at every level.

#[test]
fn unknown_fields_are_rejected_at_every_level() {
    let mut pack = base();
    pack["tier"] = json!("A");
    pack["match"][0]["regex"] = json!(".*");
    pack["leftovers"][0]["preselect"] = json!(true);
    pack["file_assoc"][0]["extension"] = json!(".sam");
    let errs = errors(&pack);
    let names: Vec<&str> = errs
        .iter()
        .filter_map(|e| match e {
            LintError::UnknownField { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        names,
        ["tier", "regex", "preselect", "extension"],
        "{errs:?}"
    );
}

// The plain form.

#[test]
fn the_plain_form_is_checked() {
    type Want = fn(&LintError) -> bool;
    let cases: [(&str, Value, Want); 8] = [
        ("id", json!("Sample App"), |e| {
            matches!(e, LintError::BadId(_))
        }),
        ("id", json!("-x"), |e| matches!(e, LintError::BadId(_))),
        ("version", json!(0), |e| matches!(e, LintError::BadVersion)),
        ("title", json!(""), |e| {
            matches!(e, LintError::BadText { .. })
        }),
        ("match", json!([]), |e| matches!(e, LintError::EmptyMatch)),
        ("max_weight", json!(5), |e| {
            matches!(e, LintError::MaxWeight(5))
        }),
        ("max_weight", json!(0), |e| {
            matches!(e, LintError::MaxWeight(0))
        }),
        ("vendor_aliases", json!(["ab"]), |e| {
            matches!(e, LintError::WeakPattern { .. })
        }),
    ];
    for (field, value, want) in cases {
        let mut pack = base();
        pack[field] = value.clone();
        let errs = errors(&pack);
        assert!(errs.iter().any(want), "{field}={value}: {errs:?}");
    }
    let mut pack = base();
    pack["match"][0]["arp_name"] = json!("*a*");
    let errs = errors(&pack);
    assert!(
        errs.iter()
            .any(|e| matches!(e, LintError::WeakPattern { .. })),
        "{errs:?}"
    );
    let mut pack = base();
    pack["leftovers"] = json!([{ "at": r"%APPDATA%\Sample App", "value": "x" }]);
    let errs = errors(&pack);
    assert!(
        errs.iter().any(|e| matches!(e, LintError::BadValue { .. })),
        "{errs:?}"
    );
    let mut pack = base();
    pack["leftovers"] = json!([{ "at": r"HKCU\Software\Sample App", "value": "a*" }]);
    let errs = errors(&pack);
    assert!(
        errs.iter().any(|e| matches!(e, LintError::BadValue { .. })),
        "{errs:?}"
    );
    let mut pack = base();
    pack["leftovers"] = json!(vec![json!({ "at": r"%APPDATA%\Sample App" }); 65]);
    let errs = errors(&pack);
    assert!(
        errs.iter().any(|e| matches!(e, LintError::TooManyRules(_))),
        "{errs:?}"
    );
    let errs = lint_json("not json", &deny()).unwrap_err();
    assert!(matches!(&errs[..], [LintError::Format { .. }]), "{errs:?}");
    let mut pack = base();
    pack.as_object_mut().unwrap().remove("max_weight");
    assert!(matches!(&errors(&pack)[..], [LintError::Format { .. }]));
}

#[test]
fn every_problem_is_reported_with_its_field() {
    let mut pack = base();
    pack["leftovers"] = json!([
        { "at": r"%APPDATA%\ok" },
        { "at": r"%TEMP%\x" },
        { "at": r"%APPDATA%\a\..\b" }
    ]);
    pack["max_weight"] = json!(9);
    let errs = errors(&pack);
    let text: Vec<String> = errs.iter().map(ToString::to_string).collect();
    assert!(
        text.iter().any(|t| t.starts_with("leftovers[2]:")),
        "{text:?}"
    );
    let errs = lint_json(
        &{
            let mut p = base();
            p["leftovers"] = json!([{ "at": r"%APPDATA%\ok" }, { "at": r"%TEMP%\x" }]);
            p["max_weight"] = json!(9);
            p
        }
        .to_string(),
        &deny(),
    )
    .unwrap_err();
    assert_eq!(errs.len(), 2, "{errs:?}");
    assert!(
        errs.iter()
            .any(|e| e.to_string().starts_with("leftovers[1]:"))
    );
    assert!(errs.iter().any(|e| matches!(e, LintError::MaxWeight(9))));
}

#[test]
fn an_unusable_deny_list_rejects_every_pack() {
    let broken = DenyList::compile(&GuardEnv::default());
    let errs = lint_json(&base().to_string(), &broken).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| matches!(e, LintError::DenyListUnusable(_))),
        "{errs:?}"
    );
}
