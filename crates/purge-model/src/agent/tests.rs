//! Tests of the agent contract: forms and caps, the place tokens against a `RedactEnv`, the canary
//! (A7) and the golden views of two fixture scans.

use serde_json::{Value, json};

use super::*;
use crate::{
    Action, AdviceItem, AdviceReason, AdviceSchema, AdviceVerdict, AppRef, BaselineTrust, Blocker,
    Candidate, CandidateId, Decision, Evidence, Facts, Origin, PlaceKind, ResidueBaselineView,
    ResidueDoc, ResidueItem, ResidueOwner, ResidueSchema, ResidueWritten, Reversibility,
    SourceTrust, Target,
};

// -----------------------------------------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------------------------------------

fn cand(
    n: u64,
    target: Target,
    band: Band,
    preselected: bool,
    blockers: Vec<Blocker>,
) -> Candidate {
    Candidate {
        id: CandidateId(format!("c-{n:016x}")),
        target,
        action: Action::Quarantine,
        owner: AppRef {
            program_id: "HKLM|64|Acme Notes".parse().unwrap(),
            display_name: "Acme Notes".into(),
        },
        origin: Origin::Scanner,
        scanner: "TEST".into(),
        category: Category::AppData,
        evidence: Vec::new(),
        blockers,
        harm: Harm::Low,
        reversibility: Reversibility::Full,
        children: Vec::new(),
        size_bytes: None,
        child_count: None,
        path_kind: None,
        decision: Some(Decision {
            band,
            preselected,
            score: 1,
            preselection_reasons: Vec::new(),
            explanation: "because".into(),
        }),
        item_fp: None,
        object_fp: None,
        display_name: None,
        owner_program: None,
    }
}

fn path(p: &str) -> Target {
    Target::Path { path: p.into() }
}

fn key(p: &str) -> Target {
    Target::RegKey { path: p.into() }
}

fn head(name: &str) -> ViewHead {
    ViewHead {
        scan_id: "s-0123456789abcdef".into(),
        rev: 1,
        app: AppFacts {
            name: name.into(),
            publisher: Some("Acme".into()),
            version: Some("1.2.3".into()),
            installer: InstallerKind::Inno,
        },
    }
}

fn small_view() -> AgentView {
    let env = RedactEnv::sample();
    let candidates = vec![
        cand(
            1,
            path(r"C:\Users\tester\AppData\Roaming\Acme"),
            Band::Safe,
            true,
            vec![],
        ),
        cand(
            2,
            key(r"HKLM\SOFTWARE\Acme"),
            Band::Likely,
            false,
            vec![Blocker::ReferencedByOtherApp {
                app: "Acme Mail".into(),
            }],
        ),
        cand(
            3,
            path(r"C:\Program Files\Acme"),
            Band::Blocked,
            false,
            vec![Blocker::InUse, Blocker::NotGone],
        ),
    ];
    view(&head("Acme Notes"), &candidates, None, &env).0
}

fn round_trip<T: Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug>(value: &T) {
    let text = serde_json::to_string(value).unwrap();
    let back: T = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
    assert_eq!(&back, value);
}

/// Every object position of a JSON value.
fn objects(value: &Value, at: &mut Vec<Value>, out: &mut Vec<Vec<Value>>) {
    match value {
        Value::Object(map) => {
            out.push(at.clone());
            for (k, v) in map {
                at.push(json!(k));
                objects(v, at, out);
                at.pop();
            }
        }
        Value::Array(list) => {
            for (i, v) in list.iter().enumerate() {
                at.push(json!(i));
                objects(v, at, out);
                at.pop();
            }
        }
        _ => {}
    }
}

fn at_mut<'a>(value: &'a mut Value, path: &[Value]) -> &'a mut Value {
    path.iter().fold(value, |node, step| match step {
        Value::String(k) => &mut node[k.as_str()],
        Value::Number(i) => &mut node[usize::try_from(i.as_u64().unwrap()).unwrap()],
        _ => unreachable!(),
    })
}

/// Every object of `value` given one unknown member is refused as `T`.
fn refuses_unknown_members<T: serde::de::DeserializeOwned>(value: &Value, what: &str) {
    let mut found = Vec::new();
    objects(value, &mut Vec::new(), &mut found);
    assert!(!found.is_empty());
    for object in found {
        let mut mutated = value.clone();
        at_mut(&mut mutated, &object)["content"] = json!("x");
        assert!(
            serde_json::from_value::<T>(mutated.clone()).is_err(),
            "{what} took {mutated}"
        );
    }
}

fn probe(id: u8, kind: ProbeKind, base: PlaceToken, rest: &[&str]) -> Probe {
    Probe {
        id,
        kind,
        base: ProbeBase::new(base).unwrap(),
        rest: rest.iter().map(|s| s.parse().unwrap()).collect(),
        reason: ProbeReason::NamedAfterApp,
    }
}

fn probe_doc(probes: Vec<Probe>) -> ProbeDoc {
    ProbeDoc {
        schema: ProbeSchema,
        scan_id: "s-0123456789abcdef".into(),
        model: "test-model".into(),
        probes,
    }
}

fn advice(ids: &[&str]) -> AdviceDoc {
    AdviceDoc {
        schema: AdviceSchema,
        scan_id: "s-0123456789abcdef".into(),
        model: "test-model".into(),
        items: ids
            .iter()
            .map(|id| AdviceItem {
                id: (*id).into(),
                item_fp: String::new(),
                verdict: AdviceVerdict::Windows,
                confidence: 0.5,
                reason: AdviceReason::WindowsComponent,
                note: "looks like Windows".into(),
            })
            .collect(),
    }
}

fn assist_out() -> AssistOut {
    AssistOut {
        schema: AssistOutSchema,
        advice: Some(advice(&["i1", "i2"])),
        probes: Some(probe_doc(vec![probe(
            1,
            ProbeKind::Dir,
            PlaceToken::AppData,
            &["Acme"],
        )])),
        flags: vec![Flag {
            id: ViewId::new(1).unwrap(),
            reason: FlagReason::UserData,
        }],
        answer: Some("It keeps its settings in AppData.".into()),
    }
}

// -----------------------------------------------------------------------------------------------------------
// Forms, round trips, unknown fields
// -----------------------------------------------------------------------------------------------------------

#[test]
fn documents_round_trip_and_refuse_unknown_members_everywhere() {
    let v = small_view();
    v.validate().unwrap();
    round_trip(&v);
    let value = serde_json::to_value(&v).unwrap();
    assert_eq!(value["schema"], json!("purge.agent-view/1"));
    refuses_unknown_members::<AgentView>(&value, "AgentView");

    let doc = probe_doc(vec![
        probe(
            1,
            ProbeKind::Dir,
            PlaceToken::LocalAppData,
            &["Acme", "Cache"],
        ),
        probe(2, ProbeKind::Key, PlaceToken::HkcuSoftware, &["Acme"]),
    ]);
    doc.validate().unwrap();
    round_trip(&doc);
    let value = serde_json::to_value(&doc).unwrap();
    assert_eq!(value["schema"], json!("purge.probes/1"));
    refuses_unknown_members::<ProbeDoc>(&value, "ProbeDoc");

    let out = assist_out();
    out.validate().unwrap();
    let text = serde_json::to_string(&out).unwrap();
    let back: AssistOut = serde_json::from_str(&text).unwrap();
    assert_eq!(back, out);
    let value = serde_json::to_value(&out).unwrap();
    assert_eq!(value["schema"], json!("purge.assist-out/1"));
    refuses_unknown_members::<AssistOut>(&value, "AssistOut");

    for (schema, value) in [
        ("purge.agent-view/0", serde_json::to_value(&v).unwrap()),
        ("purge.probes/2", serde_json::to_value(&doc).unwrap()),
    ] {
        let mut bad = value;
        bad["schema"] = json!(schema);
        assert!(serde_json::from_value::<AgentView>(bad.clone()).is_err());
        assert!(serde_json::from_value::<ProbeDoc>(bad).is_err());
    }
}

#[test]
fn view_ids_have_one_form() {
    for (text, n) in [("i1", 1), ("i42", 42), ("i9999", 9999)] {
        let id: ViewId = text.parse().unwrap();
        assert_eq!(id.get(), n);
        assert_eq!(id.to_string(), text);
        assert_eq!(serde_json::to_value(id).unwrap(), json!(text));
    }
    for bad in [
        "",
        "i",
        "i0",
        "i01",
        "i10000",
        "I1",
        "1",
        "i-1",
        "i1 ",
        " i1",
        "c-0123456789abcdef",
        "i1a",
    ] {
        assert!(bad.parse::<ViewId>().is_err(), "{bad:?}");
        assert!(serde_json::from_value::<ViewId>(json!(bad)).is_err());
    }
    assert!(serde_json::from_value::<ViewId>(json!(1)).is_err());
    assert_eq!(ViewId::new(0), None);
    assert_eq!(ViewId::new(10_000), None);
}

#[test]
fn untrusted_strings_are_read_back_only_in_their_form() {
    let ok = json!({"text": "Acme"});
    assert_eq!(
        serde_json::from_value::<UntrustedString>(ok).unwrap(),
        UntrustedString::unscrubbed("Acme")
    );
    let at_cap = "a".repeat(MAX_UNTRUSTED_CHARS);
    assert!(serde_json::from_value::<UntrustedString>(json!({"text": at_cap})).is_ok());
    for bad in [
        json!({"text": "a".repeat(MAX_UNTRUSTED_CHARS + 1)}),
        json!({"text": "line\nbreak"}),
        json!({"text": "evil\u{202E}txt.exe"}),
        json!({"text": "zero\u{200B}width"}),
        json!({"text": "x", "truncated": false, "more": 1}),
        json!("bare string"),
        json!({"truncated": true}),
    ] {
        assert!(
            serde_json::from_value::<UntrustedString>(bad.clone()).is_err(),
            "{bad}"
        );
    }
    let cut = UntrustedString::unscrubbed(&"b".repeat(MAX_UNTRUSTED_CHARS + 5));
    assert!(cut.truncated);
    assert_eq!(cut.text.chars().count(), MAX_UNTRUSTED_CHARS);
    let cleaned = UntrustedString::unscrubbed("a\u{202E}b\u{0007}c");
    assert_eq!(cleaned.text, "abc");
    assert_eq!(plain_text("ab\u{2066}cd", 3), ("abc".to_owned(), true));
}

#[test]
fn place_segments_refuse_every_way_out() {
    for good in [
        "Acme",
        "Acme Notes 2",
        "Ünïcode",
        ".config",
        "a.b",
        "Mozilla-1de4eec8",
        "{1814CEEB-49E2-407F-AF99-FA755A7D2607}",
        "x".repeat(MAX_SEGMENT_CHARS).as_str(),
    ] {
        let segment: PlaceSegment = good.parse().unwrap_or_else(|e| panic!("{good:?}: {e}"));
        assert_eq!(segment.as_str(), good);
    }
    for bad in [
        "",
        ".",
        "..",
        "a\\b",
        "a/b",
        "C:",
        "x:stream",
        "*",
        "a?",
        "\"q\"",
        "<x>",
        "a|b",
        "%APPDATA%",
        "%SystemRoot%",
        "trailing.",
        "trailing ",
        " leading",
        "CON",
        "nul.txt",
        "Com1",
        "LPT9.log",
        "PROGRA~1",
        "ACME~2",
        "tab\there",
        "nl\n",
        "rtl\u{202E}",
        "zw\u{200B}j",
        "x".repeat(MAX_SEGMENT_CHARS + 1).as_str(),
    ] {
        assert!(bad.parse::<PlaceSegment>().is_err(), "{bad:?}");
        assert!(
            serde_json::from_value::<PlaceSegment>(json!(bad)).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn probes_are_checked_when_read() {
    let good = json!({
        "id": 1, "kind": "dir", "base": "%APPDATA%", "rest": ["Acme"], "reason": "named_after_app"
    });
    let p: Probe = serde_json::from_value(good.clone()).unwrap();
    assert_eq!(p.render(), r"%APPDATA%\Acme");
    let set = |member: &str, v: Value| {
        let mut x = good.clone();
        x[member] = v;
        x
    };
    for bad in [
        set("id", json!(0)),
        set("id", json!(17)),
        set("id", json!(-1)),
        set("base", json!("<OTHER>")),
        set("base", json!("<DRIVE:1>")),
        set("base", json!("%WINDIR%")),
        set("base", json!("C:\\Windows")),
        set("base", json!("HKLM\\SOFTWARE")),
        set("kind", json!("file")),
        set("rest", json!([])),
        set("rest", json!(["a", "b", "c", "d", "e", "f", "g"])),
        set("rest", json!([".."])),
        set("rest", json!(["a\\..\\b"])),
        set("reason", json!("because I said so")),
        set("note", json!("extra")),
    ] {
        assert!(
            serde_json::from_value::<Probe>(bad.clone()).is_err(),
            "{bad}"
        );
    }
    let key = set("kind", json!("key"));
    assert!(
        serde_json::from_value::<Probe>(key).is_err(),
        "a dir base for a key"
    );
    let mut key = set("kind", json!("key"));
    key["base"] = json!(r"HKCU\Software");
    assert!(serde_json::from_value::<Probe>(key).is_ok());
    let six = set("rest", json!(["a", "b", "c", "d", "e", "f"]));
    assert!(serde_json::from_value::<Probe>(six).is_ok());
}

// -----------------------------------------------------------------------------------------------------------
// Caps
// -----------------------------------------------------------------------------------------------------------

#[test]
fn every_cap_of_the_view_holds_at_its_limit_and_fails_past_it() {
    let base = small_view();
    let item = base.items[0].clone();
    let blocked = base.kept[0].clone();
    let with_items = |n: usize, k: usize| {
        let mut v = base.clone();
        v.items = (0..n).map(|_| item.clone()).collect();
        v.kept = (0..k).map(|_| blocked.clone()).collect();
        for (i, it) in v.items.iter_mut().chain(v.kept.iter_mut()).enumerate() {
            it.id = ViewId::new(u16::try_from(i + 1).unwrap()).unwrap();
        }
        v
    };
    with_items(MAX_VIEW_ITEMS, MAX_VIEW_KEPT)
        .validate()
        .unwrap();
    assert!(matches!(
        with_items(MAX_VIEW_ITEMS + 1, 0).validate(),
        Err(AgentError::TooMany { field: "items", .. })
    ));
    assert!(matches!(
        with_items(0, MAX_VIEW_KEPT + 1).validate(),
        Err(AgentError::TooMany { field: "kept", .. })
    ));

    let mut v = base.clone();
    v.items[0].place.rest = vec![UntrustedString::unscrubbed("a"); MAX_PLACE_SEGMENTS];
    v.validate().unwrap();
    v.items[0].place.rest.push(UntrustedString::unscrubbed("a"));
    assert!(v.validate().is_err());

    let mut v = base.clone();
    v.items[0].evidence = vec![EvidenceKind::TimeWindow; MAX_VIEW_EVIDENCE];
    v.validate().unwrap();
    v.items[0].evidence.push(EvidenceKind::TimeWindow);
    assert!(v.validate().is_err());

    let mut v = base.clone();
    let blocker = ViewBlocker {
        kind: BlockerKind::InUse,
        app: None,
    };
    v.items[0].blockers = vec![blocker.clone(); MAX_VIEW_BLOCKERS];
    v.validate().unwrap();
    v.items[0].blockers.push(blocker);
    assert!(v.validate().is_err());

    // A blocker kind outside the closed set is refused when read.
    let mut json = serde_json::to_value(&base).unwrap();
    json["items"][0]["blockers"] = serde_json::json!([{ "kind": "MadeUp" }]);
    assert!(serde_json::from_value::<AgentView>(json).is_err());

    let mut v = base.clone();
    v.items[0].name = Some(UntrustedString {
        text: "a".repeat(MAX_UNTRUSTED_CHARS + 1),
        truncated: false,
    });
    assert!(v.validate().is_err());
    let mut v = base.clone();
    v.app.name = UntrustedString {
        text: "rtl\u{202E}".into(),
        truncated: false,
    };
    assert_eq!(v.validate(), Err(AgentError::Hidden("app.name")));

    let mut v = base.clone();
    v.scan_id = "s".repeat(crate::MAX_SCAN_ID_CHARS);
    v.validate().unwrap();
    v.scan_id.push('s');
    assert!(v.validate().is_err());
    v.scan_id.clear();
    assert!(v.validate().is_err());

    let mut v = base.clone();
    v.items[0].shape = Some(crate::ResidueShape {
        values: 0,
        subkeys: 0,
        owner: ResidueOwner::Other,
        written: ResidueWritten::Unknown,
        parent_in_view: false,
        siblings_in_view: 0,
        siblings: 0,
        in_local: false,
        in_neighbours: vec![false; crate::MAX_NEIGHBOURS + 1],
    });
    assert!(v.validate().is_err());

    // Lists and ids: a Blocked item among the offered ones, a ticked kept one, ids out of order.
    let mut v = base.clone();
    v.items[0].band = Band::Blocked;
    assert!(matches!(v.validate(), Err(AgentError::Misplaced(_))));
    let mut v = base.clone();
    v.kept[0].ticked_by_default = true;
    assert!(matches!(v.validate(), Err(AgentError::Misplaced(_))));
    let mut v = base;
    v.items.swap(0, 1);
    assert!(v.validate().is_err());
}

#[test]
fn every_cap_of_the_answer_holds_at_its_limit_and_fails_past_it() {
    let probes = |n: usize| {
        probe_doc(
            (1..=n)
                .map(|i| {
                    probe(
                        u8::try_from(i).unwrap_or(u8::MAX),
                        ProbeKind::Dir,
                        PlaceToken::AppData,
                        &["Acme"],
                    )
                })
                .collect(),
        )
    };
    probes(MAX_PROBES).validate().unwrap();
    assert!(probes(MAX_PROBES + 1).validate().is_err());
    let mut twice = probes(2);
    twice.probes[1].id = 1;
    assert_eq!(twice.validate(), Err(AgentError::Repeated("probes.id")));
    let mut doc = probes(1);
    doc.model = "m".repeat(crate::MAX_MODEL_CHARS + 1);
    assert!(doc.validate().is_err());
    doc.model = " ".into();
    assert_eq!(doc.validate(), Err(AgentError::Empty("model")));

    let mut out = assist_out();
    out.answer = Some("a".repeat(MAX_ANSWER_CHARS));
    out.validate().unwrap();
    out.answer = Some("a".repeat(MAX_ANSWER_CHARS + 1));
    assert!(matches!(
        out.validate(),
        Err(AgentError::TooLong {
            field: "answer",
            ..
        })
    ));

    let mut out = assist_out();
    out.flags = (1..=MAX_FLAGS)
        .map(|n| Flag {
            id: ViewId::new(u16::try_from(n).unwrap()).unwrap(),
            reason: FlagReason::Unsure,
        })
        .collect();
    out.validate().unwrap();
    out.flags.push(Flag {
        id: ViewId::new(9_000).unwrap(),
        reason: FlagReason::Unsure,
    });
    assert!(out.validate().is_err());
    let mut out = assist_out();
    out.flags.push(out.flags[0]);
    assert_eq!(out.validate(), Err(AgentError::Repeated("flags.id")));

    let mut out = assist_out();
    out.advice = Some(advice(&["c-0123456789abcdef"]));
    assert!(matches!(out.validate(), Err(AgentError::Unknown { .. })));
    out.advice = Some(advice(&["i1", "i1"]));
    assert_eq!(out.validate(), Err(AgentError::Repeated("advice.items.id")));
    let mut long_note = advice(&["i1"]);
    long_note.items[0].note = "n".repeat(crate::MAX_NOTE_CHARS + 1);
    out.advice = Some(long_note);
    assert!(matches!(out.validate(), Err(AgentError::Advice(_))));

    // A flag or an advice id of another form is refused when read.
    let mut value = serde_json::to_value(assist_out()).unwrap();
    value["flags"][0]["id"] = json!("c-0123456789abcdef");
    assert!(serde_json::from_value::<AssistOut>(value).is_err());
    let mut value = serde_json::to_value(assist_out()).unwrap();
    value["flags"][0]["reason"] = json!("tick_it");
    assert!(serde_json::from_value::<AssistOut>(value).is_err());
}

// -----------------------------------------------------------------------------------------------------------
// Place tokens against a RedactEnv
// -----------------------------------------------------------------------------------------------------------

#[test]
fn every_token_expands_and_its_expansion_redacts_back_to_it() {
    let env = RedactEnv::sample();
    let expected = [
        (PlaceToken::AppData, r"C:\Users\tester\AppData\Roaming"),
        (PlaceToken::LocalAppData, r"C:\Users\tester\AppData\Local"),
        (PlaceToken::ProgramData, r"C:\ProgramData"),
        (PlaceToken::ProgramFiles, r"C:\Program Files"),
        (PlaceToken::ProgramFilesX86, r"C:\Program Files (x86)"),
        (
            PlaceToken::CommonProgramFiles,
            r"C:\Program Files\Common Files",
        ),
        (PlaceToken::UserProfile, r"C:\Users\tester"),
        (PlaceToken::Temp, r"C:\Users\tester\AppData\Local\Temp"),
        (PlaceToken::Public, r"C:\Users\Public"),
        (
            PlaceToken::HkcuSoftware,
            r"HKU\S-1-5-21-1004336348-1177238915-682003330-1001\Software",
        ),
        (
            PlaceToken::HkcuClasses,
            r"HKU\S-1-5-21-1004336348-1177238915-682003330-1001_Classes",
        ),
        (PlaceToken::HklmSoftware, r"HKLM\SOFTWARE"),
        (PlaceToken::HklmSoftwareWow, r"HKLM\SOFTWARE\WOW6432Node"),
        (PlaceToken::HklmClasses, r"HKLM\SOFTWARE\Classes"),
    ];
    for (token, location) in expected {
        assert_eq!(env.expand(token).as_deref(), Some(location), "{token}");
        let mut r = redact::Redactor::new(&env);
        let place = match token.kind() {
            PlaceKind::Dir => r.path(&format!(r"{location}\Vendor\App")),
            _ => r.key(&format!(r"{location}\Vendor\App")),
        };
        assert_eq!(place.base, token, "{location}");
        assert_eq!(place.render(), format!(r"{}\Vendor\App", token.text()));
        // Case does not matter, and the bare base is the token with nothing below it.
        let upper = location.to_uppercase();
        let place = match token.kind() {
            PlaceKind::Dir => r.path(&upper),
            _ => r.key(&upper),
        };
        assert_eq!((place.base, place.rest.len()), (token, 0), "{upper}");
    }
    assert_eq!(env.expand(PlaceToken::Other), None);
    assert_eq!(env.expand(PlaceToken::Drive(1)), None);
    let mut no_x86 = env.clone();
    no_x86.program_files_x86 = None;
    assert_eq!(no_x86.expand(PlaceToken::ProgramFilesX86), None);

    // Each probe base: the probe's location redacts back to the probe's own spelling.
    for base in ProbeBase::all() {
        let kind = match base.token().kind() {
            PlaceKind::Dir => ProbeKind::Dir,
            _ => ProbeKind::Key,
        };
        let p = probe(1, kind, base.token(), &["Vendor", "App"]);
        let location = p.location(&env).unwrap();
        let mut r = redact::Redactor::new(&env);
        let place = match kind {
            ProbeKind::Dir => r.path(&location),
            ProbeKind::Key => r.key(&location),
        };
        assert_eq!(place.render(), p.render(), "{location}");
    }
    assert_eq!(ProbeBase::all().count(), 14);
}

#[test]
fn places_outside_the_tokens_name_no_drive_and_no_full_path() {
    let env = RedactEnv::sample();
    let mut r = redact::Redactor::new(&env);
    let render = |p: RedactedPath| p.render();
    assert_eq!(
        render(r.path(r"C:\Windows\Temp\x")),
        r"<OTHER>\Windows\Temp\x"
    );
    assert_eq!(render(r.path(r"D:\Games\Acme")), r"<DRIVE:1>\Games\Acme");
    assert_eq!(render(r.path(r"e:\Acme")), r"<DRIVE:2>\Acme");
    assert_eq!(render(r.path(r"d:\Other")), r"<DRIVE:1>\Other");
    assert_eq!(
        render(r.path(r"\\?\C:\ProgramData\Acme")),
        r"%PROGRAMDATA%\Acme"
    );
    assert_eq!(
        render(r.path(r"\\nas\share\Acme")),
        r"<OTHER>\<HOST>\share\Acme"
    );
    assert_eq!(
        render(r.path(r"\\?\UNC\nas\share")),
        r"<OTHER>\<HOST>\share"
    );
    assert_eq!(
        render(r.path("C:/Program Files/Acme")),
        r"%PROGRAMFILES%\Acme"
    );
    assert_eq!(
        render(r.key(r"HKLM\SYSTEM\CurrentControlSet\Services\Acme")),
        r"<OTHER>\HKLM\SYSTEM\CurrentControlSet\Services\Acme"
    );
    assert_eq!(
        render(r.key(r"HKU\S-1-5-21-1004336348-1177238915-682003330-1001\Software\Classes\.acme")),
        r"HKCU\Software\Classes\.acme"
    );
    assert_eq!(
        render(r.key(r"HKU\S-1-5-21-9-9-9-1002\Software\Acme")),
        r"<OTHER>\HKU\<SID:1>\Software\Acme"
    );
    assert_eq!(
        render(r.key(r"HKU\S-1-5-21-9-9-9-1002_Classes\Acme")),
        r"<OTHER>\HKU\<SID:1>_Classes\Acme"
    );
    let deep: String = (0..40).map(|i| format!(r"\d{i}")).collect();
    let place = r.path(&format!(r"C:\ProgramData{deep}"));
    assert_eq!(place.rest.len(), MAX_PLACE_SEGMENTS);
    assert_eq!(place.omitted, 40 - 32);
    assert!(place.render().ends_with("\\\u{2026}"));
    let long = r.path(&format!(r"C:\ProgramData\{}", "n".repeat(300)));
    assert!(long.rest[0].truncated);
    assert_eq!(long.rest[0].text.chars().count(), MAX_UNTRUSTED_CHARS);

    let map = r.into_map();
    assert_eq!(map.drive(1), Some("D:"));
    assert_eq!(map.drive(2), Some("E:"));
    assert_eq!(map.drive(3), None);
    assert_eq!(map.drive(0), None);
    assert_eq!(map.sid(1), Some("S-1-5-21-9-9-9-1002"));
    assert_eq!(map.sid(2), None);
    // The map stays with the broker: its Debug form names nothing it holds.
    let debug = format!("{map:?}");
    assert!(!debug.contains("D:") && !debug.contains("S-1-5"), "{debug}");
}

#[test]
fn text_from_the_machine_has_its_paths_redacted() {
    let env = RedactEnv::sample();
    let mut r = redact::Redactor::new(&env);
    assert_eq!(
        r.text(r"C:\Program Files\Mozilla Firefox\firefox.exe|Blocklist")
            .text,
        r"%PROGRAMFILES%\Mozilla Firefox\firefox.exe|Blocklist"
    );
    assert_eq!(
        r.text(r#""C:\Users\tester\bin\acme.exe" --run"#).text,
        r#""%USERPROFILE%\bin\acme.exe" --run"#
    );
    assert_eq!(
        r.text(r"D:\Tools;C:\Users\tester\AppData\Local\Acme").text,
        r"<DRIVE:1>\Tools;%LOCALAPPDATA%\Acme"
    );
    assert_eq!(r.text("Acme Notes").text, "Acme Notes");
    assert_eq!(r.text("").text, "");
}

/// Re-check N1 of M6-CONTRACT: past the 255 numbers a drive or volume is `<OTHER>`, never handed on
/// as a name (which looped path, name, text, path until the stack overflowed), and never verbatim.
#[test]
fn past_the_drive_numbers_a_drive_or_volume_is_other_and_the_recursion_ends() {
    let env = RedactEnv::sample();
    let mut r = redact::Redactor::new(&env);
    let volume = |i: u32| format!(r"\\?\Volume{{{i:08x}-0000-0000-0000-000000000000}}\a");
    for i in 0..300 {
        let text = r.text(&volume(i)).text;
        if i < 255 {
            assert_eq!(text, format!(r"<DRIVE:{}>\a", i + 1));
        } else {
            assert_eq!(text, r"<OTHER>\a", "{i}");
        }
    }
    // One planted value with all of them, then a drive: no loop, no volume or drive verbatim.
    let all: Vec<String> = (300..600).map(volume).collect();
    let text = r.text(&all.join(";")).text;
    assert!(!text.to_ascii_lowercase().contains("volume"), "{text}");
    assert_eq!(r.text(r"D:\x").text, r"<OTHER>\x");
    assert_eq!(r.text("D:").text, "<OTHER>");
    assert_eq!(r.text(r"E:\y;F:z").text, r"<OTHER>\y;<OTHER>\z");
    // A numbered one keeps its number.
    assert_eq!(r.text(&volume(0)).text, r"<DRIVE:1>\a");
    let map = r.into_map();
    assert!(map.drive(255).is_some_and(|d| d.starts_with("VOLUME{")));
    assert_eq!(map.drive(0), None);
    // A chain of drives as long as the input stays as shallow as MAX_NAME_DEPTH.
    let mut r = redact::Redactor::new(&env);
    let chain = "D:E:".repeat(50_000);
    let text = r.text(&chain).text;
    assert!(text.starts_with("<DRIVE:1>"), "{text}");
}

/// Re-check nit: an `S-1-…` glued to a letter is a SID when it is an NT authority one or has three
/// sub-authorities or more; a word before `-1-2-3` is a word.
#[test]
fn a_glued_sid_needs_nt_authority_or_three_sub_authorities() {
    let env = RedactEnv::sample();
    let mut r = redact::Redactor::new(&env);
    assert_eq!(r.text("UserS-1-5-18x").text, "User<SID:1>x");
    assert_eq!(r.text("TaskS-1-2-3-4-5").text, "Task<SID:2>");
    assert_eq!(r.text("Settings-1-2-3").text, "Settings-1-2-3");
    assert_eq!(r.text("Windows-1-5").text, "Windows-1-5");
    assert_eq!(r.text("S-1-2-3").text, "<SID:3>");
}

// -----------------------------------------------------------------------------------------------------------
// The view
// -----------------------------------------------------------------------------------------------------------

#[test]
fn the_view_lists_unproven_items_first_and_protected_ones_apart() {
    let env = RedactEnv::sample();
    let mut candidates = Vec::new();
    for (n, band) in [
        (1, Band::Safe),
        (2, Band::Blocked),
        (3, Band::Likely),
        (4, Band::Weak),
        (5, Band::Safe),
        (6, Band::Likely),
    ] {
        let blockers = if band == Band::Blocked {
            vec![Blocker::WindowsBaseline]
        } else {
            vec![]
        };
        candidates.push(cand(
            n,
            path(&format!(r"C:\ProgramData\Acme\{n}")),
            band,
            band == Band::Safe,
            blockers,
        ));
    }
    let mut undecided = cand(7, path(r"C:\ProgramData\Acme\7"), Band::Safe, true, vec![]);
    undecided.decision = None;
    candidates.push(undecided);
    let (v, map) = view(&head("Acme"), &candidates, None, &env);
    v.validate().unwrap();
    let order: Vec<String> = v
        .items
        .iter()
        .map(|i| i.place.rest.last().unwrap().text.clone())
        .collect();
    assert_eq!(order, ["4", "7", "3", "6", "1", "5"]);
    assert_eq!(v.items[1].band, Band::Weak, "undecided counts as Weak");
    assert!(!v.items[1].ticked_by_default);
    assert_eq!(v.kept.len(), 1);
    assert_eq!(v.kept[0].id.to_string(), "i7");
    assert_eq!(map.candidate(v.kept[0].id), Some(&candidates[1].id));
    for item in v.items.iter().chain(&v.kept) {
        let c = map.candidate(item.id).unwrap();
        assert_eq!(map.view_id(c), Some(item.id));
    }
    // No candidate id is in the view: they are hashes of the full path.
    let text = serde_json::to_string(&v).unwrap();
    for c in &candidates {
        assert!(!text.contains(&c.id.0), "{}", c.id.0);
    }
    assert!(!text.contains("\"c-"), "{text}");
}

#[test]
fn the_caps_keep_the_first_items_and_count_the_rest() {
    let env = RedactEnv::sample();
    let mut candidates = Vec::new();
    for n in 0..(MAX_VIEW_ITEMS as u64 + 7) {
        candidates.push(cand(
            n,
            path(&format!(r"C:\ProgramData\Acme\{n}")),
            Band::Likely,
            false,
            vec![],
        ));
    }
    for n in 0..(MAX_VIEW_KEPT as u64 + 3) {
        candidates.push(cand(
            10_000 + n,
            path(&format!(r"C:\ProgramData\Kept\{n}")),
            Band::Blocked,
            false,
            vec![Blocker::InUse],
        ));
    }
    let (v, map) = view(&head("Acme"), &candidates, None, &env);
    v.validate().unwrap();
    assert_eq!(v.items.len(), MAX_VIEW_ITEMS);
    assert_eq!(v.kept.len(), MAX_VIEW_KEPT);
    assert_eq!(v.omitted, 10);
    assert_eq!(map.candidates().len(), MAX_VIEW_ITEMS + MAX_VIEW_KEPT);
}

#[test]
fn an_item_carries_steps_kinds_and_other_programs_names_only() {
    let env = RedactEnv::sample();
    let mut c = cand(
        1,
        path(r"C:\Users\tester\AppData\Roaming\Acme"),
        Band::Likely,
        false,
        vec![
            Blocker::ReferencedByOtherApp {
                app: "Mozilla Thunderbird".into(),
            },
            Blocker::ReferencedByOtherApp {
                app: "Mozilla Thunderbird".into(),
            },
            Blocker::DenyListed {
                rule: "secret.rule".into(),
            },
            Blocker::OwnedByInstalledMsi {
                product: "{90160000-008C-0000-1000-0000000FF1CE}".into(),
                row: "Registry:reg1".into(),
            },
            Blocker::OtherProfile {
                user: "someone".into(),
            },
        ],
    );
    c.size_bytes = Some(5 << 20);
    c.origin = Origin::ProbeAgent;
    let ev = |kind| Evidence::new(kind, crate::Scope::Path, SourceTrust::AdminOnly, "s").unwrap();
    c.evidence = vec![
        ev(EvidenceKind::NameTokenExact).with_detail(Facts::new().with("secret", "detail")),
        ev(EvidenceKind::NameTokenExact),
        ev(EvidenceKind::TimeWindow),
        ev(EvidenceKind::Ai),
    ];
    let (v, _) = view(&head("Acme"), &[c], None, &env);
    let item = &v.items[0];
    assert_eq!(item.size_step, SizeStep::Medium);
    assert_eq!(item.age_step, AgeStep::InWindow);
    assert!(item.suggested);
    assert_eq!(
        item.evidence,
        [EvidenceKind::NameTokenExact, EvidenceKind::TimeWindow]
    );
    let kinds: Vec<&str> = item.blockers.iter().map(|b| b.kind.name()).collect();
    assert_eq!(
        kinds,
        [
            "ReferencedByOtherApp",
            "DenyListed",
            "OwnedByInstalledMsi",
            "OtherProfile"
        ]
    );
    assert_eq!(
        item.blockers[0].app.as_ref().unwrap().text,
        "Mozilla Thunderbird"
    );
    let text = serde_json::to_string(&v).unwrap();
    for hidden in ["secret", "90160000", "someone", "because"] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
    for (bytes, step) in [
        (None, SizeStep::Unknown),
        (Some(0), SizeStep::Empty),
        (Some(1), SizeStep::Small),
        (Some((1 << 20) - 1), SizeStep::Small),
        (Some(1 << 20), SizeStep::Medium),
        (Some(100 << 20), SizeStep::Large),
        (Some(1 << 30), SizeStep::Huge),
    ] {
        assert_eq!(SizeStep::of(bytes), step, "{bytes:?}");
    }
}

#[test]
fn every_blocker_kind_is_listed() {
    use Blocker::*;
    let s = || String::from("x");
    let all = [
        DenyListed { rule: s() },
        StructuralContainer,
        WindowsBaseline,
        OwnedByInstalledMsi {
            product: s(),
            row: s(),
        },
        ReferencedByOtherApp { app: s() },
        InsideOtherApp { app: s() },
        ContainsOtherApp { app: s() },
        SharedRefcount,
        MsiProductStillRegistered,
        BurnDependentsRemain,
        ExistedBeforeInstall,
        TrustedInstallerOwned,
        MicrosoftSystemTarget,
        SharedIid,
        SyncRoot,
        HardLinkOutsidePlan,
        RegLink,
        ReparseMismatch,
        WindowsManagedOpaque,
        CannotBackUp,
        NotGone,
        Driver,
        HasDependents { names: vec![s()] },
        ObjectChangedSinceHarvest,
        UnmatchedChildren { n: 1 },
        UserData,
        TooLarge,
        OlderThanInstall,
        MultiTargetOwner,
        ReversibilityNone,
        InUse,
        MsiPackageUnreadable,
        ChangedSinceScan,
        ReversibilityPartial,
        ProgramUnresolved,
        BaselineInferred,
        OtherProfile { user: s() },
        ContainsPathConflict,
        KeepRule { descendant: true },
    ];
    let names: Vec<&str> = all.iter().map(Blocker::name).collect();
    assert_eq!(names, BLOCKER_KINDS);
    for (blocker, kind) in all.iter().zip(BlockerKind::ALL) {
        assert_eq!(BlockerKind::of(blocker), Some(kind));
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::json!(blocker.name())
        );
    }
}

#[test]
fn the_view_has_no_field_for_data_or_content() {
    let schema = serde_json::to_value(schemars::schema_for!(AgentView)).unwrap();
    let mut names = Vec::new();
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                if let Some(Value::Object(props)) = map.get("properties") {
                    out.extend(props.keys().cloned());
                }
                map.values().for_each(|x| walk(x, out));
            }
            Value::Array(list) => list.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(&schema, &mut names);
    assert!(names.contains(&"value_name".to_owned()), "{names:?}");
    for forbidden in [
        "data",
        "value_data",
        "content",
        "contents",
        "before",
        "after",
        "bytes",
        "path",
        "target",
        "candidate_id",
        "item_fp",
        "explanation",
        "detail",
        "source",
        "user",
        "sid",
    ] {
        assert!(
            !names.iter().any(|n| n == forbidden),
            "the view has a field {forbidden}"
        );
    }
    let text = schema.to_string();
    assert!(text.contains(r#""const":"purge.agent-view/1""#));
    assert!(text.contains("additionalProperties"));
}

// -----------------------------------------------------------------------------------------------------------
// A7: the canary
// -----------------------------------------------------------------------------------------------------------

const SID_SELF: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";
const SID_OTHER: &str = "S-1-5-21-3623811015-3361044348-30300820-1014";
const SID_THIRD: &str = "S-1-5-21-3623811015-3361044348-30300820-1015";

fn canary_env() -> RedactEnv {
    RedactEnv {
        system_drive: "C:".into(),
        program_files: r"C:\Program Files".into(),
        program_files_x86: Some(r"C:\Program Files (x86)".into()),
        common_program_files: None,
        program_data: r"C:\ProgramData".into(),
        public: None,
        profiles_dir: r"C:\Users".into(),
        user: RedactUser {
            sid: SID_SELF.into(),
            profile: r"C:\Users\zarslan.CORP".into(),
            appdata: r"C:\Users\zarslan.CORP\AppData\Roaming".into(),
            local_appdata: r"C:\Users\zarslan.CORP\AppData\Local".into(),
            temp: None,
        },
        profiles: vec![
            RedactProfile {
                sid: SID_SELF.into(),
                root: r"C:\Users\zarslan.CORP".into(),
                names: vec!["zarslan".into(), "Zeynep Arslan".into()],
            },
            RedactProfile {
                sid: SID_OTHER.into(),
                root: r"C:\Users\mehmet".into(),
                names: vec!["Mehmet".into()],
            },
            RedactProfile {
                sid: SID_THIRD.into(),
                root: "C:\\Users\\I\u{15F}\u{131}k".into(),
                names: vec![
                    "I\u{15F}\u{131}k Y\u{131}lmaz".into(),
                    "Jos\u{E9} Wei\u{DF}".into(),
                ],
            },
        ],
        computer_names: vec!["WS-ORION7".into(), "ws-orion7.corp.example".into()],
    }
}

/// A scan whose every string carries the user name, a profile folder name, the computer name, a SID
/// and an e-mail address, in several spellings.
fn canary_scan() -> Vec<Candidate> {
    let mut out = Vec::new();
    let mut add = |target: Target, band: Band, blockers: Vec<Blocker>| {
        let n = out.len() as u64 + 1;
        let mut c = cand(n, target, band, false, blockers);
        c.owner.display_name = "Zeynep's Notes on WS-ORION7".into();
        c.scanner = "zarslan".into();
        c.decision.as_mut().unwrap().explanation = format!("{SID_SELF} zeynep.arslan@example.org");
        c.evidence = vec![
            Evidence::new(
                EvidenceKind::NameTokenExact,
                crate::Scope::Path,
                SourceTrust::AdminOnly,
                format!(r"refsnap:HKU\{SID_SELF}\Software\zarslan"),
            )
            .unwrap()
            .with_detail(Facts::new().with("name", "Zeynep Arslan")),
        ];
        out.push(c);
    };
    let other = |app: &str| Blocker::ReferencedByOtherApp { app: app.into() };
    add(
        path(r"C:\Users\zarslan.CORP\AppData\Roaming\Zeynep Notes\zarslan-settings"),
        Band::Likely,
        vec![],
    );
    add(
        path(r"c:\users\ZARSLA~1\AppData\Local\Notes"),
        Band::Weak,
        vec![],
    );
    add(
        path(r"C:\USERS\ZARSLAN.CORP\Documents\notes"),
        Band::Weak,
        vec![],
    );
    add(
        path(r"D:\Backups\WS-ORION7\ws_orion7\Zeynep.Arslan@Example.org\x"),
        Band::Weak,
        vec![],
    );
    add(path(r"D:\Shared\billing@example.org\x"), Band::Weak, vec![]);
    add(
        path("E:\\Profiles\\ZEYNEP ARSLAN\\K\\zey\u{200B}nep\\arslan_backup"),
        Band::Weak,
        vec![],
    );
    add(
        path(r"C:\Users\mehmet\AppData\Roaming\Notes"),
        Band::Blocked,
        vec![Blocker::OtherProfile {
            user: "Mehmet".into(),
        }],
    );
    add(
        path(r"\\WS-ORION7\share\MEHMET\notes"),
        Band::Blocked,
        vec![other("Notes for Mehmet")],
    );
    add(
        key(&format!(r"HKU\{SID_SELF}\Software\Zeynep\Arslan")),
        Band::Safe,
        vec![],
    );
    add(
        key(&format!(
            r"hku\{}_classes\ZArslan.Notes",
            SID_SELF.to_lowercase()
        )),
        Band::Likely,
        vec![],
    );
    add(
        key(&format!(r"HKU\{SID_OTHER}\Software\Notes")),
        Band::Blocked,
        vec![Blocker::OtherProfile {
            user: SID_OTHER.into(),
        }],
    );
    add(
        key(&format!(r"HKU\{SID_SELF}\Environment")),
        Band::Weak,
        vec![other(&format!(
            "HKU:{SID_SELF}|64|Notes of Zeynep (zeynep.arslan@example.org)"
        ))],
    );
    add(
        Target::RegValue {
            path: r"HKLM\SOFTWARE\Notes\WS-ORION7".into(),
            name: r"C:\Users\zarslan.CORP\bin\notes.exe|ws-orion7.corp.example".into(),
        },
        Band::Likely,
        vec![],
    );
    add(
        Target::RegMultiSzSegment {
            path: format!(r"HKU\{SID_SELF}\Environment"),
            name: "Path".into(),
            segment: r"C:\Users\ZArslan.corp\tools;mail zeynep.arslan@example.org".into(),
            index: Some(3),
        },
        Band::Weak,
        vec![],
    );
    add(
        Target::Service {
            name: "ZeynepSync".into(),
        },
        Band::Weak,
        vec![],
    );
    add(
        Target::Task {
            path: format!(r"\Users\{SID_SELF}\WS-ORION7 Backup"),
        },
        Band::Weak,
        vec![],
    );
    add(
        Target::FirewallRule {
            id: "{8A2B4C6D-0000-0000-0000-000000000001}-zarslan".into(),
        },
        Band::Weak,
        vec![],
    );
    add(
        Target::AppxPackage {
            full_name: "ZArslan.Notes_1.0.0.0_x64__8wekyb3d8bbwe".into(),
        },
        Band::Weak,
        vec![],
    );
    let last = out.len() - 1;
    out[last].display_name = Some("Sync for Zeynep Arslan (zeynep.arslan@example.org)".into());
    // Review of M6-CONTRACT: B1, S1-S5, S11 and the spellings the first canary missed.
    let more: Vec<Target> = vec![
        // B1: SIDs glued to letters, the scan user's, another profile's and an unknown one.
        Target::Task {
            path: format!(r"\GoogleUpdateTaskUser{SID_SELF}Core"),
        },
        Target::Task {
            path: format!(r"\MicrosoftEdgeUpdateTaskUser{SID_OTHER}UA"),
        },
        Target::Task {
            path: r"\SyncS-1-5-21-1111111111-2222222222-3333333333-1500x".into(),
        },
        // S1: Turkish dotted and dotless i, sharp s, a decomposed accent.
        path("C:\\USERS\\I\u{15E}IK\\AppData\\Local\\x"),
        path("D:\\Archiv\\WEISS\\x"),
        path("D:\\Archiv\\Jose\u{301}\\x"),
        // S2: a path in a firewall rule's name and in a key segment.
        Target::FirewallRule {
            id: r"UDP Query User{8A2B4C6D-0000-0000-0000-000000000002}D:\games\foo\foo.exe".into(),
        },
        key(r"HKLM\SOFTWARE\Acme\D:/Tools/Acme"),
        // S3: two paths in one text.
        Target::RegValue {
            path: r"HKLM\SOFTWARE\Acme".into(),
            name: r"C:\App\a.exe -d D:\Secret\x".into(),
        },
        // S4: the prefixes.
        path(r"\\?\unc\WS-ORION7\share\x"),
        path(r"\\.\D:\Data\x"),
        path(r"\??\D:\Data\y"),
        path(r"\\?\Volume{0a1b2c3d-1111-2222-3333-444455556666}\Data"),
        Target::RegValue {
            path: r"HKLM\SOFTWARE\Acme".into(),
            name: "file://ws-orion7/share/x and file:///D:/Data/z".into(),
        },
        // S5: a URL-encoded address.
        path(r"D:\Shared\billing%40example.org\x"),
        // S11: hashed short names of profile folders.
        path(r"C:\Users\ZA1B2C~1\AppData\x"),
        path(r"C:\Users\I_IK~1\x"),
        // The long hive names, a forward-slash profile path, the bare DNS domain.
        key(&format!(r"HKEY_USERS\{SID_OTHER}\Software\Notes")),
        key(&format!(r"\REGISTRY\USER\{SID_SELF}\Software\Notes")),
        path("C:/Users/zarslan.CORP/AppData/Roaming/Notes"),
        path(r"D:\corp.example\x"),
        // A drive-relative path and a bare drive in a value name.
        Target::RegValue {
            path: r"HKLM\SOFTWARE\Acme".into(),
            name: "D:notes and D:".into(),
        },
    ];
    for target in more {
        let n = out.len() as u64 + 1;
        out.push(cand(n, target, Band::Weak, false, vec![]));
    }
    out[14].display_name = Some(format!("Notes sync for {SID_SELF} on ws-orion7"));
    out
}

#[test]
fn the_canary_view_holds_no_name_host_sid_or_address() {
    let env = canary_env();
    let head = ViewHead {
        scan_id: "s-0123456789abcdef".into(),
        rev: 2,
        app: AppFacts {
            name: "Zeynep's Notes".into(),
            publisher: Some("Arslan Software (WS-ORION7)".into()),
            version: Some("1.0-zarslan".into()),
            installer: InstallerKind::Msi,
        },
    };
    let candidates = canary_scan();
    let (v, map) = view(&head, &candidates, None, &env);
    v.validate().unwrap();
    assert_eq!(v.items.len() + v.kept.len(), candidates.len());
    let text = serde_json::to_string_pretty(&v).unwrap();
    assert!(v.items.iter().any(|item| item.kind == ViewKind::Segment));
    assert!(
        v.items
            .iter()
            .chain(&v.kept)
            .all(|item| item.segment.is_none())
    );
    let lower = text.to_lowercase();
    let folded: String = lower.chars().filter(|c| c.is_alphanumeric()).collect();
    for secret in [
        "zarslan",
        "zeynep",
        "arslan",
        "mehmet",
        "orion",
        "zarsla~",
        "3623811015",
        "30300820",
        "example.org",
        "@",
        "corp.example",
        "1500x",
        "2222222222",
        "i\u{15F}ik",
        "i\u{15F}\u{131}k",
        "isik",
        "weiss",
        "jose",
        "za1b2c",
        "i_ik",
        "0a1b2c3d",
        "%40",
        ":\\\\",
        ":/",
    ] {
        assert!(!lower.contains(secret), "{secret} in\n{text}");
    }
    for secret in [
        "zarslan",
        "zeynep",
        "arslan",
        "mehmet",
        "wsorion7",
        "3623811015",
        "exampleorg",
        "corpexample",
    ] {
        assert!(!folded.contains(secret), "{secret} (folded) in\n{text}");
    }
    // What the redaction keeps is still useful: the bases, the marks and the plain names.
    for kept in [
        r"%APPDATA%",
        r"<USER>",
        r"<HOST>",
        r"<EMAIL>",
        r"<SID:1>",
        r"<DRIVE:1>",
        r"<DRIVE:2>",
        r"HKCU\\Software\\Classes",
        r"HKCU\\Software",
        "GoogleUpdateTaskUser<SID:1>Core",
        "MicrosoftEdgeUpdateTaskUser<SID:2>UA",
        "UDP Query User",
        "a.exe -d",
        r"%USERPROFILE%",
        "Documents",
        "Backups",
        "Environment",
    ] {
        assert!(text.contains(kept), "{kept} not in\n{text}");
    }
    // The map holds what the marks stand for, and only the broker has it.
    assert_eq!(map.sid(1), Some(SID_SELF));
    assert_eq!(map.sid(2), Some(SID_OTHER));
    assert_eq!(map.drive(1), Some("D:"));
    let debug = format!("{map:?}");
    assert!(!debug.to_lowercase().contains("s-1-5"), "{debug}");
}

#[test]
fn short_and_common_names_are_matched_by_the_documented_rule() {
    let mut env = RedactEnv::sample();
    env.profiles[0].names = vec!["Al".into()];
    let mut r = redact::Redactor::new(&env);
    // A two-letter name hides a segment only as a whole run of letters and digits.
    assert_eq!(r.name("Calendar").text, "Calendar");
    assert_eq!(r.name("Al's files").text, USER_MARK);
    assert_eq!(r.name("AL").text, USER_MARK);
    assert_eq!(r.name("TESTER~1").text, USER_MARK, "a short name of tester");
    assert_eq!(r.name("TES~1").text, USER_MARK);
    assert_eq!(
        r.name("TE~1").text,
        "TE~1",
        "a stem under three letters proves nothing"
    );
    assert_eq!(r.name("purge_test backup").text, HOST_MARK);
    assert_eq!(r.name("a.b@c.io").text, EMAIL_MARK);
    assert_eq!(r.name("node@types").text, "node@types");
    assert_eq!(r.name("x@y").text, "x@y");
}

// -----------------------------------------------------------------------------------------------------------
// Golden views of two fixture scans
// -----------------------------------------------------------------------------------------------------------

fn testdata(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

/// Compares `view` with its golden file; `PURGE_BLESS=1` writes it.
fn golden(name: &str, view: &AgentView) {
    let text = serde_json::to_string_pretty(view).unwrap() + "\n";
    let file = testdata(name);
    if std::env::var_os("PURGE_BLESS").is_some() {
        std::fs::write(&file, &text).unwrap();
    }
    let disk = std::fs::read_to_string(&file)
        .unwrap_or_else(|e| panic!("{}: {e}; run with PURGE_BLESS=1", file.display()))
        .replace("\r\n", "\n");
    assert_eq!(
        disk, text,
        "{name} differs; run with PURGE_BLESS=1 and review"
    );
    let back: AgentView = serde_json::from_str(&disk).unwrap();
    assert_eq!(&back, view);
}

fn scan_items(text: &str) -> Vec<Candidate> {
    let doc: Value = serde_json::from_str(text).unwrap();
    doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| serde_json::from_value(i.clone()).unwrap())
        .collect()
}

#[test]
fn golden_view_of_the_m2_firefox_scan() {
    let candidates = scan_items(include_str!("../../testdata/m2-firefox.scan.json"));
    let sid = "S-1-5-21-1871224937-2691627691-3762806239-1000";
    let mut env = RedactEnv::sample();
    env.user.sid = sid.into();
    env.profiles[0].sid = sid.into();
    env.computer_names = vec!["DESKTOP-RIG01".into()];
    let head = ViewHead {
        scan_id: "s-5a5a5a5a5a5a5a5a".into(),
        rev: 1,
        app: AppFacts {
            name: "Mozilla Firefox (x64 en-US)".into(),
            publisher: Some("Mozilla".into()),
            version: Some("128.0".into()),
            installer: InstallerKind::Nsis,
        },
    };
    let (v, map) = view(&head, &candidates, None, &env);
    v.validate().unwrap();
    assert_eq!(map.candidates().len(), candidates.len());
    let text = serde_json::to_string(&v).unwrap();
    assert!(
        !text.contains("tester") && !text.contains("1871224937"),
        "{text}"
    );
    golden("m6-firefox.view.json", &v);
}

#[test]
fn golden_view_of_the_m6_notes_scan() {
    let text = include_str!("../../testdata/m6-notes.scan.json");
    let doc: Value = serde_json::from_str(text).unwrap();
    let candidates = scan_items(text);
    let residue: ResidueDoc = serde_json::from_value(doc["residue"].clone()).unwrap();
    residue.validate().unwrap();
    let env = RedactEnv::sample();
    let head = ViewHead {
        scan_id: "s-0f0f0f0f0f0f0f0f".into(),
        rev: 3,
        app: AppFacts {
            name: "Acme Notes".into(),
            publisher: Some("Acme Software".into()),
            version: Some("4.2".into()),
            installer: InstallerKind::Inno,
        },
    };
    let (v, _) = view(&head, &candidates, Some(&residue), &env);
    v.validate().unwrap();
    let shaped = v.items.iter().chain(&v.kept).filter(|i| i.shape.is_some());
    assert_eq!(shaped.count(), 1);
    assert!(v.items.iter().any(|i| i.suggested));
    golden("m6-notes.view.json", &v);
}

#[test]
fn the_notes_fixture_residue_is_well_formed() {
    // The fixture's residue names a key candidate of the fixture, as a scan's residue would.
    let doc: Value =
        serde_json::from_str(include_str!("../../testdata/m6-notes.scan.json")).unwrap();
    let residue: ResidueDoc = serde_json::from_value(doc["residue"].clone()).unwrap();
    assert_eq!(residue.schema, ResidueSchema);
    assert_eq!(
        residue.baseline_view,
        ResidueBaselineView {
            name: "local-26340+2".into(),
            trust: BaselineTrust::Local,
        }
    );
    let ids: Vec<String> = scan_items(include_str!("../../testdata/m6-notes.scan.json"))
        .into_iter()
        .map(|c| c.id.0)
        .collect();
    for item in &residue.items {
        let _: &ResidueItem = item;
        assert!(ids.contains(&item.id), "{}", item.id);
        assert_eq!(item.shape.owner, ResidueOwner::Other);
    }
}

// -----------------------------------------------------------------------------------------------------------
// Review of M6-CONTRACT (2026-12-02): the fixes that are not in the canary
// -----------------------------------------------------------------------------------------------------------

#[test]
fn hidden_characters_include_tags_selectors_fillers_and_separators() {
    for c in [
        '\u{034F}',
        '\u{115F}',
        '\u{1160}',
        '\u{2028}',
        '\u{2029}',
        '\u{206A}',
        '\u{206F}',
        '\u{3164}',
        '\u{FE00}',
        '\u{FE0F}',
        '\u{FFA0}',
        '\u{FFF9}',
        '\u{FFFB}',
        '\u{E0001}',
        '\u{E0041}',
        '\u{E007F}',
        '\u{E0100}',
        '\u{E01EF}',
    ] {
        assert!(is_hidden_char(c), "U+{:04X}", u32::from(c));
        let raw = format!("a{c}b");
        assert!(
            raw.parse::<PlaceSegment>().is_err(),
            "U+{:04X}",
            u32::from(c)
        );
    }
    for c in ['a', 'é', '\u{131}', '\u{3042}', '\u{1F600}'] {
        assert!(!is_hidden_char(c), "{c}");
    }
}

#[test]
fn device_names_include_zero_superscripts_and_the_console() {
    for bad in [
        "COM0",
        "lpt0",
        "COM\u{B9}",
        "lpt\u{B2}.txt",
        "CONIN$",
        "conout$",
        "nul.tar.gz",
    ] {
        assert!(bad.parse::<PlaceSegment>().is_err(), "{bad}");
    }
    for good in ["COM10", "Console", "CONINX", "LPT", "Company"] {
        assert!(good.parse::<PlaceSegment>().is_ok(), "{good}");
    }
}

#[test]
fn documents_are_checked_when_read() {
    // A view whose ids are out of order passes serde's own forms but not `validate`.
    let mut json = serde_json::to_value(small_view()).unwrap();
    json["items"][0]["id"] = json!("i9");
    assert!(serde_json::from_value::<AgentView>(json).is_err());
    // An answer past its cap.
    let mut json = serde_json::to_value(assist_out()).unwrap();
    json["answer"] = json!("a".repeat(MAX_ANSWER_CHARS + 1));
    assert!(serde_json::from_value::<AssistOut>(json).is_err());
    // A probe document with an empty model name.
    let mut json = serde_json::to_value(probe_doc(vec![])).unwrap();
    json["model"] = json!(" ");
    assert!(serde_json::from_value::<ProbeDoc>(json).is_err());
}

#[test]
fn probe_verdicts_carry_a_bounded_rule_and_tell_models_three_words() {
    let id = CandidateId("c-0123456789abcdef".into());
    let rejected = ProbeVerdict::Rejected {
        rule_id: RuleId::new("fs.other-app-root").unwrap(),
        app: Some(UntrustedString::unscrubbed("Mozilla Thunderbird")),
    };
    round_trip(&rejected);
    round_trip(&ProbeVerdict::Candidate { id: id.clone() });
    assert_eq!(
        ProbeVerdict::Candidate { id: id.clone() }.answer(),
        ProbeAnswer::Added
    );
    assert_eq!(
        ProbeVerdict::Duplicate { id }.answer(),
        ProbeAnswer::Duplicate
    );
    assert_eq!(rejected.answer(), ProbeAnswer::Refused);
    for answer in [
        ProbeAnswer::Added,
        ProbeAnswer::Duplicate,
        ProbeAnswer::Refused,
    ] {
        let text = serde_json::to_string(&answer).unwrap();
        assert!(["\"added\"", "\"duplicate\"", "\"refused\""].contains(&text.as_str()));
    }
    for bad in [
        "",
        "fs.other-app-root:Mozilla",
        "a b",
        r"C:\x",
        &"r".repeat(65),
    ] {
        assert!(RuleId::new(bad).is_none(), "{bad}");
        let json = json!({"kind": "rejected", "rule_id": bad});
        assert!(
            serde_json::from_value::<ProbeVerdict>(json).is_err(),
            "{bad}"
        );
    }
    assert!(RuleId::new(&"r".repeat(MAX_RULE_ID_CHARS)).is_some());
    let extra = json!({"kind": "rejected", "rule_id": "PROBE-MISSING", "path": r"C:\x"});
    assert!(serde_json::from_value::<ProbeVerdict>(extra).is_err());
}

#[test]
fn the_view_keeps_to_its_byte_budget() {
    let env = RedactEnv::sample();
    let long = "x".repeat(MAX_UNTRUSTED_CHARS);
    let deep: Vec<String> = (0..MAX_PLACE_SEGMENTS).map(|_| long.clone()).collect();
    let place = format!(r"C:\{}", deep.join("\\"));
    let mut candidates = Vec::new();
    for n in 0..(MAX_VIEW_ITEMS as u64) {
        candidates.push(cand(n + 1, path(&place), Band::Weak, false, vec![]));
    }
    for n in 0..(MAX_VIEW_KEPT as u64) {
        candidates.push(cand(
            n + 1_000,
            path(&place),
            Band::Blocked,
            false,
            vec![Blocker::UserData],
        ));
    }
    let (v, map) = view(&head("Acme"), &candidates, None, &env);
    v.validate().unwrap();
    assert!(v.items.len() < MAX_VIEW_ITEMS, "{}", v.items.len());
    assert!(!v.kept.is_empty());
    assert_eq!(
        v.items.len() + v.kept.len() + v.omitted as usize,
        candidates.len()
    );
    assert_eq!(map.candidates().len(), v.items.len() + v.kept.len());
    let bytes: usize = v
        .items
        .iter()
        .chain(&v.kept)
        .map(ViewItem::bytes_bound)
        .sum();
    assert!(bytes <= MAX_VIEW_BYTES);
    assert!(serde_json::to_vec(&v).unwrap().len() <= bytes);
}

#[test]
fn redaction_folds_case_as_windows_does() {
    let mut env = RedactEnv::sample();
    env.user.profile = "C:\\Users\\I\u{15F}\u{131}k".into();
    env.user.appdata = "C:\\Users\\I\u{15F}\u{131}k\\AppData\\Roaming".into();
    env.user.local_appdata = "C:\\Users\\I\u{15F}\u{131}k\\AppData\\Local".into();
    env.profiles[0].root = env.user.profile.clone();
    let mut r = redact::Redactor::new(&env);
    let place = r.path("C:\\USERS\\I\u{15E}IK\\AppData\\Roaming\\Acme");
    assert_eq!(place.base, PlaceToken::AppData);
    assert_eq!(place.render(), r"%APPDATA%\Acme");
    let place = r.path(r"\\?\C:\Users\Işık\Documents");
    assert_eq!(place.base, PlaceToken::UserProfile);
    let key = r.key(&format!(r"\REGISTRY\USER\{}\Software\Acme", env.user.sid));
    assert_eq!(key.render(), r"HKCU\Software\Acme");
}
