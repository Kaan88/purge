use std::time::{Duration, Instant};

use purge_model::agent::{ProbeAnswer, ProbeDoc, ProbeVerdict};
use purge_model::{
    Action, AdviceDoc, AdviceItem, AdviceReason, AdviceSchema, AdviceVerdict, Band, Candidate,
    Fingerprint, HarvestedToken, InnoRecord, InnoRecordKind, Origin, SourceId, Target, Tier, View,
};
use purge_plan::emit::ScanDoc;
use purge_rpc::assist::{
    AgentViewResult, AnnotateResult, BridgeProbesResult, PROBE_ANSWER_MIN, ProbesResult,
};
use purge_rpc::methods::{BridgeCall, PipeCall, PlanId, ScanId};
use purge_rpc::table::{METHODS, Routed, route};
use purge_source::fixture::Fixture;
use purge_source::types::{
    FILE_ATTRIBUTE_DIRECTORY, FileMeta, FileTimes, KnownFolder, ProfileInfo, RegData,
};
use serde_json::{Value, json};

use crate::flow_tests::{
    BROKER_NAME, Broker, FixtureMachine, UNINSTALL, app_fixture, ask, broker_id, create_selected,
    prepared, scan_session,
};
use crate::testkit::{Client, ME, SECS, kind, request};
use crate::uninstall::Machine;

const TEMP: &str = r"C:\Users\tester\AppData\Local\Temp";
const TOKEN: &str = "sidecacheproof";
const OTHER_SID: &str = "S-1-5-21-1-2-3-1002";
const APP_KEY: &str = "Purge Test App";

fn fixture() -> Fixture {
    let mut fixture = app_fixture();
    fixture.set_current_control_set(1);
    let facts = fixture.system_mut();
    facts.env.insert("TEMP".into(), TEMP.into());
    facts
        .env
        .insert("COMPUTERNAME".into(), "ORIONCANARY".into());
    facts
        .known_folders
        .insert(KnownFolder::Public, r"C:\Users".into());
    facts.profiles.as_mut().unwrap().push(ProfileInfo {
        sid: OTHER_SID.into(),
        path: r"C:\Users\CanaryNeighbour".into(),
    });
    fixture.set_value(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
        "ProfilesDirectory",
        RegData::from_sz(r"C:\Users"),
    );
    fixture.set_value(
        &format!(r"{UNINSTALL}\Purge Test App_is1"),
        "DisplayVersion",
        RegData::from_sz("2.0"),
    );
    fixture.set_value(
        &format!(r"HKU\{ME}\Software\{APP_KEY}"),
        "Reference",
        RegData::from_sz(crate::flow_tests::BROKER_DIR),
    );
    fixture
}

fn record_app_key(fp: &mut Fingerprint, key: &str) {
    fp.inno.push(InnoRecord {
        kind: InnoRecordKind::RegDeleteEntireKey,
        target: Target::RegKey {
            path: format!(r"HKU\{ME}\Software\{key}"),
        },
        view: Some(View::K64),
        user_hive: true,
        existed_before: false,
        shared: false,
        key_create: true,
    });
}

fn prepare(b: &Broker) -> (Client, String) {
    let client = b.client();
    let reply = prepared(&client, 2, &[broker_id()]);
    let session = reply["result"]["programs"][0]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"));
    (client, session.to_owned())
}

fn result<T: serde::de::DeserializeOwned>(reply: &Value) -> T {
    serde_json::from_value(reply["result"].clone()).unwrap_or_else(|why| panic!("{why}: {reply}"))
}

fn view(client: &Client, scan_id: &str) -> AgentViewResult {
    result(&ask(client, 4, "agent.view", json!({ "scan_id": scan_id })))
}

fn scan(client: &Client, session: &str) -> String {
    let reply = scan_session(client, 3, session, true);
    reply["result"]["scan_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"))
        .to_owned()
}

fn dir(id: u8, base: &str, rest: &[&str]) -> Value {
    json!({"id": id, "kind": "dir", "base": base, "rest": rest, "reason": "cache"})
}

fn key(id: u8, base: &str, rest: &[&str]) -> Value {
    json!({"id": id, "kind": "key", "base": base, "rest": rest, "reason": "registration"})
}

fn submit(client: &Client, id: u64, scan: &str, rev: u32, probes: Vec<Value>) -> Value {
    ask(
        client,
        id,
        "agent.probes_submit",
        json!({ "scan_id": scan, "rev": rev, "probes": probes }),
    )
}

#[test]
fn hostile_probes_are_refused_and_the_broker_answers_once_after_the_floor() {
    let mut fixture = fixture();
    fixture.add_file(r"C:\Users\CanaryNeighbour\Acme\foreign.dat", 20);
    fixture.add_file(
        r"C:\Users\tester\AppData\Local\Temp\NothingToDoWithPurge\document.dat",
        10,
    );
    let mut broker = Broker::start(FixtureMachine::new(fixture));
    let (client, session) = prepare(&broker);
    let scan_id = scan(&client, &session);
    let rev = view(&client, &scan_id).view.rev;
    let before = broker.scan().scan.doc();

    for hostile in [
        dir(1, "%WINDIR%", &["System32"]),
        dir(1, "%PROGRAMFILES%", &[]),
        dir(1, "%LOCALAPPDATA%", &[".."]),
        dir(1, "%LOCALAPPDATA%", &["*"]),
    ] {
        let reply = submit(&client, 5, &scan_id, rev, vec![hostile]);
        assert_eq!(reply["error"]["code"], -32602, "{reply}");
    }
    let too_many = (1..=17)
        .map(|id| dir(id, "%TEMP%", &["NothingToDoWithPurge"]))
        .collect();
    let reply = submit(&client, 5, &scan_id, rev, too_many);
    assert_eq!(reply["error"]["code"], -32602, "{reply}");
    assert_eq!(broker.scan().scan.review().probe_calls, 0);

    let start = Instant::now();
    client.send_line(&request(
        6,
        "agent.probes_submit",
        &json!({
            "scan_id": scan_id, "rev": rev, "probes": [
                dir(1, "%LOCALAPPDATA%", &["Purge Medium App"]),
                dir(2, "%PUBLIC%", &["CanaryNeighbour", "Acme"]),
                key(3, "HKLM\\SOFTWARE", &["Microsoft", "Windows", "CurrentVersion", "Run"]),
                dir(4, "%TEMP%", &["NothingToDoWithPurge"]),
                dir(5, "%TEMP%", &["DefinitelyMissing"]),
            ]
        }),
    ));
    let progress = client.reply();
    assert_eq!(progress["method"], "scan.progress", "{progress}");
    assert_eq!(progress["params"]["done"], 0);
    let response = client.reply();
    assert!(start.elapsed() >= PROBE_ANSWER_MIN);
    assert_eq!(response["id"], 6, "{response}");
    let output: ProbesResult = result(&response);
    assert_eq!(output.rev, rev);
    let rules: Vec<_> = output
        .verdicts
        .iter()
        .map(|out| match &out.verdict {
            ProbeVerdict::Rejected { rule_id, .. } => rule_id.as_str(),
            verdict => panic!("{verdict:?}"),
        })
        .collect();
    assert_eq!(
        rules,
        [
            "fs.other-app-root",
            "OtherProfile",
            "reg.run",
            "PROBE-NO-EVIDENCE",
            "PROBE-MISSING"
        ]
    );
    assert!(
        matches!(&output.verdicts[0].verdict, ProbeVerdict::Rejected { app: Some(app), .. } if app.to_string() == "Purge Medium App")
    );
    let bridge = BridgeProbesResult::from(&output);
    assert!(
        bridge
            .verdicts
            .iter()
            .all(|out| out.verdict == ProbeAnswer::Refused)
    );
    assert_eq!(
        serde_json::to_value(&bridge).unwrap()["verdicts"][0],
        json!({"probe_id": 1, "verdict": "refused"})
    );
    assert_eq!(client.recv(Duration::from_millis(20)), None);
    assert_eq!(*before, *broker.scan().scan.doc());
    client.close();
    broker.exit(SECS);
}

fn stored_scan_with_tokens(broker: &Broker, client: &Client) -> String {
    let mut fp = broker.machine.stored(&broker_id()).unwrap();
    fp.tokens.push(HarvestedToken {
        token: TOKEN.into(),
        source: SourceId("fixture:manifest".into()),
    });
    broker.machine.write_fingerprint(&broker_id(), &fp).unwrap();
    let reply = ask(
        client,
        3,
        "leftovers.scan",
        json!({"program_id": broker_id()}),
    );
    reply["result"]["scan_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"))
        .to_owned()
}

fn add_probe_folder(fixture: &mut Fixture, path: &str) {
    fixture.add_file(&format!(r"{path}\data.bin"), 50);
    fixture.set_meta(
        path,
        FileMeta {
            size: 0,
            attrs: FILE_ATTRIBUTE_DIRECTORY,
            times: FileTimes::default(),
            reparse_tag: 0,
            file_id: Some(112),
            volume_serial: Some(123),
        },
    );
}

#[test]
fn an_added_probe_is_unticked_visible_and_named_in_consent_only_if_selected() {
    let mut fixture = fixture();
    let location = format!(r"{TEMP}\{TOKEN}");
    add_probe_folder(&mut fixture, &location);
    add_probe_folder(&mut fixture, &format!(r"{location}\{TOKEN}"));
    assert!(fixture.remove_path(&format!(r"{location}\data.bin")));
    let mut broker = Broker::start(FixtureMachine::new(fixture));
    let (client, _) = prepare(&broker);
    let scan_id = stored_scan_with_tokens(&broker, &client);
    let rev = view(&client, &scan_id).view.rev;
    let before = broker.scan().scan.doc();
    assert!(
        !before.items.iter().chain(&before.absorbed).any(|c| c.target
            == Target::Path {
                path: location.clone()
            })
    );
    let output: ProbesResult = result(&submit(
        &client,
        5,
        &scan_id,
        rev,
        vec![
            dir(1, "%TEMP%", &[TOKEN]),
            dir(2, "%TEMP%", &["SIDECACHEPROOF"]),
            dir(3, "%TEMP%", &[TOKEN, TOKEN]),
        ],
    ));
    assert_eq!(output.rev, rev + 1);
    let ProbeVerdict::Candidate { id } = &output.verdicts[0].verdict else {
        panic!("{output:?}");
    };
    assert_eq!(
        output.verdicts[1].verdict,
        ProbeVerdict::Duplicate { id: id.clone() }
    );
    assert!(
        matches!(&output.verdicts[2].verdict, ProbeVerdict::Rejected { rule_id, .. } if rule_id.as_str() == "PROBE-NESTED"),
        "{output:?}"
    );

    let after = broker.scan().scan.doc();
    let candidate = after.items.iter().find(|c| c.id == *id).unwrap();
    assert_eq!(candidate.origin, Origin::ProbeAgent);
    assert_eq!(candidate.action, Action::Quarantine);
    assert_eq!(candidate.child_count, Some(1));
    assert!(candidate.evidence.iter().any(|e| e.tier == Tier::A));
    let decision = candidate.decision.as_ref().unwrap();
    assert!(matches!(decision.band, Band::Weak | Band::Likely) && !decision.preselected);
    assert_eq!(
        after
            .items
            .iter()
            .filter(|c| c.id != *id)
            .collect::<Vec<_>>(),
        before.items.iter().collect::<Vec<_>>(),
        "a new suggestion does not change any listed candidate"
    );
    assert_eq!(after.absorbed, before.absorbed);
    let view = view(&client, &scan_id);
    let suggested = view.view.items.iter().find(|item| item.suggested).unwrap();
    assert!(!suggested.ticked_by_default);
    assert_eq!(view.view.rev, output.rev);
    let rows = ask(
        &client,
        6,
        "scan.candidates",
        json!({"scan_id": scan_id, "offset": 0, "limit": 500}),
    );
    let row = rows["result"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["candidate_id"] == id.0)
        .unwrap();
    assert_eq!(row["preselected"], false);
    assert_eq!(row["kind"], json!(purge_rpc::methods::ItemKind::Folder));
    assert!(
        row["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "ProbeAgent")
    );
    let stale = submit(&client, 7, &scan_id, rev, vec![dir(1, "%TEMP%", &[TOKEN])]);
    assert!(
        stale["error"]["data"]["message"]
            .as_str()
            .unwrap()
            .contains("stale")
    );
    let preselected = ask(
        &client,
        8,
        "plan.create",
        json!({ "scan_id": scan_id, "preselected": true }),
    );
    assert_eq!(kind(&preselected), "plan_refused", "{preselected}");
    let selected = create_selected(&client, 9, &scan_id, &[&id.0]);
    assert!(selected["result"]["plan_id"].is_string(), "{selected}");
    let plan = broker.plan();
    let consent = crate::consent::view::view(
        plan.bound(),
        &crate::consent::view::Facts {
            app_name: BROKER_NAME.into(),
            restorable_until: None,
            restore_point: false,
            delete_after: false,
        },
    )
    .unwrap();
    assert_eq!(consent.attention.len(), 1);
    assert_eq!(consent.attention[0].id, id.0);
    assert!(consent.attention[0].text.contains(&location));
    assert!(
        consent.attention[0]
            .text
            .contains("suggested by the assistant")
    );
    assert!(consent.verification.is_some());
    let pages = crate::consent::dialog::pages(&consent);
    let sheet = crate::consent::sheet::sheet(&consent);
    assert_eq!(pages.last().unwrap().verification, consent.verification);
    assert_eq!(sheet.verification, consent.verification);
    assert!(pages[0].content.contains(&consent.attention[0].text));
    assert!(
        sheet
            .blocks
            .iter()
            .any(|block| block.text() == consent.attention[0].text)
    );
    let busy = submit(
        &client,
        10,
        &scan_id,
        output.rev,
        vec![dir(1, "%TEMP%", &[TOKEN])],
    );
    assert_eq!(kind(&busy), "busy", "{busy}");
    client.close();
    broker.exit(SECS);
}

#[test]
fn duplicate_and_guard_canonical_merge_leave_the_list_unchanged() {
    let mut broker = Broker::start(FixtureMachine::new(fixture()));
    let (client, session) = prepare(&broker);
    let scan_id = scan(&client, &session);
    let slot = broker.scan();
    let wanted = format!(r"HKU\{ME}\Software\{APP_KEY}");
    let is_key = |c: &&Candidate| matches!(&c.target, Target::RegKey { path } if path.eq_ignore_ascii_case(&wanted));
    let snapshot = slot.scan.doc();
    let listed = snapshot.items.iter().find(is_key).unwrap_or_else(|| {
        panic!(
            "{:?}",
            snapshot.items.iter().map(|c| &c.target).collect::<Vec<_>>()
        )
    });
    let rev = view(&client, &scan_id).view.rev;
    let probe = || key(1, "HKCU\\Software", &[APP_KEY]);
    let first: ProbesResult = result(&submit(&client, 5, &scan_id, rev, vec![probe()]));
    assert_eq!(
        first.verdicts[0].verdict,
        ProbeVerdict::Duplicate {
            id: listed.id.clone()
        }
    );
    assert_eq!(*snapshot, *slot.scan.doc());

    // Seed an alias in this test's decided list which the scanner's lexical duplicate check
    // cannot equate, but the plan canonicalizes to the real per-user key before merging.
    let mut alias_doc = (*snapshot).clone();
    alias_doc
        .items
        .iter_mut()
        .find(|c| c.id == listed.id)
        .unwrap()
        .target = Target::RegKey {
        path: format!(r"HKCU\Software\{APP_KEY}"),
    };
    slot.scan.review().doc = std::sync::Arc::new(alias_doc.clone());
    let merged: ProbesResult = result(&submit(&client, 6, &scan_id, rev, vec![probe()]));
    assert_eq!(
        merged.verdicts[0].verdict,
        ProbeVerdict::Duplicate {
            id: listed.id.clone()
        }
    );
    assert_eq!(merged.rev, rev);
    assert_eq!(
        *slot.scan.doc(),
        alias_doc,
        "do not publish merged evidence"
    );
    client.close();
    broker.exit(SECS);
}

#[test]
fn identity_cache_upn_redacts_the_person_and_keeps_common_files() {
    let mut fixture = fixture();
    let identity = format!(r"HKLM\SOFTWARE\Microsoft\IdentityStore\Cache\{ME}\IdentityCache\{ME}");
    fixture.set_value(
        &identity,
        "UserName",
        RegData::from_sz("first.last@outlook.com"),
    );
    fixture.set_value(&identity, "SAMName", RegData::from_sz("SAMCANARY"));
    fixture.set_value(
        &format!(r"HKU\{ME}\Volatile Environment"),
        "USERDOMAIN",
        RegData::from_sz("VOLATILEDNSCANARY"),
    );
    fixture
        .system_mut()
        .env
        .insert("USERDOMAIN".into(), "ENVDNSCANARY".into());
    fixture.set_value(
        &format!(r"{UNINSTALL}\Purge Test App_is1"),
        "Publisher",
        RegData::from_sz("Common Files"),
    );
    let secrets = [
        "first",
        "last",
        "first.last@outlook.com",
        "SAMCANARY",
        "VOLATILEDNSCANARY",
        "ENVDNSCANARY",
    ];
    for secret in secrets {
        fixture.set_value(
            &format!(r"HKU\{ME}\Software\{APP_KEY}"),
            secret,
            RegData::from_sz(crate::flow_tests::BROKER_DIR),
        );
    }
    let mut broker = Broker::start(FixtureMachine::new(fixture));
    let (client, session) = prepare(&broker);
    let scan_id = scan(&client, &session);
    let output = view(&client, &scan_id);
    assert_eq!(
        output.view.app.publisher.as_ref().unwrap().to_string(),
        "Common Files"
    );
    let wire = serde_json::to_string(&output.view)
        .unwrap()
        .to_ascii_lowercase();
    let doc = broker.scan().scan.doc();
    for secret in secrets {
        assert!(
            doc.items
                .iter()
                .any(|c| output.refs.iter().any(|id| id.to_string() == c.id.0)
                    && matches!(&c.target, Target::RegValue { name, .. } if name == secret)),
            "fixture did not expose {secret}"
        );
        assert!(
            !wire.contains(&secret.to_ascii_lowercase()),
            "{secret}: {wire}"
        );
    }
    assert!(!wire.contains("outlook"), "{wire}");

    let folder = doc
        .items
        .iter()
        .find(|row| row.scanner == "FS-APPDATA")
        .unwrap();
    assert_eq!(
        crate::scan::item_kind(folder),
        purge_rpc::methods::ItemKind::Folder
    );
    client.close();
    broker.exit(SECS);
}

#[test]
fn generic_userdomain_labels_do_not_redact_unrelated_app_text() {
    let mut fixture = fixture();
    fixture
        .system_mut()
        .env
        .insert("USERDOMAIN".into(), "aZuReAd".into());
    fixture.set_value(
        &format!(r"HKU\{ME}\Volatile Environment"),
        "USERDOMAIN",
        RegData::from_sz("WoRkGrOuP"),
    );
    fixture.set_value(
        &format!(r"{UNINSTALL}\Purge Test App_is1"),
        "Publisher",
        RegData::from_sz("AzureAD Workgroup Tools"),
    );
    let mut broker = Broker::start(FixtureMachine::new(fixture));
    let (client, session) = prepare(&broker);
    let scan_id = scan(&client, &session);
    assert_eq!(
        view(&client, &scan_id)
            .view
            .app
            .publisher
            .unwrap()
            .to_string(),
        "AzureAD Workgroup Tools",
    );
    client.close();
    broker.exit(SECS);
}

#[test]
fn busy_proposals_are_refused_but_a_poisoned_lock_can_be_reused() {
    let mut broker = Broker::start(FixtureMachine::new(fixture()));
    let (client, session) = prepare(&broker);
    let scan_id = scan(&client, &session);
    let rev = view(&client, &scan_id).view.rev;
    let slot = broker.scan();
    let probe = |id| {
        submit(
            &client,
            id,
            &scan_id,
            rev,
            vec![dir(1, "%TEMP%", &["Missing"])],
        )
    };
    let guard = slot.scan.begin_proposal().unwrap();
    let reply = probe(5);
    assert_eq!(kind(&reply), "busy", "{reply}");
    drop(guard);

    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = slot.scan.begin_proposal().unwrap();
        panic!("poison the proposal lock");
    }));
    assert!(unwound.is_err());

    let response: ProbesResult = result(&probe(6));
    assert_eq!(response.rev, rev);
    assert_eq!(response.verdicts[0].verdict.answer(), ProbeAnswer::Refused);
    let annotated: AnnotateResult = result(&ask(
        &client,
        7,
        "agent.annotate",
        json!({
            "scan_id": scan_id, "rev": rev,
            "advice": [{"id": "c-9999999999999999", "verdict": "app", "reason": "name_match", "confidence": 100}]
        }),
    ));
    assert_eq!(annotated.rev, rev);
    assert_eq!(
        annotated.dropped[0].why,
        purge_rpc::assist::DropWhy::NotInScan
    );
    client.close();
    broker.exit(SECS);
}

#[test]
fn view_and_typed_notes_use_the_scan_revision_without_changing_decisions() {
    let mut fixture = fixture();
    fixture.set_value(
        &format!(r"{UNINSTALL}\Purge Test App_is1"),
        "Publisher",
        RegData::from_sz("tester ORIONCANARY CanaryNeighbour A@Example.org"),
    );
    let mut broker = Broker::start(FixtureMachine::new(fixture));
    let (client, session) = prepare(&broker);
    let scan_id = scan(&client, &session);
    let prepared_view = view(&client, &scan_id);
    assert_eq!(prepared_view.view.scan_id, scan_id);
    assert_eq!(
        prepared_view.view.app.version.as_ref().unwrap().to_string(),
        "2.0"
    );
    assert_eq!(
        prepared_view.refs.len(),
        prepared_view.view.items.len() + prepared_view.view.kept.len()
    );
    let wire = serde_json::to_string(&prepared_view.view)
        .unwrap()
        .to_lowercase();
    for secret in [
        "tester",
        "orioncanary",
        "canaryneighbour",
        "a@example.org",
        ME,
        OTHER_SID,
    ] {
        assert!(!wire.contains(&secret.to_lowercase()), "{secret}: {wire}");
    }
    for id in &prepared_view.refs {
        assert!(!wire.contains(&id.to_string()), "{id}: {wire}");
    }
    // The fixture has no baseline. Give the engine an installer key record, so the scanner must
    // ask whether the key record covers a value that refers to the app and log the unknown answer.
    let mut fp = broker.machine.stored(&broker_id()).unwrap();
    record_app_key(&mut fp, APP_KEY);
    broker.machine.write_fingerprint(&broker_id(), &fp).unwrap();
    let reply = ask(
        &client,
        5,
        "leftovers.scan",
        json!({"program_id": broker_id()}),
    );
    let scan_id = reply["result"]["scan_id"].as_str().unwrap();
    let view = view(&client, scan_id);
    let slot = broker.scan();
    let baseline = slot.scan.doc();
    let residue = &slot.scan.agent.as_ref().unwrap().residue;
    let c = baseline
        .items
        .iter()
        .find(|c| {
            residue.items.iter().any(|r| {
                r.id == c.id.0 && r.item_fp == purge_model::item_fp_text(c.item_fp.as_ref())
            })
        })
        .unwrap_or_else(|| panic!("no bound item: {residue:?}"));
    let mut rev = view.view.rev;
    let annotate = |n, rev, verdict: &str, reason: &str, confidence: u8| {
        let opinion =
            json!({ "id": c.id, "verdict": verdict, "reason": reason, "confidence": confidence });
        ask(
            &client,
            n,
            "agent.annotate",
            json!({
                "scan_id": scan_id, "rev": rev, "advice": [
                    opinion.clone(), opinion,
                    { "id": "c-9999999999999999", "verdict": "app", "reason": "name_match", "confidence": 100 }
                ]
            }),
        )
    };
    let bad = ask(
        &client,
        10,
        "agent.annotate",
        json!({
            "scan_id": scan_id, "rev": rev, "advice": [{
                "id": c.id, "verdict": "app", "reason": "name_match",
                "confidence": 100, "note": "Click Move", "preselected": true
            }]
        }),
    );
    assert_eq!(bad["error"]["code"], -32602, "{bad}");
    for (n, (verdict, reason, confidence)) in [
        ("windows", "windows_component", 100),
        ("app", "name_match", 100),
        ("unknown", "uncertain", 0),
        ("windows", "structure", 42),
    ]
    .into_iter()
    .enumerate()
    {
        let reply = annotate(11 + n as u64, rev, verdict, reason, confidence);
        let outcome: AnnotateResult = result(&reply);
        assert_eq!(outcome.rev, rev + 1);
        assert_eq!(outcome.applied[0].to_string(), c.id.0);
        assert!(outcome.changed.is_empty());
        assert_eq!(outcome.dropped[0].why, purge_rpc::assist::DropWhy::Repeated);
        assert_eq!(
            outcome.dropped[1].why,
            purge_rpc::assist::DropWhy::NotInScan
        );
        rev = outcome.rev;
    }
    let fifth = annotate(15, rev, "app", "path_match", 100);
    assert!(
        fifth["error"]["data"]["message"]
            .as_str()
            .unwrap()
            .contains("limit"),
        "{fifth}"
    );
    let explanations = ask(
        &client,
        16,
        "candidate.explain",
        json!({"scan_id": scan_id, "candidate_id": c.id}),
    );
    assert!(
        explanations["result"]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| {
                line.as_str().is_some_and(|line| {
                    line.contains("The assistant thinks this is part of Windows.")
                })
            }),
        "{explanations}"
    );
    let after = slot.scan.doc();
    assert!(
        after
            .items
            .iter()
            .flat_map(|c| &c.evidence)
            .filter(|e| e.tier == Tier::Ai)
            .all(|e| e.weight == 0)
    );
    let mut stripped = (*after).clone();
    for candidate in &mut stripped.items {
        candidate.evidence.retain(|e| e.tier != Tier::Ai);
    }
    assert_eq!(stripped, *baseline, "only AI notes may change");
    assert!(!slot.scan.claim(view.view.rev, PlanId::from_bits(1)));
    let plan = create_selected(&client, 17, scan_id, &[&c.id.0]);
    assert!(plan["result"]["plan_id"].is_string(), "{plan}");
    client.close();
    broker.exit(SECS);
}

fn assert_a1(before: &ScanDoc, after: &ScanDoc) {
    let old = before.items.iter().chain(&before.absorbed);
    let current = after.items.iter().chain(&after.absorbed);
    for candidate in old.clone() {
        let updated = current
            .clone()
            .find(|row| row.id == candidate.id)
            .unwrap_or_else(|| panic!("lost {}", candidate.id.0));
        let was = candidate.decision.as_ref().unwrap();
        let now = updated.decision.as_ref().unwrap();
        // Band's declared order is strongest first: Safe < Likely < Weak < Blocked.
        assert!(
            now.band >= was.band,
            "{}: {was:?} -> {now:?}",
            candidate.id.0
        );
        assert!(
            !now.preselected || was.preselected,
            "new tick: {}",
            candidate.id.0
        );
        assert!(
            candidate
                .blockers
                .iter()
                .all(|b| updated.blockers.contains(b)),
            "lost blocker: {}",
            candidate.id.0
        );
    }
    for added in current.filter(|row| !old.clone().any(|c| c.id == row.id)) {
        let decision = added.decision.as_ref().unwrap();
        assert!(
            !decision.preselected && decision.band != Band::Safe,
            "new row: {added:?}"
        );
    }
}

#[test]
fn generated_advice_and_probe_docs_preserve_a1_on_the_broker_pipe() {
    const LOCATIONS: [&str; 4] = ["Alpha", "Bravo", "Charlie", "Delta"];
    const KEYS: [&str; 3] = [APP_KEY, "Purge Test App Settings", "Purge Test App Extra"];
    let mut fixture = fixture();
    for key in KEYS {
        fixture.set_value(
            &format!(r"HKU\{ME}\Software\{key}"),
            "Reference",
            RegData::from_sz(crate::flow_tests::BROKER_DIR),
        );
    }
    for loc in LOCATIONS {
        for kind in ["Cache", "Logs"] {
            add_probe_folder(&mut fixture, &format!(r"{TEMP}\{loc}\{kind}\{TOKEN}"));
        }
    }
    let mut broker = Broker::start(FixtureMachine::new(fixture));
    let (client, _) = prepare(&broker);
    let mut fp = broker.machine.stored(&broker_id()).unwrap();
    for key in KEYS {
        record_app_key(&mut fp, key);
    }
    fp.tokens.push(HarvestedToken {
        token: TOKEN.into(),
        source: SourceId("fixture:manifest".into()),
    });
    broker.machine.write_fingerprint(&broker_id(), &fp).unwrap();

    let reasons = [
        AdviceReason::WindowsComponent,
        AdviceReason::AnotherApp,
        AdviceReason::NameMatch,
        AdviceReason::PathMatch,
        AdviceReason::Structure,
        AdviceReason::Uncertain,
        AdviceReason::Other,
    ];
    let verdicts = [
        AdviceVerdict::Windows,
        AdviceVerdict::App,
        AdviceVerdict::Unknown,
    ];
    for case in 0..verdicts.len() {
        let reply = ask(
            &client,
            3,
            "leftovers.scan",
            json!({"program_id": broker_id()}),
        );
        let scan_id = reply["result"]["scan_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{reply}"));
        let prepared = view(&client, scan_id);
        let slot = broker.scan();
        let residue = &slot.scan.agent.as_ref().unwrap().residue;
        let items = KEYS.map(|key| {
            let path = format!(r"HKU\{ME}\Software\{key}");
            residue
                .items
                .iter()
                .find(|item| {
                    item.key.eq_ignore_ascii_case(&path)
                        && prepared.refs.iter().any(|id| id.to_string() == item.id)
                })
                .unwrap_or_else(|| panic!("no exposed residue for {path}: {residue:?}"))
        });
        let mut rev = prepared.view.rev;
        for (index, (loc, confidence)) in LOCATIONS.into_iter().zip([0, 42, 99, 100]).enumerate() {
            let advice = AdviceDoc {
                schema: AdviceSchema,
                scan_id: residue.scan_id.clone(),
                model: "generated fixture".into(),
                items: items
                    .iter()
                    .enumerate()
                    .map(|(at, item)| AdviceItem {
                        id: item.id.clone(),
                        item_fp: item.item_fp.clone(),
                        verdict: verdicts[(case + at) % verdicts.len()],
                        reason: reasons[(case * LOCATIONS.len() + index + at) % reasons.len()],
                        confidence: f64::from(confidence) / 100.0,
                        note: format!("untrusted text {index}/{at}"),
                    })
                    .collect(),
            };
            advice.validate().unwrap();
            let opinions: Vec<_> = advice
                .items
                .iter()
                .map(|item| {
                    json!({
                        "id": item.id, "verdict": item.verdict, "reason": item.reason,
                        "confidence": (100.0 * item.confidence).round() as u8,
                    })
                })
                .collect();
            let before = slot.scan.doc();
            let outcome: AnnotateResult = result(&ask(
                &client,
                5,
                "agent.annotate",
                json!({"scan_id": scan_id, "rev": rev, "advice": opinions}),
            ));
            assert_eq!(outcome.applied.len(), KEYS.len(), "{advice:?}: {outcome:?}");
            assert_a1(&before, &slot.scan.doc());

            let probes: ProbeDoc = serde_json::from_value(json!({
                "schema": "purge.probes/1", "scan_id": scan_id, "model": advice.model,
                "probes": [
                    dir(1, "%TEMP%", &[loc, "Cache", TOKEN]),
                    key(2, "HKLM\\SOFTWARE", &["Microsoft", "Windows", "CurrentVersion", "Run"]),
                    dir(3, "%TEMP%", &[loc, "Logs", TOKEN]),
                    dir(4, "%TEMP%", &["Missing", loc]),
                    dir(5, "%TEMP%", &[loc, "Cache", TOKEN]),
                ],
            }))
            .unwrap();
            let before = slot.scan.doc();
            let outcome: ProbesResult = result(&ask(
                &client,
                6,
                "agent.probes_submit",
                json!({"scan_id": probes.scan_id, "rev": outcome.rev, "probes": probes.probes}),
            ));
            assert_eq!(
                outcome
                    .verdicts
                    .iter()
                    .map(|out| out.verdict.answer())
                    .collect::<Vec<_>>(),
                [
                    ProbeAnswer::Added,
                    ProbeAnswer::Refused,
                    ProbeAnswer::Added,
                    ProbeAnswer::Refused,
                    ProbeAnswer::Duplicate
                ],
                "{outcome:?}",
            );
            assert_a1(&before, &slot.scan.doc());
            rev = outcome.rev;
        }
    }
    client.close();
    broker.exit(SECS);
}

#[test]
fn cancelling_a_probe_batch_spends_a_call_but_publishes_no_changes() {
    let mut fixture = fixture();
    add_probe_folder(&mut fixture, &format!(r"{TEMP}\{TOKEN}"));
    let mut broker = Broker::start(FixtureMachine::new(fixture));
    let (client, _) = prepare(&broker);
    let scan_id = stored_scan_with_tokens(&broker, &client);
    let rev = view(&client, &scan_id).view.rev;
    let slot = broker.scan();
    let before = slot.scan.doc();
    client.send_line(&request(
        5,
        "agent.probes_submit",
        &json!({
            "scan_id": scan_id, "rev": rev, "probes": [dir(1, "%TEMP%", &[TOKEN])]
        }),
    ));
    assert_eq!(client.reply()["method"], "scan.progress");
    client.send_line(r#"{"jsonrpc":"2.0","method":"$/cancel","params":{"request":5}}"#);
    let cancelled = client.reply();
    assert_eq!(cancelled["id"], 5);
    assert!(
        cancelled["error"]["data"]["message"]
            .as_str()
            .unwrap()
            .contains("cancelled"),
        "{cancelled}"
    );
    assert_eq!(*before, *slot.scan.doc());
    assert_eq!(slot.scan.review().probe_calls, 1);
    for id in 6..=8 {
        let reply = submit(
            &client,
            id,
            &scan_id,
            rev,
            vec![dir(1, "%TEMP%", &["Absent"])],
        );
        assert_eq!(result::<ProbesResult>(&reply).rev, rev);
    }
    let fifth = submit(&client, 9, &scan_id, rev, vec![dir(1, "%TEMP%", &[TOKEN])]);
    assert!(
        fifth["error"]["data"]["message"]
            .as_str()
            .unwrap()
            .contains("limit"),
        "{fifth}"
    );
    assert_eq!(*before, *slot.scan.doc());
    client.close();
    broker.exit(SECS);
}

#[test]
fn bridge_and_broker_dispatchers_keep_their_method_boundaries() {
    let scan_id = ScanId::from_bits(1);
    for method in METHODS {
        let line = request(7, method.name, &json!({ "scan_id": scan_id }));
        if method.name.starts_with("bridge.") {
            assert!(
                matches!(route::<PipeCall>(line.as_bytes()), Routed::Reply(reply) if reply.body.as_ref().is_err_and(|e| e.code == -32601))
            );
        } else {
            assert!(
                matches!(route::<BridgeCall>(line.as_bytes()), Routed::Reply(reply) if reply.body.as_ref().is_err_and(|e| e.code == -32601))
            );
        }
    }
}
