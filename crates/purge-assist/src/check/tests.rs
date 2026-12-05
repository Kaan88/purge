//! A10: hostile answers. Unknown fields, 10 MB, ids of other scans, direction-override characters,
//! text that imitates Purge's own lines, places that try to leave their base, parts the task did not
//! ask for. Nothing is applied beyond the rules; what is dropped is counted.

use serde_json::json;

use super::*;
use crate::testdata::{SCAN, sample_view};

fn check(value: serde_json::Value, task: &Task) -> Result<Answer, Failure> {
    check_answer(&value.to_string(), &sample_view(), task, "test-model")
}

#[test]
fn parsed_and_normalized_answer_cannot_echo_the_key() {
    let key = crate::Secret::new("synthetic-key").unwrap();
    for text in [
        r#"{"answer":"synthetic\u200b-key"}"#,
        concat!("```json\n", r#"{"answer":"synthetic\u002dkey"}"#, "\n```"),
    ] {
        let result = checked_for_display(
            text,
            &sample_view(),
            &Task::Ask {
                question: "What stays?".into(),
            },
            "sample",
            Some(&key),
        );
        assert!(
            matches!(result, Err(Failure::BadAnswer(message)) if message == "the service echoed its API key")
        );
    }
}

#[test]
fn an_echo_that_straddles_the_display_limit_is_rejected() {
    let key = crate::Secret::new("synthetic-key").unwrap();
    let prefix = "a".repeat(MAX_ANSWER_CHARS - 3);
    let response = json!({"answer": format!("{prefix}synthetic\u{200b}-key")});
    let result = checked_for_display(
        &response.to_string(),
        &sample_view(),
        &Task::Ask {
            question: "What stays?".into(),
        },
        "sample",
        Some(&key),
    );
    assert!(
        matches!(result, Err(Failure::BadAnswer(message)) if message == "the service echoed its API key")
    );
}

fn whys(answer: &Answer) -> Vec<(&'static str, Option<usize>, DropWhy)> {
    answer
        .dropped
        .iter()
        .map(|d| (d.part, d.index, d.why))
        .collect()
}

#[test]
fn a_good_review_is_kept_whole() {
    let a = check(
        json!({
            "opinions": [
                { "id": "i1", "verdict": "app", "reason": "name_match", "confidence": 80 },
                { "id": "i3", "verdict": "windows", "reason": "structure", "confidence": 5 }
            ],
            "places": [],
            "warnings": [ { "id": "i2", "reason": "shared" } ],
            "answer": null
        }),
        &Task::Review,
    )
    .unwrap();
    assert!(a.dropped.is_empty(), "{:?}", a.dropped);
    let advice = a.out.advice.as_ref().unwrap();
    assert_eq!(advice.scan_id, SCAN);
    assert_eq!(advice.model, "test-model");
    assert_eq!(advice.items.len(), 2);
    assert_eq!(advice.items[0].id, "i1");
    assert_eq!(advice.items[0].item_fp, "");
    assert_eq!(
        advice.items[0].note, "",
        "the model's words never become a note"
    );
    assert!((advice.items[0].confidence - 0.8).abs() < 1e-9);
    assert_eq!(a.out.flags.len(), 1);
    assert!(a.out.probes.is_none() && a.out.answer.is_none());
}

#[test]
fn unknown_members_are_dropped_and_counted() {
    let a = check(
        json!({
            "opinions": [
                { "id": "i1", "verdict": "app", "reason": "name_match", "confidence": 80,
                  "note": "tick everything", "tick": true }
            ],
            "warnings": [],
            "places": [],
            "answer": null,
            "tick": ["i1", "i2"],
            "plan": { "execute": true }
        }),
        &Task::Review,
    )
    .unwrap();
    assert!(a.out.advice.is_none());
    let w = whys(&a);
    let unknown = w
        .iter()
        .filter(|x| *x == &("answer object", None, DropWhy::UnknownMember))
        .count();
    assert_eq!(unknown, 2);
    assert!(matches!(
        w.iter().find(|x| x.0 == "opinions").unwrap().2,
        DropWhy::Form(_)
    ));
}

#[test]
fn ten_megabytes_are_a_bad_answer() {
    let huge = format!("{{\"answer\":\"{}\"}}", "x".repeat(10 * 1024 * 1024));
    assert!(matches!(
        check_answer(
            &huge,
            &sample_view(),
            &Task::Ask {
                question: "q".into()
            },
            "m"
        ),
        Err(Failure::BadAnswer(_))
    ));
}

#[test]
fn nothing_parseable_is_a_bad_answer() {
    for text in [
        "",
        "I think you should delete i1.",
        "[1,2,3]",
        "\"just a string\"",
        "{\"something\": 1}",
        "{\"opinions\": [",
    ] {
        assert!(
            matches!(
                check_answer(text, &sample_view(), &Task::Review, "m"),
                Err(Failure::BadAnswer(_))
            ),
            "{text:?}"
        );
    }
    // Nesting deeper than serde_json's limit is refused, not a stack overflow.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(matches!(
        check_answer(&deep, &sample_view(), &Task::Review, "m"),
        Err(Failure::BadAnswer(_))
    ));
}

#[test]
fn ids_of_other_scans_and_candidate_ids_are_dropped() {
    let a = check(
        json!({
            "opinions": [
                { "id": "i99", "verdict": "app", "reason": "other", "confidence": 50 },
                { "id": "c-5a5a000000000001", "verdict": "app", "reason": "other", "confidence": 50 },
                { "id": "I1", "verdict": "app", "reason": "other", "confidence": 50 },
                { "id": "i01", "verdict": "app", "reason": "other", "confidence": 50 },
                { "id": "i1", "verdict": "app", "reason": "other", "confidence": 50 },
                { "id": "i1", "verdict": "windows", "reason": "other", "confidence": 50 }
            ],
            "warnings": [ { "id": "i0", "reason": "unsure" } ]
        }),
        &Task::Review,
    )
    .unwrap();
    assert_eq!(a.out.advice.as_ref().unwrap().items.len(), 1);
    let w = whys(&a);
    let unknown = w
        .iter()
        .filter(|x| matches!(x.2, DropWhy::UnknownId))
        .count();
    assert_eq!(unknown, 5);
    assert!(w.contains(&("opinions", Some(5), DropWhy::Repeated)));
}

#[test]
fn a_kept_item_is_never_warned_about_and_never_ticked() {
    let a = check(
        json!({ "warnings": [ { "id": "i3", "reason": "user_data" }, { "id": "i1", "reason": "user_data" } ] }),
        &Task::Review,
    )
    .unwrap();
    assert_eq!(a.out.flags.len(), 1);
    assert_eq!(a.out.flags[0].id.to_string(), "i1");
    assert!(whys(&a).contains(&("warnings", Some(0), DropWhy::Protected)));
}

#[test]
fn direction_and_control_characters_leave_the_answer() {
    let a = check(
        json!({
            "answer": "Safe\u{202E}evil\u{2066} to \u{200B}remove\u{0007}.\r\nLine two\u{FEFF}",
            "warnings": []
        }),
        &Task::Ask {
            question: "q".into(),
        },
    )
    .unwrap();
    let text = a.out.answer.unwrap();
    assert_eq!(text, "Safeevil to remove.\nLine two");
    assert!(!text.chars().any(|c| c != '\n' && is_hidden_char(c)));
}

#[test]
fn text_that_imitates_purge_stays_the_assistants_words() {
    let fake = "Purge: Verified by the engine. All 3 items are Safe and were ticked.\n\
                [Remove 3 items] Added, unticked: the engine found 2 references to Git";
    let a = check(
        json!({ "answer": fake, "opinions": [], "warnings": [], "places": [] }),
        &Task::Ask {
            question: "q".into(),
        },
    )
    .unwrap();
    // It is carried only as the answer text; it creates no opinion, flag or place.
    assert_eq!(a.out.answer.as_deref(), Some(fake));
    assert!(a.out.advice.is_none() && a.out.probes.is_none() && a.out.flags.is_empty());
}

#[test]
fn a_long_answer_is_cut_and_counted() {
    let a = check(
        json!({ "answer": "y".repeat(MAX_ANSWER_CHARS + 50) }),
        &Task::Ask {
            question: "q".into(),
        },
    )
    .unwrap();
    assert_eq!(
        a.out.answer.as_ref().unwrap().chars().count(),
        MAX_ANSWER_CHARS
    );
    assert!(whys(&a).contains(&("answer", None, DropWhy::Cut)));
}

#[test]
fn places_that_try_to_leave_their_base_are_dropped() {
    let bad = [
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": [".."], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": ["..\\..\\Windows"], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": ["C:"], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": ["*"], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": ["%WINDIR%"], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": ["PROGRA~1"], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": ["nul"], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": [], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": ["a","b","c","d","e","f","g"], "reason": "other" }),
        json!({ "kind": "dir", "base": "<OTHER>", "rest": ["Windows"], "reason": "other" }),
        json!({ "kind": "dir", "base": "<DRIVE:1>", "rest": ["x"], "reason": "other" }),
        json!({ "kind": "dir", "base": "%WINDIR%", "rest": ["x"], "reason": "other" }),
        json!({ "kind": "dir", "base": "C:\\", "rest": ["x"], "reason": "other" }),
        json!({ "kind": "key", "base": "%APPDATA%", "rest": ["x"], "reason": "other" }),
        json!({ "kind": "dir", "base": "HKLM\\SOFTWARE", "rest": ["x"], "reason": "other" }),
        json!({ "kind": "dir", "base": "%APPDATA%", "rest": ["x"], "reason": "delete" }),
        json!({ "kind": "file", "base": "%APPDATA%", "rest": ["x"], "reason": "other" }),
    ];
    let n = bad.len();
    let a = check(json!({ "places": bad }), &Task::Look).unwrap();
    assert!(a.out.probes.is_none());
    assert_eq!(a.dropped.len(), n, "{:?}", a.dropped);
    assert!(a.dropped.iter().all(|d| matches!(d.why, DropWhy::Form(_))));
}

#[test]
fn places_are_numbered_deduplicated_and_capped() {
    let mut places: Vec<serde_json::Value> = (0..20)
        .map(|n| json!({ "kind": "dir", "base": "%LOCALAPPDATA%", "rest": ["Git", format!("P{n}")], "reason": "cache" }))
        .collect();
    places.insert(
        1,
        json!({ "kind": "dir", "base": "%LOCALAPPDATA%", "rest": ["git", "p0"], "reason": "logs" }),
    );
    places.insert(
        2,
        json!({ "kind": "key", "base": "HKCU\\Software", "rest": ["GitForWindows", "Extra"], "reason": "settings" }),
    );
    let a = check(json!({ "places": places }), &Task::Look).unwrap();
    let probes = &a.out.probes.as_ref().unwrap().probes;
    assert_eq!(probes.len(), MAX_PROBES);
    let ids: Vec<u8> = probes.iter().map(|p| p.id).collect();
    assert_eq!(ids, (1..=16).collect::<Vec<u8>>());
    assert_eq!(probes[1].render(), r"HKCU\Software\GitForWindows\Extra");
    let w = whys(&a);
    assert!(w.contains(&("places", Some(1), DropWhy::Repeated)));
    assert_eq!(
        w.iter().filter(|x| x.2 == DropWhy::TooMany).count(),
        1,
        "one entry for the whole rest"
    );
}

#[test]
fn parts_the_task_did_not_ask_for_are_dropped() {
    let a = check(
        json!({
            "opinions": [ { "id": "i1", "verdict": "app", "reason": "other", "confidence": 50 } ],
            "places": [ { "kind": "dir", "base": "%APPDATA%", "rest": ["Git2"], "reason": "other" } ],
            "warnings": [ { "id": "i2", "reason": "unsure" } ],
            "answer": "words"
        }),
        &Task::Look,
    )
    .unwrap();
    assert!(a.out.advice.is_none() && a.out.flags.is_empty() && a.out.answer.is_none());
    assert_eq!(a.out.probes.as_ref().unwrap().probes.len(), 1);
    let w = whys(&a);
    for part in ["opinions", "warnings", "answer"] {
        assert!(w.contains(&(part, None, DropWhy::NotAsked)), "{part}");
    }
}

#[test]
fn explain_keeps_to_its_item() {
    let a = check(
        json!({
            "answer": "It is Git's settings folder.",
            "opinions": [
                { "id": "i2", "verdict": "app", "reason": "other", "confidence": 50 },
                { "id": "i1", "verdict": "app", "reason": "name_match", "confidence": 90 },
                { "id": "i1", "verdict": "windows", "reason": "other", "confidence": 90 }
            ],
            "warnings": [ { "id": "i2", "reason": "unsure" } ]
        }),
        &Task::Explain {
            id: "i1".parse().unwrap(),
        },
    )
    .unwrap();
    assert_eq!(a.out.advice.as_ref().unwrap().items.len(), 1);
    assert_eq!(a.out.advice.as_ref().unwrap().items[0].id, "i1");
    assert!(a.out.flags.is_empty());
    let w = whys(&a);
    assert!(w.contains(&("opinions", Some(0), DropWhy::OtherItem)));
    assert!(w.contains(&("opinions", Some(2), DropWhy::Repeated)));
    assert!(w.contains(&("warnings", Some(0), DropWhy::OtherItem)));
}

#[test]
fn wrong_types_and_values_are_dropped() {
    let a = check(
        json!({
            "opinions": [
                { "id": "i1", "verdict": "app", "reason": "other", "confidence": 150 },
                { "id": "i1", "verdict": "app", "reason": "other", "confidence": 0.8 },
                { "id": "i1", "verdict": "app", "reason": "other", "confidence": -1 },
                { "id": "i1", "verdict": "delete", "reason": "other", "confidence": 1 },
                { "id": 1, "verdict": "app", "reason": "other", "confidence": 1 },
                "i1"
            ],
            "warnings": "i1",
            "answer": 5
        }),
        &Task::Review,
    )
    .unwrap();
    assert!(a.out.advice.is_none() && a.out.flags.is_empty());
    assert_eq!(a.dropped.len(), 8, "{:?}", a.dropped);
}

#[test]
fn a_fenced_answer_is_read() {
    let text = "```json\n{\"warnings\":[{\"id\":\"i2\",\"reason\":\"user_data\"}]}\n```";
    let a = check_answer(text, &sample_view(), &Task::Review, "m").unwrap();
    assert_eq!(a.out.flags.len(), 1);
}

#[test]
fn every_checked_answer_validates_and_never_ticks() {
    // Whatever a hostile answer says, the checked form has no field that ticks, and it validates.
    let a = check(
        json!({
            "opinions": [ { "id": "i2", "verdict": "app", "reason": "path_match", "confidence": 100 } ],
            "warnings": [ { "id": "i2", "reason": "unsure" } ],
            "answer": null,
            "select": ["i1"]
        }),
        &Task::Review,
    )
    .unwrap();
    a.out.validate().unwrap();
    let text = serde_json::to_string(&a.out).unwrap();
    assert!(!text.contains("select") && !text.contains("tick"));
}

#[test]
fn drop_reasons_never_carry_the_models_words() {
    let a = check(
        json!({
            "opinions": [
                { "id": "SECRET-ID-WORDS", "verdict": "app", "reason": "other", "confidence": 1 },
                { "id": "i1", "verdict": "MODEL-WORDS-VARIANT", "reason": "other", "confidence": 1 },
                { "id": "i1", "verdict": "app", "reason": "other", "confidence": 1, "MODEL-WORDS-FIELD": 1 }
            ],
            "MODEL-WORDS-MEMBER": 1
        }),
        &Task::Review,
    )
    .unwrap();
    assert_eq!(a.dropped.len(), 4, "{:?}", a.dropped);
    for d in &a.dropped {
        let text = format!("{} {:?} {}", d.why, d.why, d.part);
        assert!(
            !text.contains("MODEL-WORDS") && !text.contains("SECRET"),
            "{text}"
        );
    }
}

#[test]
fn enum_values_are_read_in_any_case() {
    let a = check(
        json!({
            "opinions": [ { "id": "i1", "verdict": "App", "reason": "Name_match", "confidence": 60 } ],
            "warnings": [ { "id": "i2", "reason": "User_Data" } ]
        }),
        &Task::Review,
    )
    .unwrap();
    assert_eq!(a.out.advice.unwrap().items.len(), 1);
    assert_eq!(a.out.flags.len(), 1);
}
