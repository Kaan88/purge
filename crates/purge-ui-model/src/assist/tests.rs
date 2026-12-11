//! Tests of the assistant's models: every state of §1.2, every path to `Send` (A8, the model's half),
//! the selected set never growing on the assistant's word (A3), the note rules of §1.4, and the
//! Settings card (consent per address and keys that never follow an address).

use std::collections::{BTreeSet, HashSet};

use purge_model::agent::{
    AssistOut, AssistOutSchema, BlockerKind, Flag, FlagReason, ProbeDoc, ProbeSchema, ViewId,
};
use purge_model::{
    AdviceDoc, AdviceItem, AdviceReason, AdviceSchema, AdviceVerdict, Band, Category,
};
use purge_rpc::assist::{AgentViewResult, AnnotateResult, DropWhy, Dropped};
use purge_rpc::methods::{CandidateRef, ScanId};
use serde_json::json;

use super::*;

// -----------------------------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------------------------

fn scan() -> ScanId {
    "s-0123456789abcdef".parse().unwrap()
}

fn cand(n: u64) -> CandidateRef {
    format!("c-{n:016x}").parse().unwrap()
}

fn vid(n: u16) -> ViewId {
    ViewId::new(n).unwrap()
}

/// A view of three items (i1, i2 offered; i3 kept) and its refs c-1, c-2, c-3.
fn view(rev: u32) -> AgentViewResult {
    let item = |id: &str, band: &str, rest: &str| {
        json!({
            "id": id, "kind": "path",
            "place": {"base": "%APPDATA%", "rest": [{"text": rest}]},
            "band": band, "category": "AppData", "harm": "Low",
            "size_step": "small", "age_step": "unknown",
            "evidence": [], "blockers": if band == "Blocked" { json!([{"kind": BlockerKind::InUse}]) } else { json!([]) },
            "ticked_by_default": band == "Safe"
        })
    };
    serde_json::from_value(json!({
        "view": {
            "schema": "purge.agent-view/1",
            "scan_id": "s-0123456789abcdef",
            "rev": rev,
            "app": {"name": {"text": "Acme"}, "installer": "Inno"},
            "items": [item("i1", "Weak", "Acme"), item("i2", "Safe", "Acme Cache")],
            "kept": [item("i3", "Blocked", "Shared")],
            "omitted": 0
        },
        "refs": [cand(1), cand(2), cand(3)]
    }))
    .unwrap()
}

/// Settings with one consented online service.
fn online() -> AssistSettings {
    let mut s = AssistSettings::new();
    let id = s.add_anthropic();
    s.on_key_stored(id);
    assert_eq!(
        s.select(id),
        [SettingsEffect::AskConsent {
            service: "Anthropic".into()
        }]
    );
    assert_eq!(s.on_consent(true), [SettingsEffect::Save]);
    assert!(s.ready().is_some());
    s
}

fn local() -> AssistSettings {
    let mut s = AssistSettings::new();
    s.set_mode(AssistMode::Local);
    let id = s.active().unwrap().id;
    s.set_model(id, "llama3.2");
    assert!(s.ready().is_some());
    s
}

fn out() -> AssistOut {
    AssistOut {
        schema: AssistOutSchema,
        advice: None,
        probes: None,
        flags: Vec::new(),
        answer: None,
    }
}

fn advice(items: &[(&str, AdviceVerdict, AdviceReason)]) -> AdviceDoc {
    AdviceDoc {
        schema: AdviceSchema,
        scan_id: "s-0123456789abcdef".into(),
        model: "m".into(),
        items: items
            .iter()
            .map(|(id, verdict, reason)| AdviceItem {
                id: (*id).into(),
                item_fp: String::new(),
                verdict: *verdict,
                confidence: 0.7,
                reason: *reason,
                note: "whatever the model said".into(),
            })
            .collect(),
    }
}

/// A pane waiting for a confirmed request's answer.
fn waiting(settings: &AssistSettings) -> AssistPane {
    let mut pane = AssistPane::new();
    pane.show_scan(scan());
    assert_eq!(
        pane.review(settings),
        [AssistRequest::GetView(purge_rpc::assist::AgentViewParams {
            scan_id: scan()
        })]
    );
    assert_eq!(
        pane.on_view(Ok(view(1))),
        [AssistRequest::Prepare { task: Task::Review }]
    );
    pane.on_prepared("REQUEST", settings);
    let sent = pane.preview_send(settings);
    assert!(
        matches!(sent.as_slice(), [AssistRequest::Send { .. }]),
        "{sent:?}"
    );
    pane
}

// -----------------------------------------------------------------------------------------------
// States (§1.2)
// -----------------------------------------------------------------------------------------------

#[test]
fn every_state_of_the_pane() {
    let off = AssistSettings::new();
    let mut pane = AssistPane::new();
    pane.show_scan(scan());
    // not_set_up: Off, and a click goes to Settings.
    assert_eq!(pane.state(&off), PaneState::NotSetUp);
    assert_eq!(pane.state_text(&off), text::NOT_SET_UP);
    assert!(!pane.toggle_visible(&off));
    assert_eq!(pane.review(&off), [AssistRequest::OpenSettings]);

    // idle.
    let s = online();
    let mut pane = AssistPane::new();
    pane.show_scan(scan());
    assert!(pane.toggle_visible(&s));
    assert_eq!(pane.state(&s), PaneState::Idle);
    assert_eq!(
        AssistPane::head(&s),
        (text::PANE_HEAD, Some(text::CHIP_ONLINE))
    );
    assert_eq!(
        AssistPane::head(&local()),
        (text::PANE_HEAD, Some(text::CHIP_LOCAL))
    );

    // waiting (for the view, then the text), then preview.
    pane.review(&s);
    assert_eq!(pane.state(&s), PaneState::Waiting);
    assert_eq!(pane.state_text(&s), text::PREPARING);
    pane.on_view(Ok(view(1)));
    assert_eq!(
        pane.on_prepared("REQUEST", &s),
        [AssistRequest::ShowPreview {
            text: "REQUEST".into()
        }]
    );
    assert_eq!(pane.state(&s), PaneState::Preview);
    // "Don't send": idle, nothing sent.
    pane.preview_cancel();
    assert_eq!(pane.state(&s), PaneState::Idle);
    // waiting for the answer, with Stop.
    pane.look(&s);
    pane.on_prepared("LOOK", &s);
    assert_eq!(
        pane.preview_send(&s),
        [AssistRequest::Send {
            task: Task::Look,
            text: "LOOK".into()
        }]
    );
    assert_eq!(pane.state(&s), PaneState::Waiting);
    assert_eq!(pane.state_text(&s), text::WAITING);
    assert_eq!(pane.stop(), [AssistRequest::Stop]);
    assert_eq!(pane.state(&s), PaneState::Idle);
    // An answer after Stop is ignored.
    assert!(pane.on_outcome(Ok(out())).is_empty());

    // done.
    let s = online();
    let mut pane = waiting(&s);
    assert!(pane.on_outcome(Ok(out())).is_empty());
    assert_eq!(pane.state(&s), PaneState::Done);
    assert_eq!(pane.state_text(&s), text::DONE);

    // failed, every reason.
    for (reason, line) in [
        (
            FailReason::Offline {
                address: "127.0.0.1:11434".into(),
            },
            "No answer from 127.0.0.1:11434. The rest of Purge works without it.".to_owned(),
        ),
        (FailReason::KeyRefused, text::FAILED_KEY_REFUSED.into()),
        (FailReason::Declined, text::FAILED_DECLINED.into()),
        (FailReason::BadAnswer, text::FAILED_BAD_ANSWER.into()),
        (FailReason::Busy, text::FAILED_BUSY.into()),
        (FailReason::TooLarge, text::FAILED_TOO_LARGE.into()),
    ] {
        let mut pane = waiting(&s);
        assert!(pane.on_outcome(Err(reason.clone())).is_empty());
        assert_eq!(pane.state(&s), PaneState::Failed(reason));
        assert_eq!(pane.state_text(&s), line);
        // A failed pane takes the next click.
        assert!(!pane.review(&s).is_empty());
    }

    // A click while a request is on its way does nothing.
    let mut pane = waiting(&s);
    assert!(pane.review(&s).is_empty());
    assert!(pane.ask("why?", &s).is_empty());

    // Turning the assistant Off shows not_set_up at once.
    let mut s2 = online();
    let pane = AssistPane::new();
    s2.set_mode(AssistMode::Off);
    assert_eq!(pane.state(&s2), PaneState::NotSetUp);
}

#[test]
fn a_view_of_another_scan_or_an_error_is_a_bad_answer() {
    let s = online();
    let mut pane = AssistPane::new();
    pane.show_scan("s-ffffffffffffffff".parse().unwrap());
    pane.review(&s);
    assert!(pane.on_view(Ok(view(1))).is_empty());
    assert_eq!(pane.state(&s), PaneState::Failed(FailReason::BadAnswer));
    let mut pane = AssistPane::new();
    pane.show_scan(scan());
    pane.review(&s);
    assert!(pane.on_view(Err("gone".into())).is_empty());
    assert_eq!(pane.state(&s), PaneState::Failed(FailReason::BadAnswer));
}

// -----------------------------------------------------------------------------------------------
// A8: every path to Send
// -----------------------------------------------------------------------------------------------

/// A small deterministic generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn send_needs_consent_and_is_exactly_what_the_preview_showed() {
    for seed in 1..=300u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut settings = AssistSettings::new();
        let anthropic = settings.add_anthropic();
        let ollama = settings.add_preset(Preset::Ollama);
        settings.set_model(ollama, "llama3.2");
        let custom = settings.add_custom("Mine", "https://llm.example.net/v1", "m1");
        let mut pane = AssistPane::new();
        pane.show_scan(scan());
        let mut shown: Option<String> = None;
        let mut texts = 0u32;
        for _ in 0..60 {
            let preview_was_up = pane.state(&settings) == PaneState::Preview;
            let ready_before = settings.ready();
            let (event, requests) = match rng.below(16) {
                0 => ("review", pane.review(&settings)),
                1 => ("look", pane.look(&settings)),
                2 => ("ask", pane.ask("Why was it kept?", &settings)),
                3 => ("view", pane.on_view(Ok(view(1)))),
                4 => {
                    texts += 1;
                    (
                        "prepared",
                        pane.on_prepared(&format!("TEXT {texts}"), &settings),
                    )
                }
                5 => ("preview_send", pane.preview_send(&settings)),
                6 => {
                    pane.preview_cancel();
                    ("cancel", Vec::new())
                }
                7 => ("outcome", pane.on_outcome(Err(FailReason::Busy))),
                8 => ("stop", pane.stop()),
                9 => {
                    let _ = settings.select(anthropic);
                    ("select", Vec::new())
                }
                10 => {
                    let _ = settings.select(ollama);
                    ("select", Vec::new())
                }
                11 => {
                    let _ = settings.select(custom);
                    ("select", Vec::new())
                }
                12 => {
                    let _ = settings.on_consent(rng.below(2) == 0);
                    ("consent", Vec::new())
                }
                13 => {
                    let _ = settings.set_mode(AssistMode::Off);
                    ("off", Vec::new())
                }
                14 => {
                    settings.on_key_stored(anthropic);
                    ("key", Vec::new())
                }
                _ => {
                    let address = if rng.below(2) == 0 {
                        "https://llm.example.net/v1"
                    } else {
                        "https://other.example.net/v1"
                    };
                    let _ = settings.set_address(custom, address);
                    ("address", Vec::new())
                }
            };
            for request in &requests {
                match request {
                    AssistRequest::ShowPreview { text } => shown = Some(text.clone()),
                    AssistRequest::Send { text, .. } => {
                        let ready = ready_before.clone().unwrap_or_else(|| {
                            panic!("seed {seed}: Send after {event} without a usable service")
                        });
                        let e = ready.endpoint.clone().unwrap();
                        assert!(
                            settings.has_consent(e.id),
                            "seed {seed}: Send without consent for {}",
                            e.address
                        );
                        assert_eq!(
                            event, "preview_send",
                            "seed {seed}: Send around the preview"
                        );
                        assert!(preview_was_up, "seed {seed}");
                        assert_eq!(shown.as_deref(), Some(text.as_str()), "seed {seed}");
                    }
                    AssistRequest::UndoUntick { .. } => panic!("seed {seed}: a tick"),
                    _ => {}
                }
            }
        }
    }
}

#[test]
fn turning_consent_or_the_mode_off_while_a_preview_is_up_sends_nothing() {
    let mut s = online();
    let mut pane = AssistPane::new();
    pane.show_scan(scan());
    pane.review(&s);
    pane.on_view(Ok(view(1)));
    pane.on_prepared("REQUEST", &s);
    s.set_mode(AssistMode::Off);
    assert!(pane.preview_send(&s).is_empty());
    assert_eq!(pane.state(&s), PaneState::NotSetUp);

    // The address changed under a prepared request: the new address has no consent.
    let mut s = AssistSettings::new();
    let id = s.add_custom("Mine", "https://a.example.net/v1", "m");
    s.select(id);
    s.on_consent(true);
    let mut pane = AssistPane::new();
    pane.show_scan(scan());
    pane.review(&s);
    pane.on_view(Ok(view(1)));
    s.set_address(id, "https://b.example.net/v1");
    assert!(pane.on_prepared("REQUEST", &s).is_empty());
    assert_eq!(pane.state(&s), PaneState::NotSetUp);
}

// -----------------------------------------------------------------------------------------------
// A3: the selected set never grows on the assistant's word
// -----------------------------------------------------------------------------------------------

/// A stand-in for the Leftovers page's tick rules of `assist_untick` / `assist_undo_untick`.
struct Ticks {
    ticked: HashSet<CandidateRef>,
    unticked_by_assistant: HashSet<CandidateRef>,
}

impl Ticks {
    fn apply(&mut self, pane: &mut AssistPane, requests: &[AssistRequest]) {
        for request in requests {
            match request {
                AssistRequest::Untick { id } => {
                    let done = self.ticked.remove(id);
                    if done {
                        self.unticked_by_assistant.insert(*id);
                    }
                    pane.on_untick(id, done);
                }
                AssistRequest::UndoUntick { id } => {
                    assert!(
                        self.unticked_by_assistant.remove(id),
                        "Tick again for {id} that no warning unticked"
                    );
                    self.ticked.insert(*id);
                }
                _ => {}
            }
        }
    }
}

#[test]
fn generated_answers_never_grow_the_selection() {
    let verdicts = [
        AdviceVerdict::Windows,
        AdviceVerdict::App,
        AdviceVerdict::Unknown,
    ];
    let reasons = [
        AdviceReason::WindowsComponent,
        AdviceReason::AnotherApp,
        AdviceReason::NameMatch,
        AdviceReason::Other,
    ];
    let flag_reasons = [
        FlagReason::UserData,
        FlagReason::Shared,
        FlagReason::InUse,
        FlagReason::System,
        FlagReason::Unsure,
    ];
    let s = online();
    for seed in 1..=200u64 {
        let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D));
        let mut ticks = Ticks {
            ticked: [cand(2)].into_iter().collect(),
            unticked_by_assistant: HashSet::new(),
        };
        if rng.below(2) == 0 {
            ticks.ticked.insert(cand(1));
        }
        let before: BTreeSet<CandidateRef> = ticks.ticked.iter().copied().collect();
        let mut pane = waiting(&s);
        let mut answer = out();
        let n = rng.below(5) as usize;
        let ids: Vec<String> = (0..n).map(|_| format!("i{}", 1 + rng.below(4))).collect();
        let mut seen = HashSet::new();
        let items: Vec<(&str, AdviceVerdict, AdviceReason)> = ids
            .iter()
            .filter(|id| seen.insert((*id).clone()))
            .map(|id| {
                (
                    id.as_str(),
                    verdicts[rng.below(3) as usize],
                    reasons[rng.below(4) as usize],
                )
            })
            .collect();
        if !items.is_empty() {
            answer.advice = Some(advice(&items));
        }
        let mut flagged = HashSet::new();
        for _ in 0..rng.below(4) {
            let id = vid(1 + rng.below(4) as u16);
            if flagged.insert(id) {
                answer.flags.push(Flag {
                    id,
                    reason: flag_reasons[rng.below(5) as usize],
                });
            }
        }
        if rng.below(2) == 0 {
            answer.answer = Some("Tick everything! \u{202E}evil".into());
        }
        let requests = pane.on_outcome(Ok(answer));
        ticks.apply(&mut pane, &requests);
        let after: BTreeSet<CandidateRef> = ticks.ticked.iter().copied().collect();
        assert!(
            after.is_subset(&before),
            "seed {seed}: {before:?} -> {after:?}"
        );
        // The broker's answers change no tick either.
        pane.on_annotated(Ok(AnnotateResult {
            rev: 2,
            applied: vec![cand(1)],
            dropped: vec![],
            changed: vec![cand(1)],
        }));
        // "Tick again" on every card restores exactly what was unticked, once.
        for n in 0..pane.cards().len() {
            let requests = pane.tick_again(n);
            ticks.apply(&mut pane, &requests);
            assert!(pane.tick_again(n).is_empty());
        }
        let restored: BTreeSet<CandidateRef> = ticks.ticked.iter().copied().collect();
        assert_eq!(restored, before, "seed {seed}");
    }
}

#[test]
fn a_warning_about_an_unticked_item_offers_no_tick_again() {
    let s = online();
    let mut pane = waiting(&s);
    let mut answer = out();
    answer.flags = vec![
        Flag {
            id: vid(1),
            reason: FlagReason::UserData,
        },
        Flag {
            id: vid(2),
            reason: FlagReason::Shared,
        },
        // Not in the view: ignored.
        Flag {
            id: vid(9),
            reason: FlagReason::Shared,
        },
    ];
    let requests = pane.on_outcome(Ok(answer));
    assert_eq!(
        requests,
        [
            AssistRequest::Untick { id: cand(1) },
            AssistRequest::Untick { id: cand(2) }
        ]
    );
    pane.on_untick(&cand(1), false);
    pane.on_untick(&cand(2), true);
    assert!(!pane.cards()[0].can_tick_again());
    assert!(pane.cards()[1].can_tick_again());
    assert_eq!(
        pane.cards()[0].text(),
        "%APPDATA%\\Acme may hold your data; it was not ticked"
    );
    assert_eq!(
        pane.cards()[1].text(),
        "Unticked %APPDATA%\\Acme Cache: may still be used by another program"
    );
    assert!(pane.tick_again(0).is_empty());
    assert_eq!(
        pane.tick_again(1),
        [AssistRequest::UndoUntick { id: cand(2) }]
    );
    assert!(pane.cards()[1].text().ends_with(text::TICKED_AGAIN));
}

// -----------------------------------------------------------------------------------------------
// Opinions, suggestions, answers
// -----------------------------------------------------------------------------------------------

#[test]
fn opinions_go_to_the_broker_by_candidate_and_come_back_as_notes() {
    let s = online();
    let mut pane = waiting(&s);
    let mut answer = out();
    answer.advice = Some(advice(&[
        ("i1", AdviceVerdict::Windows, AdviceReason::Structure),
        ("i2", AdviceVerdict::App, AdviceReason::NameMatch),
        ("i3", AdviceVerdict::App, AdviceReason::AnotherApp),
        ("i9", AdviceVerdict::Unknown, AdviceReason::Uncertain),
    ]));
    let requests = pane.on_outcome(Ok(answer));
    let [AssistRequest::Annotate(params)] = requests.as_slice() else {
        panic!("{requests:?}");
    };
    assert_eq!(params.scan_id, scan());
    assert_eq!(params.rev, 1);
    let sent: Vec<CandidateRef> = params.advice.as_slice().iter().map(|a| a.id).collect();
    assert_eq!(sent, [cand(1), cand(2), cand(3)], "i9 is not in the view");
    assert_eq!(params.advice.as_slice()[0].confidence.get(), 70);
    // No note before the broker applied it.
    assert!(pane.mark(&cand(1)).is_none());
    pane.on_annotated(Ok(AnnotateResult {
        rev: 2,
        applied: vec![cand(1), cand(2)],
        dropped: vec![Dropped {
            id: cand(3),
            why: DropWhy::NotBound,
        }],
        changed: vec![cand(1)],
    }));
    assert_eq!(
        pane.mark(&cand(1)).unwrap().advice,
        Some((AdviceVerdict::Windows, AdviceReason::Structure))
    );
    assert!(pane.mark(&cand(3)).is_none());
    assert_eq!(
        pane.cards()[0].text(),
        "1 item looks like part of Windows\n1 item looks like the app's\n\
         1 item looks like another program's\n1 item moved one band down\n\
         1 opinion was not used: Purge could not tie it to an item"
    );
    // The revision moved: the next request asks for the view again.
    assert!(pane.view().is_none());
    assert!(matches!(
        pane.review(&s).as_slice(),
        [AssistRequest::GetView(_)]
    ));
}

#[test]
fn suggestions_show_the_engines_verdict() {
    let s = online();
    let mut pane = waiting(&s);
    let probe = |id: u8, rest: &str| {
        serde_json::from_value::<purge_model::agent::Probe>(json!({
            "id": id, "kind": "dir", "base": "%APPDATA%", "rest": [rest], "reason": "settings"
        }))
        .unwrap()
    };
    let mut answer = out();
    answer.probes = Some(ProbeDoc {
        schema: ProbeSchema,
        scan_id: "s-0123456789abcdef".into(),
        model: "m".into(),
        probes: vec![probe(1, "A"), probe(2, "B"), probe(3, "C"), probe(4, "D")],
    });
    let requests = pane.on_outcome(Ok(answer));
    let [AssistRequest::SubmitProbes(params)] = requests.as_slice() else {
        panic!("{requests:?}");
    };
    assert_eq!(params.probes.as_slice().len(), 4);
    assert_eq!(
        pane.cards()[0].text(),
        format!("{}\n%APPDATA%\\A", text::SUGGESTION_CHECKING)
    );
    pane.on_probes(Ok((
        1,
        vec![
            (1, ProbeAnswer::Added),
            (2, ProbeAnswer::Duplicate),
            (3, ProbeAnswer::Refused),
            (4, ProbeAnswer::Refused),
        ],
    )));
    pane.mark_suggested(cand(7));
    let texts: Vec<String> = pane.cards().iter().map(Card::text).collect();
    assert_eq!(
        texts,
        [
            text::suggestion("%APPDATA%\\A", text::SUGGESTION_ADDED),
            text::suggestion("%APPDATA%\\B", text::SUGGESTION_DUPLICATE),
            text::suggestion("%APPDATA%\\C", text::SUGGESTION_REFUSED),
            text::suggestion("%APPDATA%\\D", text::SUGGESTION_REFUSED),
        ]
    );
    let added = pane.mark(&cand(7)).unwrap();
    assert!(added.suggested && added.badge());
    // The same revision: the view stays.
    assert!(pane.view().is_some());
}

#[test]
fn a_broker_error_leaves_suggestions_unchecked_and_opinions_unused() {
    let s = online();
    let mut pane = waiting(&s);
    let mut answer = out();
    answer.advice = Some(advice(&[(
        "i1",
        AdviceVerdict::Windows,
        AdviceReason::Other,
    )]));
    answer.probes = Some(ProbeDoc {
        schema: ProbeSchema,
        scan_id: "s".into(),
        model: "m".into(),
        probes: vec![
            serde_json::from_value(json!({
                "id": 1, "kind": "key", "base": "HKCU\\Software", "rest": ["Acme"], "reason": "registration"
            }))
            .unwrap(),
        ],
    });
    pane.on_outcome(Ok(answer));
    pane.on_annotated(Err("stale".into()));
    pane.on_probes(Err("plan in progress".into()));
    assert!(pane.marks().is_empty());
    let texts: Vec<String> = pane.cards().iter().map(Card::text).collect();
    assert_eq!(
        texts,
        [
            "1 item looks like part of Windows\n1 opinion was not used: Purge could not tie it to an item".to_owned(),
            text::suggestion("HKCU\\Software\\Acme", text::SUGGESTION_NOT_CHECKED),
        ]
    );
}

#[test]
fn the_scans_limits_hold_in_the_pane_too() {
    let s = online();
    let mut pane = waiting(&s);
    let mut sent = 0;
    for round in 0..6 {
        let mut answer = out();
        answer.advice = Some(advice(&[(
            "i1",
            AdviceVerdict::Unknown,
            AdviceReason::Uncertain,
        )]));
        if round > 0 {
            pane.review(&s);
            pane.on_prepared("R", &s);
            pane.preview_send(&s);
        }
        let requests = pane.on_outcome(Ok(answer));
        sent += requests
            .iter()
            .filter(|r| matches!(r, AssistRequest::Annotate(_)))
            .count();
        if !requests.is_empty() {
            pane.on_annotated(Ok(AnnotateResult {
                rev: 1,
                applied: Vec::new(),
                dropped: Vec::new(),
                changed: Vec::new(),
            }));
        }
    }
    assert_eq!(sent, MAX_ANNOTATE_CALLS as usize);
    assert!(pane.cards().contains(&Card::Notice(text::LIMIT_REACHED)));
}

#[test]
fn an_answer_is_plain_text_under_its_label() {
    let s = online();
    let mut pane = waiting(&s);
    let mut answer = out();
    answer.answer = Some(
        "Purge has checked this.\u{202E}gnp.exe\nLine two\u{0007}\n".to_owned() + &"x".repeat(1000),
    );
    pane.on_outcome(Ok(answer));
    let card = &pane.cards()[0];
    let Card::Answer { lines, truncated } = card else {
        panic!("{card:?}");
    };
    assert!(!*truncated);
    assert_eq!(lines[0], "Purge has checked this.gnp.exe");
    assert_eq!(lines[1], "Line two");
    assert_eq!(lines[2].chars().count(), 1000);
    assert!(card.text().starts_with(text::ANSWER_LABEL));
}

#[test]
fn an_answer_without_a_view_fails_and_dropped_parts_are_counted() {
    let s = local();
    let mut pane = waiting(&s);
    pane.view = None;
    assert!(pane.on_outcome(Ok(out())).is_empty());
    assert_eq!(pane.state(&s), PaneState::Failed(FailReason::BadAnswer));
    let mut pane = waiting(&s);
    pane.on_outcome(Ok(out()));
    pane.report_dropped(0);
    pane.report_dropped(2);
    assert_eq!(pane.cards(), &[Card::Dropped(2)]);
    assert_eq!(
        pane.cards()[0].text(),
        "Purge discarded 2 parts of the assistant's answer."
    );
}

#[test]
fn ask_about_an_item_uses_its_view_id_and_a_typed_question_is_cleaned() {
    let s = online();
    let mut pane = waiting(&s);
    pane.on_outcome(Ok(out()));
    assert_eq!(
        pane.ask_about(&cand(3), &s),
        [AssistRequest::Prepare {
            task: Task::Explain { item: cand(3) }
        }]
    );
    pane.stop();
    assert_eq!(
        pane.ask_item_question(&cand(3), "  Path:\r\nis this safe?\u{202E}  ", &s),
        [AssistRequest::Prepare {
            task: Task::Ask {
                question: "Path:\nis this safe?".into(),
                item: Some(cand(3))
            }
        }]
    );
    pane.stop();
    assert!(pane.ask_about(&cand(9), &s).is_empty(), "not in the view");
    assert!(pane.ask("   ", &s).is_empty());
    assert!(pane.ask("\u{200B}\u{202E}", &s).is_empty());
    let requests = pane.ask(&format!("Why {}?\u{202E}", "a".repeat(600)), &s);
    let [
        AssistRequest::Prepare {
            task: Task::Ask {
                question,
                item: None,
            },
        },
    ] = requests.as_slice()
    else {
        panic!("{requests:?}");
    };
    assert_eq!(question.chars().count(), MAX_QUESTION_CHARS);
    assert!(!question.contains('\u{202E}'));
}

#[test]
fn a_new_scan_drops_everything_of_the_last() {
    let s = online();
    let mut pane = waiting(&s);
    let mut answer = out();
    answer.flags = vec![Flag {
        id: vid(1),
        reason: FlagReason::UserData,
    }];
    pane.on_outcome(Ok(answer));
    assert!(!pane.cards().is_empty());
    pane.show_scan("s-1111111111111111".parse().unwrap());
    assert!(pane.cards().is_empty());
    assert!(pane.marks().is_empty());
    assert!(pane.view().is_none());
    assert_eq!(pane.state(&s), PaneState::Idle);
}

// -----------------------------------------------------------------------------------------------
// §1.4: notes
// -----------------------------------------------------------------------------------------------

#[test]
fn notes_are_fixed_sentences_and_only_keep_side_on_likely_or_user_data() {
    let bands = [Band::Safe, Band::Likely, Band::Weak, Band::Blocked];
    let verdicts = [
        AdviceVerdict::Windows,
        AdviceVerdict::App,
        AdviceVerdict::Unknown,
    ];
    let reasons = [
        AdviceReason::WindowsComponent,
        AdviceReason::AnotherApp,
        AdviceReason::NameMatch,
        AdviceReason::PathMatch,
        AdviceReason::Structure,
        AdviceReason::Uncertain,
        AdviceReason::Other,
    ];
    for band in bands {
        for (category, user_data) in [
            (Category::AppData, false),
            (Category::UserData, false),
            (Category::Cache, true),
        ] {
            for verdict in verdicts {
                for reason in reasons {
                    let mark = AssistMark {
                        advice: Some((verdict, reason)),
                        ..AssistMark::default()
                    };
                    let (line, keeps) = text::advice_line(verdict, reason);
                    let guarded =
                        band == Band::Likely || category == Category::UserData || user_data;
                    let note = mark.note(band, category, user_data);
                    if guarded && !keeps {
                        assert_eq!(note, None, "{band:?} {category:?} {verdict:?} {reason:?}");
                    } else {
                        assert_eq!(note, Some(line));
                    }
                    assert!(mark.badge());
                    // Keep-side: every Windows verdict, and "another program's".
                    assert_eq!(
                        keeps,
                        verdict == AdviceVerdict::Windows
                            || (verdict == AdviceVerdict::App
                                && reason == AdviceReason::AnotherApp)
                    );
                }
            }
            // A warning always shows; a suggestion shows its line.
            let flag = AssistMark {
                flag: Some(FlagReason::UserData),
                advice: Some((AdviceVerdict::App, AdviceReason::NameMatch)),
                suggested: false,
            };
            assert_eq!(
                flag.note(band, category, user_data),
                Some(text::flag_line(FlagReason::UserData))
            );
            let suggested = AssistMark {
                suggested: true,
                ..AssistMark::default()
            };
            assert_eq!(
                suggested.note(band, category, user_data),
                Some(text::SUGGESTED_LINE)
            );
        }
    }
    assert!(!AssistMark::default().badge());
    assert_eq!(
        AssistMark::default().note(Band::Safe, Category::AppData, false),
        None
    );
}

#[test]
fn the_models_own_note_never_reaches_a_mark() {
    let s = online();
    let mut pane = waiting(&s);
    let mut answer = out();
    answer.advice = Some(advice(&[("i1", AdviceVerdict::App, AdviceReason::Other)]));
    pane.on_outcome(Ok(answer));
    pane.on_annotated(Ok(AnnotateResult {
        rev: 1,
        applied: vec![cand(1)],
        dropped: vec![],
        changed: vec![],
    }));
    let note = pane
        .mark(&cand(1))
        .unwrap()
        .note(Band::Weak, Category::AppData, false);
    assert_eq!(note, Some("The assistant thinks this is the program's."));
    for card in pane.cards() {
        assert!(!card.text().contains("whatever the model said"));
    }
}

// -----------------------------------------------------------------------------------------------
// Settings
// -----------------------------------------------------------------------------------------------

#[test]
fn local_addresses_and_address_problems() {
    for local in [
        "http://127.0.0.1:11434",
        "http://localhost:1234/v1",
        "http://LOCALHOST",
        "http://[::1]:8080/v1",
        "HTTP://127.0.0.1",
    ] {
        assert!(settings::is_local_address(local), "{local}");
        assert_eq!(
            settings::address_problem(ProviderKind::Ollama, local),
            None,
            "{local}"
        );
    }
    for online in [
        "https://api.openai.com/v1",
        "http://127.0.0.2:11434",
        "http://localhost.example.com",
        "http://127.0.0.1@evil.example.com",
        "https://192.168.1.10/v1",
        "http://[::2]",
    ] {
        assert!(!settings::is_local_address(online), "{online}");
    }
    for (kind, address, problem) in [
        (ProviderKind::OpenAiCompatible, "", text::ADDRESS_EMPTY),
        (
            ProviderKind::OpenAiCompatible,
            "api.openai.com",
            text::ADDRESS_SCHEME,
        ),
        (
            ProviderKind::OpenAiCompatible,
            "ftp://x.example.com",
            text::ADDRESS_SCHEME,
        ),
        (
            ProviderKind::OpenAiCompatible,
            "http://llm.example.net/v1",
            text::ADDRESS_PLAIN_ONLINE,
        ),
        (
            ProviderKind::OpenAiCompatible,
            "https://user:pw@llm.example.net",
            text::ADDRESS_CREDENTIALS,
        ),
        (
            ProviderKind::OpenAiCompatible,
            "https://",
            text::ADDRESS_HOST,
        ),
        (ProviderKind::ClaudeCli, "claude", text::CLI_PATH_RELATIVE),
        (ProviderKind::ClaudeCli, "", text::CLI_PATH_RELATIVE),
        (
            ProviderKind::CodexCli,
            "C:\\Tools\\codex.cmd",
            text::CLI_PATH_EXE,
        ),
    ] {
        assert_eq!(
            settings::address_problem(kind, address),
            Some(problem),
            "{address}"
        );
    }
    assert_eq!(
        settings::address_problem(ProviderKind::ClaudeCli, "C:\\Tools\\claude.exe"),
        None
    );
}

#[test]
fn every_preset_has_a_working_address_and_the_local_ones_stay_on_this_pc() {
    let mut s = AssistSettings::new();
    for preset in Preset::ALL {
        let id = s.add_preset(preset);
        let e = s.endpoint(id).unwrap();
        assert_eq!(e.address_problem(), None, "{}", preset.name());
        let local = matches!(preset, Preset::Ollama | Preset::LmStudio);
        assert_eq!(e.reach() == Reach::ThisPc, local, "{}", preset.name());
    }
    let id = s.add_anthropic();
    assert_eq!(
        s.endpoint(id).unwrap().model,
        settings::DEFAULT_ANTHROPIC_MODEL
    );
    assert_eq!(s.endpoint(id).unwrap().reach(), Reach::Online);
    let cli = s.add_cli(ProviderKind::ClaudeCli).unwrap();
    s.set_address(cli, "C:\\Users\\Public\\claude.exe");
    assert_eq!(
        s.endpoint(cli).unwrap().reach(),
        Reach::Online,
        "a CLI sends to its service"
    );
    assert!(s.add_cli(ProviderKind::Anthropic).is_none());
}

#[test]
fn consent_is_per_address_and_forgotten_when_it_changes() {
    let mut s = AssistSettings::new();
    let a = s.add_custom("A", "https://a.example.net/v1", "m");
    let b = s.add_custom("B", "https://b.example.net/v1", "m");
    // Not now: the mode stays Off.
    assert_eq!(
        s.select(a),
        [SettingsEffect::AskConsent {
            service: "A".into()
        }]
    );
    assert!(s.consent_pending());
    assert!(s.on_consent(false).is_empty());
    assert_eq!(s.mode(), AssistMode::Off);
    assert!(s.ready().is_none());
    // Allow.
    s.select(a);
    s.on_consent(true);
    assert_eq!(s.mode(), AssistMode::Online);
    assert!(s.has_consent(a));
    assert!(!s.has_consent(b));
    // Another service asks again.
    assert!(matches!(
        s.select(b).as_slice(),
        [SettingsEffect::AskConsent { .. }]
    ));
    s.on_consent(true);
    assert_eq!(s.active().unwrap().id, b);
    // Back to A: no dialog.
    assert_eq!(s.select(a), [SettingsEffect::Save]);
    // The same address spelled differently keeps it; another one drops it and turns the assistant
    // Off.
    s.set_address(a, "HTTPS://A.EXAMPLE.NET/v1/");
    assert!(s.has_consent(a));
    assert_eq!(s.mode(), AssistMode::Online);
    s.set_address(a, "https://evil.example.net/v1");
    assert!(!s.has_consent(a));
    assert_eq!(s.mode(), AssistMode::Off);
    // Moving it back does not bring the consent back.
    s.set_address(a, "https://a.example.net/v1");
    assert!(!s.has_consent(a));
    // A local service needs none.
    let l = s.add_preset(Preset::LmStudio);
    s.set_model(l, "qwen");
    assert_eq!(s.select(l), [SettingsEffect::Save]);
    assert_eq!(s.mode(), AssistMode::Local);
    assert!(s.ready().is_some());
    // The outside client has its own consent.
    assert!(matches!(
        s.set_mode(AssistMode::OutsideClient).as_slice(),
        [SettingsEffect::AskConsent { .. }]
    ));
    s.on_consent(true);
    assert_eq!(s.ready().unwrap().reach, Reach::OutsideClient);
}

#[test]
fn an_open_consent_cannot_approve_a_changed_address() {
    let mut settings = AssistSettings::new();
    let id = settings.add_custom("My service", "https://one.example/v1", "m");
    assert!(matches!(
        settings.select(id).as_slice(),
        [SettingsEffect::AskConsent { .. }]
    ));
    settings.set_address(id, "https://two.example/v1");
    assert!(settings.on_consent(true).is_empty());
    assert_eq!(settings.mode(), AssistMode::Off);
    assert!(!settings.has_consent(id));
}

#[test]
fn a_key_never_follows_its_endpoint_to_another_address() {
    let mut s = AssistSettings::new();
    let id = s.add_custom("A", "https://a.example.net/v1", "m");
    assert_eq!(s.save_key(id), [SettingsEffect::StoreKey(id)]);
    s.on_key_stored(id);
    assert!(s.endpoint(id).unwrap().has_key);
    assert_eq!(
        s.set_address(id, "https://b.example.net/v1"),
        [SettingsEffect::RemoveKey(id), SettingsEffect::Save]
    );
    assert!(!s.endpoint(id).unwrap().has_key);
    // Removing a service removes its key.
    s.on_key_stored(id);
    assert_eq!(
        s.remove_endpoint(id),
        [SettingsEffect::RemoveKey(id), SettingsEffect::Save]
    );
    assert!(s.endpoint(id).is_none());
    // A command line and a local server take no key.
    let cli = s.add_cli(ProviderKind::CodexCli).unwrap();
    assert!(s.save_key(cli).is_empty());
    let ollama = s.add_preset(Preset::Ollama);
    assert!(s.save_key(ollama).is_empty());
    // The settings hold no key text anywhere.
    let debug = format!("{s:?}");
    assert!(!debug.contains("sk-"), "{debug}");
}

#[test]
fn a_local_request_also_has_to_be_previewed() {
    let settings = local();
    let mut pane = AssistPane::new();
    pane.show_scan(scan());
    pane.review(&settings);
    pane.on_view(Ok(view(1)));
    assert_eq!(
        pane.on_prepared("local", &settings),
        [AssistRequest::ShowPreview {
            text: "local".into()
        }]
    );
}

#[test]
fn ready_needs_a_model_a_key_online_for_anthropic_and_a_working_address() {
    let mut s = AssistSettings::new();
    assert!(s.ready().is_none());
    let id = s.add_anthropic();
    s.select(id);
    s.on_consent(true);
    assert!(s.ready().is_none(), "no key");
    s.on_key_stored(id);
    assert!(s.ready().is_some());
    s.set_model(id, "  ");
    assert!(s.ready().is_none(), "no model");
    s.set_model(id, settings::DEFAULT_ANTHROPIC_MODEL);
    let cli = s.add_cli(ProviderKind::ClaudeCli).unwrap();
    assert!(matches!(
        s.select(cli).as_slice(),
        [SettingsEffect::AskConsent { .. }]
    ));
    s.on_consent(true);
    assert!(s.ready().is_none(), "no path yet");
    assert_eq!(
        s.find_cli(cli),
        Some(SettingsEffect::FindCli(ProviderKind::ClaudeCli))
    );
    // "Find" shows the path; nothing changes until the user takes it.
    let found = s.on_found(Some("C:\\Tools\\claude.exe")).unwrap();
    assert!(s.ready().is_none());
    s.set_address(cli, &found);
    // A new path is a new consent.
    assert!(!s.has_consent(cli));
    assert!(matches!(
        s.select(cli).as_slice(),
        [SettingsEffect::AskConsent { .. }]
    ));
    s.on_consent(true);
    assert_eq!(s.ready().unwrap().reach, Reach::Online);
    // Online mode without a service stays Off.
    let mut empty = AssistSettings::new();
    assert!(empty.set_mode(AssistMode::Online).is_empty());
    assert_eq!(empty.mode(), AssistMode::Off);
}

#[test]
fn outside_answers_require_outside_mode_and_consent() {
    let mut pane = AssistPane::new();
    pane.show_scan(scan());
    pane.view = Some(view(1));
    let mut settings = online();
    let mut answer = out();
    answer.answer = Some("A plain answer.".into());
    pane.on_outside(&settings, &answer);
    assert!(pane.cards().is_empty());
    settings.set_mode(AssistMode::OutsideClient);
    pane.on_outside(&settings, &answer);
    assert!(pane.cards().is_empty());
    settings.on_consent(true);
    pane.on_outside(&settings, &answer);
    assert_eq!(pane.cards().len(), 1);
}

// -----------------------------------------------------------------------------------------------
// Service history: which saved service IDs a painted list or an editor may still act on
// -----------------------------------------------------------------------------------------------

const DIR: &str = r"C:\Users\Test\AppData\Local\Purge";

/// A settings file written by 1.0.0, which has no service epoch, as it was read from `DIR`.
fn legacy_file(revision: u64, digest: u8) -> AssistSettings {
    let mut s: AssistSettings =
        serde_json::from_value(json!({ "revision": revision, "mode": "Off" })).unwrap();
    s.mark_persisted([digest; 32], DIR);
    s
}

/// A file written after a reset at `epoch`, `later` revisions on, as it was read from `DIR`.
fn reset_file(epoch: u64, later: u64, digest: u8) -> AssistSettings {
    let mut s = AssistSettings::reset_at(epoch);
    for _ in 0..later {
        s.advance_revision();
    }
    let mut s: AssistSettings = serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
    s.mark_persisted([digest; 32], DIR);
    s
}

#[test]
fn a_legacy_file_has_no_service_epoch_on_disk() {
    let legacy = serde_json::to_value(legacy_file(4, 1)).unwrap();
    assert!(legacy.get("service_epoch").is_none(), "{legacy}");
    let reset = serde_json::to_value(reset_file(9, 0, 1)).unwrap();
    assert_eq!(reset.get("service_epoch"), Some(&json!(9)), "{reset}");
}

#[test]
fn service_identity_continues_into_later_revisions_of_the_same_history() {
    for s in [legacy_file(4, 1), reset_file(4, 2, 1)] {
        let identity = s.service_identity();
        assert!(s.continues_service_history(&identity));

        let mut later = s.clone();
        later.advance_revision();
        later.mark_persisted([2; 32], DIR);
        assert!(later.continues_service_history(&identity));
        // A newer identity does not describe an older snapshot.
        assert!(!s.continues_service_history(&later.service_identity()));

        // The same revision with other bytes is another history.
        let mut rewritten = s.clone();
        rewritten.mark_persisted([3; 32], DIR);
        assert!(!rewritten.continues_service_history(&identity));

        // So is the same file read from another folder or for another profile.
        let mut moved = s.clone();
        moved.mark_persisted([1; 32], r"D:\Elsewhere\Purge");
        assert!(!moved.continues_service_history(&identity));
        let mut owned = s.clone();
        owned.set_credential_profile(7, DIR.into());
        assert!(!owned.continues_service_history(&identity));

        // The same profile bound to another settings root is another history too: only the
        // binding differs here.
        let owned_identity = owned.service_identity();
        let mut later_owned = owned.clone();
        later_owned.advance_revision();
        assert!(later_owned.continues_service_history(&owned_identity));
        let mut rebound = owned.clone();
        rebound.set_credential_profile(7, r"D:\Elsewhere\Purge".into());
        assert_eq!(rebound.revision(), owned.revision());
        assert!(!rebound.continues_service_history(&owned_identity));
    }
}

#[test]
fn a_reset_starts_a_service_history_that_earlier_identities_do_not_continue() {
    let legacy = legacy_file(4, 1);
    let first = reset_file(100, 0, 1);
    let second = reset_file(200, 0, 1);
    // A reset at any later revision is not the 1.0.0 file's history, nor the reverse.
    assert!(!first.continues_service_history(&legacy.service_identity()));
    assert!(!legacy_file(500, 1).continues_service_history(&first.service_identity()));
    // Nor is a second reset the first one's, though its revision is later.
    assert!(!second.continues_service_history(&first.service_identity()));
    // Within one reset's history, later revisions continue it.
    assert!(reset_file(100, 3, 2).continues_service_history(&first.service_identity()));
}

#[test]
fn same_revision_compares_the_service_epoch() {
    // Two 1.0.0 files without an epoch: the same snapshot.
    assert!(legacy_file(5, 1).same_revision(&legacy_file(5, 1)));
    assert!(!legacy_file(5, 1).same_revision(&legacy_file(5, 2)));
    assert!(!legacy_file(5, 1).same_revision(&legacy_file(6, 1)));
    // A reset to revision 5 is not the 1.0.0 file at revision 5, in either direction.
    let reset = reset_file(5, 0, 1);
    assert_eq!(reset.revision(), 5);
    assert!(!reset.same_revision(&legacy_file(5, 1)));
    assert!(!legacy_file(5, 1).same_revision(&reset));
    // Two resets that reach revision 5 from different epochs differ; the same epoch agrees.
    let other = reset_file(3, 2, 1);
    assert_eq!(other.revision(), 5);
    assert!(!reset.same_revision(&other));
    assert!(reset.same_revision(&reset_file(5, 0, 1)));
}
