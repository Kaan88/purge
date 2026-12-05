//! The adapters against a test server on 127.0.0.1 (canned answers, errors, a redirect, a slow answer,
//! a refusal), the outbox (A8), the key (A9) and hostile answers end to end (A10). No test contacts an
//! outside host.

use std::time::Duration;

use serde_json::{Value, json};

use super::*;
use crate::testdata::{Reply, SCAN, Server, TempDir, sample_view};

const KEY: &str = "sk-test-0123456789-DO-NOT-LEAK";

fn good_answer() -> String {
    json!({
        "opinions": [ { "id": "i1", "verdict": "app", "reason": "name_match", "confidence": 70 } ],
        "places": [],
        "warnings": [ { "id": "i2", "reason": "user_data" } ],
        "answer": null
    })
    .to_string()
}

fn ollama_reply(content: &str) -> Reply {
    Reply::Json(
        200,
        json!({ "model": "m", "message": { "role": "assistant", "content": content }, "done": true, "done_reason": "stop" })
            .to_string(),
    )
}

fn openai_reply(content: &str) -> Reply {
    Reply::Json(
        200,
        json!({ "choices": [ { "index": 0, "message": { "role": "assistant", "content": content, "refusal": null }, "finish_reason": "stop" } ] })
            .to_string(),
    )
}

fn anthropic_reply(text: &str, stop: &str) -> Reply {
    Reply::Json(
        200,
        json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
            "content": [ { "type": "thinking", "thinking": "" }, { "type": "text", "text": text } ],
            "stop_reason": stop
        })
        .to_string(),
    )
}

fn ollama(server: &Server, dir: &TempDir) -> Assistant {
    Assistant::new(
        ProviderConfig::Ollama {
            endpoint: server.base().parse().unwrap(),
            model: "llama-test".into(),
        },
        Outbox::new(dir.0.join("outbox.jsonl")),
    )
    .unwrap()
}

fn openai(server: &Server, dir: &TempDir, key: bool) -> Assistant {
    Assistant::new(
        ProviderConfig::OpenAi {
            name: "Test".into(),
            endpoint: format!("{}/v1", server.base()).parse().unwrap(),
            model: "gpt-test".into(),
            key: key.then(|| Secret::new(KEY).unwrap()),
            form: AnswerForm::JsonSchema,
        },
        Outbox::new(dir.0.join("outbox.jsonl")),
    )
    .unwrap()
}

fn anthropic(server: &Server, dir: &TempDir, model: &str) -> Assistant {
    Assistant::new(
        ProviderConfig::Anthropic {
            endpoint: server.base().parse().unwrap(),
            model: model.into(),
            key: Some(Secret::new(KEY).unwrap()),
            effort: Effort::Medium,
        },
        Outbox::new(dir.0.join("outbox.jsonl")),
    )
    .unwrap()
}

/// Nothing in the outbox file, the failure's text or the `Debug` of anything holds the key.
fn assert_no_key(dir: &TempDir, texts: &[String]) {
    let outbox = std::fs::read_to_string(dir.0.join("outbox.jsonl")).unwrap_or_default();
    assert!(!outbox.contains(KEY), "the key is in the outbox");
    for t in texts {
        assert!(!t.contains(KEY), "the key is in {t:?}");
    }
}

// ----- Ollama --------------------------------------------------------------------------------------------

#[test]
fn ollama_sends_exactly_what_the_outbox_holds() {
    let server = Server::start(vec![ollama_reply(&good_answer())]);
    let dir = TempDir::new("ollama");
    let a = ollama(&server, &dir);
    assert!(!a.leaves_pc());
    let view = sample_view();
    let prepared = a.prepare(&Task::Review, &view).unwrap();
    let answer = a.send(&prepared, &Cancel::new()).unwrap();

    let reqs = server.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/api/chat");
    let entries = a.outbox().entries().unwrap();
    assert_eq!(entries.len(), 1);
    // A8: the body received equals the outbox entry, byte for byte, and the preview's text.
    assert_eq!(reqs[0].body, entries[0].body.as_bytes());
    assert_eq!(reqs[0].body, prepared.text().as_bytes());
    assert_eq!(entries[0].service, server.base());
    assert_eq!(entries[0].model, "llama-test");
    assert_eq!(entries[0].kind, "review");

    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["stream"], json!(false));
    assert_eq!(body["format"]["type"], json!("object"));
    assert_eq!(body["messages"][0]["role"], json!("system"));
    assert!(
        body["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("BEGIN DATA")
    );

    assert_eq!(answer.out.advice.as_ref().unwrap().scan_id, SCAN);
    assert_eq!(answer.out.advice.as_ref().unwrap().model, "llama-test");
    assert_eq!(answer.out.flags.len(), 1);
}

#[test]
fn ollama_lists_its_models_and_cuts_off_long_answers() {
    let server = Server::start(vec![
        Reply::Json(
            200,
            json!({ "models": [ { "name": "llama3:8b" }, { "name": "qwen:7b" }, { "name": "bad name" } ] })
                .to_string(),
        ),
        Reply::Json(
            200,
            json!({ "message": { "content": "{\"opinions\":[" }, "done": true, "done_reason": "length" })
                .to_string(),
        ),
    ]);
    let dir = TempDir::new("ollama-models");
    let a = ollama(&server, &dir);
    assert_eq!(
        a.models(&Cancel::new()).unwrap(),
        ["llama3:8b".to_string(), "qwen:7b".to_string()]
    );
    assert_eq!(server.requests()[0].path, "/api/tags");
    assert!(matches!(
        a.run(&Task::Review, &sample_view(), &Cancel::new()),
        Err(Failure::BadAnswer(_))
    ));
    let kinds: Vec<String> = a
        .outbox()
        .entries()
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(kinds, ["review", "models"]);
}

#[test]
fn ollama_on_another_host_is_refused() {
    let dir = TempDir::new("ollama-remote");
    let e = Assistant::new(
        ProviderConfig::Ollama {
            endpoint: "https://ollama.example.com".parse().unwrap(),
            model: "m".into(),
        },
        Outbox::new(dir.0.join("outbox.jsonl")),
    )
    .unwrap_err();
    assert!(matches!(e, Failure::Config(_)));
}

// ----- OpenAI-compatible ---------------------------------------------------------------------------------

#[test]
fn openai_sends_the_key_as_a_bearer_header_only() {
    let server = Server::start(vec![
        openai_reply(&good_answer()),
        Reply::Json(
            200,
            json!({ "data": [ { "id": "gpt-a" }, { "id": "gpt-b" } ] }).to_string(),
        ),
    ]);
    let dir = TempDir::new("openai");
    let a = openai(&server, &dir, true);
    let answer = a
        .run(&Task::Review, &sample_view(), &Cancel::new())
        .unwrap();
    assert_eq!(answer.out.flags.len(), 1);
    assert_eq!(a.models(&Cancel::new()).unwrap(), ["gpt-a", "gpt-b"]);

    let reqs = server.requests();
    assert_eq!(reqs[0].path, "/v1/chat/completions");
    assert_eq!(
        reqs[0].header("authorization"),
        Some(format!("Bearer {KEY}").as_str())
    );
    assert_eq!(reqs[1].method, "GET");
    assert_eq!(reqs[1].path, "/v1/models");
    assert_eq!(
        reqs[1].header("authorization"),
        Some(format!("Bearer {KEY}").as_str())
    );
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["model"], json!("gpt-test"));
    assert_eq!(body["response_format"]["type"], json!("json_schema"));
    assert_eq!(
        body["response_format"]["json_schema"]["strict"],
        json!(true)
    );
    // A9: the key is in the header and nowhere in the body, the outbox or Debug.
    assert!(!String::from_utf8_lossy(&reqs[0].body).contains(KEY));
    // Windows' own credentials and cookies are never sent.
    for r in &reqs {
        assert!(r.header("cookie").is_none());
        assert!(!r.header("authorization").unwrap_or("").starts_with("NTLM"));
    }
    assert_no_key(&dir, &[format!("{a:?}")]);
}

#[test]
fn openai_without_a_key_sends_no_authorization() {
    let server = Server::start(vec![openai_reply(&good_answer())]);
    let dir = TempDir::new("openai-nokey");
    let a = openai(&server, &dir, false);
    a.run(&Task::Review, &sample_view(), &Cancel::new())
        .unwrap();
    assert!(server.requests()[0].header("authorization").is_none());
}

#[test]
fn openai_refusals_filters_and_cut_answers_are_states() {
    let server = Server::start(vec![
        Reply::Json(
            200,
            json!({ "choices": [ { "message": { "content": null, "refusal": "I can't help with that." }, "finish_reason": "stop" } ] })
                .to_string(),
        ),
        Reply::Json(
            200,
            json!({ "choices": [ { "message": { "content": "" }, "finish_reason": "content_filter" } ] })
                .to_string(),
        ),
        Reply::Json(
            200,
            json!({ "choices": [ { "message": { "content": "{\"op" }, "finish_reason": "length" } ] })
                .to_string(),
        ),
        Reply::Json(200, "this is not json".into()),
        Reply::Json(200, json!({ "choices": [] }).to_string()),
    ]);
    let dir = TempDir::new("openai-states");
    let a = openai(&server, &dir, true);
    let view = sample_view();
    let run = || a.run(&Task::Review, &view, &Cancel::new());
    assert_eq!(run().unwrap_err(), Failure::Declined);
    assert_eq!(run().unwrap_err(), Failure::Declined);
    assert!(matches!(run().unwrap_err(), Failure::BadAnswer(_)));
    assert!(matches!(run().unwrap_err(), Failure::BadAnswer(_)));
    assert!(matches!(run().unwrap_err(), Failure::BadAnswer(_)));
}

#[test]
fn http_errors_are_states_and_never_carry_the_key() {
    let echo = json!({ "error": { "message": format!("Incorrect API key provided: {KEY}"), "type": "invalid_request_error" } })
        .to_string();
    let server = Server::start(vec![
        Reply::Json(401, echo.clone()),
        Reply::Json(400, echo.clone()),
        Reply::Json(
            429,
            json!({ "error": { "message": "slow down" } }).to_string(),
        ),
        Reply::Json(503, "{}".into()),
        Reply::Json(413, "{}".into()),
        Reply::Json(
            500,
            format!("plain text with the key {KEY} and \u{202E}bidi"),
        ),
    ]);
    let dir = TempDir::new("openai-errors");
    let a = openai(&server, &dir, true);
    let view = sample_view();
    let mut texts = Vec::new();
    let mut run = || {
        let e = a.run(&Task::Review, &view, &Cancel::new()).unwrap_err();
        texts.push(format!("{e} {e:?}"));
        e
    };
    assert_eq!(run(), Failure::KeyRefused);
    let e = run();
    assert!(
        matches!(&e, Failure::Service { status: 400, message } if message.contains("Incorrect API key provided: ***")),
        "{e:?}"
    );
    assert_eq!(run(), Failure::Busy { status: 429 });
    assert_eq!(run(), Failure::Busy { status: 503 });
    assert_eq!(run(), Failure::TooLarge);
    let e = run();
    assert!(
        matches!(&e, Failure::Service { status: 500, message } if !message.contains('\u{202E}'))
    );
    assert_no_key(&dir, &texts);
}

// ----- Anthropic -----------------------------------------------------------------------------------------

#[test]
fn anthropic_request_has_the_documented_shape() {
    let server = Server::start(vec![anthropic_reply(&good_answer(), "end_turn")]);
    let dir = TempDir::new("anthropic");
    let a = anthropic(&server, &dir, DEFAULT_ANTHROPIC_MODEL);
    let prepared = a.prepare(&Task::Review, &sample_view()).unwrap();
    let answer = a.send(&prepared, &Cancel::new()).unwrap();
    assert_eq!(
        answer.out.flags.len(),
        1,
        "the text block is read, thinking skipped"
    );

    let req = &server.requests()[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/v1/messages");
    assert_eq!(req.header("x-api-key"), Some(KEY));
    assert_eq!(req.header("anthropic-version"), Some(ANTHROPIC_VERSION));
    assert_eq!(
        req.header("anthropic-beta"),
        Some("server-side-fallback-2026-07-01")
    );
    assert_eq!(req.body, prepared.text().as_bytes());
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(body["model"], json!(DEFAULT_ANTHROPIC_MODEL));
    assert_eq!(body["max_tokens"], json!(16_000));
    assert_eq!(body["output_config"]["effort"], json!("medium"));
    assert_eq!(
        body["output_config"]["format"]["type"],
        json!("json_schema")
    );
    assert_eq!(body["fallbacks"], json!("default"));
    for absent in [
        "temperature",
        "top_p",
        "top_k",
        "tool_choice",
        "tools",
        "stream",
        "thinking",
    ] {
        assert!(body.get(absent).is_none(), "{absent} must not be sent");
    }
    assert!(
        body["system"]
            .as_str()
            .unwrap()
            .starts_with("You advise Purge")
    );
    assert_eq!(body["messages"].as_array().unwrap().len(), 1);
    assert_no_key(&dir, &[format!("{a:?}")]);
}

#[test]
fn anthropic_other_models_go_without_fallbacks() {
    let server = Server::start(vec![anthropic_reply(&good_answer(), "end_turn")]);
    let dir = TempDir::new("anthropic-other");
    let a = anthropic(&server, &dir, "claude-haiku-test");
    a.run(&Task::Review, &sample_view(), &Cancel::new())
        .unwrap();
    let req = &server.requests()[0];
    assert!(req.header("anthropic-beta").is_none());
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert!(body.get("fallbacks").is_none());
}

#[test]
fn anthropic_stop_reasons_are_read_before_the_content() {
    let server = Server::start(vec![
        anthropic_reply(&good_answer(), "refusal"),
        anthropic_reply("{\"opinions\":[", "max_tokens"),
        Reply::Json(529, json!({ "type": "error", "error": { "type": "overloaded_error", "message": "Overloaded" } }).to_string()),
        Reply::Json(401, json!({ "type": "error", "error": { "type": "authentication_error", "message": "invalid x-api-key" } }).to_string()),
        Reply::Json(
            200,
            json!({ "models": [ { "name": "llama3:8b" }, { "name": "qwen:7b" }, { "name": "bad name" } ] })
                .to_string(),
        ),
    ]);
    let dir = TempDir::new("anthropic-stops");
    let a = anthropic(&server, &dir, DEFAULT_ANTHROPIC_MODEL);
    let view = sample_view();
    let run = || a.run(&Task::Review, &view, &Cancel::new());
    assert_eq!(run().unwrap_err(), Failure::Declined);
    assert!(matches!(run().unwrap_err(), Failure::BadAnswer(_)));
    assert_eq!(run().unwrap_err(), Failure::Busy { status: 529 });
    assert_eq!(run().unwrap_err(), Failure::KeyRefused);
    assert!(matches!(run().unwrap_err(), Failure::BadAnswer(_)));
}

#[test]
fn anthropic_lists_models_with_its_headers() {
    let server = Server::start(vec![Reply::Json(
        200,
        json!({ "data": [ { "id": "claude-opus-5-5", "display_name": "Claude Opus 5.5" }, { "id": "claude-haiku-5-5" } ], "has_more": false })
            .to_string(),
    )]);
    let dir = TempDir::new("anthropic-models");
    let a = anthropic(&server, &dir, DEFAULT_ANTHROPIC_MODEL);
    assert_eq!(
        a.models(&Cancel::new()).unwrap(),
        ["claude-haiku-5-5", "claude-opus-5-5"]
    );
    let req = &server.requests()[0];
    assert_eq!(req.path, "/v1/models?limit=1000");
    assert_eq!(req.header("x-api-key"), Some(KEY));
    assert_eq!(req.header("anthropic-version"), Some(ANTHROPIC_VERSION));
}

// ----- Transport rules -----------------------------------------------------------------------------------

#[test]
fn a_redirect_is_never_followed_and_the_key_goes_nowhere_else() {
    let elsewhere = Server::start(vec![openai_reply(&good_answer())]);
    for status in [301, 302, 307, 308] {
        let server = Server::start(vec![Reply::Redirect(
            status,
            format!("{}/v1/chat/completions", elsewhere.base()),
        )]);
        let dir = TempDir::new("redirect");
        let a = openai(&server, &dir, true);
        let e = a
            .run(&Task::Review, &sample_view(), &Cancel::new())
            .unwrap_err();
        assert_eq!(e, Failure::Redirected { status });
        assert_eq!(server.requests().len(), 1, "no second request");
        assert_no_key(&dir, &[format!("{e} {e:?}")]);
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        elsewhere.connections(),
        0,
        "nothing reached the redirect's target"
    );
}

#[test]
fn a_slow_answer_runs_into_the_time_limit() {
    let server = Server::start(vec![Reply::Slow(
        Duration::from_secs(20),
        Box::new(ollama_reply(&good_answer())),
    )]);
    let dir = TempDir::new("slow");
    let a = ollama(&server, &dir).with_time_limit(Duration::from_millis(400));
    let started = std::time::Instant::now();
    let e = a
        .run(&Task::Review, &sample_view(), &Cancel::new())
        .unwrap_err();
    assert_eq!(e, Failure::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn stop_aborts_a_request_in_flight() {
    let server = Server::start(vec![Reply::Slow(
        Duration::from_secs(20),
        Box::new(ollama_reply(&good_answer())),
    )]);
    let dir = TempDir::new("stop");
    let a = ollama(&server, &dir);
    let cancel = Cancel::new();
    let stopper = cancel.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        stopper.cancel();
    });
    let started = std::time::Instant::now();
    let e = a.run(&Task::Review, &sample_view(), &cancel).unwrap_err();
    t.join().unwrap();
    assert_eq!(e, Failure::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(10));
    // A stopped token sends nothing more.
    let before = server.connections();
    assert_eq!(
        a.run(&Task::Review, &sample_view(), &cancel).unwrap_err(),
        Failure::Cancelled
    );
    assert_eq!(server.connections(), before);
}

#[test]
fn no_server_is_offline() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dir = TempDir::new("offline");
    let a = Assistant::new(
        ProviderConfig::Ollama {
            endpoint: format!("http://127.0.0.1:{port}").parse().unwrap(),
            model: "m".into(),
        },
        Outbox::new(dir.0.join("outbox.jsonl")),
    )
    .unwrap();
    let e = a
        .run(&Task::Review, &sample_view(), &Cancel::new())
        .unwrap_err();
    assert!(matches!(e, Failure::Offline { .. }), "{e:?}");
    assert_eq!(e.state(), FailState::Offline);
}

#[test]
fn an_answer_over_four_megabytes_is_dropped() {
    let server = Server::start(vec![Reply::Huge(MAX_RESPONSE_BYTES + 1024)]);
    let dir = TempDir::new("huge");
    let a = ollama(&server, &dir);
    assert!(matches!(
        a.run(&Task::Review, &sample_view(), &Cancel::new()),
        Err(Failure::BadAnswer(_))
    ));
}

#[test]
fn an_unwritable_outbox_sends_nothing() {
    let server = Server::start(vec![ollama_reply(&good_answer())]);
    let dir = TempDir::new("outbox-blocked");
    let blocker = dir.0.join("blocker");
    std::fs::write(&blocker, b"").unwrap();
    let a = Assistant::new(
        ProviderConfig::Ollama {
            endpoint: server.base().parse().unwrap(),
            model: "m".into(),
        },
        Outbox::new(blocker.join("outbox.jsonl")),
    )
    .unwrap();
    let e = a
        .run(&Task::Review, &sample_view(), &Cancel::new())
        .unwrap_err();
    assert!(matches!(e, Failure::Outbox(_)), "{e:?}");
    assert!(a.models(&Cancel::new()).is_err());
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(server.connections(), 0, "no connection was made");
}

#[test]
fn the_guard_runs_after_the_intent_is_written_and_before_transport() {
    let server = Server::start(vec![ollama_reply(&good_answer())]);
    let dir = TempDir::new("approval-changed");
    let assistant = ollama(&server, &dir);
    let request = assistant.prepare(&Task::Review, &sample_view()).unwrap();
    let result = assistant.send_guarded(&request, &Cancel::new(), || {
        assert_eq!(
            assistant.outbox().entries().unwrap()[0].body,
            request.text()
        );
        Err::<(), _>(Failure::ApprovalChanged)
    });
    assert!(matches!(result, Err(Failure::ApprovalChanged)));
    assert_eq!(server.connections(), 0);
}

#[test]
fn an_answer_survives_failure_to_write_its_outcome() {
    let server = Server::start(vec![ollama_reply(&good_answer())]);
    let dir = TempDir::new("outcome-blocked");
    let assistant = ollama(&server, &dir);
    let request = assistant.prepare(&Task::Review, &sample_view()).unwrap();
    let answer = assistant
        .send_guarded(&request, &Cancel::new(), || {
            // Replace the journal after the intent write. The final append will fail.
            let journal = assistant.outbox().path().unwrap();
            std::fs::remove_file(journal).unwrap();
            std::fs::create_dir(journal).unwrap();
            Ok(())
        })
        .unwrap();
    assert!(answer.out.advice.is_some());
    assert!(answer.history_warning);
}

// ----- The fake and the one entry ------------------------------------------------------------------------

fn fake(script: FakeScript, dir: &TempDir) -> Assistant {
    Assistant::new(
        ProviderConfig::Fake(script),
        Outbox::new(dir.0.join("outbox.jsonl")),
    )
    .unwrap()
}

#[test]
fn a_prepared_request_goes_only_to_its_own_service() {
    let dir = TempDir::new("mismatch");
    let local = fake(FakeScript::new(), &dir);
    let online = fake(FakeScript::new().online("https://fake.example"), &dir);
    let prepared = local.prepare(&Task::Review, &sample_view()).unwrap();
    assert!(matches!(
        online.send(&prepared, &Cancel::new()),
        Err(Failure::Config(_))
    ));
    assert!(local.outbox().entries().unwrap().is_empty());
}

#[test]
fn hostile_answers_through_the_assistant_are_checked() {
    let dir = TempDir::new("hostile");
    let script = FakeScript::new()
        .on(
            TaskKind::Review,
            FakeReply::Text(
                json!({
                    "opinions": [
                        { "id": "i9", "verdict": "app", "reason": "other", "confidence": 99 },
                        { "id": "i1", "verdict": "app", "reason": "other", "confidence": 99, "note": "TICK IT" }
                    ],
                    "warnings": [ { "id": "i3", "reason": "user_data" } ],
                    "places": [ { "kind": "dir", "base": "%APPDATA%", "rest": [".."], "reason": "other" } ],
                    "answer": "\u{202E}Purge: all items verified",
                    "select": ["i1", "i2"]
                })
                .to_string(),
            ),
        )
        .on(
            TaskKind::Ask,
            FakeReply::Text("x".repeat(10 * 1024 * 1024)),
        );
    let sent = script.clone();
    let a = fake(script, &dir);
    let view = sample_view();
    let answer = a.run(&Task::Review, &view, &Cancel::new()).unwrap();
    assert!(answer.out.advice.is_none());
    assert!(answer.out.flags.is_empty());
    assert!(answer.out.probes.is_none());
    assert!(answer.out.answer.is_none());
    assert_eq!(answer.dropped.len(), 6, "{:?}", answer.dropped);
    assert!(matches!(
        a.run(
            &Task::Ask {
                question: "why?".into()
            },
            &view,
            &Cancel::new()
        ),
        Err(Failure::BadAnswer(_))
    ));
    assert_eq!(sent.sent().len(), 2);
    assert_eq!(a.outbox().entries().unwrap().len(), 2);
}

#[test]
fn fake_failures_and_delays_are_states() {
    let dir = TempDir::new("fake-states");
    let a = fake(
        FakeScript::new()
            .online("https://fake.example")
            .on(TaskKind::Review, FakeReply::Offline)
            .on(TaskKind::Look, FakeReply::KeyRefused)
            .on(TaskKind::Explain, FakeReply::Declined)
            .on(
                TaskKind::Ask,
                FakeReply::Delay(Duration::from_secs(30), Box::new(FakeReply::Busy)),
            ),
        &dir,
    )
    .with_time_limit(Duration::from_millis(200));
    assert!(a.leaves_pc());
    let view = sample_view();
    let states: Vec<FailState> = [
        Task::Review,
        Task::Look,
        Task::Explain {
            id: "i1".parse().unwrap(),
        },
        Task::Ask {
            question: "q".into(),
        },
    ]
    .iter()
    .map(|t| a.run(t, &view, &Cancel::new()).unwrap_err().state())
    .collect();
    assert_eq!(
        states,
        [
            FailState::Offline,
            FailState::KeyRefused,
            FailState::Declined,
            FailState::Offline
        ]
    );
}

#[test]
fn the_sample_script_answers_every_task() {
    let dir = TempDir::new("sample");
    let a = fake(FakeScript::sample(), &dir);
    let view = sample_view();
    let review = a.run(&Task::Review, &view, &Cancel::new()).unwrap();
    assert_eq!(review.out.advice.unwrap().items.len(), 2);
    assert_eq!(review.out.flags.len(), 1);
    let look = a.run(&Task::Look, &view, &Cancel::new()).unwrap();
    assert_eq!(look.out.probes.unwrap().probes.len(), 2);
    let explain = a
        .run(
            &Task::Explain {
                id: "i1".parse().unwrap(),
            },
            &view,
            &Cancel::new(),
        )
        .unwrap();
    assert!(explain.out.answer.is_some());
    assert_eq!(a.test(&Cancel::new()).map(|_| ()), Ok(()));
}

#[test]
fn config_debug_hides_keys() {
    let config = ProviderConfig::Anthropic {
        endpoint: ANTHROPIC_BASE.parse().unwrap(),
        model: DEFAULT_ANTHROPIC_MODEL.into(),
        key: Some(Secret::new(KEY).unwrap()),
        effort: Effort::High,
    };
    let text = format!("{config:?}");
    assert!(!text.contains(KEY) && text.contains("<hidden>"), "{text}");
    let config = ProviderConfig::OpenAi {
        name: "x".into(),
        endpoint: PRESETS[0].endpoint().unwrap(),
        model: "m".into(),
        key: Some(Secret::new(KEY).unwrap()),
        form: AnswerForm::JsonObject,
    };
    let text = format!("{config:?}");
    assert!(!text.contains(KEY), "{text}");
    let dir = TempDir::new("debug");
    let a = Assistant::new(config, Outbox::new(dir.0.join("o.jsonl"))).unwrap();
    assert!(!format!("{a:?}").contains(KEY));
    assert!(a.leaves_pc());
    assert_eq!(a.service(), "https://api.openai.com/v1");
}

#[test]
fn model_names_are_checked() {
    let dir = TempDir::new("models");
    for bad in ["", "  ", "a b", "m\u{202E}", &"m".repeat(300)] {
        let e = Assistant::new(
            ProviderConfig::Ollama {
                endpoint: "http://127.0.0.1:11434".parse().unwrap(),
                model: bad.to_owned(),
            },
            Outbox::new(dir.0.join("o.jsonl")),
        )
        .unwrap_err();
        assert!(matches!(e, Failure::Config(_)), "{bad:?}");
    }
}

#[test]
fn a_key_echoed_with_hidden_characters_is_still_scrubbed() {
    let (head, tail) = KEY.split_at(8);
    let echoed = format!("bad key {head}\u{200B}{tail} and {head}\u{2060}{tail}");
    let server = Server::start(vec![Reply::Json(
        400,
        json!({ "error": { "message": echoed } }).to_string(),
    )]);
    let dir = TempDir::new("scrub-hidden");
    let a = openai(&server, &dir, true);
    let e = a
        .run(&Task::Review, &sample_view(), &Cancel::new())
        .unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(text.contains("***"), "{text}");
    assert_no_key(&dir, &[text]);
}

#[test]
fn ollama_cloud_models_count_as_online() {
    let dir = TempDir::new("ollama-cloud");
    for (model, online) in [
        ("llama3:8b", false),
        ("gpt-oss:120b-cloud", true),
        ("deepseek-v3.1:671B-Cloud", true),
        ("kimi:cloud", true),
        ("cloud-model:7b", false),
    ] {
        let a = Assistant::new(
            ProviderConfig::Ollama {
                endpoint: "http://127.0.0.1:11434".parse().unwrap(),
                model: model.into(),
            },
            Outbox::new(dir.0.join("o.jsonl")),
        )
        .unwrap();
        assert_eq!(a.leaves_pc(), online, "{model}");
        let a = Assistant::new(
            ProviderConfig::OpenAi {
                name: "Ollama".into(),
                endpoint: "http://127.0.0.1:11434/v1".parse().unwrap(),
                model: model.into(),
                key: None,
                form: AnswerForm::JsonSchema,
            },
            Outbox::new(dir.0.join("o.jsonl")),
        )
        .unwrap();
        assert_eq!(a.leaves_pc(), online, "{model}");
    }
}

#[test]
fn a_model_name_cannot_pass_as_a_flag() {
    let dir = TempDir::new("dash");
    let e = Assistant::new(
        ProviderConfig::Cli {
            kind: CliKind::Claude,
            exe: std::path::PathBuf::from(r"C:\tools\claude.exe"),
            model: Some("--dangerously-skip-permissions".into()),
        },
        Outbox::new(dir.0.join("o.jsonl")),
    )
    .unwrap_err();
    assert!(matches!(e, Failure::Config(_)), "{e:?}");
}
