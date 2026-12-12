//! M5-CONTRACT: `uninstall.watch`, `RunParams.watch` and the `trace` members (docs/M5_PLAN.md §2.6).

use purge_model::{TraceReason, TraceState, TraceSummary};

use super::*;

#[test]
fn uninstall_watch_is_served_where_the_plan_says() {
    let on = |transport, name| lookup(transport, name).map(|spec| spec.method);
    assert_eq!(
        on(Transport::Pipe, "uninstall.watch"),
        Some(Method::UninstallWatch)
    );
    assert_eq!(on(Transport::Stdio, "uninstall.watch"), None);
    let spec = Method::UninstallWatch.spec();
    assert_eq!(spec.set, CapSet::Execute);
    assert!(!spec.cancellable && !spec.consent);
    assert_eq!(spec.served, crate::table::Served::Pipe);
    assert!(PipeCall::METHODS.contains(&Method::UninstallWatch));
    assert!(!StdioCall::METHODS.contains(&Method::UninstallWatch));

    let session = json!({"session_id": "u-1122334455667788"});
    let line = request_line(1, "uninstall.watch", &session);
    assert_eq!(routed::<PipeCall>(&line), Ok(Method::UninstallWatch));
    assert_eq!(routed::<StdioCall>(&line), Err(METHOD_NOT_FOUND));
    // Ids only: no process, no path, no image name, nothing extra (T4: the broker finds the root).
    for params in [
        json!({}),
        json!({"session_id": "u-1122334455667788", "pid": 4242}),
        json!({"session_id": "u-1122334455667788", "image": "unins000.exe"}),
        json!({"session_id": "C:\\Tools\\unins000.exe"}),
        json!({"session_id": "s-1122334455667788"}),
    ] {
        assert_eq!(
            routed::<PipeCall>(&request_line(2, "uninstall.watch", &params)),
            Err(INVALID_PARAMS),
            "{params}"
        );
    }
    let schema = serde_json::to_value(schemars::schema_for!(WatchParams)).unwrap();
    assert!(shape_violations(&schema).is_empty());
    assert_eq!(
        schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        ["session_id"]
    );
    assert!(
        dtos()
            .iter()
            .any(|d| d.stem == "pipe.uninstall.watch.params"
                && d.type_name == "WatchParams"
                && d.direction == Direction::Request(Transport::Pipe))
    );
}

#[test]
fn the_watch_switch_defaults_on_and_old_lines_read_as_before() {
    // A request of a client before M5 has no `watch`: the run is watched.
    let old = json!({"session_id": "u-1122334455667788", "quiet": true});
    let read: RunParams = serde_json::from_value(old.clone()).unwrap();
    assert!(read.watch);
    assert_eq!(v(&read), old, "`true` is left out");
    let off: RunParams =
        serde_json::from_value(json!({"session_id": "u-1122334455667788", "quiet": false,
                                      "watch": false}))
        .unwrap();
    assert!(!off.watch);
    assert_eq!(v(&off)["watch"], json!(false));
    for bad in [json!("no"), json!(0), json!(null)] {
        let params = json!({"session_id": "u-1122334455667788", "quiet": true, "watch": bad});
        assert!(
            serde_json::from_value::<RunParams>(params).is_err(),
            "{bad}"
        );
    }
    assert_eq!(Progress::PHASE_WATCHING, "watching");
}

#[test]
fn trace_members_are_optional_and_round_trip() {
    let samples = samples();
    // Results of a broker before M5 have no `trace`.
    for stem in [
        "pipe.uninstall.run.result",
        "pipe.uninstall.observed.result",
        "pipe.history.get.result",
    ] {
        let mut value = samples[stem].clone();
        assert!(value.get("trace").is_some(), "{stem}");
        value.as_object_mut().unwrap().remove("trace");
        let dto = dtos().into_iter().find(|d| d.stem == stem).unwrap();
        assert_eq!(
            (dto.round_trip)(&value.to_string()).unwrap(),
            value,
            "{stem}"
        );
    }
    let run: RunResult =
        serde_json::from_value(samples["pipe.uninstall.run.result"].clone()).unwrap();
    let trace = run.trace.unwrap();
    assert_eq!(
        (trace.state, trace.changes, trace.processes),
        (TraceState::Watched, 214, 3)
    );
    let observed: ObservedResult =
        serde_json::from_value(samples["pipe.uninstall.observed.result"].clone()).unwrap();
    assert!(observed.trace.unwrap().has_gaps());
    // A summary of a run that was not watched names the reason.
    let off = TraceSummary::not_watched(TraceReason::SettingOff);
    let run = RunResult {
        exit_code: Some(0),
        outcome: RunOutcome::Success,
        verify_gone: VerifyGone::new(true, true, true),
        trace: Some(off),
        pending_reboot: false,
    };
    let value = v(&run);
    assert_eq!(value["trace"]["state"], "not_watched");
    assert_eq!(value["trace"]["reason"], "setting_off");
    assert_eq!(serde_json::from_value::<RunResult>(value).unwrap(), run);
}

#[test]
fn a_watch_result_is_watching_or_not_watched_with_a_reason() {
    let samples = samples();
    let started: WatchResult =
        serde_json::from_value(samples["pipe.uninstall.watch.result"].clone()).unwrap();
    assert_eq!(
        (started.state, started.reason),
        (WatchState::Watching, None)
    );
    let refused: WatchResult =
        serde_json::from_value(samples["pipe.uninstall.watch.result.not_watched"].clone()).unwrap();
    assert_eq!(
        (refused.state, refused.reason),
        (WatchState::NotWatched, Some(TraceReason::TooManySessions))
    );
    assert_eq!(v(started), json!({"state": "watching"}));
    for bad in [
        json!({"state": "watched"}),
        json!({"state": "Watching"}),
        json!({"state": "not_watched", "reason": "busy"}),
    ] {
        assert!(
            serde_json::from_value::<WatchResult>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}
