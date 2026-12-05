//! Against the real Credential Manager of the current user, under a test-only name that each test
//! removes (no elevation; nothing of Purge's own credentials is touched).

use std::mem::offset_of;

use super::*;

/// A credential name no other test and no real setting uses, removed when dropped.
struct TestName(String);

impl TestName {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Self(format!(
            "Purge/assistant-test/{tag}-{}-{nanos}",
            std::process::id()
        ))
    }
}

impl Drop for TestName {
    fn drop(&mut self) {
        let _ = remove_key(&self.0);
    }
}

#[test]
fn the_twin_record_has_the_layout_of_credentialw() {
    assert_eq!(
        offset_of!(CredRecord, flags),
        offset_of!(CREDENTIALW, Flags)
    );
    assert_eq!(offset_of!(CredRecord, kind), offset_of!(CREDENTIALW, Type));
    assert_eq!(
        offset_of!(CredRecord, name),
        offset_of!(CREDENTIALW, TargetName)
    );
    assert_eq!(
        offset_of!(CredRecord, comment),
        offset_of!(CREDENTIALW, Comment)
    );
    assert_eq!(
        offset_of!(CredRecord, last_written),
        offset_of!(CREDENTIALW, LastWritten)
    );
    assert_eq!(
        offset_of!(CredRecord, blob_size),
        offset_of!(CREDENTIALW, CredentialBlobSize)
    );
    assert_eq!(
        offset_of!(CredRecord, blob),
        offset_of!(CREDENTIALW, CredentialBlob)
    );
    assert_eq!(
        offset_of!(CredRecord, persist),
        offset_of!(CREDENTIALW, Persist)
    );
    assert_eq!(
        offset_of!(CredRecord, attribute_count),
        offset_of!(CREDENTIALW, AttributeCount)
    );
    assert_eq!(
        offset_of!(CredRecord, attributes),
        offset_of!(CREDENTIALW, Attributes)
    );
    assert_eq!(
        offset_of!(CredRecord, alias),
        offset_of!(CREDENTIALW, TargetAlias)
    );
    assert_eq!(
        offset_of!(CredRecord, user_name),
        offset_of!(CREDENTIALW, UserName)
    );
}

#[test]
fn a_key_is_saved_read_replaced_and_removed() {
    let name = TestName::new("roundtrip");
    assert!(read_key(&name.0).unwrap().is_none());
    assert!(!remove_key(&name.0).unwrap());

    save_key(&name.0, &Secret::new("sk-test-first-0001").unwrap()).unwrap();
    let back = read_key(&name.0).unwrap().unwrap();
    assert_eq!(back.expose(), "sk-test-first-0001");

    save_key(&name.0, &Secret::new("  sk-test-second-0002 \n").unwrap()).unwrap();
    assert_eq!(
        read_key(&name.0).unwrap().unwrap().expose(),
        "sk-test-second-0002"
    );

    assert!(remove_key(&name.0).unwrap());
    assert!(read_key(&name.0).unwrap().is_none());
}

#[test]
fn a_secret_shows_nothing_of_itself() {
    let key = Secret::new("sk-live-SHOULD-NOT-SHOW").unwrap();
    let debug = format!("{key:?}");
    assert!(!debug.contains("SHOULD-NOT-SHOW"), "{debug}");
    assert_eq!(
        key.scrub("bad key sk-live-SHOULD-NOT-SHOW given"),
        "bad key *** given"
    );
}

#[test]
fn an_escaped_key_in_a_provider_answer_is_detected() {
    let key = Secret::new("sample-key").unwrap();
    assert!(key.echoed_in_answer(r#"{"answer":"sample\u002dkey"}"#));
    assert!(key.echoed_in_answer(r#"{"places":[{"rest":["folder-sample-key"]}]}"#));
    assert!(!key.echoed_in_answer(r#"{"answer":"Different text"}"#));
}

#[test]
fn unusable_keys_and_names_are_refused() {
    assert_eq!(Secret::new("  ").unwrap_err(), CredError::BadKey("empty"));
    assert!(Secret::new("sk with space").is_err());
    assert!(Secret::new("sk\r\nX-Injected: 1").is_err());
    assert!(Secret::new("sk-\u{202E}x").is_err());
    assert!(Secret::new(&"k".repeat(MAX_KEY_CHARS + 1)).is_err());
    assert_eq!(
        save_key("", &Secret::new("k").unwrap()),
        Err(CredError::BadName)
    );
    assert_eq!(read_key("bad\u{0}name").unwrap_err(), CredError::BadName);
}

#[test]
fn key_names_carry_the_prefix() {
    assert_eq!(key_name("anthropic"), "Purge/assistant/anthropic");
    assert_eq!(
        key_name("openai-compatible/Groq"),
        "Purge/assistant/openai-compatible/Groq"
    );
}
