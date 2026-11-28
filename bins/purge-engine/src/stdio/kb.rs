//! `kb.list` (docs/M4_PLAN.md §3.1, F6): the knowledge packs compiled into the engine, for the
//! Settings card "Knowledge packs". Packs are compiled in, so the medium engine can list them without
//! the broker.
//!
//! M4-RPC lands the wire contract and this arm only: it answers a `runtime` error that says the
//! method is not available yet in this version. Package M4-KB-MATCH fills it from
//! `purge_kb::PackSet::shipped()`.

use purge_rpc::error::ErrorObject;
use purge_rpc::table::Method;
use serde_json::Value;

/// `kb.list`: not available yet in this version.
pub fn list() -> Result<Value, ErrorObject> {
    Err(ErrorObject::not_available_yet(Method::KbList))
}

#[cfg(test)]
mod tests {
    use purge_rpc::error::{ErrorData, NOT_AVAILABLE_YET};

    use super::*;

    #[test]
    fn the_stub_says_it_is_not_available_yet() {
        let error = list().unwrap_err();
        let Some(ErrorData::Runtime { message, refused }) = error.data else {
            panic!("a runtime error: {error:?}");
        };
        assert!(message.contains(NOT_AVAILABLE_YET), "{message}");
        assert!(message.starts_with("kb.list"), "{message}");
        assert_eq!(refused, None);
    }
}
