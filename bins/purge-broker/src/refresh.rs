//! `fingerprints.refresh` and `fingerprints.state` (docs/M4_PLAN.md §3.1, F3): recording the programs
//! of the broker's own inventory in its admin-only store, so that a program removed outside Purge
//! can be scanned from its record.
//!
//! M4-RPC lands the wire contract and these arms only: both answer a `runtime` error that says the
//! method is not available yet in this version. Package M4-PREHARVEST fills them: one reference walk
//! shared by every program, each fingerprint written the way `uninstall.prepare` writes it (the
//! checked `fp` handle, a temp name, replace), and the program ids of the request only narrowing the
//! broker's own inventory. The dispatcher ([`crate::uninstall::Flow`]) already routes both methods
//! here, and `serve` already checks the ids a refresh names like any other (another account's hive
//! is `gone`).

use purge_rpc::error::ErrorObject;
use purge_rpc::methods::RefreshParams;
use purge_rpc::table::Method;
use serde_json::Value;

use crate::serve::Ctx;
use crate::uninstall::{Flow, FlowHandler};

/// `fingerprints.refresh` ⇢ `refresh.progress`: not available yet in this version.
pub(crate) fn refresh<H: FlowHandler>(
    _flow: &Flow,
    _ctx: &Ctx<'_, H>,
    _params: &RefreshParams,
) -> Result<Value, ErrorObject> {
    Err(ErrorObject::not_available_yet(Method::FingerprintsRefresh))
}

/// `fingerprints.state`: not available yet in this version.
pub(crate) fn state<H: FlowHandler>(_flow: &Flow, _ctx: &Ctx<'_, H>) -> Result<Value, ErrorObject> {
    Err(ErrorObject::not_available_yet(Method::FingerprintsState))
}
