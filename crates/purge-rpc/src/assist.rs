//! M6: the assistant's methods (docs/M6_PLAN.md §2.3, §2.7).
//!
//! Two groups:
//!
//! - `agent.*` on the broker pipe: `agent.view` (Read) gives the UI the redacted view of one of the
//!   broker's scans and the candidate behind each view id; `agent.annotate` and `agent.probes_submit`
//!   (Propose) hand it the assistant's opinions and suggestions as typed, untrusted proposals. The UI
//!   sends them, never the model: what reaches the elevated broker is ids, enums, small integers and
//!   place segments of one checked form. The model's own words (`note`, `answer`, its name) are not
//!   carried at all; the broker writes fixed sentences.
//! - `bridge.*` on Purge.exe's assistant pipe ([`Transport::Bridge`](crate::sets::Transport::Bridge)),
//!   for `purge-mcp.exe`. Its sets are `Read` and `Propose` only, and its ids are the view's own
//!   ([`ViewId`]): an outside client never learns a candidate id.
//!
//! No method of either group executes, deletes, restores or ticks anything (invariant A11): an opinion
//! adds a note, a suggestion goes through the engine's own evidence, guard and policy, and a flag unticks
//! in the UI. Requests refuse unknown members and every list is bounded.

use std::borrow::Cow;
use std::time::Duration;

use purge_model::agent::{
    AgentView, Flag, MAX_FLAGS, MAX_PROBES, MAX_VIEW_ITEMS, MAX_VIEW_KEPT, Probe, ProbeAnswer,
    ProbeVerdict, UntrustedString, ViewId, check_probes,
};
use purge_model::{AdviceReason, AdviceVerdict};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize};

use crate::methods::{CandidateRef, ScanId};

/// Most `agent.annotate` calls the broker takes for one scan (A12).
pub const MAX_ANNOTATE_CALLS: u32 = 4;
/// Most `agent.probes_submit` calls the broker takes for one scan (A12).
pub const MAX_PROBE_CALLS: u32 = 4;
/// Minimum batch reply time on the broker pipe and on the outside-client bridge.
pub const PROBE_ANSWER_MIN: Duration = Duration::from_secs(1);

/// Time left until the next whole second since dispatch, with a one-second minimum.
#[must_use]
pub fn probe_answer_delay(elapsed: Duration) -> Duration {
    if elapsed < PROBE_ANSWER_MIN {
        return PROBE_ANSWER_MIN - elapsed;
    }
    let fraction = elapsed.subsec_nanos();
    if fraction == 0 {
        Duration::ZERO
    } else {
        Duration::from_nanos(u64::from(1_000_000_000 - fraction))
    }
}

/// Most opinions in one `annotate` call: one per item of a full view.
pub const MAX_ADVICE: usize = MAX_VIEW_ITEMS + MAX_VIEW_KEPT;
/// The bridge protocol's version, in `bridge.hello`.
pub const BRIDGE_PROTOCOL: u32 = 3;
/// Only this namespace may be opened from the per-user bridge announcement.
pub const BRIDGE_PIPE_PREFIX: &str = r"\\.\pipe\purge-assist-";
/// Maximum proposal request size, including JSON escaping.
pub const BRIDGE_REQUEST_BYTES: usize = 256 * 1024;
/// A full redacted view plus its response envelope.
pub const BRIDGE_RESPONSE_BYTES: usize = purge_model::agent::MAX_VIEW_BYTES + 4096;
/// Shared guidance when the assistant pipe is unavailable.
pub const BRIDGE_OFF: &str = "Open Purge and choose Settings → Assistant → Outside client";
/// The assistant directory is shared with the outbox.
pub const BRIDGE_FILE: &str = "bridge.json";
/// Maximum size of the discovery record, including any whitespace.
pub const BRIDGE_ANNOUNCEMENT_BYTES: usize = 512;

// ---------------------------------------------------------------------------------------------------
// Bounded wire forms.
// ---------------------------------------------------------------------------------------------------

/// A list of 1 to `MAX` elements, refused when read in any other length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Bounded<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> Bounded<T, MAX> {
    /// The list, or `None` when it is empty or longer than `MAX`.
    pub fn new(items: Vec<T>) -> Option<Self> {
        (!items.is_empty() && items.len() <= MAX).then_some(Self(items))
    }

    /// The elements.
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    /// The list.
    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for Bounded<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = Vec::<T>::deserialize(deserializer)?;
        Self::new(items)
            .ok_or_else(|| serde::de::Error::custom(format!("a list of 1 to {MAX} elements")))
    }
}

impl<T: JsonSchema, const MAX: usize> JsonSchema for Bounded<T, MAX> {
    fn schema_name() -> Cow<'static, str> {
        format!("Bounded{MAX}_{}", T::schema_name()).into()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "array",
            "items": generator.subschema_for::<T>(),
            "minItems": 1,
            "maxItems": MAX
        })
    }
}

/// The probes of one `probes_submit`: 1 to [`MAX_PROBES`], each valid, no number twice
/// ([`check_probes`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ProbeList(Vec<Probe>);

impl ProbeList {
    /// The list, or `None` when it is empty or breaks a rule of [`check_probes`].
    pub fn new(probes: Vec<Probe>) -> Option<Self> {
        (!probes.is_empty() && check_probes(&probes).is_ok()).then_some(Self(probes))
    }

    /// The probes.
    pub fn as_slice(&self) -> &[Probe] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ProbeList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let probes = Vec::<Probe>::deserialize(deserializer)?;
        if probes.is_empty() {
            return Err(serde::de::Error::custom("no probe"));
        }
        check_probes(&probes).map_err(serde::de::Error::custom)?;
        Ok(Self(probes))
    }
}

impl JsonSchema for ProbeList {
    fn schema_name() -> Cow<'static, str> {
        "ProbeList".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "array",
            "items": generator.subschema_for::<Probe>(),
            "minItems": 1,
            "maxItems": MAX_PROBES
        })
    }
}

/// A confidence in whole percent, 0 to 100. The model's own number, never counted toward a band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Percent(u8);

impl Percent {
    /// The value, or `None` over 100.
    pub const fn new(n: u8) -> Option<Self> {
        if n <= 100 { Some(Self(n)) } else { None }
    }

    /// The value.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The value as a fraction, 0.0 to 1.0, as `AdviceItem::confidence` holds it.
    pub fn fraction(self) -> f32 {
        f32::from(self.0) / 100.0
    }
}

impl<'de> Deserialize<'de> for Percent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let n = u8::deserialize(deserializer)?;
        Self::new(n).ok_or_else(|| serde::de::Error::custom("a percentage of 0 to 100"))
    }
}

impl JsonSchema for Percent {
    fn schema_name() -> Cow<'static, str> {
        "Percent".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "integer",
            "minimum": 0,
            "maximum": 100
        })
    }
}

// ---------------------------------------------------------------------------------------------------
// agent.* on the broker pipe.
// ---------------------------------------------------------------------------------------------------

/// Params of `agent.view`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentViewParams {
    /// One of the broker's scans.
    pub scan_id: ScanId,
}

/// Result of `agent.view`: the view, and the candidate behind each view id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentViewResult {
    /// The redacted view (`purge.agent-view/1`). This, and nothing else of the scan, is what a model
    /// may be shown.
    pub view: AgentView,
    /// `refs[n - 1]` is the candidate of view id `i<n>`, over `items` then `kept`. For the UI only: it
    /// never goes into a request to a model or to the bridge.
    pub refs: Vec<CandidateRef>,
}

/// One opinion on one candidate, as the UI hands it to the broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdviceRef {
    /// The candidate (the UI maps the view id back with `refs`).
    pub id: CandidateRef,
    /// What the assistant says it is.
    pub verdict: AdviceVerdict,
    /// Why, as a category.
    pub reason: AdviceReason,
    /// How sure it says it is.
    pub confidence: Percent,
}

/// Params of `agent.annotate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnotateParams {
    /// The scan.
    pub scan_id: ScanId,
    /// The revision of the view the opinions are about; a stale one is refused.
    pub rev: u32,
    /// The opinions: 1 to [`MAX_ADVICE`].
    pub advice: Bounded<AdviceRef, MAX_ADVICE>,
}

/// Why the broker did not apply one opinion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DropWhy {
    /// The scan has no such candidate.
    NotInScan,
    /// The candidate is not one the advice may annotate (`residue::bind` did not bind it).
    NotBound,
    /// The candidate changed since the view was made.
    Changed,
    /// The same candidate came twice in the call; the first one counts.
    Repeated,
}

/// One opinion the broker did not apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Dropped {
    /// The candidate it named.
    pub id: CandidateRef,
    /// Why.
    pub why: DropWhy,
}

/// Result of `agent.annotate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnotateResult {
    /// The scan's revision after the call (the UI reloads the candidates when it moved).
    pub rev: u32,
    /// The candidates that got a note.
    pub applied: Vec<CandidateRef>,
    /// The opinions not applied.
    pub dropped: Vec<Dropped>,
    /// Reserved for wire compatibility. Broker annotations are display-only, so this is empty.
    /// Clients should use `applied` for notes and `rev` to know when to reload the scan.
    pub changed: Vec<CandidateRef>,
}

/// Params of `agent.probes_submit` ⇢ `scan.progress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbesParams {
    /// The scan.
    pub scan_id: ScanId,
    /// The revision of the view the probes were made from; a stale one is refused.
    pub rev: u32,
    /// The places to look at.
    pub probes: ProbeList,
}

/// What became of one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeOutcome {
    /// The probe's number.
    pub probe_id: u8,
    /// The engine's verdict, with the refusing rule: for the UI only. Anything told to a model or an
    /// outside client is [`ProbeVerdict::answer`].
    pub verdict: ProbeVerdict,
}

/// Result of `agent.probes_submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbesResult {
    /// The scan's revision after the call.
    pub rev: u32,
    /// One verdict per probe, in the order sent.
    pub verdicts: Vec<ProbeOutcome>,
}

// ---------------------------------------------------------------------------------------------------
// bridge.* on Purge.exe's assistant pipe.
// ---------------------------------------------------------------------------------------------------

/// A fresh client challenge. The shared secret never crosses the pipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeHelloParams {
    /// 32 random bytes.
    pub nonce: [u8; 32],
}

/// Hex encoding of the fixed-size bridge secret and proof.
pub fn bridge_hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Accept exactly 32 bytes in hex.
pub fn bridge_unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(bytes)
}

/// HMAC-SHA256 over the 32-byte challenge followed by the announced pipe name's UTF-8 bytes.
pub fn bridge_proof(secret: &[u8; 32], nonce: &[u8; 32], pipe_name: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for (i, byte) in secret.iter().enumerate() {
        inner[i] ^= byte;
        outer[i] ^= byte;
    }
    let mut hash = Sha256::new();
    hash.update(inner);
    hash.update(nonce);
    hash.update(pipe_name.as_bytes());
    let digest = hash.finalize_reset();
    hash.update(outer);
    hash.update(digest);
    hash.finalize().into()
}

/// Result of `bridge.hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeHello {
    /// Purge's version.
    pub version: String,
    /// [`BRIDGE_PROTOCOL`].
    pub protocol: u32,
    /// Whether the assistant's mode is Outside client now; when not, every other bridge method answers
    /// a `runtime` error that says where to switch it on.
    pub ready: bool,
    /// Hex HMAC-SHA256 of the request nonce.
    pub proof: String,
}

/// One scan the bridge offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeScan {
    /// The scan.
    pub scan_id: ScanId,
    /// Its revision.
    pub rev: u32,
    /// The program's name: the scan's view's own `app.name`, never a name the UI holds (that one is
    /// not scrubbed).
    pub app: UntrustedString,
    /// How many items its view holds.
    pub items: u32,
}

/// Result of `bridge.scans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeScans {
    /// The scans the UI holds now.
    pub scans: Vec<BridgeScan>,
}

/// Params of `bridge.view`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeViewParams {
    /// The scan.
    pub scan_id: ScanId,
}

/// One opinion from an outside client, by view id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeAdvice {
    /// The item.
    pub id: ViewId,
    /// What the client says it is.
    pub verdict: AdviceVerdict,
    /// Why, as a category.
    pub reason: AdviceReason,
    /// How sure it says it is.
    pub confidence: Percent,
}

/// Params of `bridge.annotate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeAnnotateParams {
    /// The scan.
    pub scan_id: ScanId,
    /// The revision of the view.
    pub rev: u32,
    /// The opinions: 1 to [`MAX_ADVICE`].
    pub advice: Bounded<BridgeAdvice, MAX_ADVICE>,
}

/// One opinion not applied, by view id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeDropped {
    /// The item it named.
    pub id: ViewId,
    /// Why.
    pub why: DropWhy,
}

/// Result of `bridge.annotate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeAnnotateResult {
    /// The scan's revision after the call; the view ids of an older revision no longer count.
    pub rev: u32,
    /// The items that got a note.
    pub applied: Vec<ViewId>,
    /// The opinions not applied.
    pub dropped: Vec<BridgeDropped>,
    /// The items whose band went down.
    pub changed: Vec<ViewId>,
    /// The result was served but its outbox entry could not be saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_warning: Option<String>,
}

/// One probe's outcome on the bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeProbeOutcome {
    /// The probe's number.
    pub probe_id: u8,
    /// What became of it: added, duplicate or refused, and nothing more (review S8: which rule
    /// refused a place, or that it is missing, says what exists on the PC).
    pub verdict: ProbeAnswer,
}

/// Result of `bridge.probes_submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeProbesResult {
    /// The scan's revision after the call.
    pub rev: u32,
    /// One verdict per probe, in the order sent.
    pub verdicts: Vec<BridgeProbeOutcome>,
    /// The result was served but its outbox entry could not be saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_warning: Option<String>,
}

impl From<&ProbesResult> for BridgeProbesResult {
    /// Project a broker result to the outside-client reply. Discard candidate ids, rule ids and
    /// program names here, before serializing the reply.
    fn from(result: &ProbesResult) -> Self {
        Self {
            rev: result.rev,
            audit_warning: None,
            verdicts: result
                .verdicts
                .iter()
                .map(|outcome| BridgeProbeOutcome {
                    probe_id: outcome.probe_id,
                    verdict: outcome.verdict.answer(),
                })
                .collect(),
        }
    }
}

/// Params of `bridge.flag`: warnings about ticked items. The UI unticks them; nothing ticks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlagParams {
    /// The scan.
    pub scan_id: ScanId,
    /// The revision of the view.
    pub rev: u32,
    /// The warnings: 1 to [`MAX_FLAGS`].
    pub flags: Bounded<Flag, MAX_FLAGS>,
}

/// Result of `bridge.flag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlagResult {
    /// The items the UI unticked.
    pub unticked: Vec<ViewId>,
    /// The items it left as they were (not ticked, not in the view, or named twice).
    pub ignored: Vec<ViewId>,
    /// The result was served but its outbox entry could not be saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_warning: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn bridge_proof_matches_hmac_sha256() {
        assert_eq!(
            bridge_hex(&bridge_proof(&[5; 32], &[6; 32], "test-pipe")),
            "8247d861ecdad2621109f5d40e6bc2bbd8912733fcd0c5268e956f6d1dc3770d"
        );
    }

    #[test]
    fn probe_replies_wait_until_a_whole_second() {
        for (elapsed_ms, delay_ms) in [
            (0, 1000),
            (750, 250),
            (1000, 0),
            (1001, 999),
            (2600, 400),
            (3000, 0),
        ] {
            assert_eq!(
                probe_answer_delay(Duration::from_millis(elapsed_ms)),
                Duration::from_millis(delay_ms),
            );
        }
    }

    #[test]
    fn bounded_lists_refuse_empty_and_long() {
        type Two = Bounded<u8, 2>;
        assert!(serde_json::from_value::<Two>(json!([1, 2])).is_ok());
        assert!(serde_json::from_value::<Two>(json!([])).is_err());
        assert!(serde_json::from_value::<Two>(json!([1, 2, 3])).is_err());
        assert_eq!(Two::new(vec![]), None);
        let schema = serde_json::to_value(schemars::schema_for!(Two)).unwrap();
        assert_eq!(schema["maxItems"], json!(2));
        assert_eq!(schema["minItems"], json!(1));
    }

    #[test]
    fn percent_is_0_to_100() {
        for n in [0, 1, 50, 100] {
            let p: Percent = serde_json::from_value(json!(n)).unwrap();
            assert_eq!(p.get(), n);
        }
        for bad in [json!(101), json!(-1), json!(0.5), json!("50"), json!(255)] {
            assert!(
                serde_json::from_value::<Percent>(bad.clone()).is_err(),
                "{bad}"
            );
        }
        assert!((Percent::new(25).unwrap().fraction() - 0.25).abs() < f32::EPSILON);
    }

    #[test]
    fn a_probe_list_is_checked_when_read() {
        let p = |id: u8| json!({"id": id, "kind": "dir", "base": "%APPDATA%", "rest": ["Acme"], "reason": "settings"});
        assert!(serde_json::from_value::<ProbeList>(json!([p(1), p(2)])).is_ok());
        assert!(serde_json::from_value::<ProbeList>(json!([])).is_err());
        assert!(serde_json::from_value::<ProbeList>(json!([p(1), p(1)])).is_err());
        let many: Vec<_> = (1..=16).map(p).collect();
        assert!(serde_json::from_value::<ProbeList>(json!(many)).is_ok());
        let mut over = many;
        over.push(p(16));
        assert!(serde_json::from_value::<ProbeList>(json!(over)).is_err());
    }

    /// The canary over what the bridge hands an outside client (review S10 of M6-CONTRACT):
    /// `bridge.scans` and `bridge.view` built from a real fixture scan, and `bridge.probes_submit`
    /// from every verdict, hold no user name, host name, SID, drive path or rule id.
    #[test]
    fn the_bridge_results_hold_no_name_host_sid_path_or_rule() {
        use purge_model::agent::{AppFacts, RedactEnv, RuleId, ViewHead, view};
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../purge-model/testdata/m6-notes.scan.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let candidates: Vec<purge_model::Candidate> = doc["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| serde_json::from_value(i.clone()).unwrap())
            .collect();
        let residue: purge_model::ResidueDoc =
            serde_json::from_value(doc["residue"].clone()).unwrap();
        let head = ViewHead {
            scan_id: "s-0f0f0f0f0f0f0f0f".into(),
            rev: 3,
            app: AppFacts {
                name: "Acme Notes for tester on PURGE-TEST".into(),
                publisher: Some("Acme (tester@example.org)".into()),
                version: Some("4.2".into()),
                installer: purge_model::InstallerKind::Inno,
            },
        };
        let (v, _) = view(&head, &candidates, Some(&residue), &RedactEnv::sample());
        let scans = BridgeScans {
            scans: vec![BridgeScan {
                scan_id: serde_json::from_value(json!("s-0f0f0f0f0f0f0f0f")).unwrap(),
                rev: v.rev,
                app: v.app.name.clone(),
                items: u32::try_from(v.items.len()).unwrap(),
            }],
        };
        let verdicts = [
            ProbeVerdict::Candidate {
                id: purge_model::CandidateId("c-0123456789abcdef".into()),
            },
            ProbeVerdict::Rejected {
                rule_id: RuleId::new("fs.other-app-root").unwrap(),
                app: Some(UntrustedString::unscrubbed("Mozilla Thunderbird")),
            },
            ProbeVerdict::Rejected {
                rule_id: RuleId::new(purge_model::agent::PROBE_MISSING).unwrap(),
                app: None,
            },
        ];
        let probes = BridgeProbesResult {
            rev: 4,
            audit_warning: None,
            verdicts: verdicts
                .iter()
                .zip(1..)
                .map(|(v, probe_id)| BridgeProbeOutcome {
                    probe_id,
                    verdict: v.answer(),
                })
                .collect(),
        };
        let text = [
            serde_json::to_string(&scans).unwrap(),
            serde_json::to_string(&v).unwrap(),
            serde_json::to_string(&probes).unwrap(),
        ]
        .join("\n");
        let lower = text.to_lowercase();
        for secret in [
            "tester",
            "purge-test",
            "s-1-5-21",
            "1004336348",
            "example.org",
            ":\\\\",
            "c-0123",
            "thunderbird",
            "probe-",
            "other-app",
            "rule_id",
        ] {
            assert!(!lower.contains(secret), "{secret} in\n{text}");
        }
        assert!(text.contains("<USER>") || text.contains("<HOST>"), "{text}");
    }
}
