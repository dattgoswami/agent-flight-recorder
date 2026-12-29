//! The episode event record — one canonical JSON line per event.
//!
//! Wire shape (canonical member order shown):
//! `{"body":{...},"prev":"<64 hex>","pts":"...","seq":N,"ts":"...","type":"...","v":1}`
//!
//! * `seq`  — dense 0-based index; event 0 is always `episode_start`.
//! * `ts`   — recorder-assigned RFC 3339 UTC timestamp (authoritative).
//! * `pts`  — optional producer-claimed timestamp, preserved verbatim.
//! * `prev` — hex SHA-256 of the previous event's canonical line bytes
//!            (64 zeros for event 0). This is the hash chain.
//! * `body` — type-specific payload, any canonicalizable JSON object.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::jcs;
use crate::merkle;

pub const EVENT_VERSION: u64 = 1;
pub const GENESIS_PREV: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub const TYPE_EPISODE_START: &str = "episode_start";
pub const TYPE_EPISODE_END: &str = "episode_end";

/// Known event types. Unknown types verify fine (forward compatibility) but
/// are surfaced as warnings.
pub const KNOWN_TYPES: &[&str] = &[
    "episode_start",
    "episode_end",
    "llm_call",
    "llm_result",
    "tool_call",
    "tool_result",
    "user_message",
    "agent_message",
    "decision",
    "metric",
    "annotation",
    "error",
    "system",
];

pub fn is_known_type(t: &str) -> bool {
    KNOWN_TYPES.contains(&t)
}

/// Top-level keys an event line may carry.
pub const EVENT_KEYS: &[&str] = &["body", "prev", "pts", "seq", "ts", "type", "v"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub v: u64,
    pub seq: u64,
    pub ts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pts: Option<String>,
    #[serde(rename = "type")]
    pub event_type: String,
    pub prev: String,
    pub body: Value,
}

impl Event {
    /// The exact bytes that get chained, Merkle-leafed, and stored.
    pub fn canonical_line(&self) -> Result<String, jcs::JcsError> {
        let v = serde_json::to_value(self).expect("Event always serializes to JSON");
        jcs::canonicalize(&v)
    }
}

/// Chain hash of a canonical line (no trailing newline): plain SHA-256.
pub fn entry_hash(line: &str) -> merkle::Hash32 {
    merkle::sha256(line.as_bytes())
}

pub fn entry_hash_hex(line: &str) -> String {
    hex::encode(entry_hash(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_line_is_stable_and_ordered() {
        let e = Event {
            v: 1,
            seq: 0,
            ts: "2026-07-11T03:47:12.412Z".into(),
            pts: None,
            event_type: "episode_start".into(),
            prev: GENESIS_PREV.into(),
            body: json!({"episode_id": "ep_TEST", "agent": {"name": "demo"}}),
        };
        let line = e.canonical_line().unwrap();
        assert!(line.starts_with("{\"body\":{\"agent\":{\"name\":\"demo\"},\"episode_id\":\"ep_TEST\"},\"prev\":\"0000"));
        assert!(line.ends_with("\"seq\":0,\"ts\":\"2026-07-11T03:47:12.412Z\",\"type\":\"episode_start\",\"v\":1}"));
        // pts absent must not serialize
        assert!(!line.contains("pts"));
        // chaining is over these exact bytes
        assert_eq!(entry_hash_hex(&line).len(), 64);
    }

    #[test]
    fn pts_serializes_when_present() {
        let e = Event {
            v: 1,
            seq: 3,
            ts: "2026-07-11T03:47:13.000Z".into(),
            pts: Some("2026-07-11T03:47:12.999Z".into()),
            event_type: "tool_call".into(),
            prev: "ab".repeat(32),
            body: json!({}),
        };
        let line = e.canonical_line().unwrap();
        assert!(line.contains("\"pts\":\"2026-07-11T03:47:12.999Z\""));
        let back: Event = serde_json::from_str(&line).unwrap();
        assert_eq!(back.pts.as_deref(), Some("2026-07-11T03:47:12.999Z"));
    }
}
