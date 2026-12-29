//! Episode analysis: the single engine behind `seal`, `verify`, `replay`,
//! `prove`, and `gate`. Reads raw episode bytes, checks every structural
//! invariant, and computes the digests a manifest asserts.
//!
//! Design rule: analysis never panics on untrusted input and never stops at
//! the first problem unless the file is structurally unusable — a verifier
//! that says *everything* that is wrong, with the first divergent event
//! pinpointed, is the product.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::event::{self, Event};
use crate::jcs;
use crate::merkle::{self, Hash32};
use crate::timeutil;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warn,
    Info,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Finding {
    pub level: Level,
    /// Stable machine code, e.g. `E_CHAIN`, `W_UNCLOSED`.
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    pub message: String,
}

impl Finding {
    pub fn error(code: &'static str, seq: Option<u64>, message: String) -> Self {
        Finding { level: Level::Error, code, seq, message }
    }
    pub fn warn(code: &'static str, seq: Option<u64>, message: String) -> Self {
        Finding { level: Level::Warn, code, seq, message }
    }
    pub fn info(code: &'static str, seq: Option<u64>, message: String) -> Self {
        Finding { level: Level::Info, code, seq, message }
    }
}

/// Everything the analyzer learned about an episode file.
pub struct Analysis {
    /// Canonical lines exactly as stored (no newlines).
    pub lines: Vec<String>,
    /// Typed views of the lines that parsed; index-aligned with `lines`.
    pub events: Vec<Option<Event>>,
    pub entry_hashes: Vec<Hash32>,
    pub leaves: Vec<Hash32>,
    pub head_hex: String,
    pub merkle_root_hex: String,
    pub file_sha256_hex: String,
    pub file_size: u64,
    pub counts: BTreeMap<String, u64>,
    pub episode_id: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    /// Status from the closing event, or "unclosed".
    pub status: String,
    pub genesis_body: Option<Value>,
    pub findings: Vec<Finding>,
}

impl Analysis {
    pub fn has_errors(&self) -> bool {
        self.findings.iter().any(|f| f.level == Level::Error)
    }
    pub fn errors(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.level == Level::Error)
    }
    pub fn event_count(&self) -> u64 {
        self.lines.len() as u64
    }
    /// Typed event at seq, if it parsed.
    pub fn event(&self, seq: u64) -> Option<&Event> {
        self.events.get(seq as usize).and_then(|e| e.as_ref())
    }
}

/// Analyze raw episode file bytes. Always returns an Analysis; check
/// `has_errors()` before treating digests as meaningful.
pub fn analyze_episode_bytes(bytes: &[u8]) -> Analysis {
    let mut findings: Vec<Finding> = Vec::new();
    let file_sha256_hex = hex::encode(merkle::sha256(bytes));
    let file_size = bytes.len() as u64;

    let mut analysis = Analysis {
        lines: Vec::new(),
        events: Vec::new(),
        entry_hashes: Vec::new(),
        leaves: Vec::new(),
        head_hex: String::new(),
        merkle_root_hex: String::new(),
        file_sha256_hex,
        file_size,
        counts: BTreeMap::new(),
        episode_id: None,
        started_at: None,
        ended_at: None,
        status: "unclosed".into(),
        genesis_body: None,
        findings: Vec::new(),
    };

    if bytes.is_empty() {
        findings.push(Finding::error("E_EMPTY", None, "episode file is empty".into()));
        analysis.findings = findings;
        return analysis;
    }

    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            findings.push(Finding::error(
                "E_UTF8",
                None,
                format!("episode file is not valid UTF-8 at byte {}", e.valid_up_to()),
            ));
            analysis.findings = findings;
            return analysis;
        }
    };

    let mut raw_lines: Vec<&str> = text.split('\n').collect();
    match raw_lines.last() {
        Some(&"") => {
            raw_lines.pop();
        }
        _ => findings.push(Finding::warn(
            "W_NO_TRAILING_NEWLINE",
            None,
            "file does not end with a newline (recorder always writes one)".into(),
        )),
    }

    let mut prev_hash_hex = event::GENESIS_PREV.to_string();
    let mut prev_ts: Option<time::OffsetDateTime> = None;
    let mut end_seen_at: Option<u64> = None;
    let mut aborted = false;

    for (i, line) in raw_lines.iter().enumerate() {
        let seq = i as u64;
        if line.is_empty() {
            findings.push(Finding::error(
                "E_EMPTY_LINE",
                Some(seq),
                format!("line {} is empty — episodes are dense JSON lines", i + 1),
            ));
            aborted = true;
            break;
        }

        let value: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                findings.push(Finding::error(
                    "E_PARSE",
                    Some(seq),
                    format!("line {} is not valid JSON ({e}) — chain unusable beyond this point", i + 1),
                ));
                aborted = true;
                break;
            }
        };

        // Canonical-form check: stored bytes must BE the RFC 8785 form.
        match jcs::canonicalize(&value) {
            Ok(canon) => {
                if canon != **line {
                    findings.push(Finding::error(
                        "E_NOT_CANONICAL",
                        Some(seq),
                        format!("event {seq} is not in RFC 8785 canonical form (reordered keys, whitespace, or number formatting differ)"),
                    ));
                }
            }
            Err(e) => {
                findings.push(Finding::error(
                    "E_NOT_CANONICAL",
                    Some(seq),
                    format!("event {seq} cannot be canonical: {e}"),
                ));
            }
        }

        // Structural checks on the object.
        if let Some(obj) = value.as_object() {
            for k in obj.keys() {
                if !event::EVENT_KEYS.contains(&k.as_str()) {
                    findings.push(Finding::warn(
                        "W_UNKNOWN_FIELD",
                        Some(seq),
                        format!("event {seq} carries unknown field {k:?} (newer format revision?)"),
                    ));
                }
            }
        }

        let typed: Option<Event> = match serde_json::from_value::<Event>(value.clone()) {
            Ok(ev) => Some(ev),
            Err(e) => {
                findings.push(Finding::error(
                    "E_SCHEMA",
                    Some(seq),
                    format!("event {seq} does not match the event schema: {e}"),
                ));
                None
            }
        };

        if let Some(ev) = &typed {
            if ev.v != event::EVENT_VERSION {
                findings.push(Finding::error(
                    "E_VERSION",
                    Some(seq),
                    format!("event {seq} declares format v{} (this verifier speaks v1)", ev.v),
                ));
            }
            if ev.seq != seq {
                findings.push(Finding::error(
                    "E_SEQ",
                    Some(seq),
                    format!("event at position {seq} declares seq {} — insertion or deletion", ev.seq),
                ));
            }
            if ev.prev != prev_hash_hex {
                findings.push(Finding::error(
                    "E_CHAIN",
                    Some(seq),
                    format!(
                        "hash chain broken at event {seq}: stored prev {} but the previous event's actual hash is {} — event {} was altered, or events were inserted/removed before {seq}",
                        short(&ev.prev),
                        short(&prev_hash_hex),
                        seq.saturating_sub(1),
                    ),
                ));
            }
            if !ev.body.is_object() {
                findings.push(Finding::error(
                    "E_BODY",
                    Some(seq),
                    format!("event {seq} body must be a JSON object"),
                ));
            }
            match timeutil::parse_rfc3339(&ev.ts) {
                Ok(t) => {
                    if let Some(p) = prev_ts {
                        if t < p {
                            findings.push(Finding::warn(
                                "W_TS_ORDER",
                                Some(seq),
                                format!("event {seq} timestamp {} precedes the previous event's", ev.ts),
                            ));
                        }
                    }
                    prev_ts = Some(t);
                }
                Err(_) => findings.push(Finding::error(
                    "E_TS",
                    Some(seq),
                    format!("event {seq} timestamp {:?} is not RFC 3339", ev.ts),
                )),
            }
            if let Some(pts) = &ev.pts {
                if timeutil::parse_rfc3339(pts).is_err() {
                    findings.push(Finding::warn(
                        "W_PTS",
                        Some(seq),
                        format!("event {seq} producer timestamp {pts:?} is not RFC 3339"),
                    ));
                }
            }
            if !event::is_known_type(&ev.event_type) {
                findings.push(Finding::warn(
                    "W_UNKNOWN_TYPE",
                    Some(seq),
                    format!("event {seq} has unknown type {:?}", ev.event_type),
                ));
            }

            if seq == 0 {
                if ev.event_type != event::TYPE_EPISODE_START {
                    findings.push(Finding::error(
                        "E_GENESIS",
                        Some(0),
                        format!("event 0 must be episode_start, found {:?}", ev.event_type),
                    ));
                } else {
                    analysis.genesis_body = Some(ev.body.clone());
                    analysis.started_at = Some(ev.ts.clone());
                    match ev.body.get("episode_id").and_then(|v| v.as_str()) {
                        Some(id) => analysis.episode_id = Some(id.to_string()),
                        None => findings.push(Finding::error(
                            "E_EPISODE_ID",
                            Some(0),
                            "episode_start body carries no string episode_id".into(),
                        )),
                    }
                }
            } else if ev.event_type == event::TYPE_EPISODE_START {
                findings.push(Finding::error(
                    "E_DUPLICATE_START",
                    Some(seq),
                    format!("second episode_start at event {seq}"),
                ));
            }

            if let Some(end_at) = end_seen_at {
                findings.push(Finding::error(
                    "E_EVENTS_AFTER_END",
                    Some(seq),
                    format!("event {seq} appears after episode_end at event {end_at}"),
                ));
            }
            if ev.event_type == event::TYPE_EPISODE_END && end_seen_at.is_none() {
                end_seen_at = Some(seq);
                analysis.status = ev
                    .body
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
            }

            *analysis.counts.entry(ev.event_type.clone()).or_insert(0) += 1;
            analysis.ended_at = Some(ev.ts.clone());
        }

        // Chain over actual stored bytes, regardless of semantic findings.
        let h = event::entry_hash(line);
        prev_hash_hex = hex::encode(h);
        analysis.entry_hashes.push(h);
        analysis.leaves.push(merkle::leaf_hash(line.as_bytes()));
        analysis.lines.push((*line).to_string());
        analysis.events.push(typed);
    }

    if !aborted && analysis.lines.is_empty() {
        findings.push(Finding::error("E_EMPTY", None, "episode contains no events".into()));
    }
    if !aborted && end_seen_at.is_none() && !analysis.lines.is_empty() {
        findings.push(Finding::warn(
            "W_UNCLOSED",
            None,
            "episode has no episode_end — process may have crashed; sealable, status=unclosed".into(),
        ));
    }
    if aborted {
        findings.push(Finding::error(
            "E_ABORTED",
            None,
            format!("analysis stopped after {} usable event(s)", analysis.lines.len()),
        ));
    }

    analysis.head_hex = analysis
        .entry_hashes
        .last()
        .map(hex::encode)
        .unwrap_or_else(|| event::GENESIS_PREV.to_string());
    analysis.merkle_root_hex = hex::encode(merkle::root(&analysis.leaves));
    analysis.findings = findings;
    analysis
}

fn short(h: &str) -> String {
    if h.len() > 12 {
        format!("{}…", &h[..12])
    } else {
        h.to_string()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::event::{Event, GENESIS_PREV};
    use serde_json::json;

    /// Build a well-formed episode of n canonical events, returning file bytes.
    pub(crate) fn build_episode(n_tool_calls: usize) -> Vec<u8> {
        let mut out = String::new();
        let mut prev = GENESIS_PREV.to_string();
        let push = |seq: u64, ty: &str, body: Value, prev: &mut String, out: &mut String| {
            let e = Event {
                v: 1,
                seq,
                ts: format!("2026-07-11T03:47:{:02}.000Z", seq.min(59)),
                pts: None,
                event_type: ty.into(),
                prev: prev.clone(),
                body,
            };
            let line = e.canonical_line().unwrap();
            *prev = event::entry_hash_hex(&line);
            out.push_str(&line);
            out.push('\n');
        };
        push(0, "episode_start", json!({"episode_id": "ep_TEST123", "agent": {"name": "demo-bot"}}), &mut prev, &mut out);
        let mut seq = 1;
        for i in 0..n_tool_calls {
            push(seq, "tool_call", json!({"tool": "lookup", "args": {"id": i}}), &mut prev, &mut out);
            seq += 1;
            push(seq, "tool_result", json!({"tool": "lookup", "ok": true, "result": {"amount": 420}}), &mut prev, &mut out);
            seq += 1;
        }
        push(seq, "episode_end", json!({"status": "success", "outcome": {"metrics": {"success": true, "cost_usd": 0.02}}}), &mut prev, &mut out);
        out.into_bytes()
    }

    #[test]
    fn clean_episode_analyzes_clean() {
        let bytes = build_episode(2);
        let a = analyze_episode_bytes(&bytes);
        assert!(!a.has_errors(), "findings: {:?}", a.findings);
        assert_eq!(a.event_count(), 6);
        assert_eq!(a.episode_id.as_deref(), Some("ep_TEST123"));
        assert_eq!(a.status, "success");
        assert_eq!(a.counts["tool_call"], 2);
        assert_eq!(a.head_hex.len(), 64);
        assert_eq!(a.merkle_root_hex.len(), 64);
    }

    #[test]
    fn altered_body_breaks_chain_at_next_event() {
        let bytes = build_episode(2);
        let text = String::from_utf8(bytes).unwrap();
        // "amount":420 -> 421 in the first tool_result (event 2)
        let tampered = text.replacen("\"amount\":420", "\"amount\":421", 1);
        assert_ne!(text, tampered);
        let a = analyze_episode_bytes(tampered.as_bytes());
        assert!(a.has_errors());
        let chain_break = a.findings.iter().find(|f| f.code == "E_CHAIN").expect("chain finding");
        assert_eq!(chain_break.seq, Some(3), "break detected at the event AFTER the edit");
    }

    #[test]
    fn reordered_events_detected() {
        let bytes = build_episode(2);
        let text = String::from_utf8(bytes).unwrap();
        let mut lines: Vec<&str> = text.trim_end().split('\n').collect();
        lines.swap(2, 3);
        let swapped = format!("{}\n", lines.join("\n"));
        let a = analyze_episode_bytes(swapped.as_bytes());
        assert!(a.findings.iter().any(|f| f.code == "E_SEQ"));
        assert!(a.findings.iter().any(|f| f.code == "E_CHAIN"));
    }

    #[test]
    fn non_canonical_line_detected() {
        let bytes = build_episode(1);
        let text = String::from_utf8(bytes).unwrap();
        // Insert cosmetic whitespace into one line — same JSON, different bytes.
        let tampered = text.replacen("\"tool\":\"lookup\"", "\"tool\": \"lookup\"", 1);
        let a = analyze_episode_bytes(tampered.as_bytes());
        assert!(a.findings.iter().any(|f| f.code == "E_NOT_CANONICAL"));
    }

    #[test]
    fn unclosed_episode_is_warning_not_error() {
        let bytes = build_episode(1);
        let text = String::from_utf8(bytes).unwrap();
        let mut lines: Vec<&str> = text.trim_end().split('\n').collect();
        lines.pop(); // drop episode_end
        let unclosed = format!("{}\n", lines.join("\n"));
        let a = analyze_episode_bytes(unclosed.as_bytes());
        assert!(!a.has_errors(), "findings: {:?}", a.findings);
        assert!(a.findings.iter().any(|f| f.code == "W_UNCLOSED"));
        assert_eq!(a.status, "unclosed");
    }
}
