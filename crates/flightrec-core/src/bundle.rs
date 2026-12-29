//! Disclosure bundles — selective disclosure with proofs.
//!
//! A bundle carries the signed manifest, a chosen subset of events (their
//! exact canonical lines), and an RFC 6962 inclusion proof for each. A
//! verifier needs nothing else: it can prove those events sat at those
//! positions in the sealed episode without seeing any other event.
//! This is how you hand one incident to opposing counsel without disclosing
//! every customer session in the log.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::event::{self, Event};
use crate::jcs;
use crate::keys;
use crate::manifest::{verify_signed_doc, Manifest, SignatureCheck};
use crate::merkle::{self, Hash32};
use crate::timeutil;
use crate::verify::{Analysis, Finding};

pub const KIND_BUNDLE: &str = "disclosure_bundle";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleEvent {
    pub seq: u64,
    /// The exact canonical line from the episode file.
    pub line: String,
    /// RFC 6962 audit path, leaf to root, hex.
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bundle {
    pub v: u64,
    pub kind: String,
    pub created_at: String,
    pub episode_id: String,
    pub tree_size: u64,
    pub merkle_root: String,
    /// The full signed episode manifest, embedded verbatim.
    pub manifest: Value,
    pub events: Vec<BundleEvent>,
}

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("episode has verification errors; refusing to build proofs over it")]
    EpisodeInvalid,
    #[error("seq {0} is out of range (episode has {1} events)")]
    SeqOutOfRange(u64, u64),
    #[error("no events selected")]
    Empty,
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Build a disclosure bundle for `seqs` (deduplicated, sorted).
pub fn build(
    analysis: &Analysis,
    manifest_doc: &Value,
    manifest: &Manifest,
    seqs: &[u64],
) -> Result<Bundle, BundleError> {
    if analysis.has_errors() {
        return Err(BundleError::EpisodeInvalid);
    }
    let mut seqs: Vec<u64> = seqs.to_vec();
    seqs.sort_unstable();
    seqs.dedup();
    if seqs.is_empty() {
        return Err(BundleError::Empty);
    }
    let n = analysis.event_count();
    let mut events = Vec::with_capacity(seqs.len());
    for &seq in &seqs {
        if seq >= n {
            return Err(BundleError::SeqOutOfRange(seq, n));
        }
        let path = merkle::inclusion_path(seq as usize, &analysis.leaves);
        events.push(BundleEvent {
            seq,
            line: analysis.lines[seq as usize].clone(),
            path: path.iter().map(hex::encode).collect(),
        });
    }
    Ok(Bundle {
        v: 1,
        kind: KIND_BUNDLE.into(),
        created_at: timeutil::now_rfc3339_millis(),
        episode_id: manifest.episode_id.clone(),
        tree_size: n,
        merkle_root: manifest.merkle_root.clone(),
        manifest: manifest_doc.clone(),
        events,
    })
}

pub struct BundleVerification {
    pub findings: Vec<Finding>,
    pub signature: Option<SignatureCheck>,
    /// Parsed disclosed events (only those that verified structurally).
    pub events: Vec<Event>,
    pub episode_id: String,
}

/// Verify a disclosure bundle end to end: manifest signature, root binding,
/// per-event canonical form + inclusion proof, and chain adjacency between
/// consecutively-disclosed events.
pub fn verify(bundle_doc: &Value, external_pubkey: Option<&str>) -> BundleVerification {
    let mut findings = Vec::new();
    let mut out_events = Vec::new();
    let mut signature = None;
    let mut episode_id = String::new();

    let bundle: Bundle = match serde_json::from_value(bundle_doc.clone()) {
        Ok(b) => b,
        Err(e) => {
            findings.push(Finding::error("E_B_SCHEMA", None, format!("not a disclosure bundle: {e}")));
            return BundleVerification { findings, signature, events: out_events, episode_id };
        }
    };
    if bundle.kind != KIND_BUNDLE {
        findings.push(Finding::error("E_B_KIND", None, format!("document kind is {:?}", bundle.kind)));
    }

    // 1. Manifest signature.
    match verify_signed_doc(&bundle.manifest, keys::CTX_EPISODE_MANIFEST, external_pubkey) {
        Ok(check) => {
            if !check.ok {
                findings.push(Finding::error(
                    "E_B_SIGNATURE",
                    None,
                    format!(
                        "embedded manifest signature invalid: {}",
                        check.error.clone().unwrap_or_default()
                    ),
                ));
            }
            signature = Some(check);
        }
        Err(e) => findings.push(Finding::error("E_B_SIGNATURE", None, format!("embedded manifest unverifiable: {e}"))),
    }

    let manifest: Manifest = match serde_json::from_value(bundle.manifest.clone()) {
        Ok(m) => m,
        Err(e) => {
            findings.push(Finding::error("E_B_MANIFEST", None, format!("embedded manifest malformed: {e}")));
            return BundleVerification { findings, signature, events: out_events, episode_id };
        }
    };
    episode_id = manifest.episode_id.clone();

    // 2. Bundle header must bind to the manifest.
    if bundle.episode_id != manifest.episode_id {
        findings.push(Finding::error("E_B_EPISODE_ID", None, "bundle episode_id differs from manifest".into()));
    }
    if bundle.tree_size != manifest.event_count {
        findings.push(Finding::error("E_B_TREE_SIZE", None, "bundle tree_size differs from manifest event_count".into()));
    }
    if bundle.merkle_root != manifest.merkle_root {
        findings.push(Finding::error("E_B_ROOT", None, "bundle merkle_root differs from manifest".into()));
    }

    let root: Option<Hash32> = hex::decode(&manifest.merkle_root)
        .ok()
        .and_then(|b| b.try_into().ok());
    let Some(root) = root else {
        findings.push(Finding::error("E_B_ROOT", None, "manifest merkle_root is not 32 hex bytes".into()));
        return BundleVerification { findings, signature, events: out_events, episode_id };
    };

    // 3. Each disclosed event.
    let mut prior: Option<(u64, String)> = None; // (seq, line) of previous entry
    for entry in &bundle.events {
        let seq = entry.seq;
        // canonical form
        match serde_json::from_str::<Value>(&entry.line) {
            Ok(v) => match jcs::canonicalize(&v) {
                Ok(canon) if canon == entry.line => {}
                _ => {
                    findings.push(Finding::error(
                        "E_B_NOT_CANONICAL",
                        Some(seq),
                        format!("disclosed event {seq} is not in canonical form"),
                    ));
                    continue;
                }
            },
            Err(e) => {
                findings.push(Finding::error("E_B_PARSE", Some(seq), format!("disclosed event {seq} is not JSON: {e}")));
                continue;
            }
        }
        let ev: Event = match serde_json::from_str(&entry.line) {
            Ok(ev) => ev,
            Err(e) => {
                findings.push(Finding::error("E_B_SCHEMA", Some(seq), format!("disclosed event {seq}: {e}")));
                continue;
            }
        };
        if ev.seq != seq {
            findings.push(Finding::error(
                "E_B_SEQ",
                Some(seq),
                format!("disclosed entry claims position {seq} but the event says seq {}", ev.seq),
            ));
            continue;
        }
        // inclusion proof
        let path: Option<Vec<Hash32>> = entry
            .path
            .iter()
            .map(|h| hex::decode(h).ok().and_then(|b| b.try_into().ok()))
            .collect();
        let Some(path) = path else {
            findings.push(Finding::error("E_B_PATH", Some(seq), format!("event {seq} proof path is not valid hex")));
            continue;
        };
        let leaf = merkle::leaf_hash(entry.line.as_bytes());
        if !merkle::verify_inclusion(&leaf, seq, bundle.tree_size, &path, &root) {
            findings.push(Finding::error(
                "E_B_PROOF",
                Some(seq),
                format!("event {seq} inclusion proof FAILS against the signed merkle root — this event was not in the sealed episode at this position"),
            ));
            continue;
        }
        // chain adjacency between consecutively disclosed events
        if let Some((pseq, pline)) = &prior {
            if pseq + 1 == seq && ev.prev != event::entry_hash_hex(pline) {
                findings.push(Finding::error(
                    "E_B_ADJACENCY",
                    Some(seq),
                    format!("event {seq}.prev does not chain from disclosed event {pseq}"),
                ));
            }
        }
        prior = Some((seq, entry.line.clone()));
        out_events.push(ev);
    }

    BundleVerification { findings, signature, events: out_events, episode_id }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keypair;
    use crate::manifest::build_and_sign;
    use crate::verify::analyze_episode_bytes;

    fn sealed_sample() -> (Analysis, Value, Manifest) {
        let bytes = crate::verify::tests::build_episode(3);
        let analysis = analyze_episode_bytes(&bytes);
        let kp = Keypair::generate().unwrap();
        let m = build_and_sign(&analysis, &kp).unwrap();
        let doc = serde_json::to_value(&m).unwrap();
        (analysis, doc, m)
    }

    #[test]
    fn bundle_roundtrip() {
        let (analysis, doc, m) = sealed_sample();
        let b = build(&analysis, &doc, &m, &[2, 3, 5]).unwrap();
        let bdoc = serde_json::to_value(&b).unwrap();
        let v = verify(&bdoc, None);
        assert!(v.findings.iter().all(|f| f.level != crate::verify::Level::Error), "{:?}", v.findings);
        assert_eq!(v.events.len(), 3);
        assert!(v.signature.unwrap().ok);
    }

    #[test]
    fn tampered_disclosed_event_fails_proof() {
        let (analysis, doc, m) = sealed_sample();
        let b = build(&analysis, &doc, &m, &[2]).unwrap();
        let mut bdoc = serde_json::to_value(&b).unwrap();
        let line = bdoc["events"][0]["line"].as_str().unwrap().to_string();
        bdoc["events"][0]["line"] = Value::String(line.replace("\"amount\":420", "\"amount\":421"));
        let v = verify(&bdoc, None);
        assert!(v.findings.iter().any(|f| f.code == "E_B_PROOF"));
        assert!(v.events.is_empty());
    }

    #[test]
    fn misattributed_position_fails() {
        let (analysis, doc, m) = sealed_sample();
        let b = build(&analysis, &doc, &m, &[2]).unwrap();
        let mut bdoc = serde_json::to_value(&b).unwrap();
        bdoc["events"][0]["seq"] = Value::from(4u64);
        let v = verify(&bdoc, None);
        assert!(v
            .findings
            .iter()
            .any(|f| f.code == "E_B_SEQ" || f.code == "E_B_PROOF"));
    }

    #[test]
    fn out_of_range_and_empty_rejected_at_build() {
        let (analysis, doc, m) = sealed_sample();
        assert!(matches!(build(&analysis, &doc, &m, &[999]), Err(BundleError::SeqOutOfRange(999, _))));
        assert!(matches!(build(&analysis, &doc, &m, &[]), Err(BundleError::Empty)));
    }
}
