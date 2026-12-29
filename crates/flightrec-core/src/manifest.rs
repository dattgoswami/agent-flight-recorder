//! The episode manifest — the signed evidence receipt for one episode.
//!
//! A manifest binds, under one Ed25519 signature:
//! * the hash-chain head (append-only integrity),
//! * the RFC 6962 Merkle root (selective disclosure),
//! * the exact file digest (byte-level custody),
//! * and the episode's identity/summary metadata.
//!
//! The signature covers `CTX_EPISODE_MANIFEST || JCS(manifest minus "signature")`,
//! so a manifest file may be pretty-printed or re-encoded at rest without
//! affecting verifiability — canonicalization, not byte preservation, is the
//! contract for *documents* (episode files, by contrast, are canonical bytes).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::jcs;
use crate::keys::{self, Keypair};
use crate::merkle;
use crate::timeutil;
use crate::verify::{Analysis, Finding};

pub const KIND_EPISODE_MANIFEST: &str = "episode_manifest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signer {
    pub alg: String,
    pub key_id: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u64,
    pub kind: String,
    pub episode_id: String,
    pub started_at: String,
    pub ended_at: String,
    pub status: String,
    pub event_count: u64,
    pub counts: BTreeMap<String, u64>,
    pub head: String,
    pub merkle_root: String,
    pub file_sha256: String,
    pub file_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorder: Option<Value>,
    pub created_at: String,
    pub signer: Signer,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("cannot seal: episode has verification errors")]
    EpisodeInvalid,
    #[error("canonicalization failed: {0}")]
    Jcs(#[from] jcs::JcsError),
    #[error("document is not a JSON object")]
    NotAnObject,
    #[error("document carries no signature")]
    Unsigned,
    #[error("document carries no signer block")]
    NoSigner,
    #[error(transparent)]
    Key(#[from] keys::KeyError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Build an unsigned manifest from a clean analysis, then sign it.
pub fn build_and_sign(analysis: &Analysis, keypair: &Keypair) -> Result<Manifest, ManifestError> {
    if analysis.has_errors() {
        return Err(ManifestError::EpisodeInvalid);
    }
    let g = analysis.genesis_body.clone().unwrap_or(Value::Null);
    let pick = |k: &str| -> Option<Value> { g.get(k).cloned() };
    let mut m = Manifest {
        v: 1,
        kind: KIND_EPISODE_MANIFEST.into(),
        episode_id: analysis.episode_id.clone().unwrap_or_default(),
        started_at: analysis.started_at.clone().unwrap_or_default(),
        ended_at: analysis.ended_at.clone().unwrap_or_default(),
        status: analysis.status.clone(),
        event_count: analysis.event_count(),
        counts: analysis.counts.clone(),
        head: analysis.head_hex.clone(),
        merkle_root: analysis.merkle_root_hex.clone(),
        file_sha256: analysis.file_sha256_hex.clone(),
        file_size: analysis.file_size,
        agent: pick("agent"),
        model: pick("model"),
        task: pick("task"),
        meta: pick("meta"),
        recorder: pick("recorder"),
        created_at: timeutil::now_rfc3339_millis(),
        signer: Signer {
            alg: keys::ALG.into(),
            key_id: keypair.key_id(),
            public_key: keypair.public_key_hex(),
        },
        signature: None,
    };
    let payload = signing_payload(&serde_json::to_value(&m)?)?;
    m.signature = Some(keypair.sign(keys::CTX_EPISODE_MANIFEST, &payload));
    Ok(m)
}

/// Canonical bytes of a signed-document Value with `signature` removed.
pub fn signing_payload(doc: &Value) -> Result<Vec<u8>, ManifestError> {
    let mut v = doc.clone();
    let obj = v.as_object_mut().ok_or(ManifestError::NotAnObject)?;
    obj.remove("signature");
    Ok(jcs::canonical_bytes(&v)?)
}

/// SHA-256 over the full canonical document (signature included) — the stable
/// content address other documents use to reference this one.
pub fn doc_digest_hex(doc: &Value) -> Result<String, jcs::JcsError> {
    Ok(hex::encode(merkle::sha256(&jcs::canonical_bytes(doc)?)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PubkeySource {
    External,
    Embedded,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SignatureCheck {
    pub ok: bool,
    pub key_id: String,
    pub public_key: String,
    pub source: PubkeySource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Verify the Ed25519 signature on any flightrec signed document.
///
/// Trust model: with `external_pubkey`, you are verifying *who* signed. With
/// only the embedded key, you are verifying internal consistency — callers
/// must surface that distinction to the user.
pub fn verify_signed_doc(
    doc: &Value,
    context: &str,
    external_pubkey: Option<&str>,
) -> Result<SignatureCheck, ManifestError> {
    let obj = doc.as_object().ok_or(ManifestError::NotAnObject)?;
    let signature = obj
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or(ManifestError::Unsigned)?
        .to_string();
    let signer = obj.get("signer").ok_or(ManifestError::NoSigner)?;
    let embedded_pk = signer
        .get("public_key")
        .and_then(|v| v.as_str())
        .ok_or(ManifestError::NoSigner)?
        .to_string();
    let declared_key_id = signer
        .get("key_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let alg = signer.get("alg").and_then(|v| v.as_str()).unwrap_or_default();

    let (pk, source) = match external_pubkey {
        Some(pk) => (pk.to_string(), PubkeySource::External),
        None => (embedded_pk.clone(), PubkeySource::Embedded),
    };

    let mut check = SignatureCheck {
        ok: false,
        key_id: declared_key_id.clone(),
        public_key: pk.clone(),
        source,
        error: None,
    };

    if alg != keys::ALG {
        check.error = Some(format!("unsupported signature alg {alg:?}"));
        return Ok(check);
    }
    if let Some(ext) = external_pubkey {
        if ext != embedded_pk {
            check.error = Some(format!(
                "document was signed by embedded key {}…, not the required key {}…",
                &embedded_pk[..12.min(embedded_pk.len())],
                &ext[..12.min(ext.len())]
            ));
            return Ok(check);
        }
    }
    // key_id must be derived from the public key — internal consistency.
    if let Ok(pk_bytes) = hex::decode(&embedded_pk) {
        if pk_bytes.len() == 32 {
            let expected_id = keys::key_id_for(&pk_bytes.try_into().expect("len checked"));
            if expected_id != declared_key_id {
                check.error = Some(format!(
                    "signer.key_id {declared_key_id:?} does not match its public key (expected {expected_id})"
                ));
                return Ok(check);
            }
        }
    }

    let payload = signing_payload(doc)?;
    match keys::verify(&pk, context, &payload, &signature) {
        Ok(()) => {
            check.ok = true;
            Ok(check)
        }
        Err(e) => {
            check.error = Some(e.to_string());
            Ok(check)
        }
    }
}

/// Compare a manifest's asserted digests/summary against a fresh analysis.
pub fn crosscheck(analysis: &Analysis, m: &Manifest) -> Vec<Finding> {
    let mut out = Vec::new();
    fn mism(out: &mut Vec<Finding>, code: &'static str, what: &str, asserted: &str, actual: &str) {
        out.push(Finding::error(
            code,
            None,
            format!("manifest asserts {what} {asserted} but the episode file yields {actual}"),
        ));
    }

    if m.kind != KIND_EPISODE_MANIFEST {
        out.push(Finding::error("E_M_KIND", None, format!("document kind is {:?}, not episode_manifest", m.kind)));
    }
    if m.v != 1 {
        out.push(Finding::error("E_M_VERSION", None, format!("manifest format v{} (this verifier speaks v1)", m.v)));
    }
    if let Some(id) = &analysis.episode_id {
        if *id != m.episode_id {
            mism(&mut out, "E_M_EPISODE_ID", "episode_id", &m.episode_id, id);
        }
    }
    if m.event_count != analysis.event_count() {
        mism(&mut out, "E_M_EVENT_COUNT", "event_count", &m.event_count.to_string(), &analysis.event_count().to_string());
    }
    if m.head != analysis.head_hex {
        mism(&mut out, "E_M_HEAD", "chain head", &m.head, &analysis.head_hex);
    }
    if m.merkle_root != analysis.merkle_root_hex {
        mism(&mut out, "E_M_MERKLE_ROOT", "merkle_root", &m.merkle_root, &analysis.merkle_root_hex);
    }
    if m.file_sha256 != analysis.file_sha256_hex {
        mism(&mut out, "E_M_FILE_SHA256", "file_sha256", &m.file_sha256, &analysis.file_sha256_hex);
        if m.head == analysis.head_hex && m.merkle_root == analysis.merkle_root_hex {
            out.push(Finding::info(
                "I_BYTE_LEVEL_DIFF",
                None,
                "event content matches the manifest but file bytes differ — trailing data or line-ending edits".into(),
            ));
        }
    }
    if m.file_size != analysis.file_size {
        mism(&mut out, "E_M_FILE_SIZE", "file_size", &m.file_size.to_string(), &analysis.file_size.to_string());
    }
    if m.counts != analysis.counts {
        out.push(Finding::error("E_M_COUNTS", None, "manifest event-type counts do not match the episode".into()));
    }
    if let Some(s) = &analysis.started_at {
        if *s != m.started_at {
            mism(&mut out, "E_M_STARTED_AT", "started_at", &m.started_at, s);
        }
    }
    if let Some(s) = &analysis.ended_at {
        if *s != m.ended_at {
            mism(&mut out, "E_M_ENDED_AT", "ended_at", &m.ended_at, s);
        }
    }
    if m.status != analysis.status {
        mism(&mut out, "E_M_STATUS", "status", &m.status, &analysis.status);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::analyze_episode_bytes;

    fn sample() -> (Vec<u8>, Keypair) {
        (crate::verify::tests::build_episode(2), Keypair::generate().unwrap())
    }

    #[test]
    fn seal_verify_roundtrip() {
        let (bytes, kp) = sample();
        let analysis = analyze_episode_bytes(&bytes);
        let m = build_and_sign(&analysis, &kp).unwrap();
        let doc = serde_json::to_value(&m).unwrap();

        let check = verify_signed_doc(&doc, keys::CTX_EPISODE_MANIFEST, None).unwrap();
        assert!(check.ok, "{:?}", check.error);
        assert_eq!(check.source, PubkeySource::Embedded);

        let check2 =
            verify_signed_doc(&doc, keys::CTX_EPISODE_MANIFEST, Some(&kp.public_key_hex())).unwrap();
        assert!(check2.ok);
        assert_eq!(check2.source, PubkeySource::External);

        let typed: Manifest = serde_json::from_value(doc).unwrap();
        assert!(crosscheck(&analysis, &typed).is_empty());
    }

    #[test]
    fn any_field_mutation_kills_signature() {
        let (bytes, kp) = sample();
        let analysis = analyze_episode_bytes(&bytes);
        let m = build_and_sign(&analysis, &kp).unwrap();
        let mut doc = serde_json::to_value(&m).unwrap();
        doc["status"] = Value::String("success_definitely".into());
        let check = verify_signed_doc(&doc, keys::CTX_EPISODE_MANIFEST, None).unwrap();
        assert!(!check.ok);
    }

    #[test]
    fn pretty_printing_does_not_affect_signature() {
        let (bytes, kp) = sample();
        let analysis = analyze_episode_bytes(&bytes);
        let m = build_and_sign(&analysis, &kp).unwrap();
        let pretty = serde_json::to_string_pretty(&m).unwrap();
        let reparsed: Value = serde_json::from_str(&pretty).unwrap();
        let check = verify_signed_doc(&reparsed, keys::CTX_EPISODE_MANIFEST, None).unwrap();
        assert!(check.ok);
    }

    #[test]
    fn wrong_external_key_is_reported() {
        let (bytes, kp) = sample();
        let analysis = analyze_episode_bytes(&bytes);
        let m = build_and_sign(&analysis, &kp).unwrap();
        let doc = serde_json::to_value(&m).unwrap();
        let other = Keypair::generate().unwrap();
        let check =
            verify_signed_doc(&doc, keys::CTX_EPISODE_MANIFEST, Some(&other.public_key_hex()))
                .unwrap();
        assert!(!check.ok);
        assert!(check.error.unwrap().contains("not the required key"));
    }

    #[test]
    fn refuses_to_seal_invalid_episode() {
        let (bytes, kp) = sample();
        let text = String::from_utf8(bytes).unwrap();
        let tampered = text.replacen("\"amount\":420", "\"amount\":421", 1);
        let analysis = analyze_episode_bytes(tampered.as_bytes());
        assert!(matches!(
            build_and_sign(&analysis, &kp),
            Err(ManifestError::EpisodeInvalid)
        ));
    }
}
