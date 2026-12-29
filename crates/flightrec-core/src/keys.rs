//! Ed25519 signing identities.
//!
//! Signatures are domain-separated: the signed message is an ASCII context
//! prefix (e.g. `flightrec/v1/episode_manifest` + LF) followed by the RFC 8785
//! canonical bytes of the document with its `signature` member removed.
//! Verification uses `verify_strict` (rejects malleable / small-order keys).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::timeutil::now_rfc3339_millis;

pub const ALG: &str = "ed25519";
pub const KIND_KEYPAIR: &str = "flightrec_keypair";
pub const KIND_PUBKEY: &str = "flightrec_public_key";

/// Context prefixes for domain separation. LF-terminated so no signed payload
/// can be a prefix of another context's payload.
pub const CTX_EPISODE_MANIFEST: &str = "flightrec/v1/episode_manifest\n";
pub const CTX_GATE_DECISION: &str = "flightrec/v1/gate_decision\n";

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("bad hex in {field}: {source}")]
    Hex {
        field: &'static str,
        source: hex::FromHexError,
    },
    #[error("{field} has wrong length: expected {expected} bytes, got {got}")]
    Length {
        field: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("invalid ed25519 public key: {0}")]
    BadPublicKey(String),
    #[error("signature verification failed: {0}")]
    BadSignature(String),
    #[error("randomness unavailable: {0}")]
    Random(String),
    #[error("key file is not a flightrec keypair (kind={0})")]
    WrongKind(String),
}

/// On-disk keypair document (hex-encoded seed + public key).
#[derive(Debug, Serialize, Deserialize)]
pub struct KeypairFile {
    pub v: u64,
    pub kind: String,
    pub alg: String,
    pub key_id: String,
    pub public_key: String,
    pub secret_key: String,
    pub created_at: String,
}

/// On-disk public-key document (safe to distribute).
#[derive(Debug, Serialize, Deserialize)]
pub struct PublicKeyFile {
    pub v: u64,
    pub kind: String,
    pub alg: String,
    pub key_id: String,
    pub public_key: String,
    pub created_at: String,
}

pub struct Keypair {
    signing: SigningKey,
}

/// key_id = first 16 hex chars of SHA-256(public key bytes).
pub fn key_id_for(public_key: &[u8; 32]) -> String {
    hex::encode(crate::merkle::sha256(public_key))[..16].to_string()
}

fn decode_exact<const N: usize>(field: &'static str, s: &str) -> Result<[u8; N], KeyError> {
    let bytes = hex::decode(s).map_err(|source| KeyError::Hex { field, source })?;
    let got = bytes.len();
    bytes.try_into().map_err(|_| KeyError::Length {
        field,
        expected: N,
        got,
    })
}

impl Keypair {
    pub fn generate() -> Result<Self, KeyError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| KeyError::Random(e.to_string()))?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, KeyError> {
        let seed = decode_exact::<32>("secret_key", seed_hex)?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn from_file(doc: &KeypairFile) -> Result<Self, KeyError> {
        if doc.kind != KIND_KEYPAIR {
            return Err(KeyError::WrongKind(doc.kind.clone()));
        }
        let kp = Self::from_seed_hex(&doc.secret_key)?;
        // Integrity: stored public key must match the seed-derived one.
        if doc.public_key != kp.public_key_hex() {
            return Err(KeyError::BadPublicKey(
                "stored public_key does not match secret_key".into(),
            ));
        }
        Ok(kp)
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    pub fn key_id(&self) -> String {
        key_id_for(&self.signing.verifying_key().to_bytes())
    }

    /// Sign `context || payload`; returns hex signature (128 chars).
    pub fn sign(&self, context: &str, payload: &[u8]) -> String {
        let mut msg = Vec::with_capacity(context.len() + payload.len());
        msg.extend_from_slice(context.as_bytes());
        msg.extend_from_slice(payload);
        hex::encode(self.signing.sign(&msg).to_bytes())
    }

    pub fn to_file(&self) -> KeypairFile {
        KeypairFile {
            v: 1,
            kind: KIND_KEYPAIR.into(),
            alg: ALG.into(),
            key_id: self.key_id(),
            public_key: self.public_key_hex(),
            secret_key: hex::encode(self.signing.to_bytes()),
            created_at: now_rfc3339_millis(),
        }
    }

    pub fn to_public_file(&self) -> PublicKeyFile {
        PublicKeyFile {
            v: 1,
            kind: KIND_PUBKEY.into(),
            alg: ALG.into(),
            key_id: self.key_id(),
            public_key: self.public_key_hex(),
            created_at: now_rfc3339_millis(),
        }
    }
}

/// Verify a hex signature over `context || payload` against a hex public key.
pub fn verify(
    public_key_hex: &str,
    context: &str,
    payload: &[u8],
    signature_hex: &str,
) -> Result<(), KeyError> {
    let pk_bytes = decode_exact::<32>("public_key", public_key_hex)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| KeyError::BadPublicKey(e.to_string()))?;
    let sig_bytes = decode_exact::<64>("signature", signature_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::with_capacity(context.len() + payload.len());
    msg.extend_from_slice(context.as_bytes());
    msg.extend_from_slice(payload);
    vk.verify_strict(&msg, &sig)
        .map_err(|e| KeyError::BadSignature(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8032_test_vector_1() {
        // TEST 1 from RFC 8032 §7.1: empty message, no context prefix.
        let kp = Keypair::from_seed_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap();
        assert_eq!(
            kp.public_key_hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig = kp.sign("", b"");
        assert_eq!(
            sig,
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        verify(&kp.public_key_hex(), "", b"", &sig).unwrap();
    }

    #[test]
    fn sign_verify_roundtrip_with_context() {
        let kp = Keypair::generate().unwrap();
        let sig = kp.sign(CTX_EPISODE_MANIFEST, b"payload");
        verify(&kp.public_key_hex(), CTX_EPISODE_MANIFEST, b"payload", &sig).unwrap();
        // wrong context must fail — domain separation
        assert!(verify(&kp.public_key_hex(), CTX_GATE_DECISION, b"payload", &sig).is_err());
        // tampered payload must fail
        assert!(verify(&kp.public_key_hex(), CTX_EPISODE_MANIFEST, b"payloae", &sig).is_err());
    }

    #[test]
    fn keypair_file_roundtrip_and_mismatch_detection() {
        let kp = Keypair::generate().unwrap();
        let mut doc = kp.to_file();
        let restored = Keypair::from_file(&doc).unwrap();
        assert_eq!(restored.public_key_hex(), kp.public_key_hex());
        assert_eq!(doc.key_id, kp.key_id());
        // corrupt stored pubkey → refuse to load
        doc.public_key = hex::encode([0u8; 32]);
        assert!(Keypair::from_file(&doc).is_err());
    }
}
