//! # flightrec-core
//!
//! The Agent Flight Recorder: signed, replayable, tamper-evident records
//! of what a deployed agent did — and a signed, recomputable verdict on
//! whether it got better.
//!
//! Layers, bottom to top:
//! * [`jcs`] — RFC 8785 canonical JSON: the unique byte encoding everything
//!   else hashes and signs.
//! * [`merkle`] — RFC 6962 trees over canonical event lines: O(log n)
//!   selective-disclosure proofs.
//! * [`event`] — the hash-chained episode event record.
//! * [`keys`] — Ed25519 identities with domain-separated signatures.
//! * [`verify`] — the episode analysis engine (chain, canonical form, schema,
//!   timeline sanity) shared by seal/verify/replay/prove/gate.
//! * [`manifest`] — the signed evidence receipt for one episode.
//! * [`bundle`] — disclosure bundles: prove chosen events without revealing
//!   the rest.
//! * [`gate`] — signed, recomputable improvement verdicts between two runs.

pub mod bundle;
pub mod event;
pub mod gate;
pub mod jcs;
pub mod keys;
pub mod manifest;
pub mod merkle;
pub mod timeutil;
pub mod ulid;
pub mod verify;

pub use serde_json::Value;
