//! flightrec — the Agent Flight Recorder.
//!
//! Signed, replayable, tamper-evident records of what a deployed agent did,
//! and a signed, recomputable verdict on whether it got better.

mod common;
mod gate_cmd;
mod info;
mod prove;
mod record;
mod replay;
mod seal;
mod verify_cmd;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "flightrec",
    version,
    about = "The Agent Flight Recorder — signed, replayable, tamper-evident records of what your agent did.",
    long_about = "The Agent Flight Recorder.\n\n\
Record agent episodes as hash-chained canonical JSON lines (RFC 8785), seal them\n\
under Ed25519-signed manifests with RFC 6962 Merkle roots, verify and replay them,\n\
disclose individual events with inclusion proofs, and gate releases on signed,\n\
recomputable improvement verdicts."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate an Ed25519 signing identity (keypair + shareable public key)
    Keygen {
        /// Output path for the secret keypair file
        #[arg(short, long, default_value = "flightrec.key.json")]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Record an episode: read producer events (JSON lines) from stdin or a
    /// wrapped command, chain and canonicalize them, write the episode file
    Record(record::RecordArgs),
    /// Seal an episode: verify integrity, then sign an evidence manifest
    Seal {
        episode: PathBuf,
        /// Signing keypair (from `flightrec keygen`)
        #[arg(short, long)]
        key: PathBuf,
        /// Manifest output path (default: <episode>.manifest.json)
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Verify an episode against its signed manifest
    Verify {
        episode: PathBuf,
        /// Manifest path (default: <episode>.manifest.json)
        #[arg(short, long)]
        manifest: Option<PathBuf>,
        /// Trusted public key (64 hex chars or key file). Without it, the
        /// manifest's embedded key is used — internal consistency only.
        #[arg(short, long)]
        pubkey: Option<String>,
        /// Treat warnings as failures
        #[arg(long)]
        strict: bool,
        /// Verify integrity only (no manifest required)
        #[arg(long)]
        integrity_only: bool,
        /// Machine-readable report
        #[arg(long)]
        json: bool,
    },
    /// Replay an episode as a human-readable timeline (verifies first)
    Replay(replay::ReplayArgs),
    /// Build a disclosure bundle: chosen events + Merkle inclusion proofs
    Prove {
        episode: PathBuf,
        #[arg(short, long)]
        manifest: Option<PathBuf>,
        /// Events to disclose, e.g. "6-9" or "3,7,12"
        #[arg(short, long)]
        seq: String,
        /// Output path (default: <episode>.bundle.json)
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Verify a disclosure bundle and display the proven events
    VerifyBundle {
        bundle: PathBuf,
        #[arg(short, long)]
        pubkey: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Compare two runs of sealed episodes under a policy; sign the verdict
    Gate(gate_cmd::GateArgs),
    /// Recompute a gate decision from its evidence and verify its signature
    VerifyGate(gate_cmd::VerifyGateArgs),
    /// Summarize any flightrec artifact (episode, manifest, bundle, gate, key)
    Info { path: PathBuf },
    /// Emit a compact anchor statement for public timestamping of a manifest
    Anchor {
        manifest: PathBuf,
        /// Also write the anchor JSON to this path
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("flightrec: error: {e:#}");
            2
        }
    };
    std::process::exit(code);
}

fn run(cli: Cli) -> anyhow::Result<i32> {
    match cli.cmd {
        Cmd::Keygen { out, force } => info::keygen(&out, force),
        Cmd::Record(args) => record::run(args),
        Cmd::Seal { episode, key, out, force } => seal::run(&episode, &key, out.as_ref(), force),
        Cmd::Verify { episode, manifest, pubkey, strict, integrity_only, json } => {
            verify_cmd::run(&episode, manifest.as_ref(), pubkey.as_deref(), strict, integrity_only, json)
        }
        Cmd::Replay(args) => replay::run(args),
        Cmd::Prove { episode, manifest, seq, out, force } => {
            prove::run(&episode, manifest.as_ref(), &seq, out.as_ref(), force)
        }
        Cmd::VerifyBundle { bundle, pubkey, json } => prove::verify_bundle(&bundle, pubkey.as_deref(), json),
        Cmd::Gate(args) => gate_cmd::run(args),
        Cmd::VerifyGate(args) => gate_cmd::verify_gate(args),
        Cmd::Info { path } => info::run(&path),
        Cmd::Anchor { manifest, out, force } => info::anchor(&manifest, out.as_ref(), force),
    }
}
