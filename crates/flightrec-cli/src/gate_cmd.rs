//! `flightrec gate` / `verify-gate` — signed improvement verdicts.
//!
//! Evidence discovery is content-addressed: each `*.manifest.json` in a run
//! directory is matched to its episode file by `file_sha256`, not by name.
//! Nothing is trusted by filename.

use anyhow::{bail, Context, Result};
use clap::Args;
use flightrec_core::gate::{self, Evidence, GateDecision};
use flightrec_core::keys::CTX_GATE_DECISION;
use flightrec_core::manifest::{doc_digest_hex, verify_signed_doc, Manifest};
use flightrec_core::merkle;
use flightrec_core::verify::Analysis;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::common::{load_keypair, read_json_file, resolve_pubkey, short_hex, Style};

#[derive(Args)]
pub struct GateArgs {
    /// Directory of sealed baseline episodes (*.frec + *.manifest.json)
    #[arg(long)]
    pub baseline: PathBuf,
    /// Directory of sealed candidate episodes
    #[arg(long)]
    pub candidate: PathBuf,
    /// Gate policy JSON (declared before you look at the numbers)
    #[arg(long)]
    pub policy: PathBuf,
    /// Signing keypair for the decision
    #[arg(long)]
    pub key: PathBuf,
    #[arg(short, long, default_value = "gate.decision.json")]
    pub out: PathBuf,
    #[arg(long, default_value = "baseline")]
    pub label_baseline: String,
    #[arg(long, default_value = "candidate")]
    pub label_candidate: String,
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct VerifyGateArgs {
    pub gate: PathBuf,
    #[arg(long)]
    pub baseline: PathBuf,
    #[arg(long)]
    pub candidate: PathBuf,
    /// Trusted public key for the gate signature
    #[arg(short, long)]
    pub pubkey: Option<String>,
}

pub struct LoadedEpisode {
    pub episode_path: PathBuf,
    pub analysis: Analysis,
    pub mdoc: Value,
    pub manifest: Manifest,
}

/// Load and fully verify every sealed episode in a run directory.
pub fn load_run_dir(dir: &Path, style: &Style) -> Result<Vec<LoadedEpisode>> {
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    let mut manifest_paths = Vec::new();
    let mut other_files = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if !path.is_file() {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".manifest.json") {
            manifest_paths.push(path);
        } else if !name.ends_with(".bundle.json") && !name.ends_with(".key.json") {
            other_files.push(path);
        }
    }
    if manifest_paths.is_empty() {
        bail!("{} contains no *.manifest.json — seal your episodes first", dir.display());
    }
    manifest_paths.sort();

    // Content-addressed episode lookup.
    let mut by_sha: BTreeMap<String, PathBuf> = BTreeMap::new();
    for f in &other_files {
        let bytes = std::fs::read(f)?;
        by_sha.insert(hex::encode(merkle::sha256(&bytes)), f.clone());
    }

    let mut out = Vec::new();
    for mpath in manifest_paths {
        let mdoc = read_json_file(&mpath)?;
        let manifest: Manifest = serde_json::from_value(mdoc.clone())
            .with_context(|| format!("{} is not an episode manifest", mpath.display()))?;
        let Some(epath) = by_sha.get(&manifest.file_sha256) else {
            bail!(
                "{}: no file in {} has sha256 {} — the episode this manifest seals is missing or altered",
                mpath.display(),
                dir.display(),
                short_hex(&manifest.file_sha256)
            );
        };
        let (report, mdoc) = crate::verify_cmd::verify_pair(epath, &mpath, None)?;
        if !report.verified() {
            println!(
                "{} {} fails verification:",
                style.red("✘"),
                epath.display()
            );
            crate::common::print_findings(style, &report.analysis.findings);
            crate::common::print_findings(style, &report.manifest_findings);
            bail!("gate evidence must verify — fix or exclude {}", epath.display());
        }
        out.push(LoadedEpisode {
            episode_path: epath.clone(),
            analysis: report.analysis,
            mdoc,
            manifest: report.manifest.expect("verified"),
        });
    }
    Ok(out)
}

fn evidence_of(loaded: &[LoadedEpisode]) -> Vec<Evidence<'_>> {
    loaded
        .iter()
        .map(|l| Evidence {
            analysis: &l.analysis,
            manifest_doc: &l.mdoc,
            manifest: &l.manifest,
        })
        .collect()
}

fn render_decision(style: &Style, d: &GateDecision) {
    let verdict_str = match d.verdict.as_str() {
        "improved" => style.green(&style.bold("VERDICT: IMPROVED ✔")),
        "regressed" => style.red(&style.bold("VERDICT: REGRESSED ✘")),
        "blocked_by_guardrail" => style.red(&style.bold("VERDICT: BLOCKED BY GUARDRAIL ⛔")),
        _ => style.yellow(&style.bold("VERDICT: INCONCLUSIVE ⚖")),
    };
    println!("{verdict_str}");
    println!();
    println!(
        "  {:<14} {:>18} {:>18} {:>12}",
        style.dim("metric"),
        style.dim(&d.baseline.label),
        style.dim(&d.candidate.label),
        style.dim("delta")
    );
    for (metric, delta) in &d.deltas {
        let b = &d.baseline.metrics[metric];
        let c = &d.candidate.metrics[metric];
        println!(
            "  {:<14} {:>13.4} (n={}) {:>13.4} (n={}) {:>+12.4}",
            metric, b.mean, b.n, c.mean, c.n, delta
        );
    }
    println!();
    for r in &d.reasons {
        println!("  {} {r}", style.dim("·"));
    }
    println!();
    println!(
        "  evidence   {} baseline + {} candidate sealed episode(s), referenced by manifest sha256",
        d.baseline.episode_count, d.candidate.episode_count
    );
    println!("  policy     sha256 {}", short_hex(&d.policy_sha256));
    println!("  signer     {} (ed25519)", d.signer.key_id);
}

pub fn run(args: GateArgs) -> Result<i32> {
    let style = Style::stdout();
    let policy_doc = read_json_file(&args.policy)?;
    gate::parse_policy(&policy_doc)?; // fail early with a clear message

    println!("{}", style.dim(&format!("verifying baseline evidence in {} …", args.baseline.display())));
    let base = load_run_dir(&args.baseline, &style)?;
    println!("{}", style.dim(&format!("verifying candidate evidence in {} …", args.candidate.display())));
    let cand = load_run_dir(&args.candidate, &style)?;
    println!(
        "{}",
        style.dim(&format!(
            "{} + {} episode(s) verified — computing decision",
            base.len(),
            cand.len()
        ))
    );
    println!();

    let keypair = load_keypair(&args.key)?;
    let decision = gate::decide_and_sign(
        &policy_doc,
        &evidence_of(&base),
        &evidence_of(&cand),
        &args.label_baseline,
        &args.label_candidate,
        &keypair,
    )?;
    let ddoc = serde_json::to_value(&decision)?;
    crate::common::write_json_pretty(&args.out, &ddoc, args.force)?;

    render_decision(&style, &decision);
    println!("  decision   {}", args.out.display());
    Ok(0)
}

pub fn verify_gate(args: VerifyGateArgs) -> Result<i32> {
    let style = Style::stdout();
    let external_pubkey = args.pubkey.as_deref().map(resolve_pubkey).transpose()?;
    let gdoc = read_json_file(&args.gate)?;
    let decision: GateDecision = serde_json::from_value(gdoc.clone())
        .with_context(|| format!("{} is not a gate decision", args.gate.display()))?;
    if decision.kind != gate::KIND_GATE_DECISION {
        bail!("{} has kind {:?}", args.gate.display(), decision.kind);
    }

    let mut failures: Vec<String> = Vec::new();

    // 1. Signature.
    match verify_signed_doc(&gdoc, CTX_GATE_DECISION, external_pubkey.as_deref())? {
        check if check.ok => {
            println!(
                "{} gate signature valid (key_id {}{})",
                style.green("✔"),
                check.key_id,
                match check.source {
                    flightrec_core::manifest::PubkeySource::External => "".into(),
                    flightrec_core::manifest::PubkeySource::Embedded =>
                        style.dim(" — embedded key; pass --pubkey for out-of-band trust"),
                }
            );
        }
        check => {
            failures.push(format!(
                "gate signature INVALID: {}",
                check.error.unwrap_or_default()
            ));
        }
    }

    // 2. Evidence: verify every referenced episode.
    println!("{}", style.dim("verifying evidence …"));
    let base = load_run_dir(&args.baseline, &style)?;
    let cand = load_run_dir(&args.candidate, &style)?;

    // 3. The evidence sets must be exactly the referenced sets.
    for (label, loaded, side) in [
        ("baseline", &base, &decision.baseline),
        ("candidate", &cand, &decision.candidate),
    ] {
        let have: BTreeMap<String, String> = loaded
            .iter()
            .map(|l| Ok((doc_digest_hex(&l.mdoc)?, l.episode_path.display().to_string())))
            .collect::<Result<_>>()?;
        let want: Vec<&String> = side.episodes.iter().map(|e| &e.manifest_sha256).collect();
        for w in &want {
            if !have.contains_key(*w) {
                failures.push(format!(
                    "{label}: referenced evidence manifest sha256 {} not present in the supplied directory",
                    short_hex(w)
                ));
            }
        }
        for (h, path) in &have {
            if !want.iter().any(|w| *w == h) {
                failures.push(format!(
                    "{label}: {} ({}) is not referenced by the gate decision — evidence set differs",
                    path,
                    short_hex(h)
                ));
            }
        }
    }

    // 4. Recompute statistics and verdict.
    if failures.is_empty() {
        let mismatches = gate::recompute_and_diff(&decision, &evidence_of(&base), &evidence_of(&cand))?;
        for m in &mismatches {
            failures.push(m.clone());
        }
        if mismatches.is_empty() {
            println!(
                "{} statistics and verdict reproduce exactly from the evidence",
                style.green("✔")
            );
        }
    }

    println!();
    render_decision(&style, &decision);
    println!();
    if failures.is_empty() {
        println!("{}", style.green(&style.bold("GATE VERIFIED — decision reproduces from evidence")));
        Ok(0)
    } else {
        println!("{}", style.red(&style.bold("GATE VERIFICATION FAILED")));
        for f in &failures {
            println!("  {} {f}", style.red("✘"));
        }
        Ok(1)
    }
}
