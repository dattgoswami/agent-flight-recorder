//! `flightrec verify` — the full evidence check, with a report a human can
//! defend in a dispute: integrity findings, signature status, trust caveats.

use anyhow::{Context, Result};
use flightrec_core::keys::CTX_EPISODE_MANIFEST;
use flightrec_core::manifest::{crosscheck, verify_signed_doc, Manifest, PubkeySource, SignatureCheck};
use flightrec_core::verify::{analyze_episode_bytes, Analysis, Finding, Level};
use serde_json::json;
use std::path::{Path, PathBuf};

use crate::common::{manifest_path_for, print_findings, read_json_file, resolve_pubkey, short_hex, Style};

pub struct FullReport {
    pub analysis: Analysis,
    pub manifest_findings: Vec<Finding>,
    pub signature: Option<SignatureCheck>,
    pub manifest: Option<Manifest>,
}

impl FullReport {
    pub fn error_count(&self) -> usize {
        self.analysis.findings.iter().filter(|f| f.level == Level::Error).count()
            + self.manifest_findings.iter().filter(|f| f.level == Level::Error).count()
    }
    pub fn warn_count(&self) -> usize {
        self.analysis.findings.iter().filter(|f| f.level == Level::Warn).count()
            + self.manifest_findings.iter().filter(|f| f.level == Level::Warn).count()
    }
    pub fn signature_ok(&self) -> bool {
        self.signature.as_ref().map(|s| s.ok).unwrap_or(false)
    }
    pub fn verified(&self) -> bool {
        self.error_count() == 0 && self.signature_ok()
    }
}

/// Shared verification pipeline used by verify/replay/prove/gate.
pub fn verify_pair(
    episode: &Path,
    manifest_path: &Path,
    external_pubkey: Option<&str>,
) -> Result<(FullReport, serde_json::Value)> {
    let bytes = std::fs::read(episode).with_context(|| format!("reading {}", episode.display()))?;
    let analysis = analyze_episode_bytes(&bytes);
    let mdoc = read_json_file(manifest_path)?;

    let mut manifest_findings = Vec::new();
    let mut signature = None;
    let mut manifest = None;

    match serde_json::from_value::<Manifest>(mdoc.clone()) {
        Ok(m) => {
            manifest_findings.extend(crosscheck(&analysis, &m));
            manifest = Some(m);
        }
        Err(e) => manifest_findings.push(Finding::error(
            "E_M_SCHEMA",
            None,
            format!("manifest does not match the schema: {e}"),
        )),
    }
    match verify_signed_doc(&mdoc, CTX_EPISODE_MANIFEST, external_pubkey) {
        Ok(check) => {
            if !check.ok {
                manifest_findings.push(Finding::error(
                    "E_SIGNATURE",
                    None,
                    format!(
                        "manifest signature INVALID: {}",
                        check.error.clone().unwrap_or_default()
                    ),
                ));
            }
            signature = Some(check);
        }
        Err(e) => manifest_findings.push(Finding::error(
            "E_SIGNATURE",
            None,
            format!("manifest signature unverifiable: {e}"),
        )),
    }

    Ok((FullReport { analysis, manifest_findings, signature, manifest }, mdoc))
}

pub fn run(
    episode: &Path,
    manifest_arg: Option<&PathBuf>,
    pubkey_arg: Option<&str>,
    strict: bool,
    integrity_only: bool,
    json_out: bool,
) -> Result<i32> {
    let style = Style::stdout();
    let external_pubkey = pubkey_arg.map(resolve_pubkey).transpose()?;

    if integrity_only {
        let bytes = std::fs::read(episode).with_context(|| format!("reading {}", episode.display()))?;
        let analysis = analyze_episode_bytes(&bytes);
        let ok = !analysis.has_errors() && !(strict && analysis.findings.iter().any(|f| f.level == Level::Warn));
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "episode": episode.display().to_string(),
                    "episode_id": analysis.episode_id,
                    "event_count": analysis.event_count(),
                    "head": analysis.head_hex,
                    "merkle_root": analysis.merkle_root_hex,
                    "file_sha256": analysis.file_sha256_hex,
                    "findings": analysis.findings,
                    "verdict": if ok { "integrity_ok" } else { "failed" },
                }))?
            );
        } else {
            render_header(&style, episode, &analysis);
            print_findings(&style, &analysis.findings);
            println!();
            if ok {
                println!("{} {}", style.green(&style.bold("INTEGRITY OK")), style.dim("(no manifest checked — unsigned)"));
            } else {
                println!("{}", style.red(&style.bold("INTEGRITY FAILED")));
            }
        }
        return Ok(if ok { 0 } else { 1 });
    }

    let manifest_path = manifest_path_for(episode, manifest_arg);
    if !manifest_path.exists() {
        anyhow::bail!(
            "no manifest at {} — seal the episode first (flightrec seal) or pass --manifest / --integrity-only",
            manifest_path.display()
        );
    }
    let (report, _mdoc) = verify_pair(episode, &manifest_path, external_pubkey.as_deref())?;

    let strict_warn_fail = strict && report.warn_count() > 0;
    let verified = report.verified() && !strict_warn_fail;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "episode": episode.display().to_string(),
                "manifest": manifest_path.display().to_string(),
                "episode_id": report.analysis.episode_id,
                "event_count": report.analysis.event_count(),
                "head": report.analysis.head_hex,
                "merkle_root": report.analysis.merkle_root_hex,
                "file_sha256": report.analysis.file_sha256_hex,
                "integrity_findings": report.analysis.findings,
                "manifest_findings": report.manifest_findings,
                "signature": report.signature,
                "verdict": if verified { "verified" } else { "failed" },
            }))?
        );
        return Ok(if verified { 0 } else { 1 });
    }

    render_header(&style, episode, &report.analysis);
    println!();

    println!("{}", style.bold("integrity"));
    let integrity_errors = report.analysis.findings.iter().filter(|f| f.level == Level::Error).count();
    if integrity_errors == 0 {
        println!(
            "  {} {} event(s) canonical, hash chain intact (head {})",
            style.green("✔"),
            report.analysis.event_count(),
            short_hex(&report.analysis.head_hex)
        );
    }
    print_findings(&style, &report.analysis.findings);

    println!("{}", style.bold("manifest"));
    if report.manifest_findings.iter().all(|f| f.level != Level::Error) {
        if let Some(m) = &report.manifest {
            println!(
                "  {} digests match: merkle root {}, file sha256 {}, {} bytes",
                style.green("✔"),
                short_hex(&m.merkle_root),
                short_hex(&m.file_sha256),
                m.file_size
            );
        }
    }
    print_findings(&style, &report.manifest_findings);

    println!("{}", style.bold("signature"));
    if let Some(sig) = &report.signature {
        if sig.ok {
            println!(
                "  {} ed25519 signature valid (key_id {})",
                style.green("✔"),
                sig.key_id
            );
            match sig.source {
                PubkeySource::External => {
                    println!("  {} verified against the key you supplied", style.green("✔"))
                }
                PubkeySource::Embedded => println!(
                    "  {} verified against the manifest's own embedded key — proves internal consistency, not identity; pass --pubkey for out-of-band trust",
                    style.yellow("⚠")
                ),
            }
        } else {
            println!(
                "  {} signature INVALID: {}",
                style.red("✘"),
                sig.error.clone().unwrap_or_default()
            );
        }
    }

    println!();
    if verified {
        println!("{}", style.green(&style.bold("VERDICT: VERIFIED")));
    } else if strict_warn_fail && report.error_count() == 0 && report.signature_ok() {
        println!("{}", style.red(&style.bold("VERDICT: FAILED (warnings present under --strict)")));
    } else {
        println!("{}", style.red(&style.bold("VERDICT: VERIFICATION FAILED")));
    }
    Ok(if verified { 0 } else { 1 })
}

fn render_header(style: &Style, episode: &Path, analysis: &Analysis) {
    println!("{} {}", style.bold("episode "), episode.display());
    let id = analysis.episode_id.clone().unwrap_or_else(|| "?".into());
    let span = match (&analysis.started_at, &analysis.ended_at) {
        (Some(a), Some(b)) => format!("{a} → {b}"),
        _ => "?".into(),
    };
    println!(
        "{} {}  {} {}  {} {}",
        style.dim("id"),
        id,
        style.dim("events"),
        analysis.event_count(),
        style.dim("status"),
        analysis.status
    );
    println!("{} {}", style.dim("span"), span);
}
