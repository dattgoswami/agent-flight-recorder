//! `flightrec prove` / `verify-bundle` — selective disclosure.
//! Hand someone three events and a proof, not your whole log.

use anyhow::{bail, Result};
use flightrec_core::bundle;
use flightrec_core::verify::Level;
use std::path::{Path, PathBuf};

use crate::common::{
    event_summary, manifest_path_for, parse_seq_spec, print_findings, read_json_file,
    resolve_pubkey, short_hex, time_part, Style,
};

pub fn run(
    episode: &Path,
    manifest_arg: Option<&PathBuf>,
    seq_spec: &str,
    out: Option<&PathBuf>,
    force: bool,
) -> Result<i32> {
    let style = Style::stdout();
    let seqs = parse_seq_spec(seq_spec)?;
    let manifest_path = manifest_path_for(episode, manifest_arg);
    if !manifest_path.exists() {
        bail!("no manifest at {} — seal the episode first", manifest_path.display());
    }

    let (report, mdoc) = crate::verify_cmd::verify_pair(episode, &manifest_path, None)?;
    if !report.verified() {
        println!(
            "{}",
            style.red(&style.bold("refusing to build proofs over evidence that does not verify:"))
        );
        print_findings(&style, &report.analysis.findings);
        print_findings(&style, &report.manifest_findings);
        return Ok(1);
    }
    let manifest = report.manifest.as_ref().expect("verified");

    let b = bundle::build(&report.analysis, &mdoc, manifest, &seqs)?;
    let bdoc = serde_json::to_value(&b)?;
    let out_path = match out {
        Some(p) => p.clone(),
        None => PathBuf::from(format!("{}.bundle.json", episode.display())),
    };
    crate::common::write_json_pretty(&out_path, &bdoc, force)?;

    println!(
        "{} {} event(s) from episode {}",
        style.green("✔ disclosure bundle:"),
        b.events.len(),
        b.episode_id
    );
    for e in &b.events {
        println!("  seq {:>4}  proof depth {}", e.seq, e.path.len());
    }
    println!("  merkle root {}", short_hex(&b.merkle_root));
    println!("  bundle      {}", out_path.display());
    println!(
        "  {}",
        style.dim("recipients verify with: flightrec verify-bundle <bundle> [--pubkey <key>]")
    );
    Ok(0)
}

pub fn verify_bundle(bundle_path: &Path, pubkey_arg: Option<&str>, json_out: bool) -> Result<i32> {
    let style = Style::stdout();
    let external_pubkey = pubkey_arg.map(resolve_pubkey).transpose()?;
    let bdoc = read_json_file(bundle_path)?;
    let v = bundle::verify(&bdoc, external_pubkey.as_deref());

    let errors = v.findings.iter().filter(|f| f.level == Level::Error).count();
    let sig_ok = v.signature.as_ref().map(|s| s.ok).unwrap_or(false);
    let verified = errors == 0 && sig_ok && !v.events.is_empty();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "bundle": bundle_path.display().to_string(),
                "episode_id": v.episode_id,
                "findings": v.findings,
                "signature": v.signature,
                "proven_events": v.events.len(),
                "verdict": if verified { "verified" } else { "failed" },
            }))?
        );
        return Ok(if verified { 0 } else { 1 });
    }

    if verified {
        let sig = v.signature.as_ref().expect("checked");
        println!(
            "{} {} event(s) proven against episode {} (signer {})",
            style.green(&style.bold("✔ BUNDLE VERIFIED")),
            v.events.len(),
            v.episode_id,
            sig.key_id
        );
        if matches!(sig.source, flightrec_core::manifest::PubkeySource::Embedded) {
            println!(
                "  {}",
                style.yellow("⚠ verified against the embedded key — pass --pubkey for out-of-band trust")
            );
        }
        println!();
        for ev in &v.events {
            let (glyph, summary) = event_summary(ev);
            println!(
                "{} {} {} {:<14} {}",
                style.dim(&format!("#{:03}", ev.seq)),
                style.cyan(time_part(&ev.ts)),
                glyph,
                ev.event_type,
                summary
            );
            let pretty = serde_json::to_string_pretty(&ev.body).unwrap_or_default();
            for l in pretty.lines() {
                println!("        {}", style.dim(l));
            }
        }
        println!();
        println!(
            "{}",
            style.dim("each event above sat at its stated position in the sealed episode — proven, not asserted")
        );
    } else {
        println!("{}", style.red(&style.bold("✘ BUNDLE VERIFICATION FAILED")));
        print_findings(&style, &v.findings);
        if let Some(sig) = &v.signature {
            if !sig.ok {
                println!(
                    "  {} manifest signature: {}",
                    style.red("✘"),
                    sig.error.clone().unwrap_or_default()
                );
            }
        }
    }
    Ok(if verified { 0 } else { 1 })
}
