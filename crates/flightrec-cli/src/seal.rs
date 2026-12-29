//! `flightrec seal` — verify episode integrity, then sign the evidence manifest.

use anyhow::{bail, Context, Result};
use flightrec_core::manifest::build_and_sign;
use flightrec_core::verify::analyze_episode_bytes;
use std::path::{Path, PathBuf};

use crate::common::{load_keypair, manifest_path_for, print_findings, short_hex, Style};

pub fn run(episode: &Path, key: &Path, out: Option<&PathBuf>, force: bool) -> Result<i32> {
    let style = Style::stdout();
    let bytes = std::fs::read(episode).with_context(|| format!("reading {}", episode.display()))?;
    let analysis = analyze_episode_bytes(&bytes);

    if analysis.has_errors() {
        println!("{}", style.red(&style.bold("cannot seal: episode fails verification")));
        print_findings(&style, &analysis.findings);
        return Ok(1);
    }

    let keypair = load_keypair(key)?;
    let manifest = build_and_sign(&analysis, &keypair)?;
    let doc = serde_json::to_value(&manifest)?;

    let out_path = manifest_path_for(episode, out);
    if out_path.exists() && !force {
        bail!(
            "{} already exists — refusing to overwrite evidence (use --force)",
            out_path.display()
        );
    }
    crate::common::write_json_pretty(&out_path, &doc, true)?;

    let warns = analysis
        .findings
        .iter()
        .filter(|f| f.level == flightrec_core::verify::Level::Warn)
        .count();

    println!("{} {}", style.green("✔ sealed"), style.bold(&manifest.episode_id));
    println!("  events       {}", manifest.event_count);
    println!("  span         {} → {}", manifest.started_at, manifest.ended_at);
    println!("  status       {}", manifest.status);
    println!("  chain head   {}", short_hex(&manifest.head));
    println!("  merkle root  {}", short_hex(&manifest.merkle_root));
    println!("  file sha256  {}", short_hex(&manifest.file_sha256));
    println!("  signer       {} ({})", manifest.signer.key_id, style.dim("ed25519"));
    println!("  manifest     {}", out_path.display());
    if warns > 0 {
        println!("  {}", style.yellow(&format!("{warns} warning(s) — run flightrec verify for detail")));
    }
    Ok(0)
}
