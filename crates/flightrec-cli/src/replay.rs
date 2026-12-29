//! `flightrec replay` — detective mode. Verifies first, then renders the
//! timeline. "What did the agent actually do at 03:47, and can you prove it?"

use anyhow::{Context, Result};
use clap::Args;
use flightrec_core::event::Event;
use flightrec_core::verify::{analyze_episode_bytes, Level};
use std::path::PathBuf;

use crate::common::{
    event_summary, manifest_path_for, parse_seq_spec, print_findings, resolve_pubkey, time_part,
    Style,
};

#[derive(Args)]
pub struct ReplayArgs {
    pub episode: PathBuf,
    /// Manifest path (default: <episode>.manifest.json if present)
    #[arg(short, long)]
    pub manifest: Option<PathBuf>,
    /// Trusted public key for the manifest signature
    #[arg(short, long)]
    pub pubkey: Option<String>,
    /// Show events at a UTC time: "03:47" (minute) or "03:47:02" (second)
    #[arg(long)]
    pub at: Option<String>,
    /// Show only these events, e.g. "6-9" or "3,7,12"
    #[arg(long)]
    pub seq: Option<String>,
    /// Filter by event type(s), comma-separated
    #[arg(long = "type")]
    pub type_filter: Option<String>,
    /// Filter events whose canonical line contains this substring
    #[arg(long)]
    pub grep: Option<String>,
    /// Pretty-print each event's full body
    #[arg(long)]
    pub full: bool,
    /// Emit matching events as JSON lines instead of the timeline
    #[arg(long)]
    pub json: bool,
    /// Display even if verification fails (banner still shouts)
    #[arg(long)]
    pub no_verify: bool,
}

pub fn run(args: ReplayArgs) -> Result<i32> {
    let style = Style::stdout();
    let bytes = std::fs::read(&args.episode)
        .with_context(|| format!("reading {}", args.episode.display()))?;
    let analysis = analyze_episode_bytes(&bytes);
    let external_pubkey = args.pubkey.as_deref().map(resolve_pubkey).transpose()?;

    // Verification banner.
    let manifest_path = manifest_path_for(&args.episode, args.manifest.as_ref());
    let mut banner_ok = false;
    let banner = if manifest_path.exists() {
        let (report, _) = crate::verify_cmd::verify_pair(
            &args.episode,
            &manifest_path,
            external_pubkey.as_deref(),
        )?;
        if report.verified() {
            banner_ok = true;
            let sig = report.signature.as_ref().expect("verified implies signature");
            format!(
                "{} episode {} · {} events · signer {}{}",
                style.green(&style.bold("✔ VERIFIED")),
                report.analysis.episode_id.clone().unwrap_or_default(),
                report.analysis.event_count(),
                sig.key_id,
                match sig.source {
                    flightrec_core::manifest::PubkeySource::External => "".to_string(),
                    flightrec_core::manifest::PubkeySource::Embedded =>
                        style.dim(" (embedded key — pass --pubkey for out-of-band trust)"),
                }
            )
        } else {
            format!(
                "{} {} error finding(s) — evidence cannot be trusted",
                style.red(&style.bold("✘ VERIFICATION FAILED")),
                report.error_count()
            )
        }
    } else if !analysis.has_errors() {
        format!(
            "{} chain intact but no manifest — unsigned evidence (run flightrec seal)",
            style.yellow(&style.bold("⚠ UNSEALED"))
        )
    } else {
        format!(
            "{} episode integrity broken",
            style.red(&style.bold("✘ CORRUPT"))
        )
    };

    if !banner_ok && !args.no_verify {
        println!("{banner}");
        let errors: Vec<_> = analysis
            .findings
            .iter()
            .filter(|f| f.level == Level::Error)
            .cloned()
            .collect();
        print_findings(&style, &errors);
        if manifest_path.exists() || analysis.has_errors() {
            println!(
                "{}",
                style.dim("refusing to replay unverified evidence — use --no-verify to view anyway")
            );
            return Ok(1);
        }
        // Unsealed but internally intact: replay with the warning banner.
    } else {
        println!("{banner}");
    }

    // Filters.
    let seqs = args.seq.as_deref().map(parse_seq_spec).transpose()?;
    let types: Option<Vec<String>> = args
        .type_filter
        .as_deref()
        .map(|t| t.split(',').map(|s| s.trim().to_string()).collect());
    let at = args.at.as_deref();

    let selected: Vec<(&String, &Event)> = analysis
        .lines
        .iter()
        .zip(analysis.events.iter())
        .filter_map(|(line, ev)| ev.as_ref().map(|e| (line, e)))
        .filter(|(line, ev)| {
            if let Some(seqs) = &seqs {
                if !seqs.contains(&ev.seq) {
                    return false;
                }
            }
            if let Some(types) = &types {
                if !types.iter().any(|t| t == &ev.event_type) {
                    return false;
                }
            }
            if let Some(at) = at {
                // UTC time-of-day prefix match: "03:47" hits 03:47:xx.
                let tp = time_part(&ev.ts);
                if !tp.starts_with(at) {
                    return false;
                }
            }
            if let Some(g) = &args.grep {
                if !line.contains(g.as_str()) {
                    return false;
                }
            }
            true
        })
        .collect();

    if args.json {
        for (line, _) in &selected {
            println!("{line}");
        }
        return Ok(if banner_ok || args.no_verify { 0 } else { 1 });
    }

    println!();
    if selected.is_empty() {
        println!("{}", style.dim("no events match the filter"));
    }
    for (_, ev) in &selected {
        let (glyph, summary) = event_summary(ev);
        println!(
            "{} {} {} {:<14} {}",
            style.dim(&format!("#{:03}", ev.seq)),
            style.cyan(time_part(&ev.ts)),
            glyph,
            ev.event_type,
            summary
        );
        if args.full {
            let pretty = serde_json::to_string_pretty(&ev.body).unwrap_or_default();
            for l in pretty.lines() {
                println!("        {}", style.dim(l));
            }
        }
    }

    // Summary block (only for unfiltered full replays).
    if seqs.is_none() && types.is_none() && at.is_none() && args.grep.is_none() {
        println!();
        let mut tokens_in = 0u64;
        let mut tokens_out = 0u64;
        for ev in analysis.events.iter().flatten() {
            if ev.event_type == "llm_result" {
                if let Some(u) = ev.body.get("usage") {
                    tokens_in += u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                    tokens_out += u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                }
            }
        }
        let counts = analysis
            .counts
            .iter()
            .map(|(k, v)| format!("{k}×{v}"))
            .collect::<Vec<_>>()
            .join("  ");
        println!("{} {}", style.dim("events "), counts);
        if tokens_in + tokens_out > 0 {
            println!("{} {} in / {} out", style.dim("tokens "), tokens_in, tokens_out);
        }
        if let (Some(a), Some(b)) = (&analysis.started_at, &analysis.ended_at) {
            println!("{} {} → {}", style.dim("span   "), a, b);
        }
    }

    Ok(if banner_ok || args.no_verify || !manifest_path.exists() { 0 } else { 1 })
}
