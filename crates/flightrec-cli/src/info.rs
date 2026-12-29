//! `flightrec keygen` / `info` / `anchor`.

use anyhow::{bail, Context, Result};
use flightrec_core::keys::Keypair;
use flightrec_core::manifest::doc_digest_hex;
use flightrec_core::timeutil::now_rfc3339_millis;
use flightrec_core::verify::analyze_episode_bytes;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use crate::common::{read_json_file, short_hex, Style};

pub fn keygen(out: &Path, force: bool) -> Result<i32> {
    let style = Style::stdout();
    if out.exists() && !force {
        bail!("{} already exists — refusing to overwrite a signing key (use --force)", out.display());
    }
    let kp = Keypair::generate()?;
    let key_file = kp.to_file();
    let pub_file = kp.to_public_file();

    let key_json = serde_json::to_string_pretty(&key_file)? + "\n";
    std::fs::write(out, key_json).with_context(|| format!("writing {}", out.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600))?;
    }

    let pub_path = pub_path_for(out);
    let pub_json = serde_json::to_string_pretty(&pub_file)? + "\n";
    std::fs::write(&pub_path, pub_json)?;

    println!("{} key_id {}", style.green("✔ generated ed25519 keypair"), style.bold(&key_file.key_id));
    println!("  public key  {}", key_file.public_key);
    println!("  secret key  {} {}", out.display(), style.dim("(mode 0600 — never share, never commit)"));
    println!("  public file {} {}", pub_path.display(), style.dim("(distribute this for out-of-band verification)"));
    Ok(0)
}

fn pub_path_for(key_path: &Path) -> PathBuf {
    let s = key_path.display().to_string();
    if let Some(stripped) = s.strip_suffix(".key.json") {
        PathBuf::from(format!("{stripped}.pub.json"))
    } else {
        PathBuf::from(format!("{s}.pub.json"))
    }
}

pub fn anchor(manifest_path: &Path, out: Option<&PathBuf>, force: bool) -> Result<i32> {
    let style = Style::stdout();
    let mdoc = read_json_file(manifest_path)?;
    let kind = mdoc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if kind != "episode_manifest" {
        bail!("{} is not an episode manifest (kind={kind:?})", manifest_path.display());
    }
    let get = |k: &str| mdoc.get(k).cloned().unwrap_or(Value::Null);
    let anchor = json!({
        "v": 1,
        "kind": "anchor",
        "created_at": now_rfc3339_millis(),
        "episode_id": get("episode_id"),
        "manifest_sha256": doc_digest_hex(&mdoc)?,
        "merkle_root": get("merkle_root"),
        "head": get("head"),
        "event_count": get("event_count"),
        "file_sha256": get("file_sha256"),
    });
    let text = serde_json::to_string_pretty(&anchor)?;
    println!("{text}");
    if let Some(p) = out {
        crate::common::write_json_pretty(p, &anchor, force)?;
        eprintln!("{}", style.dim(&format!("anchor written to {}", p.display())));
    }
    eprintln!();
    eprintln!(
        "{}",
        style.dim(
            "publish this statement anywhere immutable-ish (git tag, transparency log, newspaper) —\n\
             anyone can later prove the sealed episode existed, unmodified, at publication time"
        )
    );
    Ok(0)
}

pub fn run(path: &Path) -> Result<i32> {
    let style = Style::stdout();
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;

    // JSON document with a kind?
    if let Ok(doc) = serde_json::from_slice::<Value>(&bytes) {
        if let Some(kind) = doc.get("kind").and_then(|v| v.as_str()) {
            return info_doc(&style, path, kind, &doc);
        }
    }

    // Otherwise treat as an episode file.
    let a = analyze_episode_bytes(&bytes);
    println!("{} {}", style.bold("episode"), path.display());
    println!("  episode_id  {}", a.episode_id.clone().unwrap_or_else(|| "?".into()));
    println!("  events      {}", a.event_count());
    println!("  status      {}", a.status);
    if let (Some(s), Some(e)) = (&a.started_at, &a.ended_at) {
        println!("  span        {s} → {e}");
    }
    println!("  head        {}", short_hex(&a.head_hex));
    println!("  merkle root {}", short_hex(&a.merkle_root_hex));
    println!("  file sha256 {}  ({} bytes)", short_hex(&a.file_sha256_hex), a.file_size);
    let counts = a.counts.iter().map(|(k, v)| format!("{k}×{v}")).collect::<Vec<_>>().join("  ");
    println!("  types       {counts}");
    println!(
        "  integrity   {}",
        if a.has_errors() {
            style.red("BROKEN — run flightrec verify for detail")
        } else {
            style.green("chain intact")
        }
    );
    Ok(0)
}

fn info_doc(style: &Style, path: &Path, kind: &str, doc: &Value) -> Result<i32> {
    let s = |k: &str| doc.get(k).and_then(|v| v.as_str()).unwrap_or("?").to_string();
    let n = |k: &str| doc.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
    println!("{} {} ({})", style.bold(kind), path.display(), style.dim("flightrec document"));
    match kind {
        "episode_manifest" => {
            println!("  episode_id  {}", s("episode_id"));
            println!("  events      {}", n("event_count"));
            println!("  status      {}", s("status"));
            println!("  span        {} → {}", s("started_at"), s("ended_at"));
            println!("  merkle root {}", short_hex(&s("merkle_root")));
            println!("  file sha256 {}", short_hex(&s("file_sha256")));
            let key_id = doc.pointer("/signer/key_id").and_then(|v| v.as_str()).unwrap_or("?");
            println!("  signer      {key_id}");
            println!("  manifest sha256 {}", doc_digest_hex(doc)?);
        }
        "disclosure_bundle" => {
            println!("  episode_id  {}", s("episode_id"));
            println!("  tree size   {}", n("tree_size"));
            println!("  merkle root {}", short_hex(&s("merkle_root")));
            let events = doc.get("events").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
            println!("  disclosed   {events} event(s)");
        }
        "gate_decision" => {
            println!("  verdict     {}", s("verdict"));
            let bl = doc.pointer("/baseline/label").and_then(|v| v.as_str()).unwrap_or("?");
            let cl = doc.pointer("/candidate/label").and_then(|v| v.as_str()).unwrap_or("?");
            let bn = doc.pointer("/baseline/episode_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let cn = doc.pointer("/candidate/episode_count").and_then(|v| v.as_u64()).unwrap_or(0);
            println!("  sides       {bl} ({bn} eps) vs {cl} ({cn} eps)");
            println!("  policy      sha256 {}", short_hex(&s("policy_sha256")));
            let key_id = doc.pointer("/signer/key_id").and_then(|v| v.as_str()).unwrap_or("?");
            println!("  signer      {key_id}");
        }
        "gate_policy" => {
            let m = doc.pointer("/primary/metric").and_then(|v| v.as_str()).unwrap_or("?");
            println!("  primary     {m}");
        }
        "flightrec_keypair" => {
            println!("  key_id      {}", s("key_id"));
            println!("  public_key  {}", s("public_key"));
            println!("  {}", style.yellow("⚠ contains the SECRET key — never share this file"));
        }
        "flightrec_public_key" => {
            println!("  key_id      {}", s("key_id"));
            println!("  public_key  {}", s("public_key"));
        }
        "anchor" => {
            println!("  episode_id  {}", s("episode_id"));
            println!("  manifest    sha256 {}", short_hex(&s("manifest_sha256")));
            println!("  merkle root {}", short_hex(&s("merkle_root")));
        }
        other => {
            println!("  unrecognized kind {other:?}");
        }
    }
    Ok(0)
}
