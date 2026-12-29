//! Shared CLI helpers: styling, IO, key loading, seq parsing, event rendering.

use anyhow::{bail, Context, Result};
use flightrec_core::event::Event;
use flightrec_core::keys::Keypair;
use flightrec_core::verify::{Finding, Level};
use serde_json::Value;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub struct Style {
    pub on: bool,
}

impl Style {
    pub fn stdout() -> Self {
        Style {
            on: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        }
    }
    fn wrap(&self, code: &str, s: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn green(&self, s: &str) -> String {
        self.wrap("32", s)
    }
    pub fn red(&self, s: &str) -> String {
        self.wrap("31", s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.wrap("33", s)
    }
    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.wrap("36", s)
    }
}

pub fn read_json_file(path: &Path) -> Result<Value> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("{} is not valid JSON", path.display()))
}

pub fn load_keypair(path: &Path) -> Result<Keypair> {
    let doc = read_json_file(path)?;
    let file: flightrec_core::keys::KeypairFile = serde_json::from_value(doc)
        .with_context(|| format!("{} is not a flightrec keypair file", path.display()))?;
    Ok(Keypair::from_file(&file)?)
}

/// Accept a public key as 64 hex chars, or a path to a key/pubkey JSON file.
pub fn resolve_pubkey(arg: &str) -> Result<String> {
    let looks_hex = arg.len() == 64 && arg.bytes().all(|b| b.is_ascii_hexdigit());
    if looks_hex {
        return Ok(arg.to_lowercase());
    }
    let path = Path::new(arg);
    if path.exists() {
        let doc = read_json_file(path)?;
        if let Some(pk) = doc.get("public_key").and_then(|v| v.as_str()) {
            return Ok(pk.to_string());
        }
        bail!("{} has no public_key field", path.display());
    }
    bail!("--pubkey must be 64 hex chars or a path to a key file (got {arg:?})");
}

/// Default manifest path: `<episode>.manifest.json` next to the episode.
pub fn manifest_path_for(episode: &Path, explicit: Option<&PathBuf>) -> PathBuf {
    match explicit {
        Some(p) => p.clone(),
        None => PathBuf::from(format!("{}.manifest.json", episode.display())),
    }
}

/// Parse "3,5-7,12" into a sorted, deduplicated seq list.
pub fn parse_seq_spec(spec: &str) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('-') {
            Some((a, b)) => {
                let a: u64 = a.trim().parse().with_context(|| format!("bad seq {part:?}"))?;
                let b: u64 = b.trim().parse().with_context(|| format!("bad seq {part:?}"))?;
                if b < a {
                    bail!("descending range {part:?}");
                }
                out.extend(a..=b);
            }
            None => out.push(part.parse().with_context(|| format!("bad seq {part:?}"))?),
        }
    }
    if out.is_empty() {
        bail!("empty --seq specification");
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub fn write_json_pretty(path: &Path, value: &Value, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "{} already exists — refusing to overwrite evidence (use --force to replace)",
            path.display()
        );
    }
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

pub fn print_findings(style: &Style, findings: &[Finding]) {
    for f in findings {
        let (glyph, code) = match f.level {
            Level::Error => (style.red("✘"), style.red(f.code)),
            Level::Warn => (style.yellow("⚠"), style.yellow(f.code)),
            Level::Info => (style.dim("·"), style.dim(f.code)),
        };
        println!("  {glyph} {code} {}", f.message);
    }
}

pub fn short_hex(h: &str) -> String {
    if h.len() > 12 {
        format!("{}…", &h[..12])
    } else {
        h.to_string()
    }
}

/// "2026-07-11T03:47:12.412Z" → "03:47:12.412Z" (falls back to the full string).
pub fn time_part(ts: &str) -> &str {
    if ts.len() >= 12 && ts.as_bytes().get(10) == Some(&b'T') {
        &ts[11..]
    } else {
        ts
    }
}

pub fn truncate_chars(s: &str, n: usize) -> String {
    let mut out: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        out.push('…');
    }
    out
}

fn compact(v: &Value, n: usize) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    };
    truncate_chars(&s.replace('\n', "␤"), n)
}

fn body_str(ev: &Event, key: &str) -> String {
    ev.body.get(key).map(|v| compact(v, 88)).unwrap_or_default()
}

/// Type glyph + one-line human summary for the replay timeline.
pub fn event_summary(ev: &Event) -> (&'static str, String) {
    let b = &ev.body;
    match ev.event_type.as_str() {
        "episode_start" => {
            let agent = b
                .get("agent")
                .map(|a| {
                    let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                    match a.get("version").and_then(|v| v.as_str()) {
                        Some(ver) => format!("{name}@{ver}"),
                        None => name.to_string(),
                    }
                })
                .unwrap_or_else(|| "unknown-agent".into());
            let model = b.get("model").and_then(|v| v.as_str()).unwrap_or("");
            let id = b.get("episode_id").and_then(|v| v.as_str()).unwrap_or("");
            ("●", format!("{agent} {} {}", if model.is_empty() { "" } else { model }, id).trim().to_string())
        }
        "episode_end" => {
            let status = b.get("status").and_then(|v| v.as_str()).unwrap_or("?");
            let metrics = b
                .get("outcome")
                .and_then(|o| o.get("metrics"))
                .map(|m| compact(m, 70))
                .unwrap_or_default();
            ("■", format!("status={status} {metrics}").trim().to_string())
        }
        "user_message" | "agent_message" => ("💬", format!("“{}”", body_str(ev, "content"))),
        "llm_call" => {
            let model = b.get("model").and_then(|v| v.as_str()).unwrap_or("llm");
            ("⇢", format!("{model} ← {}", body_str(ev, "input")))
        }
        "llm_result" => {
            let latency = b.get("latency_ms").and_then(|v| v.as_u64());
            let usage = b.get("usage").map(|u| {
                format!(
                    " [{}→{} tok]",
                    u.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0),
                    u.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0)
                )
            });
            let mut s = format!("→ {}", body_str(ev, "output"));
            if let Some(ms) = latency {
                s.push_str(&format!(" ({ms}ms)"));
            }
            if let Some(u) = usage {
                s.push_str(&u);
            }
            ("⇠", s)
        }
        "tool_call" => {
            let tool = b.get("tool").and_then(|v| v.as_str()).unwrap_or("?");
            let args = b.get("args").map(|a| compact(a, 76)).unwrap_or_default();
            ("⚙", format!("{tool} {args}"))
        }
        "tool_result" => {
            let tool = b.get("tool").and_then(|v| v.as_str()).unwrap_or("?");
            let ok = b.get("ok").and_then(|v| v.as_bool());
            let mark = match ok {
                Some(true) => "ok",
                Some(false) => "FAILED",
                None => "",
            };
            let payload = if b.get("result").is_some() {
                body_str(ev, "result")
            } else {
                body_str(ev, "error")
            };
            let latency = b
                .get("latency_ms")
                .and_then(|v| v.as_u64())
                .map(|ms| format!(" ({ms}ms)"))
                .unwrap_or_default();
            ("⚙", format!("{tool} {mark} {payload}{latency}").trim().to_string())
        }
        "decision" => {
            let kind = b.get("kind").and_then(|v| v.as_str()).unwrap_or("decision");
            let chosen = b.get("chosen").map(|v| compact(v, 40)).unwrap_or_default();
            let reason = b.get("reason").map(|v| compact(v, 60)).unwrap_or_default();
            ("◆", format!("{kind}: chose {chosen} — {reason}").trim_end_matches(" — ").to_string())
        }
        "metric" => {
            let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let value = b.get("value").map(|v| compact(v, 30)).unwrap_or_default();
            ("＃", format!("{name} = {value}"))
        }
        "error" => ("‼", body_str(ev, "message")),
        "annotation" => {
            let author = b.get("author").and_then(|v| v.as_str()).unwrap_or("?");
            ("✎", format!("[{author}] {}", body_str(ev, "note")))
        }
        _ => ("·", compact(&ev.body, 88)),
    }
}
