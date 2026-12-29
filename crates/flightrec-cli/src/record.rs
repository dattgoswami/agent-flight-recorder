//! `flightrec record` — the capture path.
//!
//! Reads producer events (one JSON object per line: `{"type": ..., "body":
//! {...}, "ts"?: ...}`) from stdin or from a wrapped command's stdout, stamps
//! and hash-chains them into canonical episode lines, and writes the episode
//! file. Every line is flushed as written: a crash leaves a valid, sealable,
//! unclosed episode — that is the point of a flight recorder.

use anyhow::{bail, Context, Result};
use clap::Args;
use flightrec_core::event::{self, Event};
use flightrec_core::timeutil::{now_rfc3339_millis, parse_rfc3339};
use flightrec_core::ulid::ulid_now;
use serde_json::{json, Map, Value};
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

#[derive(Args)]
pub struct RecordArgs {
    /// Episode output file (convention: .frec)
    #[arg(short, long)]
    pub out: PathBuf,
    /// Agent name, e.g. refund-bot
    #[arg(long)]
    pub agent: Option<String>,
    /// Agent version, e.g. 1.4.0
    #[arg(long)]
    pub agent_version: Option<String>,
    /// Model identifier, e.g. claude-sonnet-5
    #[arg(long)]
    pub model: Option<String>,
    /// Task description or identifier
    #[arg(long)]
    pub task: Option<String>,
    /// Extra metadata, repeatable: --meta env=prod --meta region=eu
    #[arg(long = "meta", value_name = "K=V")]
    pub meta: Vec<String>,
    /// Explicit episode id (default: ep_<ULID>)
    #[arg(long)]
    pub episode_id: Option<String>,
    /// Trust producer-supplied `ts` fields as the event timestamps
    /// (for importing historical logs). Every event must then carry `ts`.
    #[arg(long)]
    pub ts_from_events: bool,
    /// Seal the episode immediately after recording (requires --key)
    #[arg(long)]
    pub seal: bool,
    /// Signing keypair for --seal
    #[arg(long)]
    pub key: Option<PathBuf>,
    #[arg(long)]
    pub force: bool,
    /// Command to wrap: its stdout is the event stream, stderr passes through.
    /// Usage: flightrec record -o ep.frec -- python3 agent.py
    #[arg(last = true)]
    pub exec: Vec<String>,
}

enum Source {
    Stdin(std::io::Lines<std::io::StdinLock<'static>>),
    Child {
        lines: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
        child: Child,
    },
}

impl Source {
    fn next_line(&mut self) -> Option<std::io::Result<String>> {
        match self {
            Source::Stdin(l) => l.next(),
            Source::Child { lines, .. } => lines.next(),
        }
    }
}

struct ProducerEvent {
    event_type: String,
    body: Value,
    ts: Option<String>,
}

fn parse_producer_line(line: &str, line_no: usize) -> Result<ProducerEvent> {
    let v: Value = serde_json::from_str(line)
        .with_context(|| format!("producer line {line_no} is not valid JSON"))?;
    let obj = v
        .as_object()
        .with_context(|| format!("producer line {line_no} is not a JSON object"))?;
    for k in obj.keys() {
        if !["type", "body", "ts"].contains(&k.as_str()) {
            bail!(
                "producer line {line_no} carries unexpected key {k:?} (allowed: type, body, ts)"
            );
        }
    }
    let event_type = obj
        .get("type")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .with_context(|| format!("producer line {line_no} has no non-empty string \"type\""))?
        .to_string();
    let body = match obj.get("body") {
        None => json!({}),
        Some(b) if b.is_object() => b.clone(),
        Some(_) => bail!("producer line {line_no}: \"body\" must be a JSON object"),
    };
    let ts = match obj.get("ts") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => bail!("producer line {line_no}: \"ts\" must be a string"),
    };
    Ok(ProducerEvent { event_type, body, ts })
}

struct Recorder {
    file: std::fs::File,
    seq: u64,
    prev: String,
    last_ts: String,
    ended: bool,
    ts_from_events: bool,
    counts_total: u64,
}

impl Recorder {
    fn stamp(&mut self, producer_ts: Option<&String>) -> Result<(String, Option<String>)> {
        if self.ts_from_events {
            let ts = producer_ts
                .cloned()
                .context("--ts-from-events requires every producer event to carry \"ts\"")?;
            parse_rfc3339(&ts).with_context(|| format!("producer ts {ts:?} is not RFC 3339"))?;
            Ok((ts, None))
        } else {
            let mut now = now_rfc3339_millis();
            // Fixed-width UTC strings compare chronologically; never step back.
            if now.as_str() < self.last_ts.as_str() {
                now = self.last_ts.clone();
            }
            Ok((now, producer_ts.cloned()))
        }
    }

    fn append(&mut self, event_type: &str, body: Value, producer_ts: Option<&String>) -> Result<()> {
        let (ts, pts) = self.stamp(producer_ts)?;
        let ev = Event {
            v: event::EVENT_VERSION,
            seq: self.seq,
            ts: ts.clone(),
            pts,
            event_type: event_type.to_string(),
            prev: self.prev.clone(),
            body,
        };
        let line = ev
            .canonical_line()
            .with_context(|| format!("event {} cannot be canonicalized", self.seq))?;
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.flush()?;
        self.prev = event::entry_hash_hex(&line);
        self.last_ts = ts;
        self.seq += 1;
        self.counts_total += 1;
        if event_type == event::TYPE_EPISODE_END {
            self.ended = true;
        }
        Ok(())
    }
}

pub fn run(args: RecordArgs) -> Result<i32> {
    if args.seal && args.key.is_none() {
        bail!("--seal requires --key <keypair.json>");
    }
    if args.out.exists() && !args.force {
        bail!(
            "{} already exists — refusing to overwrite evidence (use --force)",
            args.out.display()
        );
    }
    for m in &args.meta {
        if !m.contains('=') {
            bail!("--meta expects K=V, got {m:?}");
        }
    }

    let mut source = if args.exec.is_empty() {
        if std::io::stdin().is_terminal() {
            bail!(
                "no input: pipe producer events into flightrec record, or wrap a command:\n  \
                 my-agent | flightrec record -o ep.frec\n  \
                 flightrec record -o ep.frec -- python3 agent.py"
            );
        }
        Source::Stdin(std::io::stdin().lines())
    } else {
        let mut child = Command::new(&args.exec[0])
            .args(&args.exec[1..])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .stdin(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawning {:?}", args.exec[0]))?;
        let stdout = child.stdout.take().expect("piped stdout");
        Source::Child {
            lines: std::io::BufReader::new(stdout).lines(),
            child,
        }
    };

    // In --ts-from-events mode the genesis timestamp is the first event's.
    let mut pending: Option<(usize, ProducerEvent)> = None;
    let mut line_no = 0usize;
    if args.ts_from_events {
        loop {
            match source.next_line() {
                Some(Ok(l)) => {
                    line_no += 1;
                    if l.trim().is_empty() {
                        continue;
                    }
                    pending = Some((line_no, parse_producer_line(&l, line_no)?));
                    break;
                }
                Some(Err(e)) => return Err(e).context("reading producer input"),
                None => bail!("--ts-from-events: no events on input"),
            }
        }
    }

    let episode_id = match &args.episode_id {
        Some(id) => id.clone(),
        None => format!("ep_{}", ulid_now().map_err(|e| anyhow::anyhow!("{e}"))?),
    };

    let mut genesis_body = Map::new();
    genesis_body.insert("episode_id".into(), json!(episode_id));
    if let Some(agent) = &args.agent {
        let mut a = Map::new();
        a.insert("name".into(), json!(agent));
        if let Some(v) = &args.agent_version {
            a.insert("version".into(), json!(v));
        }
        genesis_body.insert("agent".into(), Value::Object(a));
    }
    if let Some(model) = &args.model {
        genesis_body.insert("model".into(), json!(model));
    }
    if let Some(task) = &args.task {
        genesis_body.insert("task".into(), json!(task));
    }
    if !args.meta.is_empty() {
        let mut m = Map::new();
        for kv in &args.meta {
            let (k, v) = kv.split_once('=').expect("validated above");
            m.insert(k.to_string(), json!(v));
        }
        genesis_body.insert("meta".into(), Value::Object(m));
    }
    genesis_body.insert(
        "recorder".into(),
        json!({
            "name": "flightrec",
            "version": env!("CARGO_PKG_VERSION"),
            "ts_source": if args.ts_from_events { "producer" } else { "recorder" },
        }),
    );

    let file = std::fs::File::create(&args.out)
        .with_context(|| format!("creating {}", args.out.display()))?;
    let mut rec = Recorder {
        file,
        seq: 0,
        prev: event::GENESIS_PREV.to_string(),
        last_ts: String::new(),
        ended: false,
        ts_from_events: args.ts_from_events,
        counts_total: 0,
    };

    // Genesis. With producer timestamps, it borrows the first event's ts.
    let genesis_ts = pending.as_ref().and_then(|(_, p)| p.ts.clone());
    rec.append(
        event::TYPE_EPISODE_START,
        Value::Object(genesis_body),
        genesis_ts.as_ref(),
    )?;

    let mut trailing_after_end = 0usize;
    let mut process = |rec: &mut Recorder, line_no: usize, p: ProducerEvent| -> Result<()> {
        if rec.ended {
            trailing_after_end += 1;
            return Ok(());
        }
        if p.event_type == event::TYPE_EPISODE_START {
            bail!("producer line {line_no}: the recorder writes episode_start itself");
        }
        rec.append(&p.event_type, p.body, p.ts.as_ref())
    };

    let mut producer_error: Option<anyhow::Error> = None;
    if let Some((n, p)) = pending.take() {
        if let Err(e) = process(&mut rec, n, p) {
            producer_error = Some(e);
        }
    }
    loop {
        if producer_error.is_some() {
            break;
        }
        match source.next_line() {
            Some(Ok(l)) => {
                line_no += 1;
                if l.trim().is_empty() {
                    continue;
                }
                match parse_producer_line(&l, line_no) {
                    Ok(p) => {
                        if let Err(e) = process(&mut rec, line_no, p) {
                            producer_error = Some(e);
                            break;
                        }
                    }
                    Err(e) => {
                        producer_error = Some(e);
                        break;
                    }
                }
            }
            Some(Err(e)) => {
                producer_error = Some(anyhow::Error::from(e).context("reading producer input"));
                break;
            }
            None => break,
        }
    }

    // A malformed producer stream is itself evidence: log it, close cleanly.
    if let Some(err) = &producer_error {
        if !rec.ended {
            rec.append(
                "error",
                json!({"message": format!("recorder: {err:#}"), "source": "flightrec-record"}),
                None,
            )?;
            rec.append(
                event::TYPE_EPISODE_END,
                json!({"status": "recorder_error"}),
                None,
            )?;
        }
    }

    // Wrapped-command exit status.
    let mut child_code: Option<i32> = None;
    if let Source::Child { child, .. } = &mut source {
        let status = child.wait().context("waiting for wrapped command")?;
        child_code = status.code();
        if !rec.ended && producer_error.is_none() {
            rec.append(
                event::TYPE_EPISODE_END,
                json!({"status": "closed_by_recorder", "exit_code": child_code}),
                None,
            )?;
        }
    } else if !rec.ended && producer_error.is_none() {
        rec.append(
            event::TYPE_EPISODE_END,
            json!({"status": "closed_by_recorder"}),
            None,
        )?;
    }

    rec.file.sync_all().ok();

    eprintln!(
        "flightrec: recorded {} event(s) → {} (episode {})",
        rec.counts_total,
        args.out.display(),
        episode_id
    );
    if trailing_after_end > 0 {
        eprintln!(
            "flightrec: warning: ignored {trailing_after_end} producer event(s) after episode_end"
        );
    }

    if args.seal {
        let key = args.key.as_ref().expect("checked above");
        crate::seal::run(&args.out, key, None, args.force)?;
    }

    if let Some(err) = producer_error {
        eprintln!("flightrec: producer error: {err:#}");
        return Ok(1);
    }
    if let Some(code) = child_code {
        if code != 0 {
            eprintln!("flightrec: wrapped command exited with code {code}");
            return Ok(code);
        }
    }
    Ok(0)
}
