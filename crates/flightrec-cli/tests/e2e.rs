//! End-to-end tests driving the real `flightrec` binary: record → seal →
//! verify → tamper → prove → gate, exactly as a user would.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_flightrec")
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("flightrec-e2e-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str], stdin: Option<&str>) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn flightrec");
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn keygen(dir: &Path) -> PathBuf {
    let key = dir.join("signer.key.json");
    let o = run(&["keygen", "-o", key.to_str().unwrap()], None);
    assert!(o.status.success(), "keygen failed: {}", stderr(&o));
    key
}

const PRODUCER_EVENTS: &str = r#"{"type":"user_message","body":{"content":"refund my order #77"}}
{"type":"tool_call","body":{"tool":"lookup_order","args":{"order_id":77}}}
{"type":"tool_result","body":{"tool":"lookup_order","ok":true,"result":{"amount":420,"currency":"USD"},"latency_ms":48}}
{"type":"decision","body":{"kind":"refund","chosen":"approve","reason":"within policy"}}
{"type":"episode_end","body":{"status":"success","outcome":{"metrics":{"success":true,"cost_usd":0.021}}}}
"#;

fn record_and_seal(dir: &Path, key: &Path, name: &str, events: &str) -> PathBuf {
    let ep = dir.join(name);
    let o = run(
        &[
            "record",
            "-o",
            ep.to_str().unwrap(),
            "--agent",
            "refund-bot",
            "--agent-version",
            "1.4.0",
            "--model",
            "claude-sonnet-5",
            "--seal",
            "--key",
            key.to_str().unwrap(),
        ],
        Some(events),
    );
    assert!(
        o.status.success(),
        "record failed: {} / {}",
        stdout(&o),
        stderr(&o)
    );
    ep
}

#[test]
fn record_seal_verify_roundtrip() {
    let dir = temp_dir("roundtrip");
    let key = keygen(&dir);
    let ep = record_and_seal(&dir, &key, "t1.frec", PRODUCER_EVENTS);

    let o = run(&["verify", ep.to_str().unwrap()], None);
    assert!(o.status.success(), "verify failed: {}", stdout(&o));
    let out = stdout(&o);
    assert!(out.contains("VERDICT: VERIFIED"), "{out}");
    assert!(out.contains("hash chain intact"), "{out}");

    // Out-of-band key verification via the public key file.
    let pubfile = dir.join("signer.pub.json");
    let o = run(
        &["verify", ep.to_str().unwrap(), "--pubkey", pubfile.to_str().unwrap()],
        None,
    );
    assert!(o.status.success());
    assert!(stdout(&o).contains("key you supplied"));
}

#[test]
fn tampered_episode_is_caught_and_pinpointed() {
    let dir = temp_dir("tamper");
    let key = keygen(&dir);
    let ep = record_and_seal(&dir, &key, "t1.frec", PRODUCER_EVENTS);

    let original = std::fs::read_to_string(&ep).unwrap();
    let tampered = original.replacen("\"amount\":420", "\"amount\":4200", 1);
    assert_ne!(original, tampered, "tamper target not found");
    std::fs::write(&ep, tampered).unwrap();

    let o = run(&["verify", ep.to_str().unwrap()], None);
    assert!(!o.status.success());
    let out = stdout(&o);
    assert!(out.contains("E_CHAIN"), "chain break not reported: {out}");
    assert!(out.contains("E_M_FILE_SHA256"), "file digest mismatch not reported: {out}");
    assert!(out.contains("VERDICT: VERIFICATION FAILED"), "{out}");

    // Replay must refuse unverified evidence by default…
    let o = run(&["replay", ep.to_str().unwrap()], None);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("refusing to replay"));
    // …but --no-verify shows it with a shouting banner.
    let o = run(&["replay", ep.to_str().unwrap(), "--no-verify"], None);
    assert!(o.status.success());
    assert!(stdout(&o).contains("VERIFICATION FAILED"));
}

#[test]
fn wrong_pubkey_fails_verification() {
    let dir = temp_dir("wrongkey");
    let key = keygen(&dir);
    let ep = record_and_seal(&dir, &key, "t1.frec", PRODUCER_EVENTS);

    let other_key = dir.join("other.key.json");
    let o = run(&["keygen", "-o", other_key.to_str().unwrap()], None);
    assert!(o.status.success());
    let other_pub = dir.join("other.pub.json");

    let o = run(
        &["verify", ep.to_str().unwrap(), "--pubkey", other_pub.to_str().unwrap()],
        None,
    );
    assert!(!o.status.success());
    assert!(stdout(&o).contains("not the required key"));
}

#[test]
fn ts_from_events_and_replay_at() {
    let dir = temp_dir("incident");
    let key = keygen(&dir);
    let ep = dir.join("incident.frec");
    let events = r#"{"type":"tool_result","ts":"2026-07-11T03:46:59.120Z","body":{"tool":"read_ticket","ok":true,"result":"normal text"}}
{"type":"tool_call","ts":"2026-07-11T03:47:02.114Z","body":{"tool":"issue_refund","args":{"amount":4200}}}
{"type":"tool_result","ts":"2026-07-11T03:47:02.907Z","body":{"tool":"issue_refund","ok":true,"result":{"refund_id":"rf_991"}}}
{"type":"episode_end","ts":"2026-07-11T03:49:10.881Z","body":{"status":"failure","outcome":{"metrics":{"success":false}}}}
"#;
    let o = run(
        &[
            "record",
            "-o",
            ep.to_str().unwrap(),
            "--agent",
            "refund-bot",
            "--ts-from-events",
            "--seal",
            "--key",
            key.to_str().unwrap(),
        ],
        Some(events),
    );
    assert!(o.status.success(), "{}", stderr(&o));

    let o = run(&["replay", ep.to_str().unwrap(), "--at", "03:47"], None);
    assert!(o.status.success(), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(out.contains("issue_refund"), "{out}");
    assert!(out.contains("03:47:02.114Z"), "{out}");
    assert!(!out.contains("03:46:59"), "minute filter leaked: {out}");
    assert!(out.contains("✔ VERIFIED"), "{out}");
}

#[test]
fn prove_and_verify_bundle_detect_tamper() {
    let dir = temp_dir("bundle");
    let key = keygen(&dir);
    let ep = record_and_seal(&dir, &key, "t1.frec", PRODUCER_EVENTS);
    let bundle = dir.join("slice.bundle.json");

    let o = run(
        &[
            "prove",
            ep.to_str().unwrap(),
            "--seq",
            "2-3",
            "-o",
            bundle.to_str().unwrap(),
        ],
        None,
    );
    assert!(o.status.success(), "{}", stderr(&o));

    let o = run(&["verify-bundle", bundle.to_str().unwrap()], None);
    assert!(o.status.success(), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(out.contains("BUNDLE VERIFIED"), "{out}");
    assert!(out.contains("lookup_order"), "{out}");

    // Tamper with the disclosed line → proof must fail.
    let text = std::fs::read_to_string(&bundle).unwrap();
    let bad = text.replace("\\\"amount\\\":420", "\\\"amount\\\":4200");
    assert_ne!(text, bad, "bundle tamper target not found");
    std::fs::write(&bundle, bad).unwrap();
    let o = run(&["verify-bundle", bundle.to_str().unwrap()], None);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("E_B_PROOF"), "{}", stdout(&o));
}

fn episode_events(success: bool, cost: f64) -> String {
    format!(
        r#"{{"type":"tool_call","body":{{"tool":"work","args":{{}}}}}}
{{"type":"tool_result","body":{{"tool":"work","ok":{success}}}}}
{{"type":"episode_end","body":{{"status":"{}","outcome":{{"metrics":{{"success":{success},"cost_usd":{cost}}}}}}}}}
"#,
        if success { "success" } else { "failure" }
    )
}

const POLICY: &str = r#"{
  "v": 1,
  "kind": "gate_policy",
  "primary": {"metric": "success", "better": "higher", "min_delta": 0.15, "min_samples": 3},
  "guardrails": [{"metric": "cost_usd", "better": "lower", "max_regress": 0.05}]
}
"#;

#[test]
fn gate_improved_and_verify_gate_reproduces() {
    let dir = temp_dir("gate");
    let key = keygen(&dir);
    let base_dir = dir.join("baseline");
    let cand_dir = dir.join("candidate");
    std::fs::create_dir_all(&base_dir).unwrap();
    std::fs::create_dir_all(&cand_dir).unwrap();

    for (i, ok) in [true, false, false].iter().enumerate() {
        record_and_seal(&base_dir, &key, &format!("b{i}.frec"), &episode_events(*ok, 0.02));
    }
    for (i, ok) in [true, true, true].iter().enumerate() {
        record_and_seal(&cand_dir, &key, &format!("c{i}.frec"), &episode_events(*ok, 0.019));
    }

    let policy = dir.join("policy.json");
    std::fs::write(&policy, POLICY).unwrap();
    let gate = dir.join("gate.decision.json");

    let o = run(
        &[
            "gate",
            "--baseline",
            base_dir.to_str().unwrap(),
            "--candidate",
            cand_dir.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--key",
            key.to_str().unwrap(),
            "-o",
            gate.to_str().unwrap(),
        ],
        None,
    );
    assert!(o.status.success(), "{} / {}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("VERDICT: IMPROVED"), "{}", stdout(&o));

    let o = run(
        &[
            "verify-gate",
            gate.to_str().unwrap(),
            "--baseline",
            base_dir.to_str().unwrap(),
            "--candidate",
            cand_dir.to_str().unwrap(),
        ],
        None,
    );
    assert!(o.status.success(), "{}", stdout(&o));
    assert!(stdout(&o).contains("GATE VERIFIED"), "{}", stdout(&o));

    // Swapped evidence directories must NOT reproduce the decision.
    let o = run(
        &[
            "verify-gate",
            gate.to_str().unwrap(),
            "--baseline",
            cand_dir.to_str().unwrap(),
            "--candidate",
            base_dir.to_str().unwrap(),
        ],
        None,
    );
    assert!(!o.status.success());
    assert!(stdout(&o).contains("GATE VERIFICATION FAILED"), "{}", stdout(&o));
}

#[test]
fn malformed_producer_stream_becomes_evidence() {
    let dir = temp_dir("badproducer");
    let key = keygen(&dir);
    let ep = dir.join("bad.frec");
    let events = "{\"type\":\"tool_call\",\"body\":{\"tool\":\"x\"}}\nTHIS IS NOT JSON\n";
    let o = run(
        &[
            "record",
            "-o",
            ep.to_str().unwrap(),
            "--agent",
            "bot",
        ],
        Some(events),
    );
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    assert!(stderr(&o).contains("producer error"));

    // The failure is recorded IN the episode, which still seals and verifies.
    let o = run(&["seal", ep.to_str().unwrap(), "--key", key.to_str().unwrap()], None);
    assert!(o.status.success(), "{}", stdout(&o));
    let o = run(&["verify", ep.to_str().unwrap()], None);
    assert!(o.status.success(), "{}", stdout(&o));
    let content = std::fs::read_to_string(&ep).unwrap();
    assert!(content.contains("recorder_error"), "{content}");
}

#[test]
fn refuses_overwrite_without_force() {
    let dir = temp_dir("overwrite");
    let key = keygen(&dir);
    let ep = record_and_seal(&dir, &key, "t1.frec", PRODUCER_EVENTS);
    let o = run(
        &[
            "record",
            "-o",
            ep.to_str().unwrap(),
            "--agent",
            "bot",
        ],
        Some(PRODUCER_EVENTS),
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("refusing to overwrite"));
}

#[test]
fn exec_mode_wraps_a_command() {
    let dir = temp_dir("exec");
    let key = keygen(&dir);
    let ep = dir.join("wrapped.frec");
    let script = "import json\nprint(json.dumps({\"type\":\"metric\",\"body\":{\"name\":\"steps\",\"value\":3}}))\n";
    let o = run(
        &[
            "record",
            "-o",
            ep.to_str().unwrap(),
            "--agent",
            "wrapped-bot",
            "--seal",
            "--key",
            key.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            script,
        ],
        None,
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let o = run(&["verify", ep.to_str().unwrap()], None);
    assert!(o.status.success(), "{}", stdout(&o));
    let content = std::fs::read_to_string(&ep).unwrap();
    assert!(content.contains("closed_by_recorder"), "{content}");
    assert!(content.contains("\"exit_code\":0"), "{content}");
}
