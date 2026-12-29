//! Gate decisions — cryptographic proof that a candidate agent got better
//! (or didn't) against a declared policy.
//!
//! The honest claim, precisely: *given these sealed baseline episodes and
//! these sealed candidate episodes (each independently verifiable), this
//! pre-declared policy computes these statistics and this verdict.* Every
//! number is recomputable by any verifier from the referenced evidence; the
//! signature binds evidence set, policy, statistics, and verdict together.
//! No p-hacking after the fact: the policy travels inside the signed document.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::jcs;
use crate::keys::{self, Keypair};
use crate::manifest::{doc_digest_hex, Manifest, Signer};
use crate::merkle;
use crate::timeutil;
use crate::verify::Analysis;

pub const KIND_GATE_DECISION: &str = "gate_decision";
pub const KIND_GATE_POLICY: &str = "gate_policy";

/// 97.5th percentile of the standard normal — 95% Wilson interval.
const Z95: f64 = 1.959963984540054;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrimaryRule {
    pub metric: String,
    /// "higher" | "lower"
    pub better: String,
    /// Minimum improvement, in metric units, to call it improved.
    pub min_delta: f64,
    /// Minimum episodes per side carrying the metric.
    pub min_samples: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardrailRule {
    pub metric: String,
    pub better: String,
    /// Maximum tolerated regression, in metric units.
    pub max_regress: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub v: u64,
    pub kind: String,
    pub primary: PrimaryRule,
    #[serde(default)]
    pub guardrails: Vec<GuardrailRule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricStats {
    pub n: u64,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
    /// "boolean" (success proportions) or "number".
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stddev: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wilson95_low: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wilson95_high: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpisodeRef {
    pub episode_id: String,
    /// SHA-256 of the canonical manifest document — the content address.
    pub manifest_sha256: String,
    pub head: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SideSummary {
    pub label: String,
    pub episode_count: u64,
    pub episodes: Vec<EpisodeRef>,
    pub metrics: BTreeMap<String, MetricStats>,
    /// Episodes lacking each policy metric.
    pub missing: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateDecision {
    pub v: u64,
    pub kind: String,
    pub created_at: String,
    pub policy: Policy,
    pub policy_sha256: String,
    pub baseline: SideSummary,
    pub candidate: SideSummary,
    /// candidate.mean − baseline.mean for every metric present on both sides.
    pub deltas: BTreeMap<String, f64>,
    /// improved | regressed | inconclusive | blocked_by_guardrail
    pub verdict: String,
    pub reasons: Vec<String>,
    pub signer: Signer,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum GateError {
    #[error("policy is invalid: {0}")]
    BadPolicy(String),
    #[error("side {0:?} has no episodes")]
    EmptySide(String),
    #[error("episode {0} has verification errors; gates only accept verified evidence")]
    InvalidEvidence(String),
    #[error("canonicalization failed: {0}")]
    Jcs(#[from] jcs::JcsError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn parse_policy(doc: &Value) -> Result<Policy, GateError> {
    let p: Policy = serde_json::from_value(doc.clone())
        .map_err(|e| GateError::BadPolicy(e.to_string()))?;
    if p.kind != KIND_GATE_POLICY {
        return Err(GateError::BadPolicy(format!("kind is {:?}, expected gate_policy", p.kind)));
    }
    if p.v != 1 {
        return Err(GateError::BadPolicy(format!("policy v{} unsupported", p.v)));
    }
    for better in std::iter::once(&p.primary.better).chain(p.guardrails.iter().map(|g| &g.better)) {
        if better != "higher" && better != "lower" {
            return Err(GateError::BadPolicy(format!("better must be \"higher\" or \"lower\", got {better:?}")));
        }
    }
    if !(p.primary.min_delta.is_finite() && p.primary.min_delta >= 0.0) {
        return Err(GateError::BadPolicy("primary.min_delta must be a finite number >= 0".into()));
    }
    if p.primary.min_samples == 0 {
        return Err(GateError::BadPolicy("primary.min_samples must be >= 1".into()));
    }
    Ok(p)
}

/// One side's evidence: the verified analysis plus its signed manifest.
pub struct Evidence<'a> {
    pub analysis: &'a Analysis,
    pub manifest_doc: &'a Value,
    pub manifest: &'a Manifest,
}

/// Extract `episode_end.body.outcome.metrics` as (value, was_boolean) pairs.
fn episode_metrics(analysis: &Analysis) -> BTreeMap<String, (f64, bool)> {
    let mut out = BTreeMap::new();
    let Some(last) = analysis
        .events
        .iter()
        .flatten()
        .find(|e| e.event_type == crate::event::TYPE_EPISODE_END)
    else {
        return out;
    };
    let Some(metrics) = last.body.get("outcome").and_then(|o| o.get("metrics")).and_then(|m| m.as_object())
    else {
        return out;
    };
    for (k, v) in metrics {
        match v {
            Value::Bool(b) => {
                out.insert(k.clone(), (if *b { 1.0 } else { 0.0 }, true));
            }
            Value::Number(n) => {
                if let Some(f) = n.as_f64() {
                    if f.is_finite() {
                        out.insert(k.clone(), (f, false));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn wilson95(successes: f64, n: f64) -> (f64, f64) {
    let p = successes / n;
    let z2 = Z95 * Z95;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = (Z95 / denom) * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt();
    ((center - half).max(0.0), (center + half).min(1.0))
}

fn summarize_side(label: &str, evidence: &[Evidence<'_>], policy: &Policy) -> Result<SideSummary, GateError> {
    if evidence.is_empty() {
        return Err(GateError::EmptySide(label.to_string()));
    }
    // Deterministic order: sort by episode_id.
    let mut idx: Vec<usize> = (0..evidence.len()).collect();
    idx.sort_by(|&a, &b| evidence[a].manifest.episode_id.cmp(&evidence[b].manifest.episode_id));

    let mut episodes = Vec::new();
    let mut values: BTreeMap<String, Vec<(f64, bool)>> = BTreeMap::new();
    for &i in &idx {
        let ev = &evidence[i];
        if ev.analysis.has_errors() {
            return Err(GateError::InvalidEvidence(ev.manifest.episode_id.clone()));
        }
        episodes.push(EpisodeRef {
            episode_id: ev.manifest.episode_id.clone(),
            manifest_sha256: doc_digest_hex(ev.manifest_doc)?,
            head: ev.manifest.head.clone(),
            status: ev.manifest.status.clone(),
        });
        for (k, v) in episode_metrics(ev.analysis) {
            values.entry(k).or_default().push(v);
        }
    }

    let mut metrics = BTreeMap::new();
    for (k, vs) in &values {
        let n = vs.len() as u64;
        let nums: Vec<f64> = vs.iter().map(|(f, _)| *f).collect();
        let all_bool = vs.iter().all(|(_, b)| *b);
        let sum: f64 = nums.iter().sum();
        let mean = sum / n as f64;
        let min = nums.iter().cloned().fold(f64::INFINITY, f64::min);
        let max = nums.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let stddev = if n >= 2 {
            let var = nums.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (n as f64 - 1.0);
            Some(var.sqrt())
        } else {
            None
        };
        let (wl, wh) = if all_bool {
            let (l, h) = wilson95(sum, n as f64);
            (Some(l), Some(h))
        } else {
            (None, None)
        };
        metrics.insert(
            k.clone(),
            MetricStats {
                n,
                mean,
                min,
                max,
                kind: if all_bool { "boolean".into() } else { "number".into() },
                stddev,
                wilson95_low: wl,
                wilson95_high: wh,
            },
        );
    }

    let mut missing = BTreeMap::new();
    let mut policy_metrics: Vec<&String> = vec![&policy.primary.metric];
    policy_metrics.extend(policy.guardrails.iter().map(|g| &g.metric));
    for m in policy_metrics {
        let have = values.get(m).map(|v| v.len() as u64).unwrap_or(0);
        let lack = evidence.len() as u64 - have;
        if lack > 0 {
            missing.insert(m.clone(), lack);
        }
    }

    Ok(SideSummary {
        label: label.to_string(),
        episode_count: evidence.len() as u64,
        episodes,
        metrics,
        missing,
    })
}

fn fmt_num(f: f64) -> String {
    crate::jcs::es_number(f)
}

/// Compute an unsigned decision, then sign it.
pub fn decide_and_sign(
    policy_doc: &Value,
    baseline: &[Evidence<'_>],
    candidate: &[Evidence<'_>],
    baseline_label: &str,
    candidate_label: &str,
    keypair: &Keypair,
) -> Result<GateDecision, GateError> {
    let policy = parse_policy(policy_doc)?;
    let policy_sha256 = hex::encode(merkle::sha256(&jcs::canonical_bytes(policy_doc)?));
    let base = summarize_side(baseline_label, baseline, &policy)?;
    let cand = summarize_side(candidate_label, candidate, &policy)?;

    let mut deltas = BTreeMap::new();
    for (k, cs) in &cand.metrics {
        if let Some(bs) = base.metrics.get(k) {
            deltas.insert(k.clone(), cs.mean - bs.mean);
        }
    }

    let (verdict, reasons) = apply_policy(&policy, &base, &cand);

    let mut decision = GateDecision {
        v: 1,
        kind: KIND_GATE_DECISION.into(),
        created_at: timeutil::now_rfc3339_millis(),
        policy,
        policy_sha256,
        baseline: base,
        candidate: cand,
        deltas,
        verdict,
        reasons,
        signer: Signer {
            alg: keys::ALG.into(),
            key_id: keypair.key_id(),
            public_key: keypair.public_key_hex(),
        },
        signature: None,
    };
    let payload = crate::manifest::signing_payload(&serde_json::to_value(&decision)?)
        .map_err(|e| GateError::BadPolicy(e.to_string()))?;
    decision.signature = Some(keypair.sign(keys::CTX_GATE_DECISION, &payload));
    Ok(decision)
}

/// Pure decision function — deterministic, recomputable by any verifier.
pub fn apply_policy(policy: &Policy, base: &SideSummary, cand: &SideSummary) -> (String, Vec<String>) {
    let mut reasons = Vec::new();
    let p = &policy.primary;

    let (Some(bs), Some(cs)) = (base.metrics.get(&p.metric), cand.metrics.get(&p.metric)) else {
        reasons.push(format!(
            "primary metric {:?} missing on {} side",
            p.metric,
            if base.metrics.contains_key(&p.metric) { "the candidate" } else { "the baseline" }
        ));
        return ("inconclusive".into(), reasons);
    };
    if bs.n < p.min_samples || cs.n < p.min_samples {
        reasons.push(format!(
            "insufficient samples for {:?}: baseline n={}, candidate n={}, policy requires >= {}",
            p.metric, bs.n, cs.n, p.min_samples
        ));
        return ("inconclusive".into(), reasons);
    }

    let delta = cs.mean - bs.mean;
    let effective = if p.better == "higher" { delta } else { -delta };
    reasons.push(format!(
        "primary {:?} ({} is better): baseline mean {} (n={}), candidate mean {} (n={}), delta {}{}",
        p.metric,
        p.better,
        fmt_num(bs.mean),
        bs.n,
        fmt_num(cs.mean),
        cs.n,
        if delta >= 0.0 { "+" } else { "" },
        fmt_num(delta),
    ));

    if effective >= p.min_delta {
        // Primary improved; guardrails may still block.
        let mut blocked = false;
        for g in &policy.guardrails {
            match (base.metrics.get(&g.metric), cand.metrics.get(&g.metric)) {
                (Some(gb), Some(gc)) => {
                    let regress = if g.better == "higher" { gb.mean - gc.mean } else { gc.mean - gb.mean };
                    if regress > g.max_regress {
                        blocked = true;
                        reasons.push(format!(
                            "guardrail {:?} violated: regressed by {} (budget {})",
                            g.metric,
                            fmt_num(regress),
                            fmt_num(g.max_regress)
                        ));
                    } else {
                        reasons.push(format!(
                            "guardrail {:?} ok: regression {} within budget {}",
                            g.metric,
                            fmt_num(regress.max(0.0)),
                            fmt_num(g.max_regress)
                        ));
                    }
                }
                _ => {
                    blocked = true;
                    reasons.push(format!("guardrail {:?} unmeasurable: metric missing on one side", g.metric));
                }
            }
        }
        if blocked {
            reasons.push("primary improved but a guardrail failed".into());
            ("blocked_by_guardrail".into(), reasons)
        } else {
            reasons.push(format!(
                "improvement {} meets min_delta {}",
                fmt_num(effective),
                fmt_num(p.min_delta)
            ));
            ("improved".into(), reasons)
        }
    } else if effective <= -p.min_delta {
        reasons.push(format!(
            "regression {} exceeds min_delta {}",
            fmt_num(-effective),
            fmt_num(p.min_delta)
        ));
        ("regressed".into(), reasons)
    } else {
        reasons.push(format!(
            "|delta| {} is below the declared noise floor min_delta {}",
            fmt_num(effective.abs()),
            fmt_num(p.min_delta)
        ));
        ("inconclusive".into(), reasons)
    }
}

/// Recompute a gate decision from evidence and diff it against the signed doc.
/// Returns human-meaningful mismatch strings (empty = decision reproduces).
pub fn recompute_and_diff(
    decision: &GateDecision,
    baseline: &[Evidence<'_>],
    candidate: &[Evidence<'_>],
) -> Result<Vec<String>, GateError> {
    let policy_doc = serde_json::to_value(&decision.policy)?;
    let mut mismatches = Vec::new();

    let policy_sha = hex::encode(merkle::sha256(&jcs::canonical_bytes(&policy_doc)?));
    if policy_sha != decision.policy_sha256 {
        mismatches.push("policy_sha256 does not match the embedded policy".into());
    }

    let policy = parse_policy(&policy_doc)?;
    let base = summarize_side(&decision.baseline.label, baseline, &policy)?;
    let cand = summarize_side(&decision.candidate.label, candidate, &policy)?;

    let canon = |v: &Value| jcs::canonicalize(v).unwrap_or_default();
    if canon(&serde_json::to_value(&base)?) != canon(&serde_json::to_value(&decision.baseline)?) {
        mismatches.push("baseline summary does not reproduce from the supplied evidence".into());
    }
    if canon(&serde_json::to_value(&cand)?) != canon(&serde_json::to_value(&decision.candidate)?) {
        mismatches.push("candidate summary does not reproduce from the supplied evidence".into());
    }

    let mut deltas = BTreeMap::new();
    for (k, cs) in &cand.metrics {
        if let Some(bs) = base.metrics.get(k) {
            deltas.insert(k.clone(), cs.mean - bs.mean);
        }
    }
    if canon(&serde_json::to_value(&deltas)?) != canon(&serde_json::to_value(&decision.deltas)?) {
        mismatches.push("deltas do not reproduce".into());
    }

    let (verdict, reasons) = apply_policy(&policy, &base, &cand);
    if verdict != decision.verdict {
        mismatches.push(format!(
            "verdict does not reproduce: evidence + policy say {verdict:?}, document says {:?}",
            decision.verdict
        ));
    }
    if reasons != decision.reasons {
        mismatches.push("reasons do not reproduce".into());
    }
    Ok(mismatches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Event, GENESIS_PREV};
    use crate::keys::Keypair;
    use crate::manifest::build_and_sign;
    use crate::verify::analyze_episode_bytes;
    use serde_json::json;

    fn episode_with_metrics(id: &str, success: bool, cost: f64) -> Vec<u8> {
        let mut out = String::new();
        let mut prev = GENESIS_PREV.to_string();
        let push = |seq: u64, ty: &str, body: Value, prev: &mut String, out: &mut String| {
            let e = Event {
                v: 1,
                seq,
                ts: format!("2026-07-11T04:00:{:02}.000Z", seq),
                pts: None,
                event_type: ty.into(),
                prev: prev.clone(),
                body,
            };
            let line = e.canonical_line().unwrap();
            *prev = crate::event::entry_hash_hex(&line);
            out.push_str(&line);
            out.push('\n');
        };
        push(0, "episode_start", json!({"episode_id": id}), &mut prev, &mut out);
        push(1, "tool_call", json!({"tool": "work"}), &mut prev, &mut out);
        push(
            2,
            "episode_end",
            json!({"status": if success {"success"} else {"failure"},
                   "outcome": {"metrics": {"success": success, "cost_usd": cost}}}),
            &mut prev,
            &mut out,
        );
        out.into_bytes()
    }

    fn policy_doc() -> Value {
        json!({
            "v": 1,
            "kind": "gate_policy",
            "primary": {"metric": "success", "better": "higher", "min_delta": 0.15, "min_samples": 3},
            "guardrails": [{"metric": "cost_usd", "better": "lower", "max_regress": 0.05}]
        })
    }

    struct Owned {
        analyses: Vec<Analysis>,
        docs: Vec<Value>,
        manifests: Vec<Manifest>,
    }

    fn build_side(specs: &[(&str, bool, f64)], kp: &Keypair) -> Owned {
        let mut o = Owned { analyses: vec![], docs: vec![], manifests: vec![] };
        for (id, s, c) in specs {
            let bytes = episode_with_metrics(id, *s, *c);
            let a = analyze_episode_bytes(&bytes);
            assert!(!a.has_errors());
            let m = build_and_sign(&a, kp).unwrap();
            o.docs.push(serde_json::to_value(&m).unwrap());
            o.manifests.push(m);
            o.analyses.push(a);
        }
        o
    }

    fn evidence(o: &Owned) -> Vec<Evidence<'_>> {
        (0..o.analyses.len())
            .map(|i| Evidence {
                analysis: &o.analyses[i],
                manifest_doc: &o.docs[i],
                manifest: &o.manifests[i],
            })
            .collect()
    }

    #[test]
    fn improved_verdict_and_reproducibility() {
        let kp = Keypair::generate().unwrap();
        let base = build_side(
            &[("ep_B1", true, 0.02), ("ep_B2", false, 0.02), ("ep_B3", true, 0.021), ("ep_B4", false, 0.02), ("ep_B5", true, 0.02)],
            &kp,
        );
        let cand = build_side(
            &[("ep_C1", true, 0.019), ("ep_C2", true, 0.02), ("ep_C3", true, 0.018), ("ep_C4", true, 0.02), ("ep_C5", true, 0.019)],
            &kp,
        );
        let d = decide_and_sign(&policy_doc(), &evidence(&base), &evidence(&cand), "baseline", "candidate", &kp).unwrap();
        assert_eq!(d.verdict, "improved", "reasons: {:?}", d.reasons);
        assert_eq!(d.baseline.metrics["success"].n, 5);
        assert!((d.deltas["success"] - 0.4).abs() < 1e-12);

        // signature verifies
        let doc = serde_json::to_value(&d).unwrap();
        let check = crate::manifest::verify_signed_doc(&doc, keys::CTX_GATE_DECISION, None).unwrap();
        assert!(check.ok);

        // decision reproduces exactly from evidence
        let mismatches = recompute_and_diff(&d, &evidence(&base), &evidence(&cand)).unwrap();
        assert!(mismatches.is_empty(), "{mismatches:?}");

        // and fails to reproduce against swapped evidence
        let mismatches = recompute_and_diff(&d, &evidence(&cand), &evidence(&base)).unwrap();
        assert!(!mismatches.is_empty());
    }

    #[test]
    fn guardrail_blocks_cost_explosion() {
        let kp = Keypair::generate().unwrap();
        let base = build_side(&[("ep_B1", false, 0.02), ("ep_B2", true, 0.02), ("ep_B3", false, 0.02)], &kp);
        let cand = build_side(&[("ep_C1", true, 0.30), ("ep_C2", true, 0.31), ("ep_C3", true, 0.29)], &kp);
        let d = decide_and_sign(&policy_doc(), &evidence(&base), &evidence(&cand), "b", "c", &kp).unwrap();
        assert_eq!(d.verdict, "blocked_by_guardrail", "reasons: {:?}", d.reasons);
    }

    #[test]
    fn small_delta_is_inconclusive_and_drop_is_regressed() {
        let kp = Keypair::generate().unwrap();
        let base = build_side(&[("ep_B1", true, 0.02), ("ep_B2", true, 0.02), ("ep_B3", false, 0.02)], &kp);
        let cand_same = build_side(&[("ep_C1", true, 0.02), ("ep_C2", false, 0.02), ("ep_C3", true, 0.02)], &kp);
        let d = decide_and_sign(&policy_doc(), &evidence(&base), &evidence(&cand_same), "b", "c", &kp).unwrap();
        assert_eq!(d.verdict, "inconclusive");

        let cand_bad = build_side(&[("ep_D1", false, 0.02), ("ep_D2", false, 0.02), ("ep_D3", false, 0.02)], &kp);
        let d = decide_and_sign(&policy_doc(), &evidence(&base), &evidence(&cand_bad), "b", "c", &kp).unwrap();
        assert_eq!(d.verdict, "regressed");
    }

    #[test]
    fn min_samples_enforced() {
        let kp = Keypair::generate().unwrap();
        let base = build_side(&[("ep_B1", true, 0.02)], &kp);
        let cand = build_side(&[("ep_C1", true, 0.02)], &kp);
        let d = decide_and_sign(&policy_doc(), &evidence(&base), &evidence(&cand), "b", "c", &kp).unwrap();
        assert_eq!(d.verdict, "inconclusive");
        assert!(d.reasons[0].contains("insufficient samples"));
    }

    #[test]
    fn wilson_interval_sane() {
        let (l, h) = wilson95(8.0, 10.0);
        assert!(l > 0.4 && l < 0.6, "low {l}");
        assert!(h > 0.9 && h < 1.0, "high {h}");
    }
}
