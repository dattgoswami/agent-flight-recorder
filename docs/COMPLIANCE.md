# Compliance Mapping — where signed agent evidence fits

Informational, not legal advice. This maps flightrec artifacts to the
obligations that are creating budget for agent evidence today. The general
pattern: regulations demand *logging, retention, and demonstrability*;
flightrec upgrades "we have logs" to "we have logs nobody — including us —
could have quietly rewritten."

## EU AI Act (Regulation (EU) 2024/1689)

| obligation | what it asks | what flightrec contributes |
|------------|--------------|----------------------------|
| **Art. 12 — Record-keeping** | High-risk AI systems must technically allow automatic recording of events (logs) over their lifetime, enabling traceability of the system's functioning | Episodes *are* the event record: every model call, tool call, decision point, timestamped and ordered, in a documented open format |
| **Art. 19 / Art. 26(6) — Log retention** | Providers and deployers must keep the automatically generated logs (baseline: at least six months) | Sealed episodes are retention-friendly: self-contained files whose integrity at audit time is provable, not asserted; anchors prove they existed during the retention window |
| **Art. 72 — Post-market monitoring** | Providers must systematically collect and analyse data on system performance in the field | Gate decisions are exactly this, in signed form: declared policy, field evidence, recomputable verdicts across versions |
| **Art. 73 — Serious-incident reporting** | Report serious incidents with sufficient information; authorities investigate | Disclosure bundles hand an authority the incident events with cryptographic position proofs, without over-disclosing unrelated user data — minimization and evidentiary weight in one artifact |
| **Art. 11 / Annex IV — Technical documentation** | Description of monitoring, functioning, and control measures | SPEC.md + THREAT-MODEL.md are drop-in annex material for the logging subsystem |

## Adjacent frameworks

* **ISO/IEC 42001 (AI management systems):** clauses on AI system logging,
  performance evaluation, and continual improvement — gate decisions give the
  improvement loop an audit trail with teeth.
* **SOC 2 (Change Management / Processing Integrity):** "how do you know the
  new agent version is better and who approved it?" — a signed gate decision
  bound to sealed staging evidence is a control artifact, not a slide.
* **NIST AI RMF (MEASURE / MANAGE):** documented, reproducible measurement
  of AI system behavior across versions.
* **Financial-services outsourcing / DORA-style audits:** when the vendor's
  agent acts on your customers, "can you produce the record and prove it
  wasn't edited" is the first question; disclosure bundles answer without
  turning over the vendor's whole log estate.

## The honest boundary

flightrec proves *record integrity, attribution of the seal, and
recomputability of improvement claims*. It does not by itself make a system
compliant: capture completeness (are you recording the right events?),
retention policy, access control, and lawful processing of the *content*
remain your obligations. See THREAT-MODEL.md — especially non-claim 1:
evidence is only as honest as the process that emitted it, so put the
recorder at a trust boundary you control.
