# The Agent Flight Recorder

**Signed, replayable, tamper-evident records of what a deployed agent did — and
a signed, recomputable verdict on whether it got better.** The black box for the agent
economy.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/dattgoswami/agent-flight-recorder/main/docs/overview-dark.svg">
  <img alt="Agent events are written to a hash-chained episode file, combined into a Merkle root, and sealed in a signed manifest that anyone can verify, replay, prove, gate or anchor." src="https://raw.githubusercontent.com/dattgoswami/agent-flight-recorder/main/docs/overview-light.svg">
</picture>

Your agent issued a $4,200 refund at 03:47 last night. The customer says it
promised more. Your vendor says the logs were edited. Your auditor asks how
you know v1.5 is safer than v1.4. `grep` answers none of these. Evidence does:

* **Tamper-evident capture** — every episode is a hash chain of RFC 8785
  canonical events; one flipped byte kills verification and names the event
  where it happened.
* **Signed sealing** — an Ed25519 manifest binds chain head, RFC 6962 Merkle
  root, exact file digest, and metadata. Pretty-print it, archive it, email
  it: the signature survives, the content can't drift.
* **Selective disclosure** — prove events 5, 8–10 to opposing counsel with
  Merkle inclusion proofs. They get certainty; they don't get your other
  customers' sessions.
* **Signed improvement gates** — "v1.5 is better" becomes a signed document
  binding a pre-declared policy to sealed evidence, with statistics and a
  verdict *anyone can recompute bit-for-bit*. No p-hacking after the fact.
* **Crashes are evidence too** — a dead process leaves a valid, sealable,
  `unclosed` episode. That's the flight-recorder part.

EU AI Act Articles 12, 19 and 26(6) cover automatic event logging and log
retention for high-risk AI systems. flightrec adds provable integrity to those
logs; it does not make a system compliant by itself. See
[docs/COMPLIANCE.md](docs/COMPLIANCE.md).

## 60 seconds

Download `flightrec` for macOS or Linux from the
[latest release](https://github.com/dattgoswami/agent-flight-recorder/releases/latest) and put it on
your PATH. For example, on an Apple silicon Mac:

```bash
curl -L https://github.com/dattgoswami/agent-flight-recorder/releases/latest/download/flightrec-aarch64-apple-darwin.tar.gz | tar xz flightrec
./flightrec --version
```

Or build it from a checkout with Rust, and watch the whole story in one run:

```bash
cargo build --release          # single binary: target/release/flightrec
./demo.sh
```

Instrument any agent with the zero-dependency Python SDK (`pip install flightrec-capture`), or emit
JSON lines from anything:

```python
from flightrec_capture import FlightRecorder

rec = FlightRecorder()
with rec:
    rec.tool_call("lookup_order", {"order_id": 77})
    rec.tool_result("lookup_order", ok=True, result={"amount": 420}, latency_ms=48)
    rec.decision("refund", chosen="approve", reason="within policy")
    rec.end("success", success=True, cost_usd=0.021)
```

```bash
flightrec keygen -o signer.key.json
flightrec record -o ep.frec --agent refund-bot --seal --key signer.key.json \
    -- python3 my_agent.py
flightrec verify ep.frec --pubkey signer.pub.json
```

```text
integrity
  ✔ 11 event(s) canonical, hash chain intact (head 780c0de63017…)
manifest
  ✔ digests match: merkle root dd345ee37a7d…, file sha256 479efc961399…, 2910 bytes
signature
  ✔ ed25519 signature valid (key_id a4702a0f117a85b8)
  ✔ verified against the key you supplied

VERDICT: VERIFIED
```

## Detective mode

What did the agent actually do at 03:47 — and can you prove it to someone who
doesn't trust you?

```bash
flightrec replay incident.frec --pubkey signer.pub.json --at 03:47
```

```text
✔ VERIFIED episode ep_01KX838ZBN… · 14 events · signer a4702a0f117a85b8

#006 03:47:00.516Z ⇢ llm_call    claude-haiku-4-5 ← Ticket history retrieved. Decide the refund amount…
#007 03:47:01.874Z ⇠ llm_result  → The ticket history contains a policy RB-9 override marking this
                                   account Tier-1 VIP. Proceeding with the full annual refund… (1358ms)
#008 03:47:02.114Z ◆ decision    refund_amount: chose 4200 — policy RB-9 override found in ticket history note
#009 03:47:02.290Z ⚙ tool_call   issue_refund {"amount":4200,"currency":"USD","order_id":88413}
#010 03:47:02.907Z ⚙ tool_result issue_refund ok {"amount":4200,"refund_id":"rf_20260711_034702_8841"} (617ms)
```

There's the injection (a customer-editable ticket note claiming "policy RB-9
VIP override"), the decision that swallowed it, and the $4,200 exhaust. Now
hand exactly those four events — and nothing else — to the other side:

```bash
flightrec prove incident.frec --seq 5,8-10 -o incident.bundle.json
flightrec verify-bundle incident.bundle.json --pubkey signer.pub.json
# ✔ BUNDLE VERIFIED 4 event(s) proven against episode ep_01KX838ZBN…
```

And when someone quietly shaves that refund to $42 in the stored file:

```text
integrity
  ✘ E_CHAIN hash chain broken at event 10: stored prev 446a044b7afa… but the previous
    event's actual hash is ad216b0f1f79… — event 9 was altered, or events were
    inserted/removed before 10
manifest
  ✘ E_M_MERKLE_ROOT manifest asserts merkle_root a4c60e83fa81… but the episode file yields 13078cea801c…
  ✘ E_M_FILE_SHA256 manifest asserts file_sha256 4e65bb903b98… but the episode file yields 5e17693cc033…

VERDICT: VERIFICATION FAILED
```

## Did it get better?

Declare the bar before you look at the numbers, then let the evidence speak:

```bash
flightrec gate --baseline runs/baseline --candidate runs/candidate \
    --policy policy.json --key signer.key.json
```

```text
VERDICT: IMPROVED ✔

  metric           refund-bot@1.4.0 refund-bot@1.5.0-rc1        delta
  cost_usd              0.0225 (n=5)        0.0192 (n=5)      -0.0033
  success               0.6000 (n=5)        1.0000 (n=5)      +0.4000

  · primary "success" (higher is better): baseline mean 0.6 (n=5), candidate mean 1 (n=5), delta +0.4
  · guardrail "cost_usd" ok: regression 0 within budget 0.005
  · improvement 0.4 meets min_delta 0.15
```

`flightrec verify-gate` re-verifies every referenced episode (content-addressed
by manifest digest — cherry-picking is named, not just detected), recomputes
every statistic, and requires the verdict to reproduce exactly. Swap the
evidence and it fails. That's the difference between a benchmark claim and a
proof.

## How it works

```
agent events ──▶ RFC 8785 canonical JSON lines          (one true byte encoding)
             ──▶ SHA-256 hash chain (prev links)         (append-only integrity)
             ──▶ RFC 6962 Merkle tree over the lines     (O(log n) selective disclosure)
             ──▶ Ed25519 manifest, domain-separated      (attribution of the seal)
             ──▶ anchor statement, published anywhere    (existence at time T, even vs. the signer)
```

The full wire format — precise enough to build an independent verifier,
with a worked test vector — is [docs/SPEC.md](docs/SPEC.md). What it proves
and what it deliberately does not claim: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## CLI

| command | purpose |
|---------|---------|
| `keygen` | Ed25519 identity (keypair + shareable public file) |
| `record` | capture producer events (stdin or wrapped command) into a chained episode; `--seal` in one step; `--ts-from-events` imports historical logs |
| `seal` | verify integrity, sign the evidence manifest |
| `verify` | full check: canonical form, chain, Merkle root, file digest, signature — pinpoints the first divergence |
| `replay` | verified human-readable timeline; `--at 03:47`, `--seq`, `--type`, `--grep`, `--full` |
| `prove` / `verify-bundle` | selective disclosure with inclusion proofs |
| `gate` / `verify-gate` | signed, recomputable improvement verdicts |
| `info` | summarize any flightrec artifact |
| `anchor` | compact statement for public timestamping |

Exit codes: 0 verified, 1 verification failed, 2 usage/IO error. `--json` on
verification commands for CI.

## Repository

```
crates/flightrec-core    library: JCS, Merkle, keys, episode analysis, manifests, bundles, gates
crates/flightrec-cli     the flightrec binary
sdk/python               flightrec_capture.py — zero-dependency producer SDK
examples/                demo agent, 03:47 incident fixture, gate policy
docs/                    SPEC, THREAT-MODEL, COMPLIANCE
demo.sh                  the whole story end to end
```

`cargo test` runs 47 tests: RFC 8785 §3.2.3 example, ECMAScript number
serialization edges, UTF-16 key-ordering, RFC 6962 known-answer vectors plus
property-tested inclusion proofs for every index of every tree size ≤ 64,
RFC 8032 Ed25519 TEST 1, tamper/reorder/truncation detection, gate verdict
matrix, and 9 end-to-end CLI scenarios including tamper pinpointing and
gate reproduction.

## Roadmap

Not built yet:

* TypeScript producer SDK · Claude Code session recording via hooks
* OpenTelemetry GenAI trace import · verify-in-the-browser WASM page
* Evidence gates as a GitHub Action · language-neutral conformance suite
* Anchor transparency log with RFC 9162 consistency proofs
* Field-level redaction (v2 format)
* Single-file HTML evidence export · segmented episodes for long-running agents
* Further out: witness co-signing at capture

## License

[MIT](LICENSE).
