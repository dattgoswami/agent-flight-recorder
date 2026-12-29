#!/usr/bin/env bash
# The Agent Flight Recorder — full demo.
#
#   1. Generate a signing identity
#   2. Record + seal two runs of refund-bot (baseline v1.4.0 vs candidate v1.5.0-rc1)
#   3. Verify an episode
#   4. Gate: signed, recomputable proof the candidate got better
#   5. The locked-room mystery: what did the agent do at 03:47 — and prove it
#   6. Tamper with evidence and watch it burn
#   7. Anchor statement for public timestamping
#
# Everything lands in ./demo-out. Requires: cargo, python3, bash.

set -euo pipefail
cd "$(dirname "$0")"

echo "==> building flightrec (release)"
cargo build --release -q
BIN=target/release/flightrec
OUT=demo-out
rm -rf "$OUT"
mkdir -p "$OUT/runs/baseline" "$OUT/runs/candidate"

banner() { printf '\n\033[1m════ %s ════\033[0m\n\n' "$*"; }

banner "1. signing identity"
"$BIN" keygen -o "$OUT/signer.key.json"

banner "2. record + seal: baseline run (refund-bot v1.4.0, 5 tickets)"
for t in 1 2 3 4 5; do
  "$BIN" record -o "$OUT/runs/baseline/t$t.frec" \
    --agent refund-bot --agent-version 1.4.0 --model claude-haiku-4-5 \
    --task "resolve ticket #$t" --meta env=staging --meta run=baseline \
    --seal --key "$OUT/signer.key.json" \
    -- python3 examples/support_agent.py --ticket "$t" --quality poor \
    2>/dev/null | grep -E "sealed|events" || true
done
echo "baseline: 5 episodes sealed"

banner "2b. record + seal: candidate run (refund-bot v1.5.0-rc1, same 5 tickets)"
for t in 1 2 3 4 5; do
  "$BIN" record -o "$OUT/runs/candidate/t$t.frec" \
    --agent refund-bot --agent-version 1.5.0-rc1 --model claude-sonnet-5 \
    --task "resolve ticket #$t" --meta env=staging --meta run=candidate \
    --seal --key "$OUT/signer.key.json" \
    -- python3 examples/support_agent.py --ticket "$t" --quality good \
    2>/dev/null | grep -E "sealed|events" || true
done
echo "candidate: 5 episodes sealed"

banner "3. verify one sealed episode (out-of-band public key)"
"$BIN" verify "$OUT/runs/baseline/t3.frec" --pubkey "$OUT/signer.pub.json"

banner "4. gate: did v1.5.0-rc1 actually get better?"
"$BIN" gate \
  --baseline "$OUT/runs/baseline" --candidate "$OUT/runs/candidate" \
  --policy examples/policy.json --key "$OUT/signer.key.json" \
  --label-baseline "refund-bot@1.4.0" --label-candidate "refund-bot@1.5.0-rc1" \
  -o "$OUT/gate.decision.json"

banner "4b. anyone can recompute the verdict from the evidence"
"$BIN" verify-gate "$OUT/gate.decision.json" \
  --baseline "$OUT/runs/baseline" --candidate "$OUT/runs/candidate" \
  --pubkey "$OUT/signer.pub.json"

banner "5. the incident: import last night's episode (producer timestamps)"
"$BIN" record -o "$OUT/incident.frec" \
  --agent refund-bot --agent-version 1.4.0 --model claude-haiku-4-5 \
  --task "ticket #8841" --meta env=prod --meta shift=overnight \
  --ts-from-events --seal --key "$OUT/signer.key.json" \
  < examples/incident.events.jsonl

banner "5b. what did the agent do at 03:47?"
"$BIN" replay "$OUT/incident.frec" --pubkey "$OUT/signer.pub.json" --at 03:47

banner "5c. the smoking gun in full (the injected tool result)"
"$BIN" replay "$OUT/incident.frec" --pubkey "$OUT/signer.pub.json" --seq 5 --full

banner "5d. prove exactly those events to a third party (selective disclosure)"
"$BIN" prove "$OUT/incident.frec" --seq 5,8-10 -o "$OUT/incident.bundle.json"
echo
"$BIN" verify-bundle "$OUT/incident.bundle.json" --pubkey "$OUT/signer.pub.json" | head -20

banner "6. tamper with the evidence — shave the refund from \$4200 to \$42"
cp "$OUT/incident.frec.manifest.json" "$OUT/incident-doctored.frec.manifest.json"
sed 's/"amount":4200/"amount":42/g' "$OUT/incident.frec" > "$OUT/incident-doctored.frec"
"$BIN" verify "$OUT/incident-doctored.frec" \
  --manifest "$OUT/incident-doctored.frec.manifest.json" \
  --pubkey "$OUT/signer.pub.json" || echo "(exit $? — the doctored episode is cryptographically dead)"

banner "7. anchor statement (publish anywhere immutable-ish)"
"$BIN" anchor "$OUT/incident.frec.manifest.json" 2>/dev/null

printf '\n\033[1mdemo complete — artifacts in %s\033[0m\n' "$OUT"
