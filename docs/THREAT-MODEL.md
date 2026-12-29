# Threat Model — what a flightrec artifact proves, and what it does not

Evidence tools die by overclaiming. This document draws the line precisely.
Read it before citing a flightrec artifact in any dispute.

## 1. The claims

A **verified episode** (episode + manifest + out-of-band public key) proves:

1. **Integrity since sealing.** Not one byte of the episode has changed since
   the manifest was signed. Any edit, insertion, deletion, reordering, or
   truncation is detected, and the first divergent event is pinpointed.
2. **Attribution of the seal.** The holder of the signing key vouched for
   exactly this content at seal time. (With only the *embedded* key, you have
   internal consistency — a self-signed document — not attribution. The CLI
   says which one you have.)
3. **Completeness of the record between its endpoints.** The dense `seq` and
   hash chain leave nowhere to hide a removed or injected event.

A **disclosure bundle** proves the disclosed events sat at their stated
positions in that sealed episode — without revealing anything else.

A **verified gate decision** proves: given exactly these sealed episodes and
this pre-declared policy, the statistics and the verdict are what the
document says — anyone can and must be able to recompute them bit-for-bit.

An **anchor**, published at time T in a venue the signer cannot rewrite,
upgrades "since sealing" to "since T" against everyone including the signer.

## 2. The non-claims

1. **Truth at capture.** The recorder writes what the producer emits. A
   compromised or dishonest harness can emit fiction, and flightrec will
   faithfully seal the fiction. Garbage in, signed garbage out.
   *Mitigations:* run the recorder outside the agent process (wrap mode);
   record raw tool-boundary traffic rather than agent self-reports where
   possible; anchor early and often (shrinks the fabrication window);
   corroborate with counterparty receipts (the other side's flight recorder).
   *Future:* witness co-signing at capture time.
2. **Timestamp accuracy.** `ts` is a claim by whoever held the clock
   (`recorder` or `producer` — the genesis says which; imported events keep
   both). Anchoring bounds it from above; nothing bounds it from below.
3. **Semantic quality.** "Verified" means the record is intact and signed,
   not that the agent behaved well. The 03:47 incident in the demo verifies
   perfectly — that is exactly why it is damning.
4. **Confidentiality.** Episodes are plaintext evidence. Encrypt at rest and
   in transit yourself. Use content references (`{sha256, bytes}`) to keep
   payloads out of episodes entirely while staying committed to them.
5. **Statistical causality.** A gate verdict states that declared metrics
   moved past declared thresholds on this evidence — not that the change
   caused it, and not significance beyond the declared decision rule. Wilson
   intervals are reported for calibration, not as the decision rule.

## 3. Adversary analysis

| adversary | attack | outcome |
|-----------|--------|---------|
| Third party with file access | edit / insert / delete / reorder events | chain break at the edit point; merkle root, file digest, and count mismatches; verification fails with the seq pinpointed |
| Same | truncate the tail | head mismatch vs. manifest; count mismatch |
| Same | replace the whole episode | file digest + merkle root mismatch; cannot re-sign without the key |
| Same | re-canonicalize / reformat bytes | canonical-form check and file digest fail |
| Same | swap manifests between episodes | episode_id, digests all mismatch |
| Discloser | misattribute an event's position in a bundle | inclusion proof fails (index is bound into the path) |
| Same | pass off an event from a different episode | proof fails against the signed root |
| Gate operator | cherry-pick evidence after the fact | verify-gate requires the supplied evidence set to equal the referenced set exactly (content-addressed); omissions and additions are named |
| Same | tweak policy after seeing results | policy is embedded and hash-bound inside the signed decision |
| **Key holder (the signer)** | re-record history and re-sign | undetectable by signature alone — this is what anchors are for; anchor at seal time, publish the anchor where you cannot rewrite it |
| Key thief | sign fresh forgeries | rotate keys; anchors dated before the compromise bound the damage; keep seal-time anchoring routine so unanchored manifests are suspicious |
| Producer (the agent harness) | lie in the events | out of scope at capture (see non-claim 1) |

## 4. Cryptographic choices

* **SHA-256** everywhere; RFC 6962 domain separation between leaves (0x00)
  and nodes (0x01) kills second-preimage-by-node tricks.
* **Ed25519 with `verify_strict`** — rejects small-order keys and signature
  malleability; `key_id` is derived from the key, never asserted.
* **LF-terminated ASCII context prefixes** domain-separate manifest and gate
  signatures from each other and from any other protocol reusing the key.
* **RFC 8785 canonicalization** is the single byte-encoding for everything
  hashed or signed. Two implementation traps are called out in the spec:
  UTF-16 key ordering, and correctly-rounded float parsing (`serde_json`
  needs `float_roundtrip`; default parsing is off by one ULP on the RFC's
  own test number — enough to break every downstream hash).

## 5. Key custody

Generate per-deployment keys (`flightrec keygen`), file mode 0600, never in
version control. Distribute only the `.pub.json`. Rotation is cheap: new key,
new episodes; old evidence stays verifiable under the old public key. For
organizational signing, put the seed in your KMS/HSM workflow and treat the
manifest-signing step as a release ceremony. `key_id` (16 hex chars) is a
convenience label, not a security boundary — trust decisions use the full
public key, obtained out of band.

## 6. Operational guidance

* **Seal at the boundary.** Seal (and ideally anchor) as soon as an episode
  closes; the gap between capture and seal is the trust gap.
* **Crashes are evidence.** An unclosed episode seals with status
  `unclosed`; a malformed producer stream is recorded *into* the episode as
  `recorder_error` and sealed. Do not "clean up" failures — they are usually
  the episodes that matter.
* **Disclose minimally.** Default to bundles, not whole episodes. The
  Merkle tree exists so opposing counsel gets events 5, 8–10 and cryptographic
  certainty — not your customer's entire session.
* **Field-level redaction is future work** (v2: per-field salted
  commitments). Today the unit of disclosure is the event; design event
  bodies accordingly (one secret per event beats ten).
