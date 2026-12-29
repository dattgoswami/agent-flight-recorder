# FLIGHTREC v1 — Wire Format Specification

**Status:** v1 draft (implemented by `flightrec` 0.1.0). Precise enough to
build an independent verifier from this document alone; that is the point.
The words MUST / SHOULD / MAY are used as in RFC 2119.

## 1. Model

```
producer events            episode file                    evidence documents
(agent emits)              (canonical, chained)            (signed)

{"type":..,"body":..} ──▶  line 0  episode_start ──┐
{"type":..,"body":..} ──▶  line 1  tool_call     ──┤ SHA-256   ┌────────────────────┐
{"type":..,"body":..} ──▶  line 2  tool_result   ──┤ chain     │  episode manifest   │
        ...                line n  episode_end   ──┘           │  head, merkle_root, │
                            │                                  │  file_sha256, meta  │
                            └── RFC 6962 merkle tree ────────▶ │  + ed25519 signature│
                                (selective disclosure)         └────────────────────┘
                                                                    │
                          two runs of sealed episodes ──▶ gate decision (signed verdict)
                          chosen events + audit paths  ──▶ disclosure bundle
                          root + digests               ──▶ anchor statement
```

Five artifact kinds, all JSON:

| kind                | file convention        | canonical bytes matter? | signed? |
|---------------------|------------------------|--------------------------|---------|
| episode             | `*.frec` (JSON lines)  | yes — stored canonically | via manifest |
| `episode_manifest`  | `*.frec.manifest.json` | no — signature covers JCS | yes |
| `disclosure_bundle` | `*.bundle.json`        | no                       | via embedded manifest |
| `gate_decision`     | `gate.decision.json`   | no                       | yes |
| `anchor`            | —                      | no                       | no (it is what you publish) |

Episodes are **canonical at rest**: the stored bytes are the hashed bytes.
Signed *documents* (manifest, gate) are canonicalized at verification time, so
they survive pretty-printing and re-encoding.

## 2. Canonical JSON (RFC 8785 profile)

Everything hashed or signed is serialized with the JSON Canonicalization
Scheme (RFC 8785):

* Object members sorted by the UTF-16 code units of their unescaped keys.
  (This differs from UTF-8 byte order for keys containing supplementary-plane
  characters — implementations MUST sort on UTF-16 code units.)
* No insignificant whitespace.
* Strings: escape backspace, tab, LF, FF, CR as `\b \t \n \f \r`; escape `"`
  and `\`; other control characters below U+0020 as backslash-`u` plus four
  **lowercase** hex digits; everything else as literal UTF-8 (including `/`
  and non-ASCII).
* Numbers: ECMAScript `Number::toString` (shortest round-trip form; fixed
  notation for decimal exponents in (−7, 21], otherwise exponent notation
  with an explicit sign, e.g. `1e+30`, `1e-7`).

**Strict number profile (this spec, stricter than RFC 8785):**

* Integers outside ±(2^53 − 1) MUST be rejected, not approximated.
  Producers MUST carry big integers (chain IDs, wei amounts) as strings.
* NaN and Infinity MUST be rejected.
* Verifiers MUST parse decimal numbers with correctly-rounded
  (nearest-double) conversion. Fast, incorrectly-rounded float parsers
  produce different canonical bytes and break verification.
  (In Rust `serde_json`, this requires the `float_roundtrip` feature.)

Hashes and keys are lowercase hex. SHA-256 throughout. Signatures are Ed25519
(RFC 8032), 64 bytes, lowercase hex, verified in *strict* mode (reject
small-order keys and non-canonical scalars).

Timestamps are RFC 3339. Recorder-assigned timestamps are UTC with exactly
millisecond precision and a literal `Z` (`2026-07-11T03:47:12.412Z`).
Verifiers MUST accept any valid RFC 3339 in producer-supplied fields.

## 3. Episode file

UTF-8, LF line endings, one canonical JSON object per line, trailing newline
REQUIRED (its absence is a warning; the file digest covers exact bytes).

### 3.1 Event object

```
{"body":{...},"prev":"<64 hex>","pts":"...","seq":N,"ts":"...","type":"...","v":1}
```

| field  | req | meaning |
|--------|-----|---------|
| `v`    | yes | format version, `1` |
| `seq`  | yes | dense 0-based position; MUST equal the line index |
| `ts`   | yes | event timestamp (see §11 for whose clock) |
| `pts`  | no  | producer-claimed timestamp, preserved verbatim when the recorder stamps `ts` |
| `type` | yes | event type string |
| `prev` | yes | hex SHA-256 of the previous line's exact bytes (no newline); 64 zeros for `seq` 0 |
| `body` | yes | JSON object, type-specific |

Unknown top-level fields MUST NOT break verification (warn); they are covered
by the hashes regardless. `body` contents are free-form JSON within the §2
number profile.

### 3.2 Hash chain

```
entry_hash[i] = SHA-256(line_bytes[i])          (line without trailing newline)
event[i].prev = hex(entry_hash[i-1]),  event[0].prev = "00"*32
head          = hex(entry_hash[n-1])
```

An edit to any event invalidates the stored `prev` of its successor; a
re-computed suffix changes `head`; both are bound by the signed manifest.
Verifiers MUST report the first divergence point (that is where the edit is).

### 3.3 Structural rules

* Event 0 MUST be `episode_start`; its body MUST carry a string `episode_id`.
* At most one `episode_end`; nothing may follow it.
* A missing `episode_end` is a warning, not an error: a crashed process
  leaves a valid, sealable episode with status `unclosed`.
* Timestamps SHOULD be non-decreasing (violation is a warning — clocks skew).

### 3.4 Event types

`episode_start`, `episode_end`, `llm_call`, `llm_result`, `tool_call`,
`tool_result`, `user_message`, `agent_message`, `decision`, `metric`,
`annotation`, `error`, `system`. Unknown types warn, never fail.

Recommended body fields (informative):

| type | fields |
|------|--------|
| `episode_start` | `episode_id`, `agent{name,version}`, `model`, `task`, `meta{}`, `recorder{name,version,ts_source}` |
| `llm_call` | `model`, `input` (or a `content_ref`: `{sha256,bytes}`) |
| `llm_result` | `output`, `usage{input_tokens,output_tokens}`, `latency_ms`, `stop_reason` |
| `tool_call` | `tool`, `args` |
| `tool_result` | `tool`, `ok`, `result` \| `error`, `latency_ms` |
| `decision` | `kind`, `options`, `chosen`, `reason` |
| `episode_end` | `status`, `outcome{metrics{...}}` — metrics feed gates; booleans become proportions |

Large or sensitive payloads SHOULD be carried as content references
(`{"sha256": "...", "bytes": N}`) rather than inline.

## 4. Merkle tree (RFC 6962)

Over the same line bytes as the chain:

```
leaf[i]     = SHA-256(0x00 || line_bytes[i])
node(l, r)  = SHA-256(0x01 || l || r)
MTH([])     = SHA-256("")
MTH([x])    = leaf(x)
MTH(D[n])   = node(MTH(D[0:k]), MTH(D[k:n])),  k = largest power of two < n
```

Audit paths and inclusion-proof verification follow RFC 6962 §2.1.1 /
RFC 9162 §2.1.3.2. The chain gives O(1) streaming append integrity; the tree
gives O(log n) selective disclosure. Both roots live in the manifest.

## 5. Episode manifest

A JSON object with `kind: "episode_manifest"`, `v: 1`, and:

| field | meaning |
|-------|---------|
| `episode_id`, `started_at`, `ended_at`, `status` | identity and span (status from `episode_end`, else `unclosed`) |
| `event_count`, `counts{type: n}` | totals |
| `head` | chain head (§3.2) |
| `merkle_root` | RFC 6962 root (§4) |
| `file_sha256`, `file_size` | exact file bytes |
| `agent`, `model`, `task`, `meta`, `recorder` | lifted verbatim from the genesis body (optional) |
| `created_at` | seal time |
| `signer{alg,key_id,public_key}` | `alg: "ed25519"`, `key_id` = first 16 hex of SHA-256(public key bytes) |
| `signature` | hex Ed25519 signature |

### 5.1 Signing

```
payload   = "flightrec/v1/episode_manifest" LF || JCS(manifest without "signature")
signature = Ed25519-sign(payload)
```

The LF-terminated ASCII context prefix domain-separates flightrec signatures
from every other protocol and from each other (`flightrec/v1/gate_decision`
LF for gates). Verifiers MUST reconstruct the payload from the parsed
document — on-disk formatting is irrelevant.

### 5.2 Document digest

Wherever another document references a manifest (gate evidence, anchors):

```
manifest_sha256 = SHA-256(JCS(entire manifest document, signature included))
```

### 5.3 Verification

A verifier MUST: re-analyze the episode (§3 rules, canonical-form check per
line, chain, root, file digest) and compare every asserted manifest field;
verify the signature; check `key_id` is derived from `public_key`. Trust in
*who* signed comes only from obtaining the public key out of band — a
verifier using the embedded key MUST say it verified internal consistency
only.

## 6. Disclosure bundle

`kind: "disclosure_bundle"`, `v: 1`, `created_at`, `episode_id`, `tree_size`,
`merkle_root`, `manifest` (the full signed manifest, embedded verbatim), and
`events`: an array of `{seq, line, path[]}` where `line` is the exact
canonical episode line and `path` is the hex RFC 6962 audit path.

Verification: (1) manifest signature; (2) bundle header binds to the manifest
(`episode_id`, `tree_size` = `event_count`, `merkle_root`); (3) each `line`
is canonical, parses, and declares `seq` equal to its stated position;
(4) each leaf hash proves inclusion at index `seq` in a tree of `tree_size`
under `merkle_root`; (5) consecutively-numbered disclosed events MUST also
chain (`prev` linkage). Bundles need no signature of their own — anyone MAY
build one from a sealed episode; the proofs carry the authority.

## 7. Gate policy and decision

### 7.1 Policy (`kind: "gate_policy"`, `v: 1`)

```json
{
  "v": 1, "kind": "gate_policy",
  "primary":    {"metric": "success",  "better": "higher", "min_delta": 0.15, "min_samples": 5},
  "guardrails": [{"metric": "cost_usd", "better": "lower",  "max_regress": 0.005}]
}
```

Declared **before** looking at the numbers; the policy travels inside the
signed decision, hash-bound. There is no post-hoc metric shopping.

### 7.2 Metric extraction

From each episode's `episode_end.body.outcome.metrics`: booleans map to
1.0/0.0 (kind `boolean`), finite numbers pass through (kind `number`), other
values are ignored. Episodes lacking a metric are excluded from that metric's
statistics and counted in `missing`.

### 7.3 Statistics (deterministic)

Per side, episodes sorted by `episode_id`, summed in that order with IEEE 754
doubles: `n`, `mean`, `min`, `max`; sample standard deviation (n ≥ 2); for
all-boolean metrics the 95% Wilson score interval with
z = 1.959963984540054. Identical evidence MUST reproduce bit-identical
statistics.

### 7.4 Verdict

With `delta = candidate.mean − baseline.mean` on the primary metric and
`effective = delta` (or `−delta` when `better` is `"lower"`):

1. Metric missing on a side, or either `n < min_samples` → `inconclusive`.
2. `effective ≥ min_delta` → check guardrails: each guardrail's regression
   (`baseline.mean − candidate.mean` oriented by its own `better`) must be
   ≤ `max_regress`, and MUST be measurable on both sides; any violation →
   `blocked_by_guardrail`, else `improved`.
3. `effective ≤ −min_delta` → `regressed`.
4. Otherwise → `inconclusive`.

### 7.5 Decision document (`kind: "gate_decision"`, `v: 1`)

`created_at`, `policy` (embedded), `policy_sha256` = SHA-256(JCS(policy
document)), `baseline` and `candidate` side summaries (`label`,
`episode_count`, `episodes[]` of `{episode_id, manifest_sha256, head,
status}`, `metrics{}`, `missing{}`), `deltas{}`, `verdict`, `reasons[]`,
`signer`, `signature` (context `flightrec/v1/gate_decision` LF).

Verification MUST: verify the signature; verify every referenced episode
end-to-end; require the supplied evidence sets to equal the referenced sets
exactly (by `manifest_sha256`); recompute statistics, deltas, verdict, and
reasons and require equality (compare via JCS bytes). A gate decision that
does not reproduce from its evidence is invalid, whatever its signature says.

## 8. Key and anchor documents

Keypair file (`kind: "flightrec_keypair"`): hex `secret_key` (32-byte
Ed25519 seed), `public_key`, `key_id`, mode 0600. Public file
(`kind: "flightrec_public_key"`) is the same minus the seed — this is what
you hand verifiers, out of band.

Anchor (`kind: "anchor"`): `{episode_id, manifest_sha256, merkle_root, head,
event_count, file_sha256, created_at}` — publish anywhere hard to rewrite
(git tag, transparency log, newspaper). Existence of the anchor at time T
proves the sealed episode existed unmodified at T.

## 9. Producer protocol

What an agent (or SDK) writes to the recorder, one JSON object per line:

```
{"type": "<event type>", "body": {...}, "ts": "<RFC 3339, optional>"}
```

Keys beyond these three are rejected. The recorder assigns `v`, `seq`,
`prev`, and `ts` (producer `ts`, if present, is preserved as `pts`). With
`--ts-from-events` (importing historical logs) the producer `ts` becomes the
event `ts` — REQUIRED on every event then — and the genesis records
`ts_source: "producer"`. Producers MUST NOT emit `episode_start` (the
recorder writes it). A malformed producer line aborts capture *into* the
episode: the recorder appends an `error` event and an `episode_end` with
status `recorder_error` — the failure itself becomes signed evidence.

## 10. Verifier requirements (summary)

A conforming verifier MUST check, and report individually:

1. UTF-8, LF framing, no empty lines, trailing newline (warn).
2. Every line parses and equals its own JCS canonicalization byte-for-byte.
3. Schema: required fields, `v` = 1, `body` is an object, dense `seq`.
4. Chain: every `prev` matches, genesis prev is zeros; report first break.
5. Structure: genesis / single end / nothing after end; timestamp sanity.
6. Manifest: every asserted field vs. recomputation; signature (strict
   Ed25519, domain prefix); `key_id` derivation; embedded-vs-external key
   provenance stated in the result.
7. Exit non-zero on any error finding.

## 11. Worked example (normative test vector)

Signing key: the RFC 8032 §7.1 TEST 1 keypair
(seed `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`,
public `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`,
so `key_id` = `21fe31dfa154a261`).

Episode file (4 lines, LF-terminated, shown verbatim):

```
{"body":{"agent":{"name":"spec-bot"},"episode_id":"ep_SPECVECTOR","recorder":{"name":"flightrec","ts_source":"producer","version":"0.1.0"}},"prev":"0000000000000000000000000000000000000000000000000000000000000000","seq":0,"ts":"2026-07-11T03:47:00.000Z","type":"episode_start","v":1}
{"body":{"args":{},"tool":"ping"},"prev":"f2769e037985ccc7f2942a3f352a8d4fb1e49df06536c47a44394b0d64433dbe","seq":1,"ts":"2026-07-11T03:47:00.000Z","type":"tool_call","v":1}
{"body":{"ok":true,"result":"pong","tool":"ping"},"prev":"d33ad123745c82cfb56d6ab7f194b1ed2063e0e57f1c5ee32e227a025abb9c9d","seq":2,"ts":"2026-07-11T03:47:00.250Z","type":"tool_result","v":1}
{"body":{"outcome":{"metrics":{"success":true}},"status":"success"},"prev":"bfbf0ca18ca5eaf4fc3d1466f58848f4e044768c611bbf0bcca916ec598542b5","seq":3,"ts":"2026-07-11T03:47:01.000Z","type":"episode_end","v":1}
```

Entry hashes (SHA-256 of each line, = the next line's `prev`):

```
entry[0] = f2769e037985ccc7f2942a3f352a8d4fb1e49df06536c47a44394b0d64433dbe
entry[1] = d33ad123745c82cfb56d6ab7f194b1ed2063e0e57f1c5ee32e227a025abb9c9d
entry[2] = bfbf0ca18ca5eaf4fc3d1466f58848f4e044768c611bbf0bcca916ec598542b5
entry[3] = 1694792d701a4882f54250bf4c281207c5e8b8752ff0a4d7b8adfe443f3b1099   (= head)
```

Merkle tree:

```
leaf[0]   = b4f678348d8a172227d60ab34809a3c5313c5254418cabe5d5e7730309713041
leaf[1]   = 06edc342d2fb9dde3871d339e3d7cf170a8334f3fa3b0241a692ee045b6813e3
leaf[2]   = 43451e4f424d95348c9f3af0c265ca883d3440ee8544b7a65b20fd46d90ab6c3
leaf[3]   = 0e13581521b5c7d12bc5681f3c855739bf771b3e77340a569c4d80b1d91c75bf
node(0,1) = 090f9b12ef2d3c4022876f21762545790523efceb15895288a23470753e10342
node(2,3) = 8863a37deb0807c8689ad0f6e8b8a2376f10fa6bd728f0a5cda628b361a5a4bd
root      = 03b750cb20cc3d832411abfe0d771b9446edc16afc5269ccf1fa22dd2e4d471d
```

File digest: `file_sha256 =
2f79ab32a89128dbe5eb2b2ee5aac5623e78f9e52ea7ff5ed711db3d4f257fa2`,
`file_size = 860`.

Manifest (created_at `2026-07-11T08:05:29.173Z`) signs to:

```
signature = 4b8c6cb899c6b59d63bf4275e5656552cc7785b77dc00c1c7cec55169fee88de
            a35563bea999603f9673804bf46269c44b7aaecab502b33b622ee3bf6c07fc01
```

over `"flightrec/v1/episode_manifest" LF` + the JCS of the manifest fields
(`agent`, `counts` {episode_end 1, episode_start 1, tool_call 1, tool_result
1}, `created_at`, `ended_at`, `episode_id`, `event_count` 4, `file_sha256`,
`file_size` 860, `head`, `kind`, `merkle_root`, `recorder`, `signer`,
`started_at`, `status`, `v` 1 — sorted per §2) with `signature` absent.

An independent implementation that reproduces these hashes and accepts this
signature conforms to the core of this spec.

External vectors implementations SHOULD also pass: the RFC 8785 §3.2.3
canonicalization example; ECMAScript number serialization edge cases
(`1e+21` boundary, `0.000001` vs `1e-7`, negative zero → `0`,
`5e-324`); RFC 6962 empty-tree and single-empty-leaf hashes and the 8-leaf
test tree (root `5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328`);
RFC 8032 §7.1 TEST 1.

## 12. Forward compatibility

Unknown event types and unknown top-level fields are warnings, never errors —
they are hash-covered regardless. Any change to canonicalization, hashing,
chaining, tree construction, or signing contexts is a new major version
(`v: 2`, new context prefixes). Verifiers MUST refuse versions they do not
speak, loudly.
