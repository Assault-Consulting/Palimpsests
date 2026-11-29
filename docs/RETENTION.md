# Retention, archival, and pruning

Operational guidance for keeping a PALA-1 audit log over the retention
period a deployment is subject to — how much it costs to store, how to
archive and prune without losing verifiability, and where raw-payload
retention is a deployer policy rather than a property of the log.

**Claim form.** Palimpsests writes and verifies the log; the *retention
period* and *raw-payload policy* are the deployer's, set by the
obligations the deployed system is under (e.g. the six-month minimum of
EU AI Act Article 26(6)). This is operational guidance, not legal
advice.

**Provenance.** Storage and resume figures are measured, not estimated —
from `results/audit-overhead-footprint-v0.7.0.md` (v0.7.0, `7940dc3`,
Arc iGPU). Verify against your own deployment's kind mix.

---

## 1. Storage cost (measured)

The log is small. Footprint is deterministic per record kind (measured
from the encoder), so storage is a function of the *kind mix*, not a
single average:

| Kind | bytes/record |
|---|---|
| GENESIS / BOOT / SPAN_END | 156 (fixed header only) |
| MODEL_UNLOAD | 179 |
| SPAN_START | 173 |
| PREFIX_WARM / PREFIX_COPY | 183 |
| SAFETY (guard) | 186 |
| ANCHOR | 192 |
| KV_SAVE / KV_RESTORE | 210 |
| EVENT + origin (MODEL_LOAD) | 251 |

For a realistic agentic session the **weighted mean is ≈ 181 B/record**,
about **8.5 KB per full session** (~47 records: model load, 8 sub-sessions
with spans and KV operations, a guard refusal, an anchor). Cross-checked
against the on-disk session file: 182.6 B/record, agreeing to ~1 %.

**Sizing rule.** `storage ≈ records × (your weighted B/record)`. Use the
per-kind table against your own mix rather than the flat 181 B — a chain
that emits many `KV_*` or `AGGREGATE` records, or large `EVT_DETAIL`
strings, runs heavier; a mostly-lifecycle chain runs lighter.

**Illustrative scenarios** (181 B/record; your mix will differ):

| Sessions/day | Records/day | Per day | Per 6 months |
|---|---|---|---|
| 1 000 | ~47 k | ~8.5 MB | ~1.5 GB |
| 10 000 | ~470 k | ~85 MB | ~15 GB |
| 100 000 | ~4.7 M | ~850 MB | ~155 GB |

At any realistic scale the six-month retention duty is **not a storage
problem** — it is a chain-management problem (§3, §4).

## 2. Six-month retention (Article 26(6))

The log is append-only and its segments are self-verifying, so meeting a
minimum retention period is a matter of *not deleting* the archived
segments, not of special machinery. Storage is modest (§1); the real
questions are archival granularity (§3) and how large a single live
chain is allowed to grow before resume cost bites (§4).

## 3. Archival and pruning

Segment boundaries are invisible to the chain (spec §2.4): a `BOOT`
record links to the previous boot's head, so a log is a sequence of
segments that verify as one chain. This gives clean archival units.

- **Whole-segment archival preserves verifiability.** Verification
  consumes the file sequence; an archived segment verifies on its own
  and, with the next segment's `BOOT` back-link, as part of the whole.
- **Prefix-absent verification is honest, not silent.** Verifying a
  chain whose prefix has been archived away — e.g. the genesis segment
  moved to cold storage — reports **exactly one explicit violation at
  position 0** (missing genesis) and verifies the remainder as sound.
  The loss is visible, never silent. (A truncated *tail* is a different
  case: it is invisible to the §7.1 chain check and is caught by the
  **anchor**, not by a position-0 violation — see the reader docs.)
- **Pruning below the retention floor is a deployer action**, outside
  the log — and it can now be done with a formal check. Before deleting
  a prefix, record its derived root (`chain_root(reader, N)`); afterwards, a
  `pala-consistency-proof/1` between that root and the live chain's
  shows, with O(log n) nodes and without the deleted records, that
  what remains is a true continuation of what was removed
  (`docs/specs/pala-1/consistency-proof.md`). Prune at segment
  boundaries, keep the anchor for the retained head, and keep the
  prefix root beside the manifest entry: the root is the archived
  segment's identity for every later check. Since 0.13 a rotating
  writer records that root for you — in the manifest entry (`root`)
  and, in the chain itself, in the successor's continuation record
  (below).

### Rotation in production (writer-side, 0.11)

`pala segment` is the offline knife for a chain that already grew;
`RotationPolicy` on `PalaWriter` makes the same cut at write time, so
a chain that lives for months never needs the knife. Thresholds —
`max_records`, `max_bytes`, `max_age_s` — are checked after each
record under the writer's lock: the cut falls strictly between
records, a record that crosses a threshold stays in its segment, and
a due cut is deferred to the span boundary (a cut never severs a
span). Closed segments land in an atomically-updated
`pala-segments/1` manifest whose `prev_head` seeds let every segment
verify **alone** (`start_prev`), exactly as the offline knife's does.

**Choosing triggers for the six-month duty.** Segment size is your
pruning granularity: once the duty window passes, expired segments are
deleted whole and the manifest keeps every head, so the survivors
still name the history they continue (§3 above). At the measured
≈ 181 B/record (§1):

    max_bytes ≈ records_per_day × 181 B × days_per_segment

| Load | Volume | Weekly segments | 6-month window |
|---|---|---|---|
| ~10 k records/day | ≈ 1.8 MB/day | `max_bytes=16 MiB` | ≈ 330 MB, ~26 segments |
| ~100 k records/day | ≈ 18 MB/day | `max_bytes=128 MiB` | ≈ 3.3 GB, ~26 segments |

Prefer `max_bytes` (or its `max_records` equivalent, ≈ `max_bytes`/181)
as the primary trigger: both are deterministic and carry exactly
across a resume. `max_age_s` runs on the process's monotonic clock and
restarts at zero when a segment is adopted by `open_existing` — use it
as a backstop for near-idle writers, not as the primary cut. Segments
of ≤ 128 MiB also keep cross-boot resume of the live segment well
under a second (§4: ≈ 4 s/GB).

### Rotation for `palimpsests serve` (0.15)

The serve's chain is one file, `<config>/serve.pala`, unless the
environment asks for cuts:

| Variable | Cut when the segment being written… |
|---|---|
| `PALIMPSESTS_AUDIT_ROTATE_BYTES` | reaches this size — bytes, or `16MiB`, `1GiB` |
| `PALIMPSESTS_AUDIT_ROTATE_RECORDS` | holds this many records |
| `PALIMPSESTS_AUDIT_ROTATE_AGE` | is this old — seconds, or `12h`, `7d` |
| `PALIMPSESTS_AUDIT_RETENTION` | — the retention declared for closed segments (`180d`); needs a threshold |

```bash
PALIMPSESTS_AUDIT_ROTATE_BYTES=16MiB PALIMPSESTS_AUDIT_RETENTION=180d palimpsests serve
```

The segments are `serve.pala`, `serve.pala.00001`, `serve.pala.00002` …
with `serve.pala.segments.json` beside them. Verify them as one set:

```bash
palimpsests pala segment-verify ~/.config/palimpsests/serve.pala.segments.json
```

`GET /v1/pala/status` names the segment being written and the policy in
force. Four things to know:

- **A value that cannot be read stops the serve.** A typo must not
  quietly become "do not rotate".
- **A chain that was ever cut is continued at its live segment**, found
  from the manifest, whatever the policy is now. Removing the variables
  stops further cuts and nothing else. If the manifest is there and the
  live segment is not, the serve does not start: beginning again at
  `serve.pala`, which is a closed segment, would write a second history.
- **Nothing deletes a segment.** The retention is a declaration, written
  into the chain at every cut, that a closed segment is kept at least
  that long. Deleting an expired one is the operator's act — delete the
  file, keep the manifest. The set then verifies as consistent and not
  complete, and the manifest still names the head of what is gone.
- **Prefer bytes or records as the trigger** (above): `ROTATE_AGE` runs
  on the process's clock and starts again at every restart, so a serve
  restarted daily never reaches a weekly age.

### The cut is declared in the chain (0.13, inference profile r6)

A rotating writer now opens every segment after the first with a
`SEGMENT_CONTINUATION` record (profile §3.2): the predecessor's head,
the segment's ordinal, the retention floor you declared
(`RotationPolicy(retention_s=...)`; 0 if you did not), and
`SEG_PRIOR_ROOT` — the derived root of **every record before it, from
record 0**. Two consequences for pruning:

- **The survivors explain themselves.** After expired segments are
  deleted, a verifier handed only the survivors still reports the core
  violation at position 0 — nothing hides the deletion — but the report's
  diagnosis is `declared_continuation`: which segment this is, how many
  records preceded it, under what floor, and whether the
  `*.segments.json` beside it names the same predecessor
  (`continuation_contradicts_manifest` if it does not). Agreement is
  reported as agreement, not proof: the deleted records are not there
  to check.
- **The root of the deleted history is in the chain.** The newest
  surviving continuation's `SEG_PRIOR_ROOT` covers everything ever
  deleted before it, at once, and a `pala-consistency-proof/1` between
  it and any later root proves that prefix intact. The writer keeps the
  root incrementally (a Merkle frontier), so it can state it after the
  records are gone.

The cut itself is crash-safe: the manifest records the closed segment
first, and the successor appears atomically, already holding its
continuation record, so no segment exists empty or with a torn first
record; a crash between the two is folded back on resume. A new
segment's name is never one an earlier segment of the chain has had,
even after that segment was deleted. Thresholds count the continuation
record — they bound what is on disk — so a segment holds it and at
least one record more.

## 4. Resume cost of large chains

Cross-boot resume (`open_existing`) walks the file once to adopt the
tail head and sequence — **linear in file size, ≈ 4 s/GB** (measured:
slope 3.99 s/GB, residuals ±0.02 s; ~6 M records/GB). A 1 GB chain
resumes in ~4 s.

This is fine for a boot-time path, but it is the argument for **chain
rotation and an anchoring cadence rather than one unbounded log**: a
deployment that lets a single chain grow to tens of GB pays tens of
seconds per resume. Rotate at a segment/anchor cadence sized so the live
chain stays in the low-GB range; archived segments (§3) carry no resume
cost. (Resume is a *structural* walk; cryptographic link and body
integrity are the separate `pala verify` path — resume and verification
are deliberately distinct.)

## 5. Payload retention — a design position

PALA-1 is **hash-by-default**. In the inference profile the bodies are
metadata-only; `body_digest` is always present, and raw payloads (prompts,
completions, KV blobs) are **never written to the log by default**. Two
consequences for retention:

- **Retaining raw payloads, where an obligation requires it, is a
  deployer policy applied *outside* the log** — the log carries the
  tamper-evident record that an event occurred and the digest that binds
  its content, not the content itself. This keeps the log small (§1) and
  keeps the content out of it. It does not by itself keep *personal data*
  out of it: see "What a digest still tells" below.
- **Where a deployment does choose to carry payloads in the log**, an
  encrypted-payload profile supports **cryptographic erasure** (spec
  §4.4): destroying a per-record key erases the payload while every hash
  in the chain and Merkle tree still verifies — reconciling a retention
  duty with a GDPR Art. 17 erasure duty.

### What a digest still tells

A digest of personal data is a pseudonym of it, not an anonymisation.
The payload digest the inference profile defines (`EVT_PAYLOAD_DIGEST`,
profile §11) is a plain SHA-256 of the canonical form of a tool's
arguments or result, with no key and no salt. Four things follow, and a
deployment that logs tool calls about people should plan for them:

- **A guess can be confirmed.** Anyone holding the chain can hash a
  guessed value and compare. Where the arguments are predictable — an
  e-mail address, a phone number, a customer number, a file path — the
  digest reveals them to whoever guesses. The right to verify the log is
  then, for those values, close to the right to read them.
- **Equal content gives equal digests, in every chain.** The same
  arguments digest to the same 32 bytes in the chains of two unrelated
  operators. Someone holding both chains can link the records without
  either operator's consent.
- **`KEY_SHRED` does not remove it.** Cryptographic erasure (core §4.4)
  destroys the key of an encrypted *body*. The digest is not encrypted
  under that key; a guess can be confirmed after the erasure as before.
- **The digest of guessable personal data is therefore still personal
  data.** The names of tools and models are operation metadata; a digest
  of what a tool was asked about a person is not.

**The keyed digest (inference profile r10, §12) removes the first
three.** `palimpsests serve` writes it by default from 0.16: the digest
is taken under a key derived for the one record from a segment key kept
outside the chain, so a guess cannot be confirmed from the chain, equal
content gives unrelated digests, and destroying the segment key ends
every test of the digests under it. One record is proved by handing over
its content and its record key. What it costs: the keys must be kept —
and kept apart from the chain — for as long as the digests are to prove
anything, and a segment key is destroyed for all its records at once.

A chain written with unkeyed digests — by 0.15 and earlier, by a bare
`PalaWriter`, or with `PALIMPSESTS_AUDIT_PAYLOAD_DIGEST=plain` — keeps
the four properties above. There the mitigations are a deployment's
own: do not hand the chain to parties who should not be able to test
guesses, or do not report arguments for tools whose arguments identify
people (an event recorded without a payload digest is valid — profile
§11).

**The keys are kept beside the configuration directory, not in it.**
The serve's chain is in the configuration directory
(`~/.config/palimpsests`); its payload keys are in the directory next
to it (`~/.config/palimpsests-keys`, or wherever
`PALIMPSESTS_AUDIT_PAYLOAD_KEYS` says). A copy or a backup of the
configuration directory therefore carries no key, and
`palimpsests pala bundle` never includes one. Two things follow for an
operator: the key directory is backed up on its own, to a place the
chain's readers cannot reach; and a machine moved without it keeps a
chain that verifies and digests that prove nothing —
`palimpsests doctor` reports the missing key.

### Erasure is the destruction of every copy of the key

Cryptographic erasure holds only when **every** copy of `K[key_id]` is
gone: the key store, its backups, an escrow copy, an export from an HSM,
a copy in a snapshot of the host. A `KEY_SHRED` record is the writer's
*declaration* that the key was destroyed; nothing in the chain can prove
it, and a verifier reports the declaration, not the fact (see
CLARIFICATIONS C-9). Because shred granularity equals key granularity
(core §4.4), a deployment that expects GDPR Art. 17 requests about
single persons should key bodies per data subject: a key shared by many
subjects can only be destroyed for all of them at once.

### Proving one record, and destroying a segment's key

With keyed digests (the serve's default from 0.16) the owner of a chain
holds the keys, and two things follow from holding them.

**Proving what one record commits to.** The owner prints that record's
key and hands it over with the value; the other party checks:

```bash
palimpsests pala payload-key  serve.pala --seq 412          # the owner: 64 hex characters
palimpsests pala payload-check serve.pala --seq 412 \
    --value arguments.json --record-key <those 64 characters>   # anyone: exit 0, 1 or 3
```

The record key opens that record and no other. `payload-check` exits
`0` for a match, `1` for a mismatch, and `3` when it cannot decide — no
digest on the record, no key, a key that was destroyed.

**Destroying a segment's key.** When a segment's retention has passed
and it is deleted, or when the content behind its digests must stop
being provable, the key goes:

```bash
palimpsests pala payload-shred --key-id 2890543011 \
    --reason retention_expiry --detail "retention 180d"
```

The serve must be stopped: it holds its chain while it runs. The key
file is destroyed first and checked to be gone, and only then a
`KEY_SHRED` record with that `key_id` is written to the live segment —
the record states what was done. If the command is stopped in between,
the record is written at the next start of the serve or of the command.
The `key_id` of each segment is in its tool records
(`palimpsests pala export`, `payload_digest.key_id`).

What this does and does not do:

- After it, `payload-check` answers `3` for every record under that key.
  A record key that was handed over earlier still opens its record.
- It destroys the copy in the key directory. The section above applies
  to every other copy, and the record cannot show that they are gone.
- It is by segment. Every record written under that key stops being
  provable together.
- Deleting a segment's file and destroying its key are two commands. Do
  both, in either order; a deleted segment whose key remains is content
  that is gone with a key that proves nothing.

## 6. References

- Measured footprint and resume figures: `results/audit-overhead-footprint-v0.7.0.md`.
- Segment boundaries, chain, verification: `docs/specs/pala-1/PALA-1.md` (§2.4, §7.1); `docs/audit/`.
- Cryptographic erasure: PALA-1 §4.4.
- Regulatory context: `docs/compliance/EU-AI-ACT-MAPPING.md` (Articles 19(1), 26(6)); `docs/compliance/24970-MAPPING.md` (security/privacy/retention).
