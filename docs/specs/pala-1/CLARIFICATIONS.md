# PALA-1 core — post-freeze clarifications

The core specification is frozen at v1.0: no wire byte, no verification
rule, and no §8 expected value changes. What a frozen document can still
do is explain itself better. This file records clarifications — text
that resolves an ambiguity **without changing any verifier's answer** —
so an implementer can tell a decision from an oversight. Entries cite
the independent verification run that surfaced them; that channel
finding real gaps is the process working, not failing.

Licence: CC0-1.0, like the specification.

## C-1 — Span pairing is deliberately not a §7 check (run #5)

**The gap, as reported.** §3.1 promises that a crash leaves a *visibly*
unclosed span, yet §7 defines no span-pairing check — and unlike
`MERKLE_LEAF_COUNT`, whose omission §7.4 justifies explicitly, this
omission was silent. The committed core vectors even demonstrate it:
seq 3 and seq 6 reference span `2222…`, for which no `SPAN_START` and no
`SPAN_END` exist. Two conformant verifiers could differ on whether a
user ever sees that.

**The decision, now stated.** Span structure is deliberately **not**
part of the §7 verdict, for the same reason the verdict is header-only
and body-blind: `chain_ok` answers *"are these the bytes, in order,
complete?"* — a property of the container. Whether spans pair is a
property of what the writer *chose to record*: an unclosed span is
truthful evidence of a crash (§3.1), not damage to the chain, and a
verdict that turned red on truthful evidence would punish honesty.

**Where the promise is operationalized.** The reference reader surfaces
span structure on the **advisory channel** — the same never-a-verdict
channel as referential integrity: `span_unclosed` (a `SPAN_START` with
no `SPAN_END` — §3.1's crash evidence, surfaced) and `span_unopened`
(a span referenced by records with no `SPAN_START` anywhere). Both are
signals for a reader of the chain, never a change to `chain_ok`, exit
codes, or any §8 value. Independent verifiers are encouraged — not
required — to report the same two observations.

## C-2 — §4.3: a promoted node emits nothing into an inclusion proof (run #5)

In an unbalanced tree a node promoted without a sibling contributes no
element to an inclusion proof — which is why proof lengths within one
tree may differ by one. An implementation that pads promoted levels
produces proofs that verify for some leaves and silently differ in
length for others; do not pad. (Both constructions in §4.3 agree at
every leaf count — verified 0–200 in run #5.)

## C-3 — §7.1's `header_len` check, restated for real readers (run #5)

`MUST h.header_len == actual header bytes` cannot fire in a reader that
uses `header_len` to *find* the header. Its operational content is at
the container walk: a `header_len` that overruns the file (or is shorter
than the fixed header) makes the record unparseable — a break at that
position — and a `header_len` inconsistent with the supplied bytes in
an API that receives headers directly is the violation as written.

## C-4 — §2.2 TLV structural rules are §7.4-class checks (run #5)

Whether TLV structural validation is skipped for records of unknown
versions (§7.6) or applied always: it follows the §7.1 pseudocode —
**skipped**. A verifier claims the checks of the version it implements;
a future version's TLV area is opaque bytes under the frozen envelope
rule, hashed but not judged.

## C-5 — Wording: "break" (run #5)

§7.1's pseudocode uses `break` as loop control and `breaks` as a report
array. These are unrelated; the report array is the normative object.

## C-6 — §7.6 makes the chain-link fields version-invariant (run #5 author, PR #170)

Raised as a reading during the crypto-agility work: §7.6 freezes
`prev_hash` and `body_digest` "at their stated offsets", and §2.1
states both as 32 bytes — so a future format version honouring §7.6
cannot widen them in place. **The reading is correct, and it is the
design.** The chain-link fields are version-invariant precisely so
that records of a version a verifier does not implement still *chain*:
an unknown-version record is hashed into the head through the same
32-byte fields as any other (the coexistence mechanism §7.6 exists
for, and what the A2 invariant test demonstrates by counterfactual).
Consequences, stated: within the PALA-1 envelope a stronger chain
digest is **framed alongside** — a TLV, a witness path over a wider
hash — never substituted at the frozen offsets; substituting the link
itself would be a new envelope, not a new version of this one. Credit:
Oleksii Turak, question 2 of PR #170.

## C-7 — Name

PALA stands for **Portable Append-only Log for Audit**. *Portable*: a
PALA-1 log verifies on any machine, offline, with no key material.
*Append-only*: records are only ever added to a hash chain. *For
audit*: that is its purpose. The expansion is non-normative and changes
no verifier's answer. The format is not tied to any one implementation;
Palimpsests is its reference runtime. Earlier documents, including
draft-sparysh-pala-audit-00, use the name without expansion.

## C-8 — A container with no records

§4.2 requires a chain's first record to be a GENESIS; §7.1 checks every
record it is given. On a container with **zero** records both hold
vacuously: there is no first record to be wrong and no record to fail,
so a §7.1 verifier reports the chain consistent — and, with no anchor,
an implementation that grades its answer reports what it reports for any
unanchored chain. **That answer stands; this clarification does not
change it.** What it fixes is the reading: a consistent result on zero
records means *nothing was there to contradict*, never *a log was found
intact*. An implementation that reports in words SHOULD say that the
container is empty rather than present the result as a verified chain.
Whether an empty container should carry a stronger verdict is a question
for an implementation's own report format, not for the frozen core.

## C-9 — What a `KEY_SHRED` record does and does not establish

§4.4 says erasure is "destroying `K[key_id]`; a `KEY_SHRED` record notes
it". Two readings of that sentence are worth closing; neither changes a
byte or a verifier's answer.

- **The record is a declaration, not a proof.** A `KEY_SHRED` record
  says that its writer states the key was destroyed. No verifier can
  establish from the chain that a key no longer exists anywhere, and
  §7 does not ask it to. A report in words SHOULD present the record as
  the writer's statement.
- **"Destroying `K[key_id]`" means every copy.** Keys live outside the
  log (§4.4), so the log cannot know how many copies there are. The
  erasure is real only when backups, escrow copies, exports and
  snapshots of the key are gone as well; a deployment's procedure, not
  the format, carries that.

§4.4 already leaves granularity to the deployment. The consequence for
erasure on request is direct: a key that protects the bodies of several
data subjects can be destroyed only for all of them together.

## C-10 — A torn record's `seq` and the body nonce

§4.4 derives the AES-GCM nonce from `seq` and argues that it is unique
per record by construction, because `seq` never repeats within a chain
(§4.1). Both statements are about the chain, and both hold. What the
nonce has to be unique over is wider: every ciphertext ever produced
under the key, and a crash can leave one that is not in the chain.

A writer that crashes while writing a record leaves a torn tail, bytes
that never became a record. On resume the torn region is removed, the
removal is recorded (in the inference profile, `EVENT` kind 7,
`RECOVERY_TRUNCATED_TAIL`), and the `seq` the torn record would have had
is the `seq` of the next record written. If the torn record's body was
encrypted and the next record's body is encrypted **under the same
key**, the two share a nonce. Whoever kept the torn bytes, in a backup,
a snapshot of the file system, or a reader that was following the file,
then holds two ciphertexts under one key and nonce: their XOR is the XOR
of the two plaintexts over the length they share. Nothing on the chain
shows it.

The reading this clarification fixes: **a writer that encrypts bodies
does not encrypt, under the key that was in use when a torn tail was
written, any record at a `seq` the torn record could have taken.** The
simplest way to keep it is to take a new `key_id` for encrypted bodies
after any resume that removed a torn tail. NIST SP 800-38D already
forbids a repeated nonce under one key; this entry says where §4.4's
construction can produce one. No byte, no vector and no verifier's
answer changes: a verifier never sees the torn record, and a body
encrypted under another `key_id` is checked as before (§7.5).

The reference writer writes cleartext bodies (`key_id = 0`), and the
record that takes the torn record's `seq` after a resume is the new
boot's `BOOT`. It is not affected. The entry is for any writer that
uses the body encryption of §4.4, including one built on `seal_body`.

## Implementation count

§11's "four independent implementations — two of them external" was
correct at the freeze. As of 2026-08-18 the count is **five**
implementations, **three** external and unaffiliated (runs recorded
under `independent-runs/`), the fifth in Perl 5 with an
AES-256-GCM implemented from FIPS-197/SP 800-38D and self-tested
against NIST vectors before making any claim about a PALA-1 body.
