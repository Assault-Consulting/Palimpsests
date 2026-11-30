# The profile track at r10 — read the inference profile yourself

The core track of this kit (`README.md` §2) tests the frozen format. This
track tests what sits on top of it: the **inference profile at revision
r10**, the latest revision and the one Palimpsests 1.0 implements
(`profiles/inference.md` §9.1). The profile says what the bodies of
records mean — tool calls and their results, incidents, a human's
acknowledgement, a declared cut of the log, a writer's opening and
closing, reports a server refused — how the digest of a JSON value is
computed, and, new in r10, how that digest is written under a key so
that a holder of the log cannot test a guess against it (§12).

The profile itself says that no independent reading of it as a whole is
on record. This track is how one is made.

**r10 contains r9.** A run of this track is a run of everything
`PROFILE-R9.md` asks, on r10's files, and three items more. If you have
already run r9, items P1–P8 will be familiar: their numbers changed
where the chain grew, and §12 is the new reading.

The boundary, the rules on questions and on AI assistance, and how to
submit are those of `README.md` §1 and §3; they are not repeated here.
Expect roughly 5–9 hours.

## P0. What this track tests, and what it does not

- **It tests r10 as published at the Git tag `v0.16.0`**, the first
  release whose writer emits it. The profile's own rule (§9.1) is that a
  revision is not edited in place from that release on, so the text and
  the vectors you fetch are the ones every later release means by "r10".
- **It is one revision.** r10 contains r1–r9: a revision only adds. When
  a later revision is published it gets a track file of its own; this
  one keeps testing r10.
- **It needs a core verifier, and does not re-test the core.** You need
  the chain checks of `PALA-1.md` §7.1 and §7.2 and the tree of §4.3. Use
  your own from a core run, or write them during this one. The core's
  own pass bar is the other track.
- **It tests a reader, not a writer.** Nothing here asks you to produce
  records the way the Palimpsests writer does, to keep keys, or to
  destroy one.
- **Not covered by the vectors, and so not by the pass bar:** the
  `MERKLE` checkpoint of §10 (the vector chain holds none); the
  `ORIGIN`, session and `AGGREGATE` bodies of §1–§3 and §5; how the
  digests at `seq` 8–22 were computed (their inputs are not published);
  and, of §12, a `KEY_SHRED` for a segment key (§12.4) and a change of
  key at a segment cut (§12.1) — the vector chain has one segment key
  and destroys none. Reading those parts and logging what is unclear in
  them is still part of the run.

## P1. Inputs

```sh
sh fetch-inputs.sh profile-r10     # builds ./pala1-profile-r10-package/ and checks digests
```

Seven files at the tag `v0.16.0`. By hand, from
`https://raw.githubusercontent.com/Assault-Consulting/Palimpsests/v0.16.0/docs/specs/pala-1/`
followed by each path below, keeping the `profiles/` folder. The digests
must be these; if one differs, stop.

```
b4ea536bec5d4a52cf1f2bbbd20ee8ea25b627bab41d7fa5da4012bd114381d5  PALA-1.md
476c05ce8ef765c57b0b67bea8ac4ddf73a85d8e0435aac38b19831ae20a8193  test-vectors.json
b1a3a31aea9b599413dd193c7e20175e41689f9c5c6feb2d6ad926cc37a985ab  profiles/inference.md
2e9b61455558714ee46e8dce76ecc8a05de2ffe8e8047796074774cd68b07d08  profiles/inference-vectors.json
9cb9c337e3cc67a0b0c15fb13afa9e5e450ef21b61eba37e6c7e40154a3dc859  profiles/payload-digest-vectors.json
314671f671b9a620967b4825811bf5f86960a14a3566d5079eab4c2b795017c7  profiles/payload-keyed-digest-vectors.json
73f88321939f9d52df70fd3448fafa6b4f844b1e19d01e7922c3f37750073fb9  profiles/retention-continuation.md
```

| File | What it is for |
|---|---|
| `PALA-1.md`, `test-vectors.json` | the core the profile rests on; the same bytes as in the core track |
| `profiles/inference.md` | **the document under test**, at r10 |
| `profiles/inference-vectors.json` | a chain of 37 records over four boots, with the expected meaning of its bodies. Its first 32 records are those of r9, byte for byte |
| `profiles/payload-digest-vectors.json` | 37 JSON values: 22 with a digest, 15 with none. The same file as in the r9 track |
| `profiles/payload-keyed-digest-vectors.json` | **new in r10**: two published test keys, four record contexts, 54 keyed digests, 8 disclosures |
| `profiles/retention-continuation.md` | the design behind profile §3.2; the profile says its own §3.2 is the normative part |

Besides the standards of `README.md` §1.1, this track allows the ones
the profile cites: **RFC 8785** (JSON canonicalization), **RFC 7493**
(I-JSON), **RFC 2104** (HMAC) and **RFC 5869** (HKDF). A general-purpose
JSON parser, SHA-256 and HMAC-SHA-256 from a library are allowed. Two
things are not, because they are what is being read: a library that
implements RFC 8785 for you (§11), and a ready-made HKDF call for the
record key (§12.1) — it is one HMAC, and writing its input from the
text is the test.

The keys in the vector files are published test keys. They protect
nothing.

## P2. The task

In any language, with no code from this repository:

1. Build the container from `inference-vectors.json` as in the core
   track: each record's `header_hex`, then its `body_hex` where present.
2. Check the chain with your core verifier.
3. Decode every body by the profile's text.
4. Compute the digests of `payload-digest-vectors.json` by profile §11.
5. Derive the record keys and the keyed digests of
   `payload-keyed-digest-vectors.json` by profile §12.1, and check its
   disclosures by §12.3.
6. Recompute the keyed digests carried by the chain's own records at
   `seq` 34 and 35.

### The pass bar

Eleven items, numbered as in the run record. Section numbers are those
of `profiles/inference.md` unless "core" is written.

| # | What you reproduce | Expected |
|---|---|---|
| P1 | The core's answers for the profile chain (core §7.1, §7.2) | `chain_ok` true, 37 records, no breaks, gaps or violations; `chain_head` as published; complete against the top-level `anchor_head` |
| P2 | Every record's hash and, for the 26 records with a body, the body digest in its header | all 37 `record_hash` values as published; all 26 body digests match their bodies |
| P3 | The boots of the chain | four: they begin at `seq` 0, 24, 27 and 32 |
| P4 | Every numbered entry of `semantics`, field by field, **from the body bytes** | 20 entries — `seq` 4, 5, 6, 8, 9, 10, 12, 14, 15, 17, 18, 19, 21, 22, 25, 26, 29, 30, 34, 35. A field that is a name (`kind_name`, `outcome_name`, `source_name`) is the profile's name for the number you decoded |
| P5 | Every reference: where an entry has `ref_seq` and `ref_hash`, the record at that `seq` has that hash | all hold |
| P6 | The continuation at `seq` 19 (§3.2): its predecessor head equals its own `prev_hash`; its prior root recomputed by you over the records before it | both hold; the root equals `prior_root` |
| P7 | The lifecycle check (§3.3) over the four boots | no boot is reported: the first holds no `WRITER_OPEN` and is not judged, the second and the third are opened and closed, the fourth is the last |
| P8 | `payload-digest-vectors.json` (§11): for each of the 33 cases and 4 deep cases, either the canonical bytes and their SHA-256, or the conclusion that the value has no canonical form | 22 digested, with `canonical_utf8_hex` (or, for a deep case, `canonical_utf8_length`) and `sha256` as published; 15 with none, each for the `reason` given |
| P9 | `payload-keyed-digest-vectors.json` (§12.1): for each of the 4 contexts its `info` and, under each of the 2 segment keys, its record key; then the keyed digest of every case | 4 `info_hex` and 8 `record_key_hex` values as published; all 54 `keyed_digest` values as published. For the 4 values under `values`, the digest of §11 is computed by you from `canonical_json_text`. The 15 entries of `no_digest` have no keyed digest, for the reason P8 gives |
| P10 | The keyed records of the chain, `seq` 34 and 35 (§12.1, §12.2): with the segment key and the values of `semantics.payload_key`, and `seq`, `boot_id` and `record_type` **read from each record's own header**, the record key and the keyed digest | both record keys equal `record_key_hex`; both keyed digests equal the body's `EVT_PAYLOAD_KEYED`; both bodies carry `EVT_PAYLOAD_KEY_ID` 1 and no `EVT_PAYLOAD_DIGEST` |
| P11 | The 8 disclosures (§12.3): each checked with the given record key and digest against `record_digest` | 1 match, 5 mismatches, 2 refused — each as its `expect` says |

The entries of `semantics` that are rules in words (`outcome_rule`,
`continuation_rules`, `lifecycle_rule`, `reports_refused_rule`,
`payload_keyed_rule`, `source_rule`) are not values to reproduce. Read
them against the profile's text: a rule that says something the profile
does not, or the reverse, is a finding. `semantics.payload_key` is not a
rule: it is the published key and values that P10 uses.

**An implementation that disagrees with any of P1–P11 is wrong, or the
profile is.** Both outcomes are results.

### SHOULD — cases you construct

Each shows a diagnosis the profile promises. A run that skips them still
passes; say which you ran.

| Case | What to build | What the profile says a reader does |
|---|---|---|
| `unclosed_boot` | the chain without its `seq` 26, re-linked so that it still verifies | reports the second boot as stopped without being closed (§3.3) |
| `last_boot_unclosed` | the chain without its `seq` 36 | reports nothing: the last boot is not judged (§3.3) |
| `continuation_wrong_predecessor` | `seq` 19 with a `SEG_PREDECESSOR_HEAD` that is not its `prev_hash`, the chain re-linked | an advisory; the core verdict does not change (§3.2) |
| `unknown_kind` | an `EVENT` whose kind r10 does not define | says it does not know the kind and carries on; nothing it does know changes meaning (§9.1) |
| `both_forms` | `seq` 34 with an `EVT_PAYLOAD_DIGEST` added beside its keyed digest, the chain re-linked | an advisory about that body; the core verdict does not change (§12.2) |
| `keyed_without_key_id` | `seq` 34 without its `EVT_PAYLOAD_KEY_ID`, the chain re-linked | an advisory about that body; the core verdict does not change (§12.2) |
| `same_value_next_record` | a second `TOOL_CALL` after `seq` 34 with the same value, keyed under the same segment key at its own `seq` | its keyed digest differs from that of `seq` 34, and the record key of `seq` 34 does not open it (§12.3) |

Removing, changing or adding a record changes every hash after it, so
each case means rebuilding headers. That is part of the exercise: it
shows whether the header layout can be written from the text as well as
read.

### Extras

Welcome, and not part of the pass bar: decrypting the body at `seq` 3
with the published key to the published plaintext (core §4.4); checking
what the `KEY_SHRED` at `seq` 6 names; values of your own for §11 and
§12; whether §12.3's claims about what a record key does and does not
reveal follow from the construction as written.

## P3. What to submit

The three items of `README.md` §3.1, with
`RUN-RECORD-PROFILE-R10-TEMPLATE.md` as the record. Title the issue
`PALA-1 profile run (r10)`.

A run that meets the boundary is archived under
`../independent-runs/<name>/` and listed in
`../INDEPENDENT-VERIFICATION.md` §8, apart from the core runs: a profile
run says nothing about the frozen core, and the core runs say nothing
about the profile.

## P4. What a divergence means

r10 is not frozen the way the core is, and it is not edited in place
either. If your value disagrees and the profile's text is at fault, the
correction is a **new revision that says what it corrects**; the r10
vectors keep their bytes (§9.1). So a finding here does not change what
you tested — it changes what comes next.

Reduce a divergence to the first differing byte, or to the one sentence
of the profile that allows two readings, before you submit.
