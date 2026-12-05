# Reading of aee-scitt-cose/v0.1 over 27 statements

This is a reading of the profile `aee-scitt-cose/v0.1`. The verifier was written from the profile
text and the RFCs it cites, then run once over the 27 statement files supplied with it. One
verdict was recorded per file.

## What the reading read

Inputs: `scitt-cose-reading-1-inputs.zip` (sha256
`6db07e22c9178b3d37b91717ff41fb51b8a2222be48275ed1fc08b27f0597bfa`). `sha256sum -c SHA256SUMS`
inside `inputs/` passed for every line. `inputs/SHA256SUMS` (sha256
`4486556ca2d45185fb59b90d8e6675fa4f8073801178ad234dc8fc1abb994e32`) is included in this package.
It lists each input file:

- `profile/scitt-cose.md` — `2f4782173a701286bb388fc08dab1e3a9819f238b6745a88160fdd53f4789284`
  (the published sha256 of the profile at agent-evidence-vectors v0.39.0, as stated in the task)
- `profile/vector-file-format.md` — `16a193decd831d1675c5f44e0930d3fd07ee1eac22bfd84c62079445e1188861`
- `contract.md` — `ce5afcdf7e83ec8f1b4f9d53aac1cf19d5839f140ccd0135734d499093586da9`
- `codes.json` — `e4cd504f78847d35a3355fa2a681983f91b55359890bfff670524a73a6afe567`
- `statements/*.json` — 27 files, sha256 per file in `inputs/SHA256SUMS`

RFCs, fetched from `https://www.rfc-editor.org/rfc/rfcNNNN.txt`, with sha256 in
`out/rfc-SHA256SUMS`: 9943, 9942, 9052, 9053, 9864, 9597, 9596, 8392, 9162, 8949, 8785 and
8032. The sections the verifier rests on:

- RFC 9052 Sections 3, 3.1, 4.4 and 9
- RFC 9942 Sections 4.3, 4.4, 5.1, 5.2 and 5.2.1, and Table 2
- RFC 9162 Sections 2.1.1 and 2.1.3.2
- RFC 9597 Section 2
- RFC 9864 Sections 4.2.1 and 4.2.2
- RFC 8949 Section 4.2.1
- RFC 9943 Sections 6 and 7
- RFC 8392 Sections 3.1.4 and 3.1.5

RFC 8032 was fetched for reference; Ed25519 itself comes from `cryptography`. RFC 7519 and
RFC 6838 were not fetched (see `out/ambiguity-log.md` A15 and `out/findings.md` F14).

Nothing outside the inputs and these RFC texts was opened, fetched or searched.

## Environment

- Python 3.13.18
- cbor2 6.3.0 decodes CBOR values
- cryptography 50.0.1 verifies Ed25519 (`Ed25519PublicKey.verify`)
- hashlib provides SHA-256

No COSE or SCITT library was used. The verifier contains its own code for each of the
following, written from the RFC text:

- the Sig_structure ("Signature1") and its encoding
- header and bucket handling and the crit rules
- the CWT claim checks
- the RFC 9162 Section 2.1.3.2 inclusion-proof arithmetic
- the reconstruction of the registered entry (label 394 removed)

The RFC 8949 Section 4.2.1 check is written in the verifier. It relies on no library ordering
rule. It is a byte-level scan of the protected header that requires:

- shortest-form arguments, and floats in their shortest value-preserving form
- no indefinite-length items
- the keys of every map, at every depth, in bytewise lexicographic order of their encodings
- no duplicate keys
- no trailing bytes

That is the rule of Section 4.2.1 itself, not the length-first ordering of RFC 8949 Section
4.2.3.

## Layout

- `verifier/verifier.py` — the verifier (single file, frozen)
- `out/verdicts.jsonl` — one line per statement, sorted by file name (frozen)
- `out/trace/<name>.txt` — the decoded values each verdict rests on:
  - protected and unprotected header labels and values: crit, alg, kid, content type, typ, the
    CWT claims and the observer position
  - verificationTime and the trust entries
  - the entry hash
  - per receipt: vds, proof types, tree size, leaf index, path and the recomputed root in hex
- `out/FREEZE.txt` — sha256 of the verifier and of the verdicts, with the UTC freeze time
- `out/ambiguity-log.md` — each point the documents leave open, the reading taken and the
  statements it touched
- `out/findings.md` — places where the profile text is unclear or departs from a cited RFC,
  and statement bytes that do not fit the profile
- `out/after-freeze.md` — observations made after the freeze
- `out/rfc-SHA256SUMS` — sha256 of the RFC texts used

## Rerunning on one file

```
pip install cbor2==6.3.0 cryptography==50.0.1
python3 verifier/verifier.py inputs/statements/<name>.json
python3 verifier/verifier.py inputs/statements/<name>.json --trace /tmp/<name>.txt
```

The last stdout line is `{"verdict": ..., "codes": [...]}`. The exit status is 0 for valid and
1 for invalid. A `{"stage": ..., "note": ...}` line goes to stderr.

`python3 verifier/verifier.py --batch inputs/statements out` regenerates `out/verdicts.jsonl`
and `out/trace/`. It runs the verifier once per file as a subprocess, under the contract.

## Result of the one run

9 files `valid` and 18 `invalid`. The stage and code of each file are in `out/verdicts.jsonl`.

## Limits

- The verdicts depend on the readings in `out/ambiguity-log.md`. A different reading of any of
  them can change the verdict or the codes for the files listed there. Two are recorded as open
  in the profile itself:
  - equivocation (A25): this reading accepts
  - content type value (A7): the value is not compared
- The verifier stops at the first failing Section 6 stage. Conditions that would fail a later
  stage are not reported.
- Only Ed25519 (-19) keys given as OKP JWK-style objects in the vector's `trust` member are
  supported. There is no key discovery, certificate handling or x5chain support.
- Receipt CWT claims, receipt iat, registration time, consistency proofs, revocation and
  non-equivocation are not evaluated (profile Section 7).
- The RFC 8785 form of the payload is not a refusal condition. An approximate check (integers
  only, no floats) is written to the trace for information.
- The verifier was tested on statements constructed for this reading. That set had 37 cases,
  covering each stage, a one-leaf tree, a detached payload, a duplicated kid and two receipts at
  one tree size. The Merkle routine was cross-checked against an MTH/PATH construction written
  from RFC 9162 Sections 2.1.1 and 2.1.3.1 for every leaf of trees of size 1 to 69. It was not
  tuned against the 27 statements, which were run once.
- The exp and nbf boundary (verificationTime >= exp is expired, < nbf is not yet valid, no
  leeway) follows the reading in A15. RFC 7519, which RFC 8392 defers to, was not read.

Prepared by Andrii Sparysh using an AI assistant.

---

Added after the freeze: the scoring of this reading, and its comparison with the corpus manifest
and with interop-kit-cose r13, are in [SCORE.md](SCORE.md).
