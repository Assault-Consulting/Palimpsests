# Scoring of scitt-cose-reading-1

The reading in this directory (README.md, `verifier/`, `out/`) was written from the text of
the profile `aee-scitt-cose/v0.1` and the RFCs it cites, run once over the 27 statements of
`vectors-scitt-cose` in agent-evidence-vectors 0.39.0, and frozen. This file records what
happened afterwards: the frozen verifier scored with the corpus harness, and the result compared
per member with the corpus manifest and with the per-case projection frozen in
interop-kit-cose r13 (Xinghua Zhao, lgd-passport release `v2026.12.05-interop-cose-r13`),
which asked for this reading in issue #436.

## The boundary, on both sides

The reading session was given `inputs/scitt-cose-reading-1-PROMPT.md`, the profile, the
"What a vector file is" section of the corpus README, the 27 statement files, `inputs/contract.md`
and `inputs/codes.json` (the code spellings, with no mapping to members). It fetched the RFCs
itself (`out/rfc-SHA256SUMS`). It was not given the kit, its notes, the corpus manifest, or
issue #821 and pull request #833 of agent-evidence-vectors. `inputs/fetch-inputs.sh` rebuilds
every input from its public source and checks it against `inputs/SHA256SUMS`.

The scoring session is a different matter. It had read the kit's README and notes, issue #821,
pull request #833 and the manifest before the reading was scored. It did not run or read the
kit's readers.

| Item | SHA-256 |
| --- | --- |
| `verifier/verifier.py` (frozen 2026-12-05T15:13:26Z) | `87d2391bd3e9d3ec008a2440da99db4fb2a65828cb94b42fb1efedc4a74e607c` |
| `out/verdicts.jsonl` (frozen with it) | `681a216988693158ead9a2b933de88572293c644ca88668f2a43398fd95c7aef` |
| agent-evidence-vectors 0.39.0 wheel (PyPI) | `a385488f68b5a856e04b1bc7412d12e1ae4c63ec1bcd20c823ff459cfc1fe9d0` |
| `profiles/scitt-cose.md` at tag v0.39.0 | `2f4782173a701286bb388fc08dab1e3a9819f238b6745a88160fdd53f4789284` |
| `interop-kit-cose-r13.zip` | `745fe84490113a7fe8b813b80ab1e462f6d45735b0fb084a45cf4853fc029ddf` |
| its `EXPECTATIONS_FROZEN.json` | `b4d57ffc5ae31c41ee6d10d95c6d8a712b3ebe45c3eaca19da5c4d56c07847b8` |

## How it was scored

`score/score.sh` installs the 0.39.0 wheel, `cbor2` 6.3.0 and `cryptography` 50.0.1 and runs

```
agent-evidence-vectors --corpus vectors-scitt-cose --verifier "python verifier/verifier.py"
```

The scoring run used Python 3.13.18 with the network disabled. Its report, with local paths
removed, is `score/harness-report.json`. `score/per-member.json` lists each member's kind, the
manifest's expectation, this reading's answer, the harness columns, and the status the kit's
projection gives the member.

## Result

27 members: 24 pass, 3 fail. 26 conform on the verdict; 2 have a reason-parity mismatch.

| Member | Manifest | This reading | Harness |
| --- | --- | --- | --- |
| `vc1d2e16ca13eaeb3` | invalid, `statement-expired` | valid | FAIL (verdict) |
| `vacced92411f5ac61` | invalid, `algorithm-mismatch` | invalid, `algorithm-deprecated` | FAIL (reason parity) |
| `va6a19109d269c858` | invalid, `receipt-subject-mismatch` | invalid, `receipt-root-divergence` | FAIL (reason parity) |

The other 24 members pass: 6 accept, 14 reject with the manifest's code, and 4 indeterminate
under the readings below.

**`vc1d2e16ca13eaeb3`.** The statement's `exp` is 1789038000 (2026-09-10T11:00:00Z), and the
member's `verificationTime` is 2026-09-09T12:00:00Z, 23 hours earlier (`out/trace/vc1d2e16ca13eaeb3.txt`).
This is the member of issue #821. Pull request #833, in the merge queue on 2026-12-05, traces it to a generator epoch one day off,
regenerates the corpus with no expected verdict changed, and renames the member `vdd64a0d5c4f5a14a`.
The reading recorded, as F16, the second effect #833 describes: every receipt `iat` that is
present (1789041600, 2026-09-10T12:00:00Z) falls a day after the member's `verificationTime`.

**`vacced92411f5ac61`** (Signed Statement `alg` -7). The profile treats -8 and -7 together.
Section 2.1: "In RFC 9864 Section 4.2.2 IANA updated both of those to 'Recommended:
Deprecated'"; Section 6, stage 3: "refuse -8 and -7 by identifier before touching the
signature". The manifest gives -8 `algorithm-deprecated` (`v1c44afeeeec6013c`) and -7
`algorithm-mismatch`. The reading gave both `algorithm-deprecated` (ambiguity log A9). The
profile text does not say which code -7 carries. Under the stage order, a refusal by identifier
comes before the key is resolved in stage 4. Both answers are invalid.

**`va6a19109d269c858`.** The receipt's protected header carries CWT claims `{6: 1789041600}`
only, with no `sub` (label 2). The root recomputed from the reconstructed entry is
`9a1ad4376ebcee91…f46cd344`, and the receipt signature does not verify over it (`out/trace/va6a19109d269c858.txt`).
A verifier holding these bytes sees a receipt whose signature does not verify over the root
recomputed from this entry. The text read names no code for that condition. The reading took
`receipt-root-divergence` and left `receipt-subject-mismatch` to a receipt `sub` claim, which the
profile does not check (A24). Both answers are invalid.

**Indeterminate members.** All four conform under the readings taken:

- `payload-format-undeclared`: content type required, refused `content-type-absent` (A6, A7).
- `receipt-carries-no-inclusion-proof-type`: inclusion required, `receipt-not-of-inclusion` (A20).
- `registration-time-not-carried`: time not required, valid (A24).
- `two-roots-at-one-tree-size`: verify any one, valid (A25).

## Against the kit's frozen projection

The kit freezes, for this layer, `per_case_sha256`
`c206d7d3628b4a19a07d86c0e5776d4b32d55b111ecc8dd099cce80a23cd4f19`. This is SHA-256 over the
sorted lines `id<TAB>status<TAB>conformance<TAB>reasonParity` of a harness report
(`score/projection-digest.py`). An answer set that follows the manifest on 26 members and answers
valid on `vc1d2e16ca13eaeb3` gives exactly that digest (`score/projection-reconstruction.py`).
The per-member lines of the projection are therefore known.

This reading's digest is `037d15180256ef9fa11b6af22c253c1f0e4d9c052ede943464152d377c981f7c`.
Per member:

- **Differ on 2:** `vacced92411f5ac61` and `va6a19109d269c858`. The projection passes both; this
  reading fails both on reason parity, with the same verdict.
- **Agree on 25**, including `vc1d2e16ca13eaeb3`: both answer valid, so both fail against the
  0.39.0 manifest.
- **Readings.** The projection's digest does not record which reading an indeterminate member
  was answered under. The kit's notes (`COSE_CARRIAGE_READER_20261204.md`, SHA-256
  `96e233b3…ebc23`) name `typ-sufficient` and `unsupported-proof-type` for the first two families
  above, where this reading took content type required and inclusion required. On
  `registration-time-not-carried` and `two-roots-at-one-tree-size` the two readings are the same.

## Findings of the reading checked against the RFC text

The scoring session checked these three against the RFC text and the statement bytes (29
receipts across the 27 statements). The rest of `out/findings.md` is
the reading's own and was not checked again.

- **F1, F15.** RFC 9943 Section 6: "The protected header of a Signed Statement and a Receipt MUST
  include the CWT Claims header parameter ... The CWT Claims value MUST include the Issuer Claim
  (Claim label 1) and the Subject Claim (Claim label 2)." Profile Section 5 lists alg, kid and
  vds for the receipt's protected header. No receipt in the 27 statements carries iss or sub.
- **F2.** Profile Section 5 says "RFC 9942 Section 5.2.1 marks all four REQUIRED" of alg, kid, vds
  and vdp. RFC 9942 Section 5.2.1 marks alg (1), vds (395), vdp (396) and inclusion-proof (-1)
  REQUIRED; it does not mention kid.
- **F8, F17.** The accept member `v13df07bd26f63dae` carries the inclusion proof `[1, 0, []]`.
  RFC 9942 Section 5.2, Figure 3, gives `inclusion-path: [ + bstr ]`. RFC 9162 Section 2.1.3.1
  gives an empty path for a one-leaf tree. The reading accepted it (A21). A reader that applies
  the RFC 9942 CDDL refuses an accept member.

## What this is not

It is one reading, run once, of one layer of the kit: the 27 members of `vectors-scitt-cose`.
It says nothing about the 288 members of the predicate corpus or the admission corpus. Ed25519
and SHA-256 come from `cryptography` and `hashlib`. The COSE structures, the CWT checks, the
deterministic-encoding check and the Merkle arithmetic are the reading's own code.

Prepared by Andrii Sparysh using an AI assistant.
