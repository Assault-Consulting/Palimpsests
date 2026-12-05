# Reading: aee-scitt-cose/v0.1, 27 statements, one verdict per statement

You are writing a verifier from a profile text and the RFCs it cites, and running it once
over 27 statement files. Someone else scores the result afterwards. Your job ends when the
verdicts are frozen and packaged. Work in English.

## What you have

`scitt-cose-reading-1-inputs.zip`, attached to this session. Unzip it and run
`sha256sum -c SHA256SUMS` inside `inputs/` before anything else. If any line fails, stop and
say so.

- `profile/scitt-cose.md` -- the profile `aee-scitt-cose/v0.1`, as published in
  agent-evidence-vectors at tag v0.39.0 (sha256 `2f4782173a701286bb388fc08dab1e3a9819f238b6745a88160fdd53f4789284`).
  This is the specification you implement. Read all of it before writing code.
- `profile/vector-file-format.md` -- what the fields of a statement file mean.
- `statements/*.json` -- the 27 statement files. Each carries inputs only.
- `contract.md` -- how the verifier is invoked and what it prints.
- `codes.json` -- the code spellings the scorer recognises (vocabulary only).

Fetch the RFCs the profile cites from `https://www.rfc-editor.org/rfc/rfcNNNN.txt` and record
the sha256 of each file you used in `out/rfc-SHA256SUMS`: 9943, 9942, 9052, 9053, 9864, 9597,
9596, 8392, 9162, 8949, 8785, and 8032 if you need it. If the session has no network, say so
and stop; the operator will upload them.

## The boundary

The value of this reading is that it was written from the text, so the boundary is the point:

- Do NOT open, fetch, install or search for: the `agent-evidence-vectors` package or its
  repository (`probityai/agent-evidence-vectors`), including its MANIFEST, INDEX, checker,
  generator, harness, issues and pull requests; anything under `github.com/zhaoxinghua09-cell`
  (including `lgd-passport` and `uc30-blind-cases`); `WEXP-dev/wexp-interop`; any other
  implementation of this profile; any mailing-list thread, issue or article about these
  statements. Do not run a web search about this profile or this corpus at all.
- Do NOT use a COSE or SCITT library (pycose or any other). Decode CBOR with `cbor2` and
  verify Ed25519 and compute SHA-256 with `cryptography` / `hashlib`; write the COSE
  structures (Sig_structure, header handling), the CWT claim checks and the RFC 9162 Merkle
  arithmetic yourself, from the RFC text. If you rely on a library for the deterministic
  encoding check of RFC 8949 Section 4.2.1, state which ordering rule that library applies
  and confirm in the README that it is the rule of Section 4.2.1, or write the check yourself.
- Use only the inputs above and the RFC texts. If you find you need something outside them,
  write down what and why in the ambiguity log rather than fetching it.

## Steps

1. Verify `inputs/SHA256SUMS`. Fetch the RFCs and write `out/rfc-SHA256SUMS`.
2. Read the profile in full, then the RFC sections it cites.
3. Write `verifier/verifier.py`, one file, implementing Section 6 of the profile in the order
   it gives, under the contract in `contract.md`. Where the profile defers to an RFC, follow
   the RFC. Where neither decides, take one reading, apply it everywhere it applies, and
   record it in `out/ambiguity-log.md` with the sentence(s) that leave it open.
4. You may test the verifier on statements you construct yourself. Do not tune it against
   the 27 statement files: run it on them once, in step 5.
5. Run the verifier on each of the 27 files. Write `out/verdicts.jsonl`, one line per file,
   sorted by file name:
   `{"file": "<name>.json", "verdict": "valid"|"invalid", "codes": [...], "exit": <int>, "stage": "<the Section 6 stage that decided, 1-8>", "note": "<one line>"}`
   and, for each file, `out/trace/<name>.txt` with the decoded values the verdict rests on:
   protected header labels and values, crit, alg, kid, the CWT claims (iss, sub, exp, nbf and
   any other), verificationTime, and for each receipt its vds, proof type, leaf index, tree
   size and the recomputed root in hex.
6. Freeze. Compute the sha256 of `verifier/verifier.py` and of `out/verdicts.jsonl` and write
   both, with the UTC time, to `out/FREEZE.txt`. After this, do not change the verifier or the
   verdicts. If you later see a mistake, do not fix it: write it in `out/after-freeze.md`.
7. Write:
   - `README.md`: what the reading read (inputs and their sha256, RFCs), Python and library
     versions, how to rerun the verifier on one file, and its limits. Use the words "reading"
     and "written from the profile text"; do not call it independent. End with the line
     `Prepared by Andrii Sparysh using an AI assistant.` and nothing about the assistant.
   - `out/ambiguity-log.md`: every point where the profile and the RFCs did not decide, the
     reading taken, and which statement files it touched.
   - `out/findings.md`: anything in the profile text that is unclear or contradicts an RFC it
     cites, and any statement whose bytes do not fit what the profile requires of a well-formed
     input. Facts and section numbers only.
8. Zip `verifier/`, `out/`, `README.md` and `inputs/SHA256SUMS` as
   `sparysh-reading-scitt-cose-1.zip` and give it to the operator.

## Tone of the files

Facts, section numbers, byte values. No judgement of the profile's authors or of any other
reader. Where you could not establish something, say so in one sentence.
