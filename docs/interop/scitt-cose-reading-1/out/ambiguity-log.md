# Ambiguity log: reading of aee-scitt-cose/v0.1

Each entry: the point the profile (`profile/scitt-cose.md`) and the RFCs it cites leave open,
the sentence(s) that leave it open, the reading taken by `verifier/verifier.py`, and the
statement files the reading touched. "Touched" means the reading was applied when the file was
evaluated. Where it changed nothing observable, the entry says so. File names omit `.json`.

General rules applied everywhere:

- G1. Stages run in the Section 6 order. The first failing stage ends evaluation. Every
  condition checked inside that stage is reported, so a stage can return more than one code.
  No later stage is run. Text: Section 6, "The order below is normative. A failure at any stage
  is a refusal". Contract: "A verifier may name more than one code when more than one condition
  holds." Touched: every invalid file.
- G2. Codes of this reading's own, used where `codes.json` has no spelling for the condition
  (contract, "Code vocabulary"): `not-tagged-cose-sign1`, `cose-sign1-malformed`,
  `protected-header-not-deterministic`, `observer-position-absent`,
  `observer-position-malformed`, `typ-mismatch`, `content-type-malformed`, `kid-absent`,
  `kid-unprotected`, `kid-unresolved`, `kid-ambiguous`, `payload-absent`, `signature-invalid`,
  `payload-unreadable`, `verification-time-unreadable`, `time-claim-malformed`,
  `receipt-malformed`, `inclusion-proof-malformed`, `receipt-payload-not-detached`,
  `receipt-kid-absent`, `receipt-key-untrusted`, `receipt-kid-ambiguous`, `input-malformed`,
  `verifier-could-not-evaluate`. None of these was emitted for any of the 27 files.

## Stage 1

- A1. Scope of the deterministic-encoding check. Section 6 stage 1 says "Confirm the protected
  header sits in RFC 8949 Section 4.2.1 map order, and refuse any other encoding". Section 2.1
  lists three properties: "shortest-form arguments, keys sorted in bytewise lexicographic order
  of their own deterministic encodings, and each key occurring exactly once in the map". Neither
  says whether nested maps (CWT claims, observer position) or the float and indefinite-length
  rules of RFC 8949 Section 4.2.1 are included. Reading: the whole protected-header byte string
  must be one data item that meets every RFC 8949 Section 4.2.1 rule (shortest arguments,
  shortest floats, no indefinite lengths, keys sorted bytewise in every map at every depth, no
  duplicate keys, no trailing bytes). The check is written in the verifier and uses no library.
  Code: `protected-header-not-deterministic`. Touched: all 27. All 27 passed stage 1.
- A2. Duplicate map keys outside the protected header. RFC 9052 Section 3 says "if a label
  appears multiple times, the message MUST be rejected as malformed". RFC 9052 Section 9 says
  "Applications MUST NOT parse and process messages with the same label used twice". The profile
  says nothing about the unprotected bucket. Reading: a duplicate key in any map of the outer
  structure is a stage-1 refusal (`cose-sign1-malformed`), and a duplicate in a receipt is a
  stage-7 refusal (`receipt-malformed`). Touched: all 27. It decided none.

## Stage 2

- A3. crit absent while -70001 is in the protected bucket. Stage 2: "Refuse when label -70001
  sits in the protected header and crit omits it." Reading: when crit is absent, crit omits
  -70001, so the code is `observer-position-not-critical`. Touched: v5d470e62bc419824 (crit
  absent).
- A4. "a label this profile does not define". Reading: the labels in the Section 2.1 table
  (1, 2, 3, 4, 15, 16, -70001). A crit entry outside that set gives
  `critical-parameter-unprocessable`, even when the label is present in the protected bucket.
  The Section 2.1 row "the one-element array naming label -70001" is not enforced beyond stage 2's
  own three rules (see findings F4). Touched: all files that reached stage 2. It decided
  vfd2e3344cb6eefa6 (crit `[-70001, -70055]`).
- A5. Observer position in the unprotected bucket. crit lists -70001, and -70001 sits only in
  the unprotected bucket. Reading: this is the RFC 9052 Section 3.1 fatal case quoted in stage 2,
  code `critical-parameter-unprotected`, and no second code is added. If crit does not list it
  and it is absent from the protected bucket, the code is `observer-position-absent` (not
  emitted). Touched: vecb11244fd522443.

## Stage 3

- A6. Where the remaining REQUIRED header parameters are checked. Section 2.1 says "Seven
  parameters are REQUIRED and every one of them sits in the protected bucket". Section 6 names
  alg (3), kid (4), CWT claims (5), crit and -70001 (2), but not content type (3) or typ (16).
  Section 2 says "The header checks in Section 6 run before that one [the signature]. They screen
  the protected header." Reading: the content type and typ checks run in stage 3, after the alg
  check and before the signature. Touched: every file that reached stage 3. It decided
  v71d601cc7c6464a1 (`content-type-absent`).
- A7. Content type value. Section 2.1 gives the value `application/x.aee-scitt-cose-statement+cose`.
  Section 8 says "nothing makes 2 conforming producers pick the same content type value, and a
  transparency service that dispatches policy on that value will treat two conforming statements
  as two different formats. A vector records the fork rather than resolving it." Reading:
  content type must be present in the protected bucket as a tstr or uint. Its value is not
  compared, and a different value is noted in the trace. Touched: all files that reached stage 3.
  No file carried a different value. v71d601cc7c6464a1 has no content type and is refused under
  this reading.
- A8. typ value. Section 2.1 fixes typ to `aee-scitt-cose/v0.1`, and no sentence opens it.
  Reading: typ must be present in the protected bucket with exactly that value (own code
  `typ-mismatch`). Touched: all files that reached stage 3. It decided none.
- A9. alg absent or not an integer. Stage 3 names only -19 and the refusal of -8 and -7.
  Reading: -8 and -7 give `algorithm-deprecated`. Any other value, absence of alg from the
  protected bucket included, gives `algorithm-mismatch`. Touched: all files that reached stage 3.
  It decided v1c44afeeeec6013c (alg -8) and vacced92411f5ac61 (alg -7).

## Stage 4

- A10. "Report an identifier that matched more than once as ambiguous." The text does not say
  whether that report is a refusal. Reading: when several trusted issuer keys share the kid and
  exactly one verifies, the statement passes stage 4 and the ambiguity is written to the trace and
  stderr. When more than one verifies, the code is `kid-ambiguous`. When none verifies, the code
  is `signature-invalid`. Touched: all files that reached stage 4. No file had a kid matching
  more than one issuer key.
- A11. Attached payload and a supplied `detachedPayload` both present. `vector-file-format.md`
  says detachedPayload is the payload "where the wire form detaches it". Reading: an attached
  payload is used as is. `detachedPayload` is read only when the wire payload is nil, and a nil
  payload with no `detachedPayload` is refused (`payload-absent`). Touched: all files that reached
  stage 4. v38bad1bbcbdbdf3d is the only file with a detached payload. All others carry it
  attached and have `detachedPayload: null`.

## Stage 5

- A12. lowercase-hex. Section 4 defines `sub = "sha256:" || lowercase-hex(statement.subject[0].digest.sha256)`.
  In in-toto the digest value is already a hex string. Reading: the string is lowercased and
  prefixed. The comparison with sub is exact byte equality. The payload is parsed as UTF-8 JSON
  with duplicate members refused. Touched: all files that reached stage 5. It decided
  vad7cde281e84a54b (`subject-digest-mismatch`).
- A13. Issuer identity comparison. Section 4 says "refuse a statement whose issuer claim is not
  the identity bound to the key that verified it". Reading: exact string equality between CWT
  iss and `trust.issuers[].iss` of the key that verified in stage 4. Touched: all files that
  reached stage 5. It decided vb93d431e43fe61e2.
- A14. CWT claims only in the unprotected bucket, or in neither bucket. Stage 5: "Confirm the
  protected CWT Claims appear exactly once and carry both the issuer and subject claims."
  Reading: both buckets gives `cwt-claims-duplicated`. Absence from the protected bucket, or a
  missing or non-text iss or sub, gives `cwt-claims-absent`. Touched: v8de7afebda214319 (both
  buckets) and v2cade3228c1da11a (neither).

## Stage 6

- A15. Boundary and semantics of exp and nbf. Stage 6 says "A present expiry in the past and a
  present not-before in the future are each a refusal." RFC 8392 Sections 3.1.4 and 3.1.5 defer
  to RFC 7519 Sections 4.1.4 and 4.1.5. RFC 7519 is not in the set of documents this reading may
  use, and it was not fetched; it would be needed to settle the equality case and leeway.
  Reading: no leeway. The statement is expired when verificationTime >= exp, and not yet valid
  when verificationTime < nbf. Touched: all files that reached stage 6. It decided
  vc8520277aa73cf0a (nbf 1820577600, after verificationTime) and passed vc1d2e16ca13eaeb3 (exp
  1789038000 = 2026-09-10T11:00:00Z, after verificationTime).
- A16. "the verifier's own clock". Reading: the vector's `verificationTime`, per
  `vector-file-format.md` ("Fixed, so exp and nbf members mean the same thing on every machine").
  Touched: all files that reached stage 6.

## Stage 7

- A17. Entry bytes. Section 5.1 says "The registered entry is the Transparent Statement with
  label 394 removed from its unprotected header." The text does not say whether a detached
  payload is reattached, whether tag 18 is kept, or how the shortened map is re-encoded. Reading:
  the wire bytes as received, tag 18 included, with the payload as transported (nil when
  detached). Only the unprotected map changes: its head is re-encoded in shortest form with the
  new count, and every other key/value pair keeps its original bytes and order. Leaf hash =
  SHA-256(0x00 || entry), per RFC 9162 Section 2.1.1. Touched: every file that reached stage 7.
  v38bad1bbcbdbdf3d (detached, nil on the wire) verified under this reading.
- A18. One failing receipt among several. Stage 7 says "For each Receipt, confirm ... and
  refuse". Stage 8 says "Accept only when at least 1 Receipt completed stage 7" and allows a
  Relying Party to "ignore a Receipt whose verifiable data structure it does not understand".
  Reading: any receipt present that fails stage 7 refuses the statement. RFC 9942 Section 4.3
  requires a vds that is not registered to be refused, and RFC 9942 Table 2 registers only 0
  (Reserved) and 1, so no registered-but-not-understood VDS exists to ignore. Touched: every
  file that reached stage 7. The two files with two receipts (v0fa72e24c8012749,
  v7ee2786688bfdb79) had both receipts complete, so this reading changed no verdict.
- A19. vds values. Reading: vds absent from the receipt's protected header gives
  `receipt-vds-absent`. Any value other than 1, Reserved 0 included, gives
  `receipt-vds-unregistered`. Touched: v4b65541710f581c3 (vds absent) and vc73a5ea351b6a6af
  (vds 2).
- A20. Proof-type cases. Reading: vdp (396) absent or empty gives `inclusion-proof-absent`. vdp
  holding -2 but not -1 gives `receipt-not-of-inclusion`. vdp holding neither -1 nor -2, or
  holding any label other than -1 and -2, gives `receipt-proof-type-unsupported`. A -2 next to
  -1 is not evaluated (Section 7: "this profile requires only -1"). When the -1 array holds more
  than one proof, every proof must apply, and the signature must verify over each recomputed
  root. Touched: v0636cd5206c6a98c (vdp absent, receipt unprotected map empty) and
  v3283077e1d1b5d8c (only -2).
- A21. Empty inclusion path. RFC 9942 Section 5.2 gives `inclusion-path: [ + bstr ]` (at least
  one element). RFC 9162 Section 2.1.3.1 gives `PATH(0, {d[0]}) = {}` for a one-leaf tree.
  Reading: an empty path is accepted and handed to the RFC 9162 Section 2.1.3.2 algorithm, which
  decides. Touched: v13df07bd26f63dae (tree_size 1, leaf_index 0, empty path; verified) and
  v2c7975eac1701b6c (tree_size 8, leaf_index 9, empty path; refused by the leaf_index bound).
- A22. Receipt algorithm. Section 5 says only that the protected header "carries alg (1)".
  Section 2.1 fixes -19 for the Signed Statement. Reading: the receipt alg must be -19, and any
  other value gives `receipt-algorithm-mismatch`. This check runs after the proof is applied and
  before the receipt signature. Touched: every file whose receipts reached that point. It decided
  v8819ae608ecb37ff (receipt alg -7).
- A23. Receipt with an attached payload. Section 5 says "A Receipt under this profile is a
  tagged COSE_Sign1 with a detached payload". Section 7 says "never over a root it received".
  Reading: an attached receipt payload is refused (`receipt-payload-not-detached`) and is never
  used as the root. Touched: every receipt evaluated. All were detached.
- A24. Receipt CWT claims and registration time. RFC 9943 Section 6: "The protected header of a
  Signed Statement and a Receipt MUST include the CWT Claims header parameter ... The CWT Claims
  value MUST include the Issuer Claim (Claim label 1) and the Subject Claim (Claim label 2)".
  Profile Section 5 lists alg, kid and vds for the receipt's protected header. Profile Section 7
  says "A Receipt can therefore be complete under this profile and place its registration
  nowhere in time." Reading: Section 6 of the profile governs. Receipt CWT claims, iat and any
  registration time are neither required nor checked, and are only written to the trace. The
  codes `receipt-iat-absent`, `registration-time-absent` and `receipt-subject-mismatch` are
  therefore never emitted. Touched: every file that reached stage 7. va145ee9bd51df5f8 (its
  receipt has no label 15) was accepted under this reading.
- A25. Equivocation. Section 7 says "One indeterminate vector carries 2 receipts from one
  service at one tree size with different roots. It records that the reading which accepts and
  the reading which detects the fork are both conforming readings". Reading: Section 6 has no
  fork check, so the statement is accepted when both receipts complete stage 7. The fork is
  written to the trace, and `log-equivocation` is not emitted. Touched: v7ee2786688bfdb79 (two
  receipts, kid `transparency-service-1`, tree size 8, roots ac17ff32…932c and d7a49fe6…f0ab).
- A26. Receipt kid resolution. Section 7 says "its key is a transparency-service key the verifier
  already trusts". Reading: the receipt kid (protected label 4) is matched against
  `trust.transparencyServices[].kid`, and the stage-4 rule (exactly one key verifies) is applied
  to it. Touched: every receipt that reached its signature check.

## Stage 8

- A27. Zero receipts. Reading: label 394 absent or an empty array gives
  `inclusion-proof-absent` at stage 8 (no receipt, so no inclusion proof). Touched: none. All 27
  carry label 394.
- A28. Applying the observer position. Section 6 stage 8 says "Then read the observer position and
  apply it. A statement whose reachableByObserved is true is a self-report, and a policy treating
  it otherwise falls outside this profile." Reading: the value must be a map with text vantage,
  text observedFrom and boolean reachableByObserved (else `observer-position-malformed`). true is
  accepted and noted as a self-report. It is not refused. Touched: the 9 accepted files. All
  carry `reachableByObserved: false`.

## Not checked

- A29. RFC 8785 form of the payload. Section 2 requires it, and Section 6 has no stage for it.
  Reading: not a refusal condition. The trace shows an approximate check that covers integer-only
  JSON. Touched: all files that reached stage 5. Each payload was byte-identical to that
  serialization.
- A30. predicateType. Section 1 says the type URI "is not restated here". With no value to
  compare against, it is not checked. Touched: none decided.
- A31. Labels in both buckets other than 15. RFC 9052 Section 3: "Applications SHOULD verify that
  the same label does not occur in both". Reading: only label 15 is enforced, per profile
  Section 4. Touched: none decided.
