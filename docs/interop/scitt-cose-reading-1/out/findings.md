# Findings

Facts about the profile text `aee-scitt-cose/v0.1` (sha256 2f478217…9284) in relation to the RFCs
it cites, and about statement bytes that do not fit what the profile requires of a well-formed
input. Section numbers refer to the profile unless an RFC is named. File names omit `.json`.

## Profile text against the RFCs it cites

- F1. Receipt CWT claims. RFC 9943 Section 6: "The protected header of a Signed Statement and a
  Receipt MUST include the CWT Claims header parameter ... The CWT Claims value MUST include the
  Issuer Claim (Claim label 1) and the Subject Claim (Claim label 2)". The Figure 3 CDDL in the
  same section gives `&(iss: 1) => tstr` and `&(sub: 2) => tstr` as required members of
  `CWT_Claims`. Profile Section 5 lists only alg (1), kid (4) and vds (395) for the receipt's
  protected header, and Section 6 stage 7 checks no receipt CWT claim.
- F2. kid in receipts. Section 5 says "RFC 9942 Section 5.2.1 marks all four REQUIRED" after
  listing alg, kid, vds and vdp. RFC 9942 Section 5.2.1 marks alg (1), vds (395), vdp (396) and
  inclusion-proof (-1) REQUIRED. kid (4) appears in RFC 9942 only in the examples of Figure 2.
- F3. Content type. Section 2.1 fixes content type (3) to
  `application/x.aee-scitt-cose-statement+cose` and calls it REQUIRED. Section 8 says
  "nothing makes 2 conforming producers pick the same content type value" and calls two such
  statements "two conforming statements". The two sentences do not say whether a different value
  conforms.
- F4. crit contents. The Section 2.1 table gives crit as "the one-element array naming label
  -70001". Section 6 stage 2 refuses only a label absent from the protected bucket, a label "this
  profile does not define", and an omitted -70001. A crit that also lists, for example, 15 or 16
  breaks the table row and is not refused by stage 2. RFC 9052 Section 3.1 adds that integer
  labels 0 to 7 "SHOULD be omitted" from crit.
- F5. REQUIRED parameters with no stage. Section 2.1 makes content type (3) and typ (16)
  REQUIRED in the protected bucket. Section 6 has no stage that checks them, and `codes.json` has
  `content-type-absent` but no spelling for an absent or wrong typ.
- F6. kid in the protected bucket. Section 2.1 puts kid in the protected bucket ("every one of
  them sits in the protected bucket"). RFC 9052 Section 3.1 says of kid: "it can be placed in the
  unprotected-header-parameters bucket". Section 6 stage 4 does not say which bucket kid is read
  from.
- F7. Ambiguous kid. Section 6 stage 4 says "Report an identifier that matched more than once as
  ambiguous" without saying whether that report is a refusal. `codes.json` has no spelling for it.
- F8. Inclusion path length. RFC 9942 Section 5.2 Figure 3 and Section 4.3 Figure 1 give
  `inclusion-path: [ + bstr ]`, at least one element. RFC 9162 Section 2.1.3.1 gives an empty
  path for a one-leaf tree. The profile does not say which governs.
- F9. One failing receipt among several. Section 6 stage 7 ("For each Receipt ... refuse") and
  stage 8 ("Accept only when at least 1 Receipt completed stage 7") do not say whether a
  statement with one passing and one failing receipt is accepted.
- F10. Receipt location. RFC 9942 Section 4.3 registers 394 "to enable Receipts to be conveyed
  in the protected and unprotected headers". Section 5.1 of the profile says "receipts live in
  the unprotected bucket" and defines the entry only for that case.
- F11. Receipt algorithm. Section 5 does not give a value for the receipt alg. Section 6 stage 3
  refuses -8 and -7 for the Signed Statement only.
- F12. exp and nbf. RFC 8392 Sections 3.1.4 and 3.1.5 defer the processing rules to RFC 7519
  Sections 4.1.4 and 4.1.5. RFC 7519 is not among the documents in Section 10, so the equality
  case and any leeway are not fixed by the cited set.
- F13. Citations checked and found to match the RFC text: RFC 9943 Section 6 (first quote),
  RFC 9943 Section 6.2, RFC 9052 Section 4.4 field 5, RFC 9052 Section 3.1 (crit, both quotes),
  RFC 9864 Section 4.2.1 (-19 Ed25519), RFC 9864 Section 4.2.2 (-7 ES256 and -8 EdDSA
  "Recommended: Deprecated"), RFC 9942 Section 4.4 (both quotes), RFC 9942 Section 4.3 (VDS
  registry obligation), RFC 9942 Table 2 (0 Reserved, 1 RFC9162_SHA256), RFC 9942 Section 5.2
  (leaf_index bound quoted from RFC 9162), RFC 9942 Sections 7.2 and 7.3, RFC 9943 Section 7
  (Transparent Statement, Registration time), and RFC 9943 Section 7.1 (both quotes). RFC 9597
  Section 2 says the CWT Claims parameter "MUST only occur once in either the protected or
  unprotected header", which matches Section 4.
- F14. RFC 6838 is cited in Sections 2.1 and 10 but is not on the list of RFCs this reading was
  told to fetch. It was not needed to decide any statement.

## Statement bytes against the well-formed input the profile describes

- F15. Receipt CWT claims. Every receipt in the 27 files lacks iss (1) and sub (2), which RFC 9943
  Section 6 requires of a Receipt's protected header (F1). All receipts except the one in
  va145ee9bd51df5f8 carry protected label 15 = `{6: 1789041600}` (iat only, 2026-09-10T12:00:00Z).
  The receipt in va145ee9bd51df5f8 has no label 15.
- F16. Receipt iat after verificationTime. Receipts that carry iat give 1789041600
  (2026-09-10T12:00:00Z). Every file gives verificationTime 2026-09-09T12:00:00Z, one day
  earlier. This reading does not evaluate receipt iat (ambiguity log A24).
- F17. v13df07bd26f63dae: the inclusion proof is `h'83010080'` = `[1, 0, []]`, an empty
  inclusion path, which does not fit RFC 9942 `[ + bstr ]` (F8).
- F18. v2c7975eac1701b6c: the inclusion proof is `[8, 9, []]`, with leaf_index >= tree_size and
  an empty path.
- F19. v0636cd5206c6a98c: the receipt's unprotected map is empty (`a0`), with no vdp (396),
  which RFC 9942 Section 5.2.1 marks REQUIRED.
- F20. v3283077e1d1b5d8c: the receipt's vdp holds only label -2 (consistency proof `[8, 16, ...]`)
  under a receipt that is used as the receipt of inclusion. Its protected header is the
  inclusion-proof header.
- F21. v4b65541710f581c3: the receipt's protected header has no vds (395), which RFC 9942
  Section 5.2.1 marks REQUIRED. vc73a5ea351b6a6af: vds = 2, not in RFC 9942 Table 2.
- F22. v8819ae608ecb37ff: receipt alg -7 (ES256) next to a transparency-service key that is
  Ed25519 (OKP) in `trust`.
- F23. v1c44afeeeec6013c (alg -8) and vacced92411f5ac61 (alg -7): Signed Statement alg is not
  -19.
- F24. v5d470e62bc419824: no crit (label 2) in the protected header, which Section 2.1 makes
  REQUIRED. vfd2e3344cb6eefa6: crit `[-70001, -70055]`, which is not the one-element array of
  Section 2.1. vecb11244fd522443: the observer position (-70001) is in the unprotected header,
  while crit in the protected header names it.
- F25. v71d601cc7c6464a1: no content type (3) in the protected header. v2cade3228c1da11a: no CWT
  Claims (15) in either bucket. v8de7afebda214319: CWT Claims in both buckets, with identical
  values.
- F26. v7ee2786688bfdb79: two receipts with kid `transparency-service-1`, tree size 8 and leaf
  index 3, whose inclusion paths give different recomputed roots (ac17ff32…932c and
  d7a49fe6…f0ab). Each receipt signature verifies over its own root.
- F27. Every statement uses an attached payload except v38bad1bbcbdbdf3d, whose payload is nil on
  the wire and is supplied in `detachedPayload`. Every payload checked was byte-identical to its
  integer-only RFC 8785 serialization, and every observer position is `{"vantage": "host_vmi",
  "observedFrom": "hypervisor", "reachableByObserved": false}`.
- F28. Counts. The profile's preamble gives the corpus as "6 accept, 17 reject and 4
  indeterminate". This reading returned 9 valid and 18 invalid over the 27 files.
