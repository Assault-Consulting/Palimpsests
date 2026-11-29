# EU AI Act Article 12 Mapping

How Palimpsests and the PALA-1 audit log format support the
record-keeping requirements of Regulation (EU) 2024/1689 (AI Act),
as amended by Regulation (EU) 2026/1744.

**Claim form.** Palimpsests is a runtime component. It *enables
providers and deployers to meet* Article 12; conformity is a property
of the deployed system, not of this software. Nothing in this
document is legal advice.

**Legal base.** Article numbering follows the final text of
Regulation (EU) 2024/1689 as amended by Regulation (EU) 2026/1744
(in force 27 July 2026). The 2026 amendment did not modify Articles
12, 19, or 26(6); application dates for high-risk obligations are
2 December 2027 (Annex III standalone) and 2 August 2028 (Annex I
embedded). Verify against the consolidated EUR-Lex text when citing.

**Status legend.** `Shipped (v0.7)` — present in the v0.7.0 release;
`Planned (v0.8)` — scheduled, additive only (the wire format is
frozen at PALA-1 v1.0; the EVT_KIND space grows without any change to
framing or the hash contract); `Planned (post-0.8)` — on the roadmap,
not yet scheduled; `Shipped (v0.10)` — present in the v0.10.0 release;
`Shipped (v0.11)`, `Shipped (v0.12)` — present in that release.

**Provenance.** Verified against the `v0.7.0` tag (`7940dc3`); rows
marked `Shipped (v0.8)` are verified against the v0.8.0 release. PALA-1
core and both profiles are frozen at v1.0 (tag `pala1-v1.0`);
`test-vectors.json` digest `476c05ce…8193`, byte-identical since the
freeze. Capability claims below were checked against the source at
these tags. Re-checked in full on 2026-08-29 against `main` at
`ec4d38e` (post-#185); rows marked `Shipped (v0.10)` are verified
against the v0.10.0 release. Rows marked `Shipped (v0.11)` were merged
before that re-check and carried the status `Shipped (main)` until
2026-11-22; they and the `Shipped (v0.12)` row were checked on that date
against the published 0.15.0 package: the commands, modules and names
each row cites are present in it.

---

## Article 12(1) — automatic recording of events over the system lifetime

| Capability | Mechanism | Status |
|---|---|---|
| Append-only record stream; no retroactive modification | Spec §1.2 (header hashing), §4.1 (chain linking + sequence numbers), §7.1 (verification); single locked emit path in the writer; tamper demos (bit-flip, truncation, gap) in §8 | Shipped (v0.7) |
| Continuity across restarts | Spec §2.4 (segment boundaries invisible to the chain; `BOOT` links to the previous boot's head); writer-side resume of an existing chain with cross-boot test | Shipped (v0.7) |
| Recording cannot be silently disabled | No disable/pause API exists; enablement is an engine construction parameter, immutable within a process; degradation under load is itself recorded (`SHED` records, never-shed semantics) | Shipped (v0.7) |
| Automatic emission, independent of user action | Engine emits at lifecycle points: model announce/load, session spans, KV operations, guard rejections (recorded before the exception is raised), anchor on close | Shipped (v0.7) |

## Article 12(2) — events relevant for the three stated purposes

### (a) Identifying risk situations (Art. 79(1)) and substantial modification

| Capability | Mechanism | Status |
|---|---|---|
| Model/weights/configuration change as a first-class event | `MODEL_LOAD` / `MODEL_UNLOAD` events carrying the origin triple: SHA-256 digest of the weights file itself and a canonical configuration digest (order-independent, deterministic) | Shipped (v0.7) |
| Safety-relevant rejections recorded | `SAFETY` class events for guard rejections, written before the exception propagates | Shipped (v0.7) |
| Automatic incident candidates with documented, pre-registered trigger criteria | `INCIDENT_CANDIDATE` record kind (`PalaWriter.incident_candidate()`) | Shipped (v0.8) |
| Recorded acknowledgement chain for incident handling | `OVERSIGHT_ACK` record kind (`PalaWriter.oversight_ack()`) | Shipped (v0.8) |

### (b) Facilitating post-market monitoring (Art. 72)

| Capability | Mechanism | Status |
|---|---|---|
| Header-only verifiability (no keys, no payload content) | The chain and Merkle verification consume record headers only; payload bodies are never needed to verify integrity (spec §1.2) | Shipped (v0.7) |
| Packaged evidence bundle — one attachable, re-verifiable file | `pala bundle` (#164), format `pala-bundle/1`: the chain, inclusion proofs, the verification verdict, time-claims, and a manifest with per-member digests; deterministic (same inputs → byte-identical), derived and unsigned — every claim inside is re-verifiable from spec-level operations without this package's code | Shipped (v0.10) |
| Incident timeline reconstruction (supports Art. 73 reporting) | Proved ordering via sequence numbers; session spans (a crash leaves a visibly unclosed span); monotonic deltas per record | Shipped (v0.7) |
| Aggregation-friendly export (JSONL; each line carries sequence, record hash, and anchor reference so integrity is reconstructable from an archive) | `pala export jsonl` — deterministic, derived, never authoritative | Shipped (v0.8) |
| Syslog / CSV derived exports (explicitly non-authoritative) | Export tooling in the audit package | Planned (stretch, unscheduled) |

### (c) Monitoring of operation by deployers (Art. 26(5))

| Capability | Mechanism | Status |
|---|---|---|
| Verification without developer tooling | `pala verify` CLI (exit codes for sound / violation / partial; explicit partial semantics when no anchor is available) | Shipped (v0.7) |
| Independently implementable verification | Written from spec + byte-exact test vectors alone; demonstrated by five verifier implementations, three of them external — the fifth written in Perl from core modules alone (see INDEPENDENT-VERIFICATION.md and `independent-runs/`) — and reproducible by anyone via the verification kit | Shipped (v0.7) |
| Machine-readable verification verdict with one schema owner | The `pala-verification-report/2` model (#167/#168; `/2` since 0.15): the JSON Schema ships in the wheel, `checked_at` is isolated so two reports of one file differ by a single line, completeness never silently true; the evidence bundle's `verification.json` carries the same verdict fields; rendered directly by `pala report` — JSON and a self-contained static HTML page (#187, main) | Shipped (v0.10) |
| Graphical review tooling | Auditor application | Planned (post-0.8) |

## Article 12(3) — minimum logging for remote biometric systems (Annex III 1(a))

Palimpsests is not a biometric system; Article 12(3) applies to it
only by analogy. We treat 12(3) as the strictest logging baseline in
the Act and map to it deliberately.

| 12(3) item | Mechanism | Status |
|---|---|---|
| (a) Period of each use (start/end) | `SPAN_START` / `SPAN_END`; `wall_clock_ns` (Unix epoch, UTC) qualified by an explicit `time_trust` field; per-record `monotonic_ns`; verifier-side boot-scoped monotonic/clock drift advisories | Shipped (v0.8) |
| (b) Reference data identification | Stronger than an identifier: SHA-256 digest of the weights file plus configuration digest | Shipped (v0.7) |
| (c) Input data | Hash-by-default design: bodies in the inference profile are metadata-only; `body_digest` always present; raw payloads are never written by default. Retention of raw payloads, where required, is a deployer-side policy outside the log. Encrypted-payload profiles support cryptographic erasure (§4.4). From 0.16 the digest of a tool's arguments and result is keyed by default (inference profile r10, §12): under a key kept outside the log and different for every record, so that a holder of the log cannot test a guessed input against it; one record is proved by disclosing its key, and a segment's key is destroyed with a `KEY_SHRED` record noting it. The design position is stated in docs/RETENTION.md §5 | Shipped (v0.7); keyed digest in 0.16 |
| (d) Identification of natural persons involved in verification (Art. 14(5)) | Pseudonymous `operator_id` (`EVT_OPERATOR_ID`, 16 bytes) on `OVERSIGHT_ACK` records; the mapping from identifier to person remains with the deployer — no PII enters the log | Shipped (v0.8) |

## Article 14 — human oversight (related, not an Art. 12 requirement)

Oversight actions become part of the tamper-evident record via
`OVERSIGHT_ACK` (with pseudonymous `operator_id`) — Shipped (v0.8). This mapping
claims event recording only; it makes no claims about oversight user
interfaces.

## Articles 19(1) and 26(6) — log retention

| Capability | Mechanism | Status |
|---|---|---|
| Archival of whole segments without loss of verifiability | Spec §2.4; verification consumes the file sequence | Shipped (v0.7) |
| Bounded, explicit degradation when a prefix is absent | Verifying a chain whose prefix is absent — e.g. an archived-away head — reports exactly one explicit violation at position 0 (missing genesis) and verifies the remainder as sound; the loss is visible, never silent. (A truncated *tail* is a different case: it is invisible to the §7.1 chain check and is caught by the anchor, not by a position-0 violation.) | Shipped (v0.7) |
| Retention guidance for providers (≥ 6 months context) and deployers, with storage math from measured bytes/record | docs/RETENTION.md — measured per-kind footprint (~181 B/record weighted, results/audit-overhead-footprint-v0.7.0.md), archival/pruning at segment boundaries, ~4 s/GB resume cost | Shipped (v0.8) |
| Segmenting an existing monolith at record boundaries | `pala segment` (#169), manifest `pala-segments/1`; each closed segment verifies standalone from its manifest seed | Shipped (v0.10) |
| Writer-side rotation for months-long chains | `RotationPolicy` on the writer (#178, #183): record-boundary cuts, span-safe deferral, atomically-updated `pala-segments/1` manifest whose `prev_head` seeds let every closed segment verify alone; trigger math for the six-month duty in RETENTION.md §3 | Shipped (v0.11) |
| Formal prefix-consistency proofs for pruning | RFC 6962 / 9162 consistency proofs over a chain's record hashes (#228, #230): `pala consistency` / `pala consistency-verify`, document `pala-consistency-proof/1` (`docs/specs/pala-1/consistency-proof.md`), published proof vectors with negative cases; pruning with a proof in RETENTION.md | Shipped (v0.12) |

## Beyond the requirements

Article 12 requires recording; it does not require integrity
protection. The following exceed the Article's demands and are
positioned as such:

- **Tamper evidence**: per-record chain linking (§4.1) and a Merkle
  tree over records (§4.3) enabling selective disclosure with
  inclusion proofs.
- **Erasure without integrity loss**: cryptographic erasure by
  per-record key destruction (§4.4); every hash in the chain and
  tree verifies unchanged after erasure (GDPR Art. 17 compatibility).
- **Input digests that cannot be tested against a guess** (0.16): the
  digest of a tool's arguments and result is keyed per record under a
  key outside the log (inference profile §12); destroying a segment's
  key ends every check of the digests under it, and the destruction is
  noted on the chain. An unkeyed digest of guessable personal data
  remains personal data; a chain written before 0.16 carries those.
- **Documented erasure**: an erasure note — reason code plus the
  target sequence references — recorded on the `KEY_SHRED` record
  itself, so an erasure is not only performed but accounted for in
  the log — Shipped (v0.8); supports GDPR Art. 17 record-keeping.
- **Independent verifiability**: byte-exact test vectors and a
  verification protocol exercised by external implementers against
  real releases, and packaged as a self-service verification kit.
- **SCITT/COSE interop**: a chain checkpoint exports as a COSE_Sign1
  Signed Statement in RFC 9943 vocabulary for registration in a
  transparency service (#176); the verified/reported split is stated
  where the bridge is defined — Shipped (v0.11).
- **Hardware-token anchor store — tier B mechanism**: a PKCS#11 anchor
  source behind the existing anchor seams (#179), claim honesty fixed
  in the docs (#180): the mechanism is shipped and tested against a
  hermetic SoftHSM; a tier-B *claim* for a concrete deployment requires
  a real token or HSM — SoftHSM proves the code path, not the tier —
  Shipped (v0.11).

## Other frameworks

A companion mapping to **ISO/IEC 24970** (*Artificial intelligence — AI
system logging*) is in `24970-MAPPING.md`: it places PALA-1 as the
verifiable logging substrate under the standard's information model and
traceability requirements, and the EN adoption's Annex Z carries the
presumption of conformity under Regulation (EU) 2024/1689.

Condensed mappings to SOC 2 (CC6.1, CC7.2, CC8.1), ISO/IEC 42001
(6.1.2, 8.4, 9.1), and PCI DSS v4 (Req. 10) follow the same claim
form and status legend — planned as follow-up sections in this
document.
