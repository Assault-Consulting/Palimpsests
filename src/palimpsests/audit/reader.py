# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""The reading-side facade of the audit package.

Every fact a shell renders — the Auditor, the CLI, a deployment script —
comes from ``AuditReader``; shells never parse wire bytes. The facade's one
external dependency is the trusted head, and it arrives only through the
``AnchorSource`` protocol (``anchors``): the verifier never knows where
anchors live.

One walk, shared. The container is scanned once on construction; record
*bodies* are decoded when a caller asks for records or origins — and,
today, also by ``verify()``. ``spans()``, ``boots()`` and the safety
section read headers only (SAFETY bodies alone for the latter) and use
``verify()``'s cache when it exists (U14). A truncated tail (the file
ends mid-record) is reported as exactly that (``Diagnosis`` pattern
``truncated_tail``, §2.4), never as a chain break at an earlier record.

``verify()`` is not header-only. Two of the three things it does are:
the §7.1 chain check and the ``IncrementalVerifier`` advisory come from
one pass over ``self._headers`` and touch no body. The third is not.
``_referential_advisories()`` resolves an ack to its candidate and a
shred to its targets, which needs a record's ``kind`` — a body-decoded
field carrying inference-profile values (``profiles/inference.md`` §3,
§4). That pass is bounded (U14): it decodes the records that carry a
reference and the records they name, found by an in-place probe of
each body's first TLV, so its cost follows the number of references
rather than the length of the chain — and it never materialises the
chain into the decode cache.

The checks themselves belong in this layer: ``inference.md`` §4 asks for
exactly them, as reader advisories, never chain violations. What is open
is their placement inside the method that answers the core's three
questions — ``PALA-1.md`` §3.4 describes that answer as
profile-independent, and ``inference.md`` §3.1 says the envelope
verifier never reads kinds at all. The advisory channel is this
package's own addition above §7 rather than something §7 specifies, so
this is a question about where the boundary is drawn in *this* API, not
a conformance defect. Moving the pass would change what
``Verification.advisory`` contains, so it is a decision for the
maintainers rather than something to do quietly. Tracked as U14.

The module path is chosen so extraction into ``palimpsests-audit`` renames
nothing: this facade sits above ``pala`` (the wire codec) and consumes only
its public surface, plus the inference profile's allocations
(``audit.profiles.inference``) as the single source for kind numbers (§10.5 —
the ints are imported, never re-typed). It does not import the writer.
"""

from __future__ import annotations

import struct
import threading
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from palimpsests.audit.anchors import (
    AnchorAttempt,
    AnchorReading,
    AnchorSource,
    AnchorSourceError,
)
from palimpsests.audit.names import assurance_tier_name, time_trust_name
from palimpsests.audit.pala.codec import (  # re-exported: the consumer surface
    FIXED_HEADER_LEN,
    FORMAT_VERSION,
    HEADER_FIELDS,
    MAGIC,
    RT_AGGREGATE,
    RT_ANCHOR,
    RT_BOOT,
    RT_EVENT,
    RT_GENESIS,
    RT_KEY_SHRED,
    RT_MERKLE,
    RT_SAFETY,
    RT_SHED,
    RT_SPAN_END,
    RT_SPAN_START,
    RT_WITNESS,
    TIER_A,
    TIER_B,
    TIER_BPLUS,
    TIME_HW_RTC,
    TIME_NTP_SYNCED,
    TIME_UNKNOWN,
    TIME_UNSYNCED,
    TLV_ORIGIN_CONFIG_DIGEST,
    TLV_ORIGIN_MODEL_DIGEST,
    TLV_ORIGIN_ROLE,
    TLV_SHRED_KEY_ID,
    ZERO16,
    ZERO32,
    Header,
    HeaderField,
    MalformedRecord,
    body_digest_of,
    decode_tlvs,
    iter_records,
)
from palimpsests.audit.pala.codec import record_hash as _record_hash
from palimpsests.audit.pala.incremental import VIOLATION_CODES, Advisory, AdvisoryItem
from palimpsests.audit.pala.verify import VerifyResult, verify_headers_with_advisory
from palimpsests.audit.profiles.inference import (
    DISP_ACKNOWLEDGED,
    DISP_DISMISSED,
    DISP_ESCALATED,
    EVT_ACCEPTED,
    EVT_DETAIL,
    EVT_DISPOSITION,
    EVT_KIND,
    EVT_OPERATOR_ID,
    EVT_OUTCOME,
    EVT_PAYLOAD_DIGEST,
    EVT_PAYLOAD_KEY_ID,
    EVT_PAYLOAD_KEYED,
    EVT_REF_HASH,
    EVT_REF_SEQ,
    EVT_REFUSED_EMPTY,
    EVT_REFUSED_WRONG,
    EVT_REJECTED,
    EVT_ROUTE,
    EVT_SOURCE,
    KIND_GUARD_PREFIX_RELEASE,
    KIND_GUARD_STATE_REJECT,
    KIND_GUARD_TOOL_LOOP_LIMIT,
    KIND_INCIDENT_CANDIDATE,
    KIND_KV_RESTORE,
    KIND_KV_SAVE,
    KIND_MODEL_LOAD,
    KIND_MODEL_UNLOAD,
    KIND_OVERSIGHT_ACK,
    KIND_PREFIX_COPY,
    KIND_PREFIX_WARM,
    KIND_RECOVERY_TRUNCATED_TAIL,
    KIND_REPORTS_REFUSED,
    KIND_SEGMENT_CONTINUATION,
    KIND_TOOL_CALL,
    KIND_TOOL_RESULT,
    KIND_TOOLS_OFFERED_NO_CALL,
    KIND_WRITER_CLOSE,
    KIND_WRITER_OPEN,
    OUTCOME_CANCELLED,
    OUTCOME_ERROR,
    OUTCOME_OK,
    OUTCOME_TIMEOUT,
    OUTCOME_UNOBSERVED,
    REASON_LEGAL_ERASURE,
    REASON_POLICY,
    REASON_RETENTION_EXPIRY,
    REASON_UNSPECIFIED,
    SEG_INDEX,
    SEG_PREDECESSOR_HEAD,
    SEG_PRIOR_ROOT,
    SEG_RETENTION_S,
    SHRED_DETAIL,
    SHRED_REASON,
    SHRED_TARGET_SEQS,
    SOURCE_DERIVED_FROM_TELEMETRY,
    SOURCE_PARSED_FROM_WIRE,
    SOURCE_REPORTED_BY_CLIENT,
)
from types import MappingProxyType
from typing import TYPE_CHECKING

#: The 16 zero bytes that mean "no span" in ``span_id`` / ``parent_span_id``,
#: and the 32 that mean "no predecessor" in a GENESIS ``prev_hash``. Named
#: here so a consumer compares against a meaning, not against a byte string
#: it had to know.
NO_SPAN = ZERO16
NO_PREDECESSOR = ZERO32

# The reading surface — one place to import from (docs/CONSUMER-SURFACE.md,
# rule 1). Re-exported names keep their home modules as well; both paths are
# pinned by tests/test_consumer_surface.py. The boot-statistics and clock-health
# names are resolved on first use (see __getattr__ below): those modules import
# this one, so a plain import here would be circular.
__all__ = [
    # reading and verifying
    "AuditReader",
    "Verification",
    "Diagnosis",
    "ManifestReading",
    "ContainerCheck",
    "VerifyResult",
    "RecordFields",
    "RecordBytes",
    "Advisory",
    "AdvisoryItem",
    # records
    "DecodedRecord",
    "Header",
    "decode_record",
    # structure and resolutions
    "SpanView",
    "BootView",
    "OriginView",
    "OriginState",
    "ContinuationView",
    "decode_continuation",
    "ShredView",
    "decode_shred",
    "ReportsRefusedView",
    "decode_reports_refused",
    "PayloadDigestView",
    "decode_payload_digest",
    # analytics (channel 5, re-exported)
    "boot_statistics",
    "BootStats",
    "AnchorCadence",
    "SpanStats",
    "step_catalog",
    "TimeStep",
    # the open vocabularies, as data: what this build can say, so a consumer
    # can test that it has words for all of it
    "DIAGNOSIS_PATTERNS",
    "DIAGNOSIS_QUESTIONS",
    "ADVISORY_CODES",
    "VIOLATION_CODES",
    "MANIFEST_STATUSES",
    # names for the header's two enums (also importable from audit.names)
    "assurance_tier_name",
    "time_trust_name",
    # the fixed header's layout, for a byte view (with the TLV maps above it)
    "HEADER_FIELDS",
    "HeaderField",
    "FIXED_HEADER_LEN",
    # sentinels
    "NO_SPAN",
    "NO_PREDECESSOR",
    # core numbers (frozen by the specification)
    "FORMAT_VERSION",
    "RT_GENESIS",
    "RT_BOOT",
    "RT_SPAN_START",
    "RT_SPAN_END",
    "RT_EVENT",
    "RT_MERKLE",
    "RT_AGGREGATE",
    "RT_SHED",
    "RT_SAFETY",
    "RT_ANCHOR",
    "RT_WITNESS",
    "RT_KEY_SHRED",
    "TIER_A",
    "TIER_B",
    "TIER_BPLUS",
    "TIME_UNKNOWN",
    "TIME_UNSYNCED",
    "TIME_HW_RTC",
    "TIME_NTP_SYNCED",
    # inference-profile numbers (frozen by the profile)
    "KIND_MODEL_LOAD",
    "KIND_MODEL_UNLOAD",
    "KIND_KV_SAVE",
    "KIND_KV_RESTORE",
    "KIND_PREFIX_COPY",
    "KIND_PREFIX_WARM",
    "KIND_RECOVERY_TRUNCATED_TAIL",
    "KIND_TOOL_CALL",
    "KIND_TOOL_RESULT",
    "KIND_TOOLS_OFFERED_NO_CALL",
    "KIND_SEGMENT_CONTINUATION",
    "KIND_WRITER_CLOSE",
    "KIND_WRITER_OPEN",
    "KIND_REPORTS_REFUSED",
    "KIND_GUARD_PREFIX_RELEASE",
    "KIND_GUARD_STATE_REJECT",
    "KIND_INCIDENT_CANDIDATE",
    "KIND_OVERSIGHT_ACK",
    "KIND_GUARD_TOOL_LOOP_LIMIT",
    "OUTCOME_OK",
    "OUTCOME_ERROR",
    "OUTCOME_TIMEOUT",
    "OUTCOME_CANCELLED",
    "OUTCOME_UNOBSERVED",
    "SOURCE_PARSED_FROM_WIRE",
    "SOURCE_REPORTED_BY_CLIENT",
    "SOURCE_DERIVED_FROM_TELEMETRY",
    "DISP_ACKNOWLEDGED",
    "DISP_DISMISSED",
    "DISP_ESCALATED",
]

if TYPE_CHECKING:  # what __getattr__ returns, for linters, IDEs and type checkers
    from palimpsests.audit.bootstats import (
        AnchorCadence,
        BootStats,
        SpanStats,
        boot_statistics,
    )
    from palimpsests.audit.timehealth import TimeStep, step_catalog

_LAZY = {
    "boot_statistics": "palimpsests.audit.bootstats",
    "BootStats": "palimpsests.audit.bootstats",
    "AnchorCadence": "palimpsests.audit.bootstats",
    "SpanStats": "palimpsests.audit.bootstats",
    "step_catalog": "palimpsests.audit.timehealth",
    "TimeStep": "palimpsests.audit.timehealth",
}


def __getattr__(name: str):
    """Resolve the channel-5 re-exports on first use (PEP 562)."""
    home = _LAZY.get(name)
    if home is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(home), name)
    globals()[name] = value
    return value

_TYPE_NAMES = {
    RT_GENESIS: "GENESIS",
    RT_BOOT: "BOOT",
    RT_SPAN_START: "SPAN_START",
    RT_SPAN_END: "SPAN_END",
    RT_EVENT: "EVENT",
    RT_MERKLE: "MERKLE",
    RT_AGGREGATE: "AGGREGATE",
    RT_SHED: "SHED",
    RT_SAFETY: "SAFETY",
    RT_ANCHOR: "ANCHOR",
    RT_WITNESS: "WITNESS",
    RT_KEY_SHRED: "KEY_SHRED",
}

# §10.5: single source for kind names — the values come from the profile's
# table (audit.profiles.inference), the labels are this layer's presentation.
_KIND_NAMES = {
    KIND_MODEL_LOAD: "MODEL_LOAD",
    KIND_MODEL_UNLOAD: "MODEL_UNLOAD",
    KIND_KV_SAVE: "KV_SAVE",
    KIND_KV_RESTORE: "KV_RESTORE",
    KIND_PREFIX_COPY: "PREFIX_COPY",
    KIND_PREFIX_WARM: "PREFIX_WARM",
    KIND_RECOVERY_TRUNCATED_TAIL: "RECOVERY_TRUNCATED_TAIL",
    KIND_GUARD_PREFIX_RELEASE: "GUARD_PREFIX_RELEASE",
    KIND_GUARD_STATE_REJECT: "GUARD_STATE_REJECT",
    KIND_INCIDENT_CANDIDATE: "INCIDENT_CANDIDATE",
    KIND_OVERSIGHT_ACK: "OVERSIGHT_ACK",
    KIND_TOOL_CALL: "TOOL_CALL",
    KIND_TOOLS_OFFERED_NO_CALL: "TOOLS_OFFERED_NO_CALL",
    KIND_TOOL_RESULT: "TOOL_RESULT",
    KIND_SEGMENT_CONTINUATION: "SEGMENT_CONTINUATION",
    KIND_WRITER_CLOSE: "WRITER_CLOSE",
    KIND_WRITER_OPEN: "WRITER_OPEN",
    KIND_REPORTS_REFUSED: "REPORTS_REFUSED",
    KIND_GUARD_TOOL_LOOP_LIMIT: "GUARD_TOOL_LOOP_LIMIT",
}

# Only these record types carry the profile EVT_KIND scheme in their body;
# other bodies (e.g. AGGREGATE) reuse tag 0x0001 for a different field, so
# kind resolution must never be applied to them (§10.5).
_KIND_BEARING = frozenset({RT_EVENT, RT_SAFETY})

# EVT_DISPOSITION's own three values (an OVERSIGHT_ACK's body), named the
# same way kind is — the number is what a caller checks against, the name
# is what a person reads.
_DISP_NAMES = {
    DISP_ACKNOWLEDGED: "ACKNOWLEDGED",
    DISP_DISMISSED: "DISMISSED",
    DISP_ESCALATED: "ESCALATED",
}

# EVT_SOURCE's two values (kinds 8/9, r5) — the evidence-quality mark.
# Absent on a kind 8/9 body means 0 (profile §3.1): the reader says so
# explicitly rather than leaving the field None for the default case,
# because "parsed from the wire" is a claim, not the absence of one.
_SOURCE_NAMES = {
    SOURCE_PARSED_FROM_WIRE: "parsed-from-wire",
    SOURCE_REPORTED_BY_CLIENT: "reported-by-client",
    SOURCE_DERIVED_FROM_TELEMETRY: "derived-from-telemetry",
}
_SOURCE_BEARING_KINDS = frozenset({KIND_TOOL_CALL, KIND_TOOL_RESULT})

# SHRED_REASON on a KEY_SHRED body (profile §8), in the profile's own words.
_SHRED_REASON_NAMES = {
    REASON_UNSPECIFIED: "unspecified",
    REASON_LEGAL_ERASURE: "legal_erasure",
    REASON_RETENTION_EXPIRY: "retention_expiry",
    REASON_POLICY: "policy",
}

# EVT_OUTCOME on a TOOL_RESULT (r3, r6). "unobserved" (4) is a return whose
# failure the recording vantage could not see; "ok" is a return, never a
# success (profile §3.1, note 5) — a consumer must not render either as
# "the tool worked".
_OUTCOME_NAMES = {
    OUTCOME_OK: "ok",
    OUTCOME_ERROR: "error",
    OUTCOME_TIMEOUT: "timeout",
    OUTCOME_CANCELLED: "cancelled",
    OUTCOME_UNOBSERVED: "unobserved",
}

# The kinds whose bodies carry an EVT_REF_SEQ/EVT_REF_HASH pair the
# referential pass resolves (profile §4, r2/r3). KEY_SHRED references by
# record type, not kind, and is handled beside these.
_REFERENCING_KINDS = frozenset(
    {KIND_INCIDENT_CANDIDATE, KIND_OVERSIGHT_ACK, KIND_TOOL_RESULT, KIND_GUARD_TOOL_LOOP_LIMIT}
)


class _HeaderFields:
    """The header fields the structural views read, unpacked in place."""

    __slots__ = ("record_type", "time_trust", "seq", "boot_id", "span_id", "parent_span_id")

    def __init__(self, record_type, time_trust, seq, boot_id, span_id, parent_span_id):
        self.record_type = record_type
        self.time_trust = time_trust
        self.seq = seq
        self.boot_id = boot_id
        self.span_id = span_id
        self.parent_span_id = parent_span_id


_VIEW_FIELDS = struct.Struct("<4sHHHBBQ16s32s16s16s")  # §2.1 prefix, through parent_span_id


def _header_fields(hb: bytes) -> _HeaderFields | None:
    """``Header.decode``'s accept/reject decision and the view fields,
    without constructing the ``Header``: same magic, ``header_len`` and
    ``format_version`` checks, and the same TLV bounds walk (§2.2 — a
    truncated item or one overrunning ``header_len`` rejects), so the
    set of records the views skip is exactly the set whose ``Header``
    would not decode."""
    if len(hb) < FIXED_HEADER_LEN:
        return None
    magic, ver, hlen, rtype, _tier, tt, seq, boot_id, _prev, span_id, parent = (
        _VIEW_FIELDS.unpack_from(hb, 0)
    )
    if magic != MAGIC or hlen != len(hb) or ver != 1:
        return None
    off, end = FIXED_HEADER_LEN, len(hb)
    while off < end:
        if off + 4 > end:
            return None
        ln = struct.unpack_from("<H", hb, off + 2)[0]
        off += 4 + ln
        if off > end:
            return None
    return _HeaderFields(rtype, tt, seq, boot_id, span_id, parent)


class _HeaderSeq:
    """The record headers as a sequence, sliced from the container on
    access instead of copied out of it once and held (U14, PR-8).

    ``_walk()`` used to append ``bytes(data[off:off + hlen])`` for every
    record — a persistent Python object of ~160–260 bytes per record,
    which on a million-record chain was the floor under every other
    cost. This keeps three machine-word arrays (offset, header length,
    body length) and materialises a header only when a caller asks for
    it; the temporary dies with the caller's loop iteration. Every
    consumer that iterated or indexed ``_headers`` — the verifiers, the
    views, the report, the proofs and time-health passes — sees exactly
    the same ``bytes`` values as before.
    """

    __slots__ = ("_data", "_off", "_hlen", "_blen")

    def __init__(self, data) -> None:
        self._data = data
        self._off = array("Q")
        self._hlen = array("H")
        self._blen = array("I")

    def _append(self, off: int, hlen: int, blen: int) -> None:
        self._off.append(off)
        self._hlen.append(hlen)
        self._blen.append(blen)

    def __len__(self) -> int:
        return len(self._off)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self[i] for i in range(*index.indices(len(self._off)))]
        off = self._off[index]  # negative indices resolve as on a list
        return bytes(self._data[off : off + self._hlen[index]])

    def __iter__(self) -> Iterator[bytes]:
        data, offs, hlens = self._data, self._off, self._hlen
        for i in range(len(offs)):
            off = offs[i]
            yield bytes(data[off : off + hlens[i]])

    def body_span(self, index: int) -> tuple[int, int]:
        start = self._off[index] + self._hlen[index]
        return start, start + self._blen[index]

    # In-place reads of the fixed fields the bounded passes need, so
    # they never materialise a header just to look at two words of it.
    def record_type_at(self, index: int) -> int:
        return struct.unpack_from("<H", self._data, self._off[index] + 8)[0]

    def seq_at(self, index: int) -> int:
        return struct.unpack_from("<Q", self._data, self._off[index] + 12)[0]

    def key_id_at(self, index: int) -> int:
        return struct.unpack_from("<I", self._data, self._off[index] + 116)[0]

    def has_tlv_at(self, index: int, tag: int) -> bool:
        """Whether the header at ``index`` carries a header TLV of type ``tag``,
        read in place. Meaningful only for a header :meth:`fields_at` accepts
        — the same TLVs, in the same order, ``Header.decode`` would list."""
        data = self._data
        pos = self._off[index] + FIXED_HEADER_LEN
        end = self._off[index] + self._hlen[index]
        while pos + 4 <= end:
            t, ln = struct.unpack_from("<HH", data, pos)
            if t == tag:
                return True
            pos += 4 + ln
        return False

    def body_tlv_spans(self, index: int) -> list[tuple[int, int, int]] | None:
        """The body's TLVs as ``(type, value_offset, length)``, read in place.

        ``None`` exactly when ``decode_tlvs`` would reject the body — a
        truncated item, or one overrunning the body — so a caller deciding
        from the spans decides as ``decode_record`` does. An empty body is
        an empty list.
        """
        data = self._data
        pos, end = self.body_span(index)
        out: list[tuple[int, int, int]] = []
        while pos < end:
            if pos + 4 > end:
                return None
            t, ln = struct.unpack_from("<HH", data, pos)
            pos += 4
            if pos + ln > end:
                return None
            out.append((t, pos, ln))
            pos += ln
        return out

    def fields_at(self, index: int) -> _HeaderFields | None:
        """:func:`_header_fields` read in place — same accept/reject rule."""
        off, hlen = self._off[index], self._hlen[index]
        if hlen < FIXED_HEADER_LEN:
            return None
        data = self._data
        magic, ver, rhlen, rtype, _tier, tt, seq, boot_id, _prev, span_id, parent = (
            _VIEW_FIELDS.unpack_from(data, off)
        )
        if magic != MAGIC or rhlen != hlen or ver != 1:
            return None
        pos, end = off + FIXED_HEADER_LEN, off + hlen
        while pos < end:
            if pos + 4 > end:
                return None
            ln = struct.unpack_from("<H", data, pos + 2)[0]
            pos += 4 + ln
            if pos > end:
                return None
        return _HeaderFields(rtype, tt, seq, boot_id, span_id, parent)


class _LazyRecords:
    """A seq-keyed view over the chain that decodes a record the first
    time it is asked for — the ``by_seq`` mapping the referential checks
    consume, without the whole-chain decode that used to build it.

    Only ``get`` and ``at`` exist, because those are the two things the
    checks do: resolve a referenced seq, and read the referencing record.
    When the reader's full cache is warm, entries come from it.
    """

    __slots__ = ("_reader", "_pos", "_cache")

    def __init__(self, reader: AuditReader, pos_by_seq: dict[int, int]) -> None:
        self._reader = reader
        self._pos = pos_by_seq
        self._cache: dict[int, tuple[DecodedRecord, bytes]] = {}

    def at(self, index: int) -> DecodedRecord:
        entry = self._cache.get(index)
        if entry is None:
            entry = (self._reader._record_at(index), self._reader._headers[index])
            self._cache[index] = entry
        return entry[0]

    def get(self, seq: int) -> tuple[DecodedRecord, bytes] | None:
        index = self._pos.get(seq)
        if index is None:
            return None
        self.at(index)
        return self._cache[index]


@dataclass(frozen=True)
class DecodedRecord:
    """One record, decoded to the extent this layer understands it."""

    seq: int
    index: int
    record_type: int
    type_name: str | None  # None → record_type outside the known set (§7.6)
    header: Header | None  # None → header did not decode (unknown version)
    body_tlvs: list[tuple[int, bytes]] | None  # None: no body / encrypted / opaque
    kind: int | None  # EVT_KIND for an EVENT/SAFETY body, else None
    kind_name: str | None  # resolved per §10.5; None = unknown kind, reported
    record_hash: bytes  # SHA-256 over hb (§1.2) — always present, even
    # when header did not decode: the hash is over the raw header bytes,
    # which chain verification itself hashes regardless of whether this
    # layer could interpret their fields.
    detail: str | None  # EVT_DETAIL, UTF-8, on an EVENT/SAFETY body only
    # (§10.5, the same scope kind/kind_name use) — a record type outside
    # that set may carry its own, differently-tagged detail field (e.g.
    # KEY_SHRED's SHRED_DETAIL = 0x0003, a different tag under a
    # different body schema), which this field does not read.
    operator_id: bytes | None  # EVT_OPERATOR_ID, 16 opaque bytes, an
    # OVERSIGHT_ACK's own pseudonymous operator — the mapping to a
    # person lives with the deployer, outside the log (§ writer
    # docstring). Same kind-bearing scope as detail.
    disposition: int | None  # EVT_DISPOSITION, 0/1/2 — an OVERSIGHT_ACK's
    # own disposition. Same scope as operator_id.
    disposition_name: str | None  # resolved via _DISP_NAMES; None when
    # disposition is None, or is present but not one of the three
    # known values (a record this build cannot fully interpret).
    source: int | None = None  # EVT_SOURCE on a TOOL_CALL / TOOL_RESULT
    # body (r5): 0 parsed-from-wire, 1 reported-by-client. On those two
    # kinds an absent tag decodes as 0 — the profile's "absent means
    # wire-parsed" — so the field is an int for every decodable kind 8/9
    # record; None for every other kind, where the mark has no meaning.
    source_name: str | None = None  # resolved via _SOURCE_NAMES; None
    # when source is None or an unknown value.
    outcome: int | None = None  # EVT_OUTCOME on a TOOL_RESULT (kind 9)
    # body; None on every other kind, or if the tag is missing.
    outcome_name: str | None = None  # resolved via _OUTCOME_NAMES (r6
    # adds "unobserved"); None when outcome is None or an unknown value.


@dataclass(frozen=True)
class SpanView:
    span_id: bytes
    parent_span_id: bytes
    start_seq: int
    end_seq: int | None  # None → visibly unclosed (§3.1), evidence not error
    record_seqs: list[int]


@dataclass(frozen=True)
class BootView:
    boot_id: bytes
    first_seq: int
    last_seq: int
    record_count: int
    time_trust_values: set[int]  # >1 element → mid-boot change, flagged
    recovery_seq: int | None  # RECOVERY_TRUNCATED_TAIL right after this BOOT


@dataclass(frozen=True)
class OriginView:
    role: str | None
    model_digest: bytes | None
    config_digest: bytes | None
    since_seq: int  # the MODEL_LOAD that made it active
    detail: str | None


@dataclass(frozen=True)
class OriginState:
    """The origin in force at a seq, and whether it was ended by an unload.

    ``origin`` is what :meth:`AuditReader.origin_at` returns;
    ``unloaded`` is what :meth:`AuditReader.unloaded_at` returns. Both
    come from one walk: a caller that needs both — to tell "declared,
    then unloaded" from "never declared", which ``origin=None`` alone
    cannot — used to walk the chain twice.
    """

    origin: OriginView | None
    unloaded: bool


#: Every diagnosis pattern this build can give, with the question it is
#: about. There is one diagnosis for three questions, and a pattern belongs
#: to one of them:
#:
#: - ``"consistency"`` — the file does not hold together as a chain, or
#:   does not begin where a chain begins. Question one is answered no.
#: - ``"completeness"`` — the chain holds together, and the anchor supplied
#:   does not name its head. Question one is unaffected; question two is
#:   answered no.
#: - ``None`` — about neither: ``empty_container``, where nothing was there
#:   to check.
#:
#: So a diagnosis being present does **not** mean the chain is inconsistent,
#: and a diagnosis being absent does not mean it is consistent — a body
#: altered after writing leaves ``diagnosis`` None, because the diagnosis is
#: made from the header pass. :meth:`AuditReader.is_consistent` is the
#: answer to question one.
#:
#: Open vocabulary: a release may add a pattern, never rename one or move it
#: to another question.
DIAGNOSIS_QUESTIONS: Mapping[str, str | None] = MappingProxyType({
    "not_a_container": "consistency",
    "truncated_tail": "consistency",
    "prefix_absent": "consistency",
    "seq_gap": "consistency",
    "chain_break": "consistency",
    "record_violation": "consistency",
    "declared_continuation": "consistency",
    "continuation_contradicts_manifest": "consistency",
    "unanchored_tail": "completeness",
    "replaced_or_rolled_back": "completeness",
    "empty_container": None,
})
DIAGNOSIS_PATTERNS = frozenset(DIAGNOSIS_QUESTIONS)

#: Every advisory code this build can raise (``AdvisoryItem.code``). Signals,
#: never a verdict. Open vocabulary: a release may add a code.
ADVISORY_CODES = frozenset({
    "mid_boot_time_trust_change",
    "mono_regression_in_boot",
    "wall_regression_in_boot",
    "span_unclosed",
    "span_unopened",
    "anchor_never_written",
    "boot_ended_without_close",
    "reports_refused",
    "continuation_malformed",
    "continuation_predecessor_mismatch",
    "continuation_index_not_increasing",
    "continuation_index_gap",
    "continuation_prior_root_mismatch",
    "reference_unresolved",
    "reference_hash_mismatch",
    "ack_target_not_a_candidate",
    "tool_target_not_a_call",
    "tool_call_unanswered",
    "shred_target_unresolved",
    "shred_target_key_mismatch",
})

#: ``ManifestReading.status``. Open vocabulary.
MANIFEST_STATUSES = frozenset({"matches", "contradicts", "declared_only"})


@dataclass(frozen=True)
class Diagnosis:
    """One primary diagnosis, derived from chain + anchor (first match wins).

    ``narrative`` states *consistency* ("the evidence is consistent with…"),
    never intent; a consumer may override the sentence, never the pattern.
    """

    pattern: str
    at_seq: int | None
    expected: str | None
    narrative: str
    #: For ``record_violation``: the violation's code (U24), the field to
    #: branch on — ``expected`` carries its reason, a sentence. None for
    #: every other pattern.
    code: str | None = None

    @property
    def question(self) -> str | None:
        """Which question this diagnosis is about: ``"consistency"``,
        ``"completeness"``, or None — see :data:`DIAGNOSIS_QUESTIONS`.
        Derived from ``pattern``, so the two cannot disagree. None also for
        a pattern this build does not know."""
        return DIAGNOSIS_QUESTIONS.get(self.pattern)


@dataclass(frozen=True)
class ManifestReading:
    """The segments manifest a verdict consulted, named so it can be checked.

    A verdict on a segment whose first record declares a continuation rests
    on two files: the container, and the ``<stem>.segments.json`` manifest
    beside it that ``declared_continuation`` and
    ``continuation_contradicts_manifest`` are decided against. A consumer
    that identifies what it verified by digest needs the second file's
    identity as much as the first's (U17).

    ``sha256`` is over the bytes this reader read and judged — one read,
    hashed and parsed from the same buffer — so it describes the manifest
    the diagnosis rests on, not whatever the file holds by the time a
    caller looks. ``None`` when nothing was read.
    """

    path: str | None  # the manifest looked for; None when there was no path to derive it from
    status: str  # "matches" | "contradicts" | "declared_only" — as the diagnosis used it
    sha256: bytes | None  # SHA-256 of the bytes read; None when no file was read
    detail: str | None  # why the status is what it is, when that is not plain


@dataclass(frozen=True)
class ContainerCheck:
    """The second half of question one (§2.4, §7.1): is the container
    well-formed, and does every body match the digest its header binds?

    ``verify()`` answers from headers alone, so a swapped body is invisible
    to it; this walks the bodies. A second pass over the file, which is why
    it is its own method and not a field of :class:`Verification` — a
    consumer that only browses does not pay for it (U21). The report's
    ``container`` section is this object.
    """

    well_formed: bool  # the walk reached the end of the file on a record boundary
    malformed: str | None  # why it did not, in the walker's words; None when it did
    bytes_parsed: int  # bytes of whole records walked
    bytes_total: int  # bytes in the file
    body_digest_mismatches: list[int]  # seqs whose body does not match its header's digest


@dataclass(frozen=True)
class RecordFields:
    """A record's body fields a consumer filters on, without decoding it (U29).

    Each field means exactly what the same field of :class:`DecodedRecord`
    means, ``None`` included: ``kind is None`` — the record carries no kind;
    ``kind`` set and ``kind_name`` ``None`` — a kind this build does not know.
    ``record_fields_at(i)`` and ``record_at(i)`` agree on every record.
    """

    kind: int | None
    kind_name: str | None
    source: int | None
    source_name: str | None
    outcome: int | None
    outcome_name: str | None
    #: The first ``EVT_DETAIL`` on an EVENT/SAFETY body, UTF-8 with
    #: replacement — any length, so an empty one is ``""``, not ``None``
    #: (U30). The same value ``record_at(i).detail`` gives.
    detail: str | None = None


@dataclass(frozen=True)
class RecordBytes:
    """A record's bytes exactly as the file holds them (U31).

    ``Header.decode`` keeps every field and every TLV, so for a header it
    accepts, ``header == header_at(i).encode()``. This accessor matters for
    the rest: a header it does not accept (an unknown version, malformed
    TLVs), where there is nothing to re-encode and these bytes are the only
    view; and every body, ciphertext included, which no other call returns.
    """

    offset: int  # where the record starts in the file
    header: bytes  # the fixed header and its TLVs, as stored
    body: bytes  # as stored; ciphertext for an encrypted body


@dataclass(frozen=True)
class Verification:
    chain: VerifyResult
    anchor: AnchorReading | None
    anchor_attempts: list[AnchorAttempt]
    complete_to_anchor: bool | None  # tri-state; None = not checked
    anchor_lag: int | None
    diagnosis: Diagnosis | None  # only when something failed
    advisory: Advisory  # always present, never a verdict
    manifest: ManifestReading | None = None  # the manifest the diagnosis
    # consulted (U17); None when the verdict consulted none — the first
    # record declares no continuation, so no second file is involved.


class AuditReader:
    """Read a PALA-1 container: verify it, and view its structure."""

    def __init__(self, data, *, anchor: AnchorSource | None = None) -> None:
        self._data = data
        self._anchor = anchor
        self._source_path: str | None = None  # set by open(); the manifest lives beside it
        self._file = None
        self._mmap = None
        self._verification: Verification | None = None
        self._manifest_reading: ManifestReading | None = None  # set by verify()
        self._structure: tuple[list[BootView], list[SpanView]] | None = None
        self._decoded: list[DecodedRecord] | None = None
        # Sparse decode cache for the bounded paths (verify()'s
        # referential pass, the safety section, the kind probe's
        # fallback): a record decoded once on demand is not decoded
        # again by the next caller. The full cache above supersedes it.
        self._partial: dict[int, DecodedRecord] = {}
        # seq → file position of the first record carrying it, built on
        # the first record_by_seq() call from header bytes in place —
        # no record is decoded to build it (U16).
        self._first_pos_by_seq: dict[int, int] | None = None
        # Built once, on the first origin or shred question (U23): what
        # those answers need, read from headers and the few bodies that
        # matter, so neither question decodes the chain.
        self._origin_index: tuple[array, array, array, bytearray] | None = None
        self._shredded: dict[int, int] | None = None
        self._container: ContainerCheck | None = None  # set by container_check()
        # One re-entrant lock around every cache-filling path (U14, PR-9):
        # verify(), the full decode, the sparse decode. Concurrent
        # callers on a cold reader used to each run the whole pass and
        # each hold their own transient state — N callers, N runs, N
        # times the memory. Now the first fills the cache and the rest
        # read it. Re-entrant because verify() reaches _record_at()
        # through the referential pass on the same thread.
        self._lock = threading.RLock()
        self._headers = _HeaderSeq(data)
        self._truncated = False
        self._truncated_detail: str | None = None
        self._truncated_at: int | None = None  # byte offset the walk stopped at
        self._walk()

    # ── construction ────────────────────────────────────────────────────
    @classmethod
    def from_bytes(cls, data: bytes, *, anchor: AnchorSource | None = None) -> AuditReader:
        return cls(data, anchor=anchor)

    @classmethod
    def open(cls, path, *, anchor: AnchorSource | None = None) -> AuditReader:
        import mmap
        import os

        fh = open(path, "rb")
        size = os.fstat(fh.fileno()).st_size
        if size == 0:
            fh.close()
            return cls(b"", anchor=anchor)
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        obj = cls(mm, anchor=anchor)
        obj._source_path = os.fspath(path)
        obj._file = fh
        obj._mmap = mm
        return obj

    def close(self) -> None:
        if self._mmap is not None:
            self._mmap.close()
            self._mmap = None
        if self._file is not None:
            self._file.close()
            self._file = None

    def __enter__(self) -> AuditReader:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ── the one shared walk ─────────────────────────────────────────────
    def _walk(self) -> None:
        data = self._data
        n = len(data)
        off = 0
        while off < n:
            if off + FIXED_HEADER_LEN > n:
                self._truncated = True
                self._truncated_detail = f"fixed header cut at offset {off}"
                self._truncated_at = off
                break
            if bytes(data[off : off + 4]) != MAGIC:
                self._truncated = True
                self._truncated_detail = f"bad magic at offset {off}"
                self._truncated_at = off
                break
            (hlen,) = struct.unpack_from("<H", data, off + 6)
            if hlen < FIXED_HEADER_LEN:
                self._truncated = True
                self._truncated_detail = f"header_len={hlen} below fixed size at offset {off}"
                self._truncated_at = off
                break
            (blen,) = struct.unpack_from("<I", data, off + 120)
            end = off + hlen + blen
            if end > n:
                self._truncated = True
                self._truncated_detail = f"record at offset {off} cut short"
                self._truncated_at = off
                break
            self._headers._append(off, hlen, blen)
            off = end

    # ── verification ────────────────────────────────────────────────────
    def verify(self) -> Verification:
        """The core's three questions, plus the advisory channel.

        The chain check (§7.1) and the ``IncrementalVerifier`` advisory
        come from one header pass. ``advisory`` additionally carries the
        referential items from :meth:`_referential_advisories`, a
        bounded body pass over the records that carry references and
        the records they name — see the module docstring and U14. The
        whole chain is never decoded here; the sparse cache keeps what
        was decoded for the report path.

        Cached: the first call pays, every call after it is free.

        Serialised: concurrent callers on a cold reader queue on the
        reader's lock; the first runs the passes, the rest return the
        cached result. A reader is still one file's worth of state — a
        caller serving many files holds one reader per file.
        """
        if self._verification is not None:
            return self._verification
        with self._lock:
            if self._verification is not None:
                return self._verification
            return self._verify_locked()

    def _verify_locked(self) -> Verification:
        anchor_reading: AnchorReading | None = None
        anchor_attempts: list[AnchorAttempt] = []
        if self._anchor is not None:
            anchor_reading, anchor_attempts = self._resolve_anchor()

        expected = anchor_reading.head if anchor_reading is not None else None
        self._manifest_reading = None
        chain, header_advisory = verify_headers_with_advisory(
            self._headers, expected_head=expected
        )
        advisory = Advisory(items=header_advisory.items + self._referential_advisories())
        diagnosis = self._derive_diagnosis(chain)

        self._verification = Verification(
            chain=chain,
            anchor=anchor_reading,
            anchor_attempts=anchor_attempts,
            complete_to_anchor=chain.complete_to_anchor,
            anchor_lag=chain.anchor_lag,
            diagnosis=diagnosis,
            advisory=advisory,
            manifest=self._manifest_reading,
        )
        return self._verification

    def head(self) -> bytes:
        return self.verify().chain.head

    def is_consistent(self) -> bool:
        """Question one, in one answer: does this file hold together?

        The header chain verifies (§7.1), the container walks to its end
        (§2.4), and every body matches the digest its header binds. The same
        rule as ``consistency.ok`` in ``pala verify --json`` and
        ``consistent`` in the export and the bundle.

        Not derivable from :attr:`Verification.diagnosis`: an anchor that
        does not name the head gives a diagnosis on a consistent chain, and
        an altered body gives none on an inconsistent one. An empty file is
        consistent — nothing contradicts anything — which is not a log found
        intact (clarification C-8); the report's verdict says ``empty``.

        Costs :meth:`verify` and :meth:`container_check`, each computed once
        per reader and kept.
        """
        check = self.container_check()
        return (
            self.verify().chain.chain_ok
            and check.well_formed
            and not check.body_digest_mismatches
        )

    def container_check(self) -> ContainerCheck:
        """Walk the bodies: §2.4 well-formedness and the body digests.

        Computed once per reader and kept, like :meth:`verify`. Reads the
        bytes the reader holds — no second read of the file.
        """
        cached = self._container
        if cached is not None:
            return cached
        with self._lock:
            if self._container is None:
                parsed = 0
                mismatches: list[int] = []
                malformed: str | None = None
                try:
                    for hb, body in iter_records(self._data):
                        parsed += len(hb) + len(body)
                        if body and body_digest_of(body) != hb[124:156]:
                            mismatches.append(struct.unpack_from("<Q", hb, 12)[0])
                except MalformedRecord as e:
                    malformed = str(e)
                self._container = ContainerCheck(
                    well_formed=malformed is None,
                    malformed=malformed,
                    bytes_parsed=parsed,
                    bytes_total=len(self._data),
                    body_digest_mismatches=mismatches,
                )
            return self._container

    def _resolve_anchor(self) -> tuple[AnchorReading | None, list[AnchorAttempt]]:
        src = self._anchor
        kind = getattr(src, "source_kind", "unknown")
        detail = getattr(src, "source_detail", "")
        try:
            reading = src.current_head()
        except AnchorSourceError as exc:
            return None, [
                AnchorAttempt(
                    source_kind=getattr(exc, "source_kind", kind),
                    source_detail=getattr(exc, "source_detail", detail),
                    outcome="error",
                    error=str(exc),
                )
            ]
        attempts = getattr(src, "last_attempts", None)
        if attempts is not None:
            return reading, list(attempts)
        outcome = "answered" if reading is not None else "absent"
        return reading, [AnchorAttempt(kind, detail, outcome, None)]

    def _referential_advisories(self) -> list[AdvisoryItem]:
        """Body-level referential integrity — advisory, never a violation.

        The r2 semantics reference other records (an ack names its
        candidate, an erasure note names its targets); whether those
        references resolve is *semantic* integrity, so a failure is an
        :class:`AdvisoryItem`, never a chain violation — the chain is
        sound either way (profile r2). Header-only verification (§7.1)
        cannot see any of this by design; it lives here, in the reader.

        Cross-boot references resolve naturally: the map is seq-indexed
        over the whole chain, and the r2 loop is explicitly allowed to
        close across a resume.

        Bounded (U14, PR-7): the pass decodes the records that *carry* a
        reference and the records they *name* — nothing else. Three
        phases: the seq→position map comes from header bytes; which
        records carry a reference comes from the in-place kind probe
        (a body's first TLV, no copy) and the record type; only those,
        and the targets they resolve to, are decoded. Cost scales with
        the number of references, not the length of the chain. If the
        whole chain is already decoded (a caller asked for ``records()``)
        that cache is used and nothing is decoded twice.

        The seq map keeps the same semantics as the dict of decoded
        records it replaces — position of a seq's first occurrence,
        record of its last — so a chain with duplicated seqs (a broken
        one) yields the same items in the same order as before.
        """
        headers = self._headers
        # phase 1 — seq → position, from header offset 12 (§2.1), in place
        seq_at = headers.seq_at
        pos_by_seq: dict[int, int] = {}
        for i in range(len(headers)):
            pos_by_seq[seq_at(i)] = i
        by_seq = _LazyRecords(self, pos_by_seq)

        # phase 2 — which records carry a reference: kind probe + record type
        items: list[AdvisoryItem] = []
        continuations: list[DecodedRecord] = []
        # seq -> position of each TOOL_CALL no TOOL_RESULT has named yet
        open_calls: dict[int, int] = {}
        rtype_at = headers.record_type_at
        for i in pos_by_seq.values():
            rtype = rtype_at(i)
            if rtype == RT_KEY_SHRED:
                dr = by_seq.at(i)
                if dr.body_tlvs is not None:
                    items.extend(self._check_shred_targets(dr, by_seq))
                continue
            if rtype not in _KIND_BEARING:
                continue
            probed = self._kind_probe(i)
            if probed == KIND_SEGMENT_CONTINUATION:
                continuations.append(by_seq.at(i))
                continue
            if probed == KIND_REPORTS_REFUSED:
                dr = by_seq.at(i)
                view = decode_reports_refused(dr)
                if view is not None:
                    # The record is the evidence; the advisory is how a
                    # report says so without the reader of it walking records.
                    items.append(AdvisoryItem(
                        "reports_refused", dr.seq,
                        dr.header.boot_id if dr.header is not None else None,
                        f"{view.refused_empty + view.refused_wrong + view.rejected} "
                        f"report(s) to {view.route} had not got in when this was written "
                        f"({view.refused_empty} refused with an empty credential, "
                        f"{view.refused_wrong} with a wrong one, {view.rejected} read "
                        f"and rejected; {view.accepted} accepted): "
                        "tool events a client tried to report may be missing from this chain",
                    ))
                continue
            if probed == KIND_TOOL_CALL:
                open_calls[seq_at(i)] = i
                continue
            if probed not in _REFERENCING_KINDS:
                continue
            if probed == KIND_TOOL_RESULT:
                answered = self._ref_seq_in_place(i)
                if answered is not None:
                    open_calls.pop(answered, None)
            if self._decoded is None:
                # phase 3, cold reader — read in place, decode nothing (U28).
                # On an agent's log every TOOL_RESULT references its call,
                # so decoding both halves decoded — and, through the sparse
                # cache, kept — the whole chain.
                items.extend(self._check_reference_in_place(i, pos_by_seq))
            else:
                # phase 3, warm reader — the decoded records are at hand
                items.extend(self._check_reference(by_seq.at(i), by_seq))
        data = self._data
        for seq, i in open_calls.items():
            start = headers._off[i]
            # The chain holds the call and nothing about how it ended. It
            # says no more than that: the tool may have run to the end, and
            # a chain still being written may yet receive the result.
            items.append(AdvisoryItem(
                "tool_call_unanswered", seq, bytes(data[start + 20 : start + 36]),
                f"TOOL_CALL at seq {seq} has no TOOL_RESULT in this chain: "
                "how the call ended was not recorded",
            ))
        items.extend(self._check_continuations(continuations))
        items.extend(self._lifecycle_advisories(pos_by_seq))
        return items

    def _ref_seq_in_place(self, index: int) -> int | None:
        """The seq a record's last ``EVT_REF_SEQ`` names, read in place."""
        _fields, spans = self._fields_in_place(index)
        if spans is None:
            return None
        raw = None
        for t, off, ln in spans:
            if t == EVT_REF_SEQ:
                raw = bytes(self._data[off : off + ln])
        if raw is None or len(raw) != 8:
            return None
        return struct.unpack("<Q", raw)[0]

    def _lifecycle_advisories(self, pos_by_seq: dict[int, int]) -> list[AdvisoryItem]:
        """A boot whose writer said it would close, and did not (profile r8).

        A writer that writes ``WRITER_CLOSE`` as its last record says so
        first, with ``WRITER_OPEN`` directly behind its ``GENESIS`` or
        ``BOOT``. A boot that holds a ``WRITER_OPEN``, is followed by another
        boot, and does not end with ``WRITER_CLOSE`` was stopped without
        being closed: a crash, a kill, a power cut. Advisory, never a
        violation — the chain is whole, and a process that died is not an
        altered record.

        Nothing is said of the last boot in the file: its writer may still
        be writing. Nothing is said of a boot with no ``WRITER_OPEN``: its
        writer never promised a close (every chain written before r8).

        Reads two bodies' first TLV per boot, in place — the record behind
        each ``GENESIS``/``BOOT``, and the last record of each boot.
        """
        boots = self.boots()
        if len(boots) < 2:
            return []
        rtype_at = self._headers.record_type_at
        items: list[AdvisoryItem] = []
        for boot in boots[:-1]:
            first, last = pos_by_seq.get(boot.first_seq), pos_by_seq.get(boot.last_seq)
            if first is None or last is None or last < first:
                continue  # a chain too damaged to speak of boots; the verdict says so
            promised = any(
                self._kind_probe(i + 1) == KIND_WRITER_OPEN
                for i in range(first, last)  # i + 1 stays inside the boot
                if rtype_at(i) in (RT_GENESIS, RT_BOOT)
            )
            if promised and self._kind_probe(last) != KIND_WRITER_CLOSE:
                items.append(AdvisoryItem(
                    "boot_ended_without_close", boot.last_seq, boot.boot_id,
                    "this boot's writer declared that it marks its close (WRITER_OPEN) "
                    f"and the boot ends at seq {boot.last_seq} without WRITER_CLOSE: "
                    "it was stopped without being closed",
                ))
        return items

    def _check_continuations(self, records: list[DecodedRecord]) -> list[AdvisoryItem]:
        """Profile §3.2 reader checks on SEGMENT_CONTINUATION records (r6).

        Advisory, never a violation. Checked: the body is well-formed; the
        declared predecessor is the record's own ``prev_hash``; segment
        indices increase, and are consecutive when the whole chain from
        GENESIS is present; and, when it is, ``SEG_PRIOR_ROOT`` equals the
        root recomputed here from the records themselves — the declaration
        checked against the evidence, not only against itself.

        Not checked: "first record of its file". A concatenation of
        segments is a valid container (core §2.4) in which every
        continuation sits mid-file, and nothing in the bytes tells the two
        apart; the writer's own tests hold that rule instead.
        """
        items: list[AdvisoryItem] = []
        if not records:
            return items
        full_chain = (
            len(self._headers) > 0
            and self._headers.seq_at(0) == 0
            and self._headers.record_type_at(0) == RT_GENESIS
        )
        views: list[tuple[DecodedRecord, ContinuationView]] = []
        for dr in sorted(records, key=lambda r: r.index):
            view = decode_continuation(dr)
            if view is None:
                items.append(AdvisoryItem(
                    code="continuation_malformed", at_seq=dr.seq,
                    boot_id=dr.header.boot_id if dr.header else None,
                    detail="SEGMENT_CONTINUATION without all four SEG_* tags at "
                    "their profile widths (32/4/8/32 bytes)",
                ))
                continue
            if dr.header is not None and view.predecessor_head != dr.header.prev_hash:
                items.append(AdvisoryItem(
                    code="continuation_predecessor_mismatch", at_seq=dr.seq,
                    boot_id=dr.header.boot_id,
                    detail="SEG_PREDECESSOR_HEAD differs from the record's own prev_hash",
                ))
            views.append((dr, view))
        for (_, a), (dr, b) in zip(views, views[1:], strict=False):
            if b.segment_index <= a.segment_index:
                items.append(AdvisoryItem(
                    code="continuation_index_not_increasing", at_seq=dr.seq,
                    boot_id=dr.header.boot_id if dr.header else None,
                    detail=f"SEG_INDEX {b.segment_index} after {a.segment_index}",
                ))
            elif full_chain and b.segment_index != a.segment_index + 1:
                items.append(AdvisoryItem(
                    code="continuation_index_gap", at_seq=dr.seq,
                    boot_id=dr.header.boot_id if dr.header else None,
                    detail=f"SEG_INDEX {b.segment_index} after {a.segment_index}, "
                    "with the whole chain present",
                ))
        if full_chain and views:
            # One frontier walk up to the last continuation — paid only by a
            # chain that has continuation records at all.
            from palimpsests.audit.pala.frontier import MerkleFrontier

            frontier = MerkleFrontier()
            pending = sorted(views, key=lambda dv: dv[1].seq)
            k = 0
            for i, hb in enumerate(self._headers):
                while k < len(pending) and pending[k][1].seq == i:
                    dr, view = pending[k]
                    if frontier.root() != view.prior_root:
                        items.append(AdvisoryItem(
                            code="continuation_prior_root_mismatch", at_seq=dr.seq,
                            boot_id=dr.header.boot_id if dr.header else None,
                            detail="SEG_PRIOR_ROOT is not the derived root of the "
                            f"{view.seq} records before it, as recomputed from them",
                        ))
                    k += 1
                if k == len(pending):
                    break
                frontier.append(_record_hash(hb))
        return items

    def _hash_verified_target(
        self,
        dr: DecodedRecord,
        by_seq: dict[int, tuple[DecodedRecord, bytes]],
    ) -> DecodedRecord | None:
        """``dr``'s own ``EVT_REF_SEQ`` / ``EVT_REF_HASH`` resolved to a
        record in the chain whose own hash matches — or ``None`` for
        every other case: no reference present, an unresolved seq, or a
        hash that does not match.

        The one check r2 resolution rests on, shared by
        :meth:`_check_reference` (which reports *why* a reference failed,
        so it still does its own extraction to build that message) and
        :meth:`acknowledged_candidates` (which only needs whether
        resolution succeeded). One definition of "resolves", not two —
        a second one is how a report could once call a candidate
        acknowledged by an ack whose hash the advisory channel was
        already flagging as wrong.
        """
        tlvs = dict(dr.body_tlvs or [])
        raw_seq = tlvs.get(EVT_REF_SEQ)
        raw_hash = tlvs.get(EVT_REF_HASH)
        if raw_seq is None or len(raw_seq) != 8 or raw_hash is None:
            return None
        (ref_seq,) = struct.unpack("<Q", raw_seq)
        target = by_seq.get(ref_seq)
        if target is None:
            return None
        target_dr, target_hb = target
        if _record_hash(target_hb) != raw_hash:
            return None
        return target_dr

    def _check_reference(
        self,
        dr: DecodedRecord,
        by_seq: dict[int, tuple[DecodedRecord, bytes]],
    ) -> list[AdvisoryItem]:
        tlvs = dict(dr.body_tlvs or [])
        raw_seq = tlvs.get(EVT_REF_SEQ)
        raw_hash = tlvs.get(EVT_REF_HASH)
        if raw_seq is None or len(raw_seq) != 8 or raw_hash is None:
            return []  # a candidate MAY omit the reference; nothing to resolve
        (ref_seq,) = struct.unpack("<Q", raw_seq)
        boot = dr.header.boot_id if dr.header is not None else None
        who = dr.kind_name or f"kind {dr.kind}"
        target = by_seq.get(ref_seq)
        if target is None:
            return [
                AdvisoryItem(
                    "reference_unresolved",
                    dr.seq,
                    boot,
                    f"{who} at seq {dr.seq} references seq {ref_seq}, "
                    "which is not in the chain",
                )
            ]
        target_dr = self._hash_verified_target(dr, by_seq)
        if target_dr is None:
            return [
                AdvisoryItem(
                    "reference_hash_mismatch",
                    dr.seq,
                    boot,
                    f"{who} at seq {dr.seq} references seq {ref_seq}, but the "
                    "referenced record's hash differs from the bound EVT_REF_HASH",
                )
            ]
        if dr.kind == KIND_OVERSIGHT_ACK and target_dr.kind != KIND_INCIDENT_CANDIDATE:
            return [
                AdvisoryItem(
                    "ack_target_not_a_candidate",
                    dr.seq,
                    boot,
                    f"OVERSIGHT_ACK at seq {dr.seq} resolves (hash-bound) to seq "
                    f"{ref_seq}, which is not an INCIDENT_CANDIDATE",
                )
            ]
        if (
            dr.kind in (KIND_TOOL_RESULT, KIND_GUARD_TOOL_LOOP_LIMIT)
            and target_dr.kind != KIND_TOOL_CALL
        ):
            # r3: a result MUST bind to its call, and the loop guard MAY
            # name the last call — either way, a resolved reference whose
            # target is not a TOOL_CALL is semantic drift worth surfacing.
            return [
                AdvisoryItem(
                    "tool_target_not_a_call",
                    dr.seq,
                    boot,
                    f"{who} at seq {dr.seq} resolves (hash-bound) to seq "
                    f"{ref_seq}, which is not a TOOL_CALL",
                )
            ]
        return []

    def _check_reference_in_place(
        self, index: int, pos_by_seq: dict[int, int]
    ) -> list[AdvisoryItem]:
        """:meth:`_check_reference`, from bytes read in place (U28).

        The same items for the same chain: the reference is the last
        ``EVT_REF_SEQ`` / ``EVT_REF_HASH`` in the body (``dict`` keeps the
        last), the target is resolved through the same seq map, its hash is
        the hash of its header bytes, and its kind is read by the rules
        :func:`decode_record` applies. A body ``decode_record`` would not
        parse yields nothing, as there. Held by a differential test against
        the decoded path on a warm reader.
        """
        headers = self._headers
        fields, spans = self._fields_in_place(index)
        if spans is None:
            return []
        data = self._data
        raw_seq = raw_hash = None
        for t, off, ln in spans:
            if t == EVT_REF_SEQ:
                raw_seq = bytes(data[off : off + ln])
            elif t == EVT_REF_HASH:
                raw_hash = bytes(data[off : off + ln])
        if raw_seq is None or len(raw_seq) != 8 or raw_hash is None:
            return []
        (ref_seq,) = struct.unpack("<Q", raw_seq)
        seq = headers.seq_at(index)
        start = headers._off[index]
        boot = bytes(data[start + 20 : start + 36])
        who = fields.kind_name or f"kind {fields.kind}"
        t_index = pos_by_seq.get(ref_seq)
        if t_index is None:
            return [AdvisoryItem(
                "reference_unresolved", seq, boot,
                f"{who} at seq {seq} references seq {ref_seq}, which is not in the chain",
            )]
        if _record_hash(headers[t_index]) != raw_hash:
            return [AdvisoryItem(
                "reference_hash_mismatch", seq, boot,
                f"{who} at seq {seq} references seq {ref_seq}, but the referenced "
                "record's hash differs from the bound EVT_REF_HASH",
            )]
        target_kind = self._fields_in_place(t_index)[0].kind
        if fields.kind == KIND_OVERSIGHT_ACK and target_kind != KIND_INCIDENT_CANDIDATE:
            return [AdvisoryItem(
                "ack_target_not_a_candidate", seq, boot,
                f"OVERSIGHT_ACK at seq {seq} resolves (hash-bound) to seq "
                f"{ref_seq}, which is not an INCIDENT_CANDIDATE",
            )]
        if (
            fields.kind in (KIND_TOOL_RESULT, KIND_GUARD_TOOL_LOOP_LIMIT)
            and target_kind != KIND_TOOL_CALL
        ):
            return [AdvisoryItem(
                "tool_target_not_a_call", seq, boot,
                f"{who} at seq {seq} resolves (hash-bound) to seq "
                f"{ref_seq}, which is not a TOOL_CALL",
            )]
        return []

    def _check_shred_targets(
        self,
        dr: DecodedRecord,
        by_seq: dict[int, tuple[DecodedRecord, bytes]],
    ) -> list[AdvisoryItem]:
        tlvs = dict(dr.body_tlvs or [])
        raw = tlvs.get(SHRED_TARGET_SEQS)
        if raw is None or len(raw) % 8 != 0:
            return []  # targets are optional (profile §8)
        shred_key = None
        if dr.header is not None:
            kid = _origin_tlv(dr.header, TLV_SHRED_KEY_ID)
            if kid is not None and len(kid) == 4:
                (shred_key,) = struct.unpack("<I", kid)
        boot = dr.header.boot_id if dr.header is not None else None
        items: list[AdvisoryItem] = []
        for i in range(0, len(raw), 8):
            (t_seq,) = struct.unpack_from("<Q", raw, i)
            target = by_seq.get(t_seq)
            if target is None:
                items.append(
                    AdvisoryItem(
                        "shred_target_unresolved",
                        dr.seq,
                        boot,
                        f"KEY_SHRED at seq {dr.seq} names target seq {t_seq}, "
                        "which is not in the chain",
                    )
                )
                continue
            target_dr, _ = target
            target_key = target_dr.header.key_id if target_dr.header is not None else None
            # r10 (§12.4): the destroyed key may be the segment key of a
            # keyed payload digest, which the target names in its body.
            payload = decode_payload_digest(target_dr)
            if shred_key is not None and payload is not None and payload.key_id == shred_key:
                continue
            if shred_key is not None and target_key != shred_key:
                items.append(
                    AdvisoryItem(
                        "shred_target_key_mismatch",
                        dr.seq,
                        boot,
                        f"KEY_SHRED at seq {dr.seq} shreds key {shred_key}, but "
                        f"target seq {t_seq} carries key_id "
                        f"{target_key if target_key is not None else '?'} — that "
                        "body was not protected by the destroyed key",
                    )
                )
        return items

    def _derive_diagnosis(self, chain: VerifyResult) -> Diagnosis | None:
        if not self._truncated and not len(self._headers) and chain.complete_to_anchor is False:
            # Empty, and an anchor says a log existed: the check is not vacuous
            # here — the anchored head is nowhere, which is a contradiction.
            # Same pattern as any chain the anchor names no record of; the
            # sentence says what is specific to an empty file.
            return Diagnosis(
                "replaced_or_rolled_back",
                None,
                "the anchored head present somewhere in the chain",
                "The container holds no records, but the anchor names a head: a "
                "log was written and is not here. The evidence is consistent with "
                "the log having been deleted or replaced.",
            )
        if not self._truncated and not len(self._headers):
            # Zero bytes, zero records (U26). §7.1 holds vacuously — there is
            # nothing to contradict — so the chain check passes; but there is
            # no chain either, and a verdict without a sentence would read as
            # "intact" (clarification C-8). The verdict is not changed here.
            return Diagnosis(
                "empty_container",
                None,
                "at least one record, beginning with a GENESIS",
                "The container holds no records. Nothing in it contradicts the "
                "format, and nothing in it is a chain: the check passes because "
                "there was nothing to check, not because a log was found intact.",
            )
        if self._truncated and self._truncated_at == 0 and not self._opens_with_magic():
            # Nothing at byte 0 is a PALA-1 record, so nothing was ever
            # written here by a PALA-1 writer: "interrupted mid-write" would
            # blame a writer that never existed. The verdict is unchanged —
            # the container is still malformed — only the explanation is.
            return Diagnosis(
                "not_a_container",
                None,
                "a PALA-1 record starting at byte 0",
                "The file does not begin with a PALA-1 record — its first bytes "
                "are not the record magic; the evidence is consistent with a file "
                "that is not a PALA-1 container, not with an interrupted write.",
            )
        if self._truncated:
            return Diagnosis(
                "truncated_tail",
                None,
                "a record ending exactly at end-of-file",
                "The container ends in the middle of a record; the evidence is "
                "consistent with a writer interrupted mid-write.",
            )
        if (0, "prefix_absent") in chain.violation_codes:
            declared = self._declared_continuation_diagnosis()
            if declared is not None:
                return declared
            return Diagnosis(
                "prefix_absent",
                0,
                "a GENESIS record at position 0",
                "The chain's prefix is absent — its first record is not a "
                "GENESIS; the evidence is consistent with an earlier segment "
                "having been removed.",
            )
        if chain.gaps:
            return Diagnosis(
                "seq_gap",
                chain.gaps[0],
                "contiguous sequence numbers",
                "A sequence number is skipped; the evidence is consistent with "
                "one or more records having been dropped.",
            )
        if chain.breaks:
            return Diagnosis(
                "chain_break",
                chain.breaks[0],
                "prev_hash naming the preceding record",
                "A record's prev_hash does not name its predecessor; the "
                "evidence is consistent with the history having been altered "
                "at this point.",
            )
        if chain.violations:
            seq, reason = chain.violations[0]
            return Diagnosis(
                "record_violation",
                seq,
                reason,
                "A record violates a normative MUST; the evidence is consistent "
                "with a defective writer or a tampered record.",
                code=chain.violation_codes[0][1] if chain.violation_codes else None,
            )
        if chain.complete_to_anchor is False:
            if chain.anchor_lag is not None:
                return Diagnosis(
                    "unanchored_tail",
                    None,
                    "the head equal to the anchored head",
                    f"The chain extends {chain.anchor_lag} record(s) past the "
                    "anchored head; the evidence is consistent with an "
                    "unanchored tail (a crash between write and anchoring), "
                    "not a replacement.",
                )
            return Diagnosis(
                "replaced_or_rolled_back",
                None,
                "the anchored head present somewhere in the chain",
                "The anchored head names no record in this chain; the evidence "
                "is consistent with the log having been replaced or rolled back.",
            )
        return None

    def _opens_with_magic(self) -> bool:
        """Whether the bytes at offset 0 are the record magic, or as much of
        it as the file holds — a file cut inside its first record's magic
        is still a PALA-1 file that was cut, not some other file."""
        head = bytes(self._data[: len(MAGIC)])
        return head == MAGIC[: len(head)]

    def _declared_continuation_diagnosis(self) -> Diagnosis | None:
        """Case B of the continuation design: the prefix is gone, and the
        first surviving record says so (profile r6 §3.2, design §3).

        The core verdict is untouched — the chain still does not start
        with a GENESIS, and the report still says violation (design D1).
        What changes is the *diagnosis*: instead of an unexplained absence,
        the declaration the writer made at the cut, and whether the
        segments manifest beside the file agrees with it. Agreement is
        stated as agreement, never as proof: the removed records are not
        here to verify, and the declaration is the writer's.
        """
        if not len(self._headers):
            return None
        dr = self._record_at(0)
        view = decode_continuation(dr)
        if view is None or dr.header is None or view.predecessor_head != dr.header.prev_hash:
            return None
        reading = self._manifest_predecessor_status(view)
        self._manifest_reading = reading
        status = reading.status
        head8 = view.predecessor_head.hex()[:16]
        floor = (
            f"a declared retention floor of {view.retention_s} s"
            if view.retention_s
            else "no declared retention floor"
        )
        declared = (
            "The chain's prefix is absent — its first record is not a GENESIS — "
            f"and the first surviving record declares why: it opens segment "
            f"{view.segment_index}, after {view.seq} earlier record(s) ending at "
            f"head {head8}…, under {floor}."
        )
        if status == "contradicts":
            return Diagnosis(
                "continuation_contradicts_manifest",
                dr.seq,
                "a GENESIS record at position 0",
                declared + " The segments manifest beside it names a different "
                "predecessor for that segment. The declaration and the manifest "
                "disagree; the evidence is consistent with a manifest from another "
                "history, or with records having been substituted.",
            )
        tail = (
            " The segments manifest beside it names the same predecessor."
            if status == "matches"
            else " No segments manifest was available to check it against; the "
            "declaration stands unconfirmed."
        )
        return Diagnosis(
            "declared_continuation",
            dr.seq,
            "a GENESIS record at position 0",
            declared + tail + " The evidence is consistent with earlier segments "
            "having been removed under the declared policy; the removed records "
            "themselves are not verified here.",
        )

    def _manifest_predecessor_status(self, view: ContinuationView) -> ManifestReading:
        """``matches`` / ``contradicts`` / ``declared_only`` (design §3, Case B),
        with the manifest that decided it.

        The file is read once; the bytes judged are the bytes hashed.
        """
        import json
        from hashlib import sha256

        p = self._source_path
        if not p:
            return ManifestReading(
                None, "declared_only", None, "the container was not opened from a path"
            )
        stem, dot, suffix = p.rpartition(".")
        if not (dot and suffix.isdigit()):
            return ManifestReading(
                None, "declared_only", None,
                "the file name is not a segment's (<stem>.<digits>), so no manifest is named",
            )
        path = f"{stem}.segments.json"
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except FileNotFoundError:
            return ManifestReading(path, "declared_only", None, "no manifest at that path")
        except OSError as exc:
            return ManifestReading(
                path, "declared_only", None, f"the manifest could not be read: {exc}"
            )
        digest = sha256(raw).digest()
        try:
            mf = json.loads(raw.decode("utf-8"))
        except ValueError:
            return ManifestReading(path, "declared_only", digest, "the manifest is not JSON")
        # A manifest that is not the expected shape confirms nothing and
        # contradicts nothing: it is set aside, and said to be.
        if not isinstance(mf, dict) or mf.get("format") != "pala-segments/1":
            return ManifestReading(
                path, "declared_only", digest, "the manifest is not pala-segments/1"
            )
        entries = mf.get("segments", [])
        if not isinstance(entries, list):
            return ManifestReading(
                path, "declared_only", digest, "the manifest's segments are not a list"
            )
        k = view.segment_index - 1
        if 0 <= k < len(entries) and not isinstance(entries[k], dict):
            return ManifestReading(
                path, "declared_only", digest,
                f"the manifest's entry for segment {k} is not an object",
            )
        if not 0 <= k < len(entries):
            return ManifestReading(
                path, "contradicts", digest,
                f"the manifest lists no segment {view.segment_index - 1} before this one",
            )
        if entries[k].get("head") == view.predecessor_head.hex():
            return ManifestReading(path, "matches", digest, None)
        return ManifestReading(path, "contradicts", digest, None)

    # ── record & body decoding (lazy, cached) ───────────────────────────
    def _decoded_records(self) -> list[DecodedRecord]:
        decoded = self._decoded
        if decoded is not None:
            return decoded
        with self._lock:
            if self._decoded is None:
                self._decoded = [self._decode(i, hb) for i, hb in enumerate(self._headers)]
            return self._decoded

    def _decode(self, index: int, hb: bytes) -> DecodedRecord:
        start, end = self._headers.body_span(index)
        body = bytes(self._data[start:end]) if end > start else b""
        return decode_record(index, hb, body)

    def _record_at(self, index: int) -> DecodedRecord:
        """One record, decoded at most once — from the full cache when a
        caller has materialised the chain, else from the sparse one."""
        cached = self._decoded
        if cached is not None:
            return cached[index]
        dr = self._partial.get(index)
        if dr is None:
            with self._lock:
                dr = self._partial.get(index)
                if dr is None:
                    dr = self._decode(index, self._headers[index])
                    self._partial[index] = dr
        return dr

    def records(self) -> Iterator[DecodedRecord]:
        yield from self._decoded_records()

    # ── sparse access (U16) ─────────────────────────────────────────────
    #
    # A consumer that shows one record, a page of records or a count
    # should not pay for decoding every record in the file. records()
    # cannot offer that: it materialises the whole chain before its
    # first item. These four read what the walk already indexed and
    # decode only what is asked for, through the same sparse cache the
    # bounded internal passes use — so a record decoded here is not
    # decoded again by verify(), and none of them fills the full cache.

    @property
    def record_count(self) -> int:
        """How many records the walk found in this file.

        Counted from the index the walk built at open; nothing is decoded.
        A torn tail is not a record and is not counted.
        """
        return len(self._headers)

    def record_at(self, index: int) -> DecodedRecord:
        """The record at ``index`` — its position in this file, zero-based.

        ``index`` is what :attr:`DecodedRecord.index` reports, not a seq:
        a segment's records do not start at seq 0, and a seq gap leaves
        the positions contiguous. Decodes that one record at most once.

        Raises :class:`IndexError` outside ``range(record_count)``.
        Negative indices are refused rather than counted from the end,
        so the argument always means one thing.
        """
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError(f"index must be an int, not {type(index).__name__}")
        if not 0 <= index < len(self._headers):
            raise IndexError(
                f"record index {index} is outside this file's 0..{len(self._headers) - 1}"
            )
        return self._record_at(index)

    def record_by_seq(self, seq: int) -> DecodedRecord | None:
        """The record carrying ``seq``, or ``None`` when this file has none.

        ``None`` is an answer, not an error: a segment covering seqs
        400–900 legitimately has no record 12. If a broken chain carries
        the same seq twice, this returns the first in file order;
        ``verify()`` is what reports the duplication.

        The seq index is built once, on the first call, by reading each
        header's seq field in place — no record is decoded to build it.
        """
        pos = self._first_pos_by_seq
        if pos is None:
            with self._lock:
                pos = self._first_pos_by_seq
                if pos is None:
                    seq_at = self._headers.seq_at
                    pos = {}
                    for i in range(len(self._headers)):
                        pos.setdefault(seq_at(i), i)
                    self._first_pos_by_seq = pos
        index = pos.get(seq)
        return None if index is None else self._record_at(index)

    def header_at(self, index: int) -> Header | None:
        """The decoded header at ``index``, without touching the body.

        ``None`` when the header does not decode (an unknown
        ``format_version``) — the same condition under which
        :attr:`DecodedRecord.header` is ``None``. Not cached: a header is
        cheap to decode and a caller paging through headers would
        otherwise grow a cache the size of the file.

        Raises :class:`IndexError` outside ``range(record_count)``, as
        :meth:`record_at` does.
        """
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError(f"index must be an int, not {type(index).__name__}")
        if not 0 <= index < len(self._headers):
            raise IndexError(
                f"record index {index} is outside this file's 0..{len(self._headers) - 1}"
            )
        try:
            return Header.decode(self._headers[index])
        except MalformedRecord:
            return None

    def record_fields_at(self, index: int) -> RecordFields:
        """``kind``, ``source`` and ``outcome`` of the record at ``index``,
        with their names, without decoding the record (U29).

        Read from the header and the body's TLVs in place, by the rules
        :func:`decode_record` applies — so every field equals the same field
        of ``record_at(index)``, ``None`` included. Nothing is cached: a
        consumer filtering a whole file by kind pays a scan, not a decode,
        and leaves no decoded records behind.

        Raises :class:`IndexError` outside ``range(record_count)``, as
        :meth:`record_at` does.
        """
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError(f"index must be an int, not {type(index).__name__}")
        if not 0 <= index < len(self._headers):
            raise IndexError(
                f"record index {index} is outside this file's 0..{len(self._headers) - 1}"
            )
        cached = self._decoded
        dr = cached[index] if cached is not None else self._partial.get(index)
        if dr is not None:
            return RecordFields(dr.kind, dr.kind_name, dr.source, dr.source_name,
                                dr.outcome, dr.outcome_name, dr.detail)
        return self._fields_in_place(index, want_detail=True)[0]

    def _check_index(self, index: int) -> None:
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError(f"index must be an int, not {type(index).__name__}")
        if not 0 <= index < len(self._headers):
            raise IndexError(
                f"record index {index} is outside this file's 0..{len(self._headers) - 1}"
            )

    def record_bytes_at(self, index: int) -> RecordBytes:
        """The record at ``index`` as the file holds it — see
        :class:`RecordBytes`. Nothing is decoded or cached (U31)."""
        self._check_index(index)
        headers = self._headers
        off = headers._off[index]
        start, end = headers.body_span(index)
        return RecordBytes(off, bytes(self._data[off:start]), bytes(self._data[start:end]))

    def header_tlv_spans_at(self, index: int) -> list[tuple[int, int, int]] | None:
        """The header's TLVs as ``(type, value_offset, length)``, offsets from
        the record's start, read in place (U31).

        ``None`` exactly when ``header_at(index)`` is ``None`` — an unknown
        format version, whose TLV area is opaque under §7.6 (clarification
        C-4), or a header the decoder rejects. Otherwise the spans give the
        TLVs ``Header.decode`` lists, in order.
        """
        self._check_index(index)
        headers = self._headers
        if headers.fields_at(index) is None:
            return None
        data, off = self._data, headers._off[index]
        pos, end = off + FIXED_HEADER_LEN, off + headers._hlen[index]
        out: list[tuple[int, int, int]] = []
        while pos < end:  # fields_at has already checked these bounds
            t, ln = struct.unpack_from("<HH", data, pos)
            out.append((t, pos + 4 - off, ln))
            pos += 4 + ln
        return out

    def body_tlv_spans_at(self, index: int) -> list[tuple[int, int, int]] | None:
        """The body's TLVs as ``(type, value_offset, length)``, offsets from
        the record's start, read in place (U31).

        ``None`` exactly when ``record_at(index).body_tlvs`` is ``None``: a
        header the decoder rejects, an encrypted body (ciphertext is not a
        TLV list), an empty body, or a malformed one. Otherwise the spans
        give ``body_tlvs``, in order.
        """
        self._check_index(index)
        spans = self._fields_in_place(index)[1]  # None by the same rules as body_tlvs
        if spans is None:
            return None
        off = self._headers._off[index]
        return [(t, vo - off, ln) for t, vo, ln in spans]

    def _fields_in_place(
        self, index: int, *, want_detail: bool = False
    ) -> tuple[RecordFields, list[tuple[int, int, int]] | None]:
        """The record's fields by :func:`decode_record`'s rules, read in place,
        and its body TLV spans — ``None`` where ``decode_record`` would have
        no ``body_tlvs`` (an undecodable header, an encrypted or empty or
        malformed body)."""
        none = RecordFields(None, None, None, None, None, None)
        headers = self._headers
        hf = headers.fields_at(index)
        start, end = headers.body_span(index)
        if hf is None or headers.key_id_at(index) != 0 or end <= start:
            return none, None
        spans = headers.body_tlv_spans(index)
        if spans is None or hf.record_type not in _KIND_BEARING:
            return none, spans
        data = self._data
        kind = source = outcome = detail = None
        for t, off, ln in spans:
            # decode_record's rules, tag by tag: the first occurrence wins;
            # the numeric fields need two bytes, EVT_DETAIL any length.
            if kind is None and t == EVT_KIND and ln >= 2:
                kind = struct.unpack_from("<H", data, off)[0]
            elif want_detail and detail is None and t == EVT_DETAIL:
                detail = bytes(data[off : off + ln]).decode("utf-8", "replace")
            elif source is None and t == EVT_SOURCE and ln >= 2:
                source = struct.unpack_from("<H", data, off)[0]
            elif outcome is None and t == EVT_OUTCOME and ln >= 2:
                outcome = struct.unpack_from("<H", data, off)[0]
        if kind in _SOURCE_BEARING_KINDS and source is None:
            source = SOURCE_PARSED_FROM_WIRE  # absent means 0 (r5)
        if kind != KIND_TOOL_RESULT:
            outcome = None
        return RecordFields(
            kind, _KIND_NAMES.get(kind) if kind is not None else None,
            source, _SOURCE_NAMES.get(source) if source is not None else None,
            outcome, _OUTCOME_NAMES.get(outcome) if outcome is not None else None,
            detail,
        ), spans

    # ── header-only access (U14 PR-6) ───────────────────────────────────
    #
    # The structural views below read header fields only. Before this,
    # they went through ``_decoded_records()`` and so materialised every
    # record — body copy, TLV parse, ``DecodedRecord`` — to read
    # ``boot_id``, ``span_id`` and ``record_type`` out of the header.
    # When ``verify()`` has already warmed the cache the views use it
    # (identical objects, identical answers); when it has not, they
    # decode headers alone. The one body-dependent fact ``boots()``
    # needs — a ``RECOVERY_TRUNCATED_TAIL`` event — is read by a probe
    # that looks at the first TLV of a cleartext EVENT body in place,
    # without copying the body: the profile requires ``EVT_KIND`` to be
    # present and first (inference §3), so the probe is the same answer
    # ``decode_record`` gives, at a fraction of the work.

    def _headers_decoded(self) -> Iterator[tuple[int, bytes | None, _HeaderFields | None]]:
        """``(index, header_bytes | None, fields | None)`` for every record —
        ``None`` where the header does not decode (unknown version or
        malformed TLVs), exactly the records the views skip.

        Yields the full ``Header`` (and its bytes) from the cache when the
        chain is materialised, else a ``_HeaderFields`` view read straight
        off the container with the same accept/reject rule as
        ``Header.decode`` — the fields the views use, without building a
        ``Header`` (and its TLV list) per record, and without slicing the
        header out of the container at all (``header_bytes`` is ``None``
        on that path).
        """
        cached = self._decoded
        if cached is not None:
            for i, (dr, hb) in enumerate(zip(cached, self._headers, strict=True)):
                yield i, hb, dr.header
            return
        headers = self._headers
        fields_at = headers.fields_at
        for i in range(len(headers)):
            yield i, None, fields_at(i)

    def _kind_probe(self, index: int, hb: bytes | None = None) -> int | None:
        """``EVT_KIND`` of record ``index`` read in place, or ``None``.

        Same answer as ``decode_record(...).kind`` for the records the
        profile describes: a cleartext (``key_id = 0``) EVENT/SAFETY body
        whose first TLV is ``EVT_KIND``. A body that does not open with
        ``EVT_KIND`` falls back to the full decode so an unusual but
        well-formed body is never misread; no body is copied on the
        common path.
        """
        cached = self._decoded
        if cached is not None:
            return cached[index].kind
        headers = self._headers
        if headers.record_type_at(index) not in _KIND_BEARING:
            return None
        start, end = headers.body_span(index)
        if headers.key_id_at(index) != 0 or end - start < 6:
            return None
        t, ln = struct.unpack_from("<HH", self._data, start)
        if t == EVT_KIND and ln >= 2 and start + 4 + ln <= end:
            return struct.unpack_from("<H", self._data, start + 4)[0]
        return self._record_at(index).kind

    def safety_records(self) -> Iterator[DecodedRecord]:
        """Every SAFETY record, decoded — and only those.

        The report's safety section and :meth:`acknowledged_candidates`
        need bodies for SAFETY records alone (candidates and acks are
        both SAFETY kinds); decoding the whole chain to reach them was
        the cost this method removes. Uses the warm cache when
        ``verify()`` has built one.
        """
        headers = self._headers
        rtype_at = headers.record_type_at
        for i in range(len(headers)):
            if rtype_at(i) != RT_SAFETY:
                continue
            yield self._record_at(i)

    # ── structural views ────────────────────────────────────────────────
    def spans(self) -> list[SpanView]:
        return self.structure()[1]

    def boots(self) -> list[BootView]:
        return self.structure()[0]

    def structure(self) -> tuple[list[BootView], list[SpanView]]:
        """``(boots, spans)`` from one pass over the headers.

        The two views read the same header fields; a caller that wants
        both (the report does) pays one walk instead of two (U14, PR-8).
        ``boots()`` and ``spans()`` are each this pass keeping one half.

        Computed once per reader and kept, like :meth:`verify`'s result:
        the chain a reader holds does not change under it. Callers get
        fresh outer lists, so appending to one cannot change what the
        next caller sees.
        """
        cached = self._structure
        if cached is None:
            with self._lock:
                cached = self._structure
                if cached is None:
                    cached = self._structure = self._structure_pass()
        return list(cached[0]), list(cached[1])

    def _structure_pass(self) -> tuple[list[BootView], list[SpanView]]:
        boot_order: list[bytes] = []
        boot_table: dict[bytes, dict] = {}
        span_order: list[bytes] = []
        span_table: dict[bytes, dict] = {}
        # A RECOVERY_TRUNCATED_TAIL is "the first record after BOOT"
        # (inference profile §3), which is also what ``recovery_seq`` says
        # it reports. So exactly one record per boot is probed — the one
        # following its BOOT. Probing every EVENT until one matched cost a
        # body read per record on any chain that never crashed (nearly all
        # of them); dropping it cut a report's time after verify() by about
        # a quarter at 200 000 records (U14).
        recovery_candidate = -1
        for i, _hb, header in self._headers_decoded():
            if header is None:
                continue
            seq = header.seq
            rtype = header.record_type
            if rtype == RT_BOOT:
                recovery_candidate = i + 1

            bid = header.boot_id
            entry = boot_table.get(bid)
            if entry is None:
                entry = {"first": seq, "last": seq, "count": 0, "tt": set(), "recovery": None}
                boot_table[bid] = entry
                boot_order.append(bid)
            entry["last"] = seq
            entry["count"] += 1
            entry["tt"].add(header.time_trust)
            if (
                i == recovery_candidate
                and rtype == RT_EVENT
                and self._kind_probe(i) == KIND_RECOVERY_TRUNCATED_TAIL
            ):
                entry["recovery"] = seq

            sid = header.span_id
            if sid == ZERO16:
                continue
            sentry = span_table.get(sid)
            if sentry is None:
                sentry = {"parent": ZERO16, "start": None, "end": None, "seqs": []}
                span_table[sid] = sentry
                span_order.append(sid)
            sentry["seqs"].append(seq)
            if rtype == RT_SPAN_START:
                sentry["start"] = seq
                sentry["parent"] = header.parent_span_id
            elif rtype == RT_SPAN_END:
                sentry["end"] = seq

        boots = [
            BootView(
                bid,
                boot_table[bid]["first"],
                boot_table[bid]["last"],
                boot_table[bid]["count"],
                boot_table[bid]["tt"],
                boot_table[bid]["recovery"],
            )
            for bid in boot_order
        ]
        spans = []
        for sid in span_order:
            e = span_table[sid]
            start = e["start"] if e["start"] is not None else e["seqs"][0]
            spans.append(SpanView(sid, e["parent"], start, e["end"], list(e["seqs"])))
        return boots, spans

    def origin_at(self, seq: int) -> OriginView | None:
        return self._origin_state_at(seq)[0]

    def unloaded_at(self, seq: int) -> bool:
        """Whether the last EVENT record at or before ``seq`` that set the
        origin state was a ``MODEL_UNLOAD`` — distinguishing "declared,
        then unloaded" from "never declared" when :meth:`origin_at`
        returns ``None`` for both.

        Read directly rather than assumed: ``KIND_MODEL_UNLOAD`` sets the
        running origin to ``None``, exactly the value it starts at before
        any ``MODEL_LOAD`` — the two collapse in :meth:`origin_at` alone.
        Additive rather than a change to that method's own return type:
        a caller that only ever checked "is it None" is unaffected, and
        one that needs to render the two states differently now can.
        """
        return self._origin_state_at(seq)[1]

    def origin_state_at(self, seq: int) -> OriginState:
        """:meth:`origin_at` and :meth:`unloaded_at` from a single walk.

        Each of those is a walk over the chain up to ``seq``; a caller
        rendering the three origin states (declared / unloaded / never
        declared) needs both and used to pay for two. Additive: the two
        methods keep their signatures and remain views over the same walk.
        """
        origin, unloaded = self._origin_state_at(seq)
        return OriginState(origin, unloaded)

    def _origin_state_at(self, seq: int) -> tuple[OriginView | None, bool]:
        """The origin in force at ``seq`` and whether an unload ended it.

        Same answer as walking every decoded record in file order — skipping
        records whose header does not decode, stopping at the first one
        whose seq exceeds ``seq``, and letting each MODEL_LOAD, MODEL_UNLOAD
        or origin-digest-bearing EVENT set the state — without decoding the
        chain (U23). :meth:`_build_origin_index` reads the headers once and
        keeps where that walk would stop and which records set the state;
        a question is then two binary searches and, at most, one decode:
        the record that set the origin in force.
        """
        positions, reach, setters, unloads = self._origin_index_built()
        # The walk stops at the first decodable record whose seq exceeds
        # ``seq`` — the first place the running maximum does.
        k = bisect_right(reach, seq)
        cutoff = positions[k] if k < len(positions) else len(self._headers)
        j = bisect_left(setters, cutoff) - 1
        if j < 0:
            return None, False
        if unloads[j]:
            return None, True
        return _origin_of(self._record_at(setters[j])), False

    def _origin_index_built(self) -> tuple[array, array, array, bytearray]:
        index = self._origin_index
        if index is None:
            with self._lock:
                index = self._origin_index
                if index is None:
                    index = self._origin_index = self._build_origin_index()
        return index

    def _build_origin_index(self) -> tuple[array, array, array, bytearray]:
        """One pass over the headers, nothing decoded but what the kind
        probe cannot read in place.

        ``positions`` — file positions of the records whose header decodes;
        ``reach`` — parallel to it, the running maximum of their seqs;
        ``setters`` — file positions of the EVENT records that set origin
        state, in file order; ``unloads`` — parallel to it, 1 for a
        MODEL_UNLOAD. A setter is exactly what the full walk treats as
        one: kind MODEL_UNLOAD, kind MODEL_LOAD, or any EVENT whose header
        carries an origin model digest.
        """
        headers = self._headers
        positions = array("Q")
        reach = array("Q")
        setters = array("Q")
        unloads = bytearray()
        top = 0
        for i in range(len(headers)):
            fields = headers.fields_at(i)
            if fields is None:
                continue
            top = max(top, fields.seq) if positions else fields.seq
            positions.append(i)
            reach.append(top)
            if fields.record_type != RT_EVENT:
                continue
            kind = self._kind_probe(i)
            if kind == KIND_MODEL_UNLOAD:
                setters.append(i)
                unloads.append(1)
            elif kind == KIND_MODEL_LOAD or headers.has_tlv_at(i, TLV_ORIGIN_MODEL_DIGEST):
                setters.append(i)
                unloads.append(0)
        return positions, reach, setters, unloads

    def acknowledged_candidates(self) -> dict[int, int]:
        """Maps an ``INCIDENT_CANDIDATE``'s seq to the seq of the
        hash-verified ``OVERSIGHT_ACK`` that acknowledges it — the r2
        loop's positive case, the same shape :meth:`shredded_targets`
        already returns for the shred loop's.

        Matching on ``EVT_REF_SEQ`` alone would count a candidate
        acknowledged even when the ack's own ``EVT_REF_HASH`` does not
        match the record at that seq — precisely the case
        ``reference_hash_mismatch`` already exists to flag on the
        advisory side (:meth:`_check_reference`). This resolves
        references the same way, through :meth:`_hash_verified_target`,
        so the two cannot disagree about what "acknowledged" means.

        A candidate named by more than one resolving ack keeps the
        last one, in seq order — the same choice
        :meth:`shredded_targets` makes for a record shredded more than
        once: what actually holds now, not a history of every attempt.

        Membership alone — ``seq in reader.acknowledged_candidates()``
        — reads identically to the set this returned before: a caller
        that only ever checked presence is unaffected. A caller that
        also wants which ack answered can now read the value.
        """
        # Only SAFETY records take part: an ack is SAFETY, and a target
        # that is anything but a SAFETY INCIDENT_CANDIDATE is not counted
        # either way — so a map of SAFETY records alone gives the same
        # set as a map of every record, without decoding every record.
        by_seq: dict[int, tuple[DecodedRecord, bytes]] = {
            dr.seq: (dr, self._headers[dr.index]) for dr in self.safety_records()
        }
        acknowledged: dict[int, int] = {}
        for dr, _hb in by_seq.values():
            if dr.kind != KIND_OVERSIGHT_ACK:
                continue
            target = self._hash_verified_target(dr, by_seq)
            if target is not None and target.kind == KIND_INCIDENT_CANDIDATE:
                acknowledged[target.seq] = dr.seq
        return acknowledged

    def shredded_targets(self) -> dict[int, int]:
        """Maps a record's seq to the seq of the ``KEY_SHRED`` that
        successfully shreds it — resolved in the chain and key_id-
        matched, the same two checks :meth:`_check_shred_targets`
        already makes to flag the broken cases
        (``shred_target_unresolved``, ``shred_target_key_mismatch``) as
        advisories. The positive case, exposed directly — the same
        shape of gap :meth:`acknowledged_candidates` closed for r2's
        acknowledged state.

        A ``KEY_SHRED`` with no declared key (``TLV_SHRED_KEY_ID``
        absent) resolves every existing target it names — there is
        nothing to mismatch against, the same permissiveness
        :meth:`_check_shred_targets` already has. A record named by
        more than one resolving ``KEY_SHRED`` keeps the last one, in
        seq order — a re-shred is what actually holds now, not a
        history of every attempt.

        Bounded (U23): ``KEY_SHRED`` records are found by header type and
        only they are decoded; a target's ``key_id`` is read from its header
        in place. The seq map keeps the full-decode version's semantics — a
        seq's last occurrence, iterated in order of its first — so a broken
        chain with duplicated seqs answers exactly as before. Computed once
        per reader and kept; callers get a fresh dict.
        """
        cached = self._shredded
        if cached is None:
            with self._lock:
                cached = self._shredded
                if cached is None:
                    cached = self._shredded = self._shredded_pass()
        return dict(cached)

    def _shredded_pass(self) -> dict[int, int]:
        headers = self._headers
        seq_at = headers.seq_at
        pos_by_seq: dict[int, int] = {}
        for i in range(len(headers)):
            pos_by_seq[seq_at(i)] = i
        rtype_at = headers.record_type_at
        shredded: dict[int, int] = {}
        for i in pos_by_seq.values():
            if rtype_at(i) != RT_KEY_SHRED:
                continue
            dr = self._record_at(i)
            if dr.body_tlvs is None:
                continue
            tlvs = dict(dr.body_tlvs)
            raw = tlvs.get(SHRED_TARGET_SEQS)
            if raw is None or len(raw) % 8 != 0:
                continue
            shred_key: int | None = None
            if dr.header is not None:
                kid = _origin_tlv(dr.header, TLV_SHRED_KEY_ID)
                if kid is not None and len(kid) == 4:
                    (shred_key,) = struct.unpack("<I", kid)
            for off in range(0, len(raw), 8):
                (t_seq,) = struct.unpack_from("<Q", raw, off)
                t_pos = pos_by_seq.get(t_seq)
                if t_pos is None:
                    continue
                target_key = (
                    headers.key_id_at(t_pos) if headers.fields_at(t_pos) is not None else None
                )
                if shred_key is None or target_key == shred_key:
                    shredded[t_seq] = dr.seq
        return shredded


def decode_record(index: int, hb: bytes, body: bytes) -> DecodedRecord:
    """Decode one record from its header bytes and (already-sliced) body.

    Shared by the batch facade and the tailing reader so both interpret a
    record identically. An undecodable header (unknown version) yields a
    minimal record — reported, never rejected (§7.6). Kind is resolved only
    for EVENT/SAFETY bodies (§10.5) and only when the body is cleartext.
    """
    rhash = _record_hash(hb)
    try:
        header = Header.decode(hb)
    except MalformedRecord:
        rtype = struct.unpack_from("<H", hb, 8)[0]
        (seq,) = struct.unpack_from("<Q", hb, 12)
        return DecodedRecord(
            seq, index, rtype, None, None, None, None, None, rhash, None, None, None, None
        )

    rtype = header.record_type
    type_name = _TYPE_NAMES.get(rtype)
    body_tlvs: list[tuple[int, bytes]] | None = None
    kind: int | None = None
    kind_name: str | None = None
    detail: str | None = None
    operator_id: bytes | None = None
    disposition: int | None = None
    disposition_name: str | None = None
    source: int | None = None
    source_name: str | None = None
    outcome: int | None = None
    outcome_name: str | None = None

    if header.key_id == 0 and body:
        try:
            body_tlvs = decode_tlvs(body)
        except MalformedRecord:
            body_tlvs = None
        if body_tlvs is not None and rtype in _KIND_BEARING:
            for t, v in body_tlvs:
                if kind is None and t == EVT_KIND and len(v) >= 2:
                    kind = struct.unpack_from("<H", v, 0)[0]
                    kind_name = _KIND_NAMES.get(kind)
                elif detail is None and t == EVT_DETAIL:
                    detail = v.decode("utf-8", "replace")
                elif operator_id is None and t == EVT_OPERATOR_ID and len(v) == 16:
                    operator_id = v
                elif disposition is None and t == EVT_DISPOSITION and len(v) >= 2:
                    disposition = struct.unpack_from("<H", v, 0)[0]
                    disposition_name = _DISP_NAMES.get(disposition)
                elif source is None and t == EVT_SOURCE and len(v) >= 2:
                    source = struct.unpack_from("<H", v, 0)[0]
                elif outcome is None and t == EVT_OUTCOME and len(v) >= 2:
                    outcome = struct.unpack_from("<H", v, 0)[0]
            if kind in _SOURCE_BEARING_KINDS and source is None:
                source = SOURCE_PARSED_FROM_WIRE  # absent means 0 (r5)
            if source is not None:
                source_name = _SOURCE_NAMES.get(source)
            if kind != KIND_TOOL_RESULT:
                outcome = None
            if outcome is not None:
                outcome_name = _OUTCOME_NAMES.get(outcome)

    return DecodedRecord(
        header.seq,
        index,
        rtype,
        type_name,
        header,
        body_tlvs,
        kind,
        kind_name,
        rhash,
        detail,
        operator_id,
        disposition,
        disposition_name,
        source,
        source_name,
        outcome,
        outcome_name,
    )


@dataclass(frozen=True)
class ContinuationView:
    """A SEGMENT_CONTINUATION record, decoded (inference profile r6, §3.2).

    What the writer *declared* at the cut — never evidence that the
    records it describes still exist or were the ones it names.
    """

    seq: int  # the record's own seq: the number of records before it
    segment_index: int  # SEG_INDEX, the GENESIS segment being 0
    predecessor_head: bytes  # SEG_PREDECESSOR_HEAD
    retention_s: int  # SEG_RETENTION_S; 0 = none declared
    prior_root: bytes  # SEG_PRIOR_ROOT: derived root of [0, seq)
    detail: str | None  # EVT_DETAIL — the policy that made the cut


def decode_continuation(dr: DecodedRecord) -> ContinuationView | None:
    """The continuation ``dr`` declares, or None if it is not a well-formed one.

    Well-formed means: kind 11 in a cleartext EVENT body carrying all four
    ``SEG_*`` tags at their profile widths (32, 4, 8, 32 bytes). A kind-11
    record that fails that is reported by the reader as
    ``continuation_malformed``; this function only says it is not usable.
    """
    if dr.kind != KIND_SEGMENT_CONTINUATION or dr.body_tlvs is None:
        return None
    tags: dict[int, bytes] = {}
    for t, v in dr.body_tlvs:
        tags.setdefault(t, v)
    widths = {SEG_PREDECESSOR_HEAD: 32, SEG_INDEX: 4, SEG_RETENTION_S: 8, SEG_PRIOR_ROOT: 32}
    if any(len(tags.get(t, b"")) != w for t, w in widths.items()):
        return None
    return ContinuationView(
        seq=dr.seq,
        segment_index=struct.unpack("<I", tags[SEG_INDEX])[0],
        predecessor_head=tags[SEG_PREDECESSOR_HEAD],
        retention_s=struct.unpack("<Q", tags[SEG_RETENTION_S])[0],
        prior_root=tags[SEG_PRIOR_ROOT],
        detail=dr.detail,
    )


@dataclass(frozen=True)
class PayloadDigestView:
    """The payload digest of a TOOL_CALL or TOOL_RESULT, in the form it was written.

    ``form`` is ``plain`` (``EVT_PAYLOAD_DIGEST``, the unkeyed SHA-256 of
    r3), ``keyed`` (``EVT_PAYLOAD_KEYED`` with ``EVT_PAYLOAD_KEY_ID``, r10,
    profile §12) or ``none`` — the event carries no digest, which the
    profile allows. ``digest`` is the 32 bytes of whichever form; for
    ``keyed`` it can be compared with nothing but an HMAC under that
    record's key.

    ``problem`` names a body that breaks §12.2 and is ``None`` otherwise:
    ``both_forms``, ``keyed_without_key_id``, ``key_id_without_keyed``,
    ``zero_key_id`` or ``bad_length``. A record with a problem still
    reports the form it most plainly carries.
    """

    seq: int
    form: str  # "plain" | "keyed" | "none"
    digest: bytes | None  # 32 bytes; None for "none" or a wrong length
    key_id: int | None  # for "keyed": the key_id of the segment key
    problem: str | None = None


def decode_payload_digest(dr: DecodedRecord) -> PayloadDigestView | None:
    """The payload digest ``dr`` carries, or None if it is not a tool event.

    A view for a TOOL_CALL (kind 8) or TOOL_RESULT (kind 9) with a
    cleartext TLV body; None for every other record. A build from before
    r10 skipped the keyed tags and saw such an event as having no digest;
    this is where they are read.
    """
    if dr.kind not in (KIND_TOOL_CALL, KIND_TOOL_RESULT) or dr.body_tlvs is None:
        return None
    tags: dict[int, bytes] = {}
    for t, v in dr.body_tlvs:
        tags.setdefault(t, v)
    plain, keyed, key_raw = (tags.get(EVT_PAYLOAD_DIGEST), tags.get(EVT_PAYLOAD_KEYED),
                             tags.get(EVT_PAYLOAD_KEY_ID))
    key_id: int | None = None
    problem: str | None = None
    if key_raw is not None:
        if len(key_raw) == 4:
            (key_id,) = struct.unpack("<I", key_raw)
            if key_id == 0:
                problem = "zero_key_id"
        else:
            problem = "bad_length"
    if keyed is not None:
        if plain is not None:
            problem = "both_forms"
        elif key_raw is None:
            problem = "keyed_without_key_id"
        elif len(keyed) != 32:
            problem = "bad_length"
        return PayloadDigestView(dr.seq, "keyed", keyed if len(keyed) == 32 else None,
                                 key_id, problem)
    if key_raw is not None:
        problem = "key_id_without_keyed"
    if plain is not None:
        if len(plain) != 32:
            problem = problem or "bad_length"
        return PayloadDigestView(dr.seq, "plain", plain if len(plain) == 32 else None,
                                 None, problem)
    return PayloadDigestView(dr.seq, "none", None, None, problem)


@dataclass(frozen=True)
class ShredView:
    """A KEY_SHRED record's erasure note, decoded (inference profile §8).

    What the writer *declared* when it noted a key's destruction — the
    reason, the records it says the key protected, a reference. Whether
    those records exist and carried that key is a separate question, which
    :meth:`AuditReader.shredded_targets` and the ``shred_target_*``
    advisories answer; this is the note as written.
    """

    seq: int  # the KEY_SHRED record's own seq
    key_id: int | None  # the destroyed key, from the header; None: not declared
    reason: int  # SHRED_REASON
    reason_name: str | None  # None: a reason this build does not know
    target_seqs: tuple[int, ...]  # SHRED_TARGET_SEQS, as written; () when absent
    detail: str | None  # SHRED_DETAIL — a ticket or request reference


@dataclass(frozen=True)
class ReportsRefusedView:
    """A REPORTS_REFUSED record, decoded (inference profile r9, §3.4).

    What the serving layer had counted on one reporting route when it wrote
    the record: reports refused before they were read, by kind of refusal,
    reports read and rejected, and reports accepted. It says that someone
    tried to report and did not get in — not who, and not what the reports
    held.
    """

    seq: int
    route: str  # the reporting route the counts are about
    refused_empty: int  # refused: no credential, or an empty one
    refused_wrong: int  # refused: a credential that is not the serve's
    accepted: int  # accepted on the same route so far
    rejected: int  # read and rejected: a body that was not a report this route takes


def decode_reports_refused(dr: DecodedRecord) -> ReportsRefusedView | None:
    """The counts ``dr`` carries, or None if it carries no usable ones.

    Usable means: an EVENT of kind 14 with a cleartext body holding
    ``EVT_ROUTE`` and the four counts at their profile width (4 bytes).
    """
    if dr.kind != KIND_REPORTS_REFUSED or dr.body_tlvs is None:
        return None
    tags: dict[int, bytes] = {}
    for t, v in dr.body_tlvs:
        tags.setdefault(t, v)
    route = tags.get(EVT_ROUTE)
    counts = [tags.get(t) for t in (EVT_REFUSED_EMPTY, EVT_REFUSED_WRONG, EVT_ACCEPTED,
                                    EVT_REJECTED)]
    if not route or any(c is None or len(c) != 4 for c in counts):
        return None
    empty, wrong, accepted, rejected = (struct.unpack("<I", c)[0] for c in counts)
    return ReportsRefusedView(
        seq=dr.seq,
        route=route.decode("utf-8", "replace"),
        refused_empty=empty,
        refused_wrong=wrong,
        accepted=accepted,
        rejected=rejected,
    )


def decode_shred(dr: DecodedRecord) -> ShredView | None:
    """The erasure note ``dr`` carries, or None if it carries no usable one.

    Usable means: a KEY_SHRED record with a cleartext TLV body holding
    ``SHRED_REASON`` at its profile width (2 bytes) and, if present,
    ``SHRED_TARGET_SEQS`` as a whole number of u64s. A KEY_SHRED with no
    body is a core record without the profile's note, and gives None like
    any record that is not a KEY_SHRED.

    ``DecodedRecord.detail`` stays None on a KEY_SHRED: that field is
    ``EVT_DETAIL`` on an EVENT or SAFETY body, and ``SHRED_DETAIL`` is a
    different tag in a different namespace. It is read here.
    """
    if dr.record_type != RT_KEY_SHRED or dr.body_tlvs is None:
        return None
    tags: dict[int, bytes] = {}
    for t, v in dr.body_tlvs:
        tags.setdefault(t, v)
    reason_raw = tags.get(SHRED_REASON)
    targets_raw = tags.get(SHRED_TARGET_SEQS, b"")
    if reason_raw is None or len(reason_raw) != 2 or len(targets_raw) % 8 != 0:
        return None
    (reason,) = struct.unpack("<H", reason_raw)
    key_id: int | None = None
    if dr.header is not None:
        kid = _origin_tlv(dr.header, TLV_SHRED_KEY_ID)
        if kid is not None and len(kid) == 4:
            (key_id,) = struct.unpack("<I", kid)
    detail_raw = tags.get(SHRED_DETAIL)
    return ShredView(
        seq=dr.seq,
        key_id=key_id,
        reason=reason,
        reason_name=_SHRED_REASON_NAMES.get(reason),
        target_seqs=struct.unpack(f"<{len(targets_raw) // 8}Q", targets_raw),
        detail=detail_raw.decode("utf-8", "replace") if detail_raw is not None else None,
    )


def _origin_tlv(header: Header, tag: int) -> bytes | None:
    for t, v in header.tlvs:
        if t == tag:
            return v
    return None


def _has_model_digest(header: Header) -> bool:
    return _origin_tlv(header, TLV_ORIGIN_MODEL_DIGEST) is not None


def _origin_of(dr: DecodedRecord) -> OriginView:
    header = dr.header
    role_b = _origin_tlv(header, TLV_ORIGIN_ROLE)
    md = _origin_tlv(header, TLV_ORIGIN_MODEL_DIGEST)
    cd = _origin_tlv(header, TLV_ORIGIN_CONFIG_DIGEST)
    return OriginView(
        role=role_b.decode("utf-8", "replace") if role_b is not None else None,
        model_digest=md,
        config_digest=cd,
        since_seq=dr.seq,
        detail=dr.detail,
    )
