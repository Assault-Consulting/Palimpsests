# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""PALA-1 inference-profile writer.

The emitter for the PALA-1 inference profile (``docs/specs/pala-1/profiles/
inference.md``): the library records its own serving loop — model loads,
sessions, KV operations, prefix sharing, guard refusals, serving statistics —
into the frozen PALA-1 wire format. It is the first non-robotics chain in
existence, which is the point (profile §7): the format proves its width by
having two *emitted* profiles, not one dressed in generality.

Design boundaries:

- **The writer drives the codec; it does not reimplement it.** Every record is
  built by constructing a :class:`~palimpsests.audit.pala.codec.Header`, taking
  its ``.encode()``, and hashing it with ``record_hash`` — the same functions an
  independent verifier reproduces from the spec. No byte layout is duplicated
  here. This keeps the wire format single-sourced in ``audit/pala/`` (the
  extractable codec) and this module a *consumer* of it.
- **Envelope vs. profile.** The envelope (header fields, chain, TLV framing)
  belongs to the core codec. The tags below (``EVT_*``, ``AGG_*``) and the
  ``ORIGIN_ROLE`` vocabulary are the *inference profile's*, allocated by the
  profile document, so they live here rather than in the codec.
- **Metadata only.** Bodies carry operation metadata, never prompt or completion
  text (profile discipline). Bodies are cleartext (``key_id = 0``), like the
  core's ``AGGREGATE``; a deployment that logs content anyway must encrypt, and
  this writer does not offer that path.

The chain is a byte container (core §2.4): records concatenated back-to-back,
which ``palimpsests pala verify`` reads directly. Verifying the writer's own
output is the definition of done for this profile (profile §7).
"""

from __future__ import annotations

import json
import os
import struct
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from hashlib import sha256
from palimpsests import __version__
from palimpsests.audit._header_fields import field as _header_field
from palimpsests.audit._header_fields import span as _header_span
from palimpsests.audit._oslock import ExclusiveLock, LockHeld
from palimpsests.audit.canonical_json import canonical_json
from palimpsests.audit.pala.codec import (
    FIXED_HEADER_LEN,
    MAGIC,
    RT_AGGREGATE,
    RT_ANCHOR,
    RT_BOOT,
    RT_EVENT,
    RT_GENESIS,
    RT_KEY_SHRED,
    RT_SAFETY,
    RT_SHED,
    RT_SPAN_END,
    RT_SPAN_START,
    TIER_A,
    TIME_UNKNOWN,
    TIME_UNSYNCED,
    TLV_ANCHOR_HEAD,
    TLV_ORIGIN_CONFIG_DIGEST,
    TLV_ORIGIN_MODEL_DIGEST,
    TLV_ORIGIN_ROLE,
    TLV_SHED_CLASS,
    TLV_SHED_COUNT,
    TLV_SHED_WINDOW_NS,
    TLV_SHRED_KEY_ID,
    ZERO16,
    ZERO32,
    Header,
    body_digest_of,
    decode_tlvs,
    encode_tlvs,
    record_hash,
)
from palimpsests.audit.pala.frontier import MerkleFrontier
from palimpsests.audit.pala.segments import SEGMENTS_FORMAT
from palimpsests.audit.payload_keys import PayloadKeyStore, keyed_digest, record_key

# The profile's allocations live in audit.profiles.inference, shared with the
# reader; re-exported here so every existing import keeps working.
from palimpsests.audit.profiles.inference import (  # noqa: F401
    AGG_PREFILL_SAVED,
    AGG_REQUESTS,
    AGG_SAMPLE_COUNT,
    AGG_SESSIONS_OPEN,
    AGG_TOKENS_DECODE,
    AGG_TOKENS_PREFILL,
    AGG_WINDOW_NS,
    CAT_ANCHOR_ANOMALY,
    CAT_GUARD_ESCALATION,
    CAT_SELF_CHECK_FAILED,
    DISP_ACKNOWLEDGED,
    DISP_DISMISSED,
    DISP_ESCALATED,
    EVT_ACCEPTED,
    EVT_BLOB_DIGEST,
    EVT_CATEGORY,
    EVT_DETAIL,
    EVT_DISPOSITION,
    EVT_KIND,
    EVT_OPERATOR_ID,
    EVT_OUTCOME,
    EVT_PAYLOAD_DIGEST,
    EVT_PAYLOAD_KEY_ID,
    EVT_PAYLOAD_KEYED,
    EVT_RECOVERABLE,
    EVT_REF_HASH,
    EVT_REF_SEQ,
    EVT_REFUSED_EMPTY,
    EVT_REFUSED_WRONG,
    EVT_REJECTED,
    EVT_ROUTE,
    EVT_SEVERITY,
    EVT_SOURCE,
    EVT_TOKEN_COUNT,
    EVT_TOOL_NAME,
    EVT_TOOLS_DIGEST,
    EVT_TOOLS_OFFERED,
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
    ROLE_CONTEXT_MEMORY,
    ROLE_KV_STORE,
    ROLE_LLAMACPP,
    ROLE_NATIVE,
    ROLE_OLLAMA,
    ROLE_SCHEDULER,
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
from typing import ClassVar

_TOOL_NAME_MAX = 64

_DETAIL_CLIP = 200  # profile §3: EVT_DETAIL clipped, exception text may hide tokens


# The writer's declared surface (docs/WRITER-SURFACE.md), held by
# tests/test_writer_surface.py. The profile's tag and kind constants above
# are importable from here for history's sake; their declared home is
# palimpsests.audit.profiles.inference and palimpsests.audit.reader.
__all__ = [
    "ChainLocked",
    "Durability",
    "FrontierUnavailable",
    "PalaWriter",
    "RotationPolicy",
    "canonical_config_digest",
    "canonical_tool_args_digest",
    "canonical_tool_names_digest",
    "session_span_id",
]


_header_len, _seq_of = _header_field("header_len"), _header_field("seq")
_body_len = _header_field("body_len")
_PREV_HASH = _header_span("prev_hash")

def _detail(text: str) -> bytes:
    """Encode EVT_DETAIL: credentials scrubbed, UTF-8, clipped to 200 bytes
    on a char boundary.

    Scrubbed first (:func:`~palimpsests.audit.redact.scrub_secrets`): the
    note above says exception text may hide tokens, and clipping alone
    kept whatever fell in the first 200 bytes — on a hash-chained record
    that can never be rewritten.
    """
    from palimpsests.audit.redact import scrub_secrets

    raw = scrub_secrets(text).encode("utf-8")
    if len(raw) <= _DETAIL_CLIP:
        return raw
    # Clip to <=200 bytes without splitting a multi-byte character.
    return raw[:_DETAIL_CLIP].decode("utf-8", "ignore").encode("utf-8")


def canonical_config_digest(config: Mapping[str, object]) -> bytes:
    """Digest of the engine's configuration for ``ORIGIN_CONFIG_DIGEST``.

    SHA-256 over the configuration as one JSON object in the RFC 8785
    canonical form (:mod:`palimpsests.audit.canonical_json`): a key order,
    a number or a nesting written differently is the same origin, and a
    changed value is a different one. Inference profile §6, issue 2.

    Until 0.15 the digest was taken over ``key=value`` lines with each
    value rendered by ``str()`` — reproducible only from Python, and not
    canonical for a nested value. A chain written by 0.9–0.14 carries
    digests under that rule; they compare among themselves, not with these.
    """
    return sha256(canonical_json(config)).digest()


def canonical_tool_args_digest(arguments: object) -> bytes:
    """Digest of a tool invocation's arguments or result for ``EVT_PAYLOAD_DIGEST``.

    SHA-256 over the value in the RFC 8785 canonical form
    (:mod:`palimpsests.audit.canonical_json`). Inference profile §6,
    issue 4. ``bytes`` are treated as already canonical and digested as
    they are — for callers whose tool protocol has its own encoding.

    Until 0.15 the form was what ``json.dumps`` printed with sorted keys
    and compact separators. That is the same bytes for any value without a
    float and without a key outside the Basic Multilingual Plane; with one,
    the digest differs — ``1.0`` was ``1.0`` and is ``1``.
    """
    if isinstance(arguments, (bytes, bytearray)):
        return sha256(bytes(arguments)).digest()
    return sha256(canonical_json(arguments)).digest()


#: What ``WRITER_OPEN`` says about the writer: metadata, never content. It
#: lets a reader tell which release wrote a boot — and so which rules its
#: digests follow.
#: The revision of the inference profile this writer writes. Stated once;
#: a test holds it to the profile document and to the packaged vectors, so
#: it cannot fall behind them — it did: the writer went on naming r8 after
#: it had begun writing r9's records.
_PROFILE_REVISION = "r10"
_WRITER_ID = f"palimpsests {__version__}; inference {_PROFILE_REVISION}"


def _tool_payload_digest(value: object) -> bytes | None:
    """The payload digest for a value that came from a client, or ``None``.

    A payload with no canonical form — NaN, an infinity, a lone surrogate,
    which a lenient JSON parser lets through, or nesting deeper than the
    profile allows — is not a reason to lose the record of the call: the
    event is recorded without a digest, as the profile says (§11), never
    with a form of this package's own.

    ``RecursionError`` is caught as well. The depth limit keeps the
    canonicalizer far from the interpreter's stack limit, so it should not
    happen; but what a tool returns comes from outside, and the record of a
    call must not depend on that reasoning holding.
    """
    try:
        return canonical_tool_args_digest(value)
    except (ValueError, RecursionError):
        return None


_monotonic = time.monotonic  # module alias: tests substitute a fake clock


#: Hashes a resumed writer holds before building its deferred frontier —
#: bounded, so a writer whose root is never asked for still does not grow
#: without limit.
_FRONTIER_PENDING_LIMIT = 4096


class ChainLocked(LockHeld):
    """Another process is already writing this chain."""


def _chain_lock_target(path: str | os.PathLike[str]) -> str:
    """The name a chain is locked under — the same for every segment of it.

    A rotated chain is ``base``, ``base.00001``, ``base.00002``… with
    ``base.segments.json`` beside them; its lock is ``base.lock``, so a
    writer resumed on any segment collides with one still writing from
    the base. Anything else is locked under its own name.
    """
    p = os.fspath(path)
    stem, dot, suffix = p.rpartition(".")
    if dot and suffix.isdigit() and os.path.exists(f"{stem}.segments.json"):
        return stem
    return p


def _acquire_chain_lock(path: str | os.PathLike[str]) -> ExclusiveLock:
    """One writer per chain, across processes — or a refusal that says why.

    The writer keeps the head and seq in memory; a second process appending
    to the same file would write records with seqs already used and a
    ``prev_hash`` the first never saw — a forked chain, reported by every
    verifier as a break, with no attack behind it. Two ``palimpsests serve``
    instances sharing a config directory did exactly that, silently.
    """
    lock = ExclusiveLock(_chain_lock_target(path))
    try:
        lock.acquire(blocking=False)
    except LockHeld as exc:
        raise ChainLocked(
            f"another process is already writing the chain at {os.fspath(path)} "
            f"({exc}); a second writer would fork it"
        ) from exc
    return lock


class FrontierUnavailable(RuntimeError):
    """The writer cannot state the derived root over records from seq 0."""


def _starting_frontier(
    path: str | os.PathLike[str], first_header: bytes
) -> tuple[MerkleFrontier | None, str | None]:
    """The frontier a resumed writer continues from, or why there is none.

    For a file that starts later than seq 0 — a segment. (A whole chain,
    starting at seq 0, is resumed with a deferred frontier instead and
    never reaches this function; seq 0 is still answered, with an empty
    frontier, so the function is correct on its own.) Only the frontier
    recorded when the segment's predecessor was closed covers what came
    before — taken from the segments manifest
    beside it, and accepted only if it names this segment's own
    ``prev_hash`` as the closed head and covers exactly ``first.seq``
    records. Anything else is refused rather than guessed: the earlier
    records may no longer exist to recompute it from.
    """
    first = Header.decode(first_header)
    if first.seq == 0:
        return MerkleFrontier(), None
    p = os.fspath(path)
    stem, dot, suffix = p.rpartition(".")
    gap = (
        f"this file starts at seq {first.seq}, and no frontier for the "
        f"{first.seq} records before it was found"
    )
    if not (dot and suffix.isdigit()):
        return None, gap
    manifest = f"{stem}.segments.json"
    try:
        with open(manifest, encoding="utf-8") as fh:
            mf = json.load(fh)
    except (OSError, ValueError):
        return None, gap + f" (no readable {os.path.basename(manifest)})"
    if mf.get("format") != SEGMENTS_FORMAT:
        return None, gap
    for entry in reversed(mf.get("segments", [])):
        if entry.get("head") != first.prev_hash.hex():
            continue
        raw = entry.get("frontier")
        if raw is None:
            return None, gap + " (the manifest predates recorded frontiers)"
        try:
            f = MerkleFrontier.from_bytes(bytes.fromhex(raw))
        except ValueError:
            return None, gap + " (the recorded frontier is malformed)"
        if f.count != first.seq:
            return None, (
                f"the recorded frontier covers {f.count} records, but this file "
                f"starts at seq {first.seq}"
            )
        return f, None
    return None, gap


def _segment_ordinal(
    path: str | os.PathLike[str], first: Header, first_body: bytes
) -> int | None:
    """Which segment of its chain a file is, counting the GENESIS one as 0.

    In order of evidence: the file starts the chain (0); the file opens
    with a SEGMENT_CONTINUATION, which states its own SEG_INDEX; the
    segments manifest closes a segment whose head is this file's
    predecessor, and the file is the next one. Otherwise None — a later
    cut then declares nothing rather than an ordinal that may collide.
    """
    if first.seq == 0:
        return 0
    if first.record_type == RT_EVENT and first.key_id == 0 and first_body:
        try:
            tlvs = dict(decode_tlvs(first_body))
        except ValueError:
            tlvs = {}
        kind = tlvs.get(EVT_KIND)
        index = tlvs.get(SEG_INDEX)
        if (
            kind is not None and len(kind) >= 2
            and struct.unpack_from("<H", kind)[0] == KIND_SEGMENT_CONTINUATION
            and index is not None and len(index) == 4
        ):
            return struct.unpack("<I", index)[0]
    p = os.fspath(path)
    stem, dot, suffix = p.rpartition(".")
    if dot and suffix.isdigit():
        try:
            with open(f"{stem}.segments.json", encoding="utf-8") as fh:
                entries = json.load(fh).get("segments", [])
        except (OSError, ValueError):
            entries = []
        for i, entry in enumerate(entries):
            if entry.get("head") == first.prev_hash.hex():
                return i + 1
    return None


@dataclass(frozen=True)
class RotationPolicy:
    """When the writer cuts a segment on its own (WS-ROT).

    Thresholds are checked after each record, under the writer's lock —
    the cut falls strictly between records, never inside one. A record
    that crosses a threshold stays in the segment it was written to;
    the next record opens the successor. While a span this writer
    opened is still open, a due cut is deferred to the span boundary
    (the #178 rule: a hand-made cut never severs a span), and performed
    right after the record that closes the last open span.

    ``max_age_s`` measures the age of the current segment on the
    process's monotonic clock; it has no cross-boot meaning, so after
    ``open_existing`` the age of the adopted segment restarts at zero.
    Byte- and record-thresholds carry across a resume exactly (bytes
    from the file, records from the resume scan).

    Every segment after the first opens with a ``SEGMENT_CONTINUATION``
    record (inference profile r6), and the thresholds count it like any
    other: they bound what is on disk. A segment therefore holds its
    continuation record and at least one more — so ``max_records=1``
    still makes progress, two records at a time.
    """

    max_records: int | None = None
    max_bytes: int | None = None
    max_age_s: float | None = None
    #: The retention floor the deployment declares (seconds): no closed
    #: segment is eligible for deletion until at least this long after it
    #: was closed. Written into every continuation record as
    #: ``SEG_RETENTION_S`` (r6); ``None`` writes 0, "none declared". A
    #: declaration, not enforcement — deleting earlier is then contradicted
    #: by the log itself.
    retention_s: int | None = None

    def __post_init__(self) -> None:
        if self.max_records is None and self.max_bytes is None and self.max_age_s is None:
            raise ValueError("an empty RotationPolicy rotates on nothing; set a threshold")
        for name in ("max_records", "max_bytes", "max_age_s"):
            v = getattr(self, name)
            if v is not None and v <= 0:
                raise ValueError(f"{name} must be positive when set")
        if self.retention_s is not None and self.retention_s < 0:
            raise ValueError("retention_s must not be negative")

    def describe(self) -> str:
        """The thresholds, as the continuation record's ``EVT_DETAIL``."""
        return ",".join(
            f"{k}={v}"
            for k, v in (
                ("max_records", self.max_records),
                ("max_bytes", self.max_bytes),
                ("max_age_s", self.max_age_s),
            )
            if v is not None
        )


def session_span_id(session_id: str) -> bytes:
    """Derive a 16-byte ``span_id`` from a session identifier, deterministically.

    A session is a span (profile §2). Deriving the span id from the session id
    keeps every record of a session on the same span without the writer holding
    per-session state, which matters under concurrent sessions.
    """
    return sha256(("pala-session:" + session_id).encode("utf-8")).digest()[:16]


def canonical_tool_names_digest(names) -> bytes:
    """Digest of the offered tool-name list for ``EVT_TOOLS_DIGEST`` (r4).

    The §6.2 discipline applied to names: the *sorted* list of names as a
    JSON array, compact separators, non-ASCII preserved, UTF-8, then
    SHA-256. Sorting makes the digest order-independent — the offer is a
    set, and two clients sending the same tools in different order made
    the same offer.
    """
    # An array of strings: the same bytes under RFC 8785 as under the r4
    # wording, so the published vector's digest did not move.
    return sha256(canonical_json(sorted(names))).digest()


@dataclass(frozen=True)
class Durability:
    """When a record written by :class:`PalaWriter` is on stable storage.

    A record handed to the operating system is in the file, and not yet on
    the disk: the kernel writes it out when it chooses — on Linux, by
    default, within about half a minute. Until then a loss of power takes
    the record with it and leaves a shorter chain that verifies. Whoever can
    cut the power, by accident or on purpose, can therefore remove the last
    records without a trace — unless the writer waits for the disk.

    - ``Durability.RECORD`` (the default) — the writer syncs the file after
      every record. A method that has returned has its record on stable
      storage. The cost is one sync per record: hundreds of microseconds to
      a few milliseconds each, depending on the disk.
    - ``Durability.group(max_delay_s)`` — records are synced together, no
      later than ``max_delay_s`` after the first unsynced one, also when
      nothing more is written. A power loss can take the records of the
      last ``max_delay_s``, and no more.
    - ``Durability.OS`` — the writer does not sync; the kernel decides. What
      the writer did before 0.15. For a chain whose loss is acceptable, or
      one kept on storage that is durable by other means.

    What none of them can promise: a disk that reports a sync as done while
    the data is still in its own volatile cache; and anyone who can write to
    the file, who needs no power switch — that is what an anchor kept
    outside the host is for.
    """

    mode: str
    max_delay_s: float | None = None

    RECORD: ClassVar[Durability]
    OS: ClassVar[Durability]

    def __post_init__(self) -> None:
        if self.mode not in ("record", "group", "os"):
            raise ValueError(f"durability mode must be record, group or os, not {self.mode!r}")
        if self.mode == "group":
            if self.max_delay_s is None or not self.max_delay_s > 0:
                raise ValueError("group durability needs a positive max_delay_s")
        elif self.max_delay_s is not None:
            raise ValueError(f"max_delay_s has no meaning for {self.mode} durability")

    @classmethod
    def group(cls, max_delay_s: float) -> Durability:
        return cls("group", float(max_delay_s))

    @classmethod
    def parse(cls, value: Durability | str) -> Durability:
        """A policy, or its spelling in a configuration: ``record``, ``os``,
        ``group`` (50 ms) or ``group:<seconds>``."""
        if isinstance(value, cls):
            return value
        if not isinstance(value, str):
            raise ValueError(f"durability must be a Durability or a string, not {value!r}")
        mode, sep, delay = value.strip().lower().partition(":")
        if mode == "group":
            try:
                return cls.group(float(delay) if sep else 0.05)
            except ValueError as e:
                raise ValueError(f"durability {value!r}: {e}") from e
        if sep:
            raise ValueError(f"durability {value!r}: only group takes a delay")
        return cls(mode)

    def __str__(self) -> str:
        return f"group:{self.max_delay_s:g}" if self.mode == "group" else self.mode


Durability.RECORD = Durability("record")
Durability.OS = Durability("os")


def _sync_file(fd: int) -> None:
    """Ask for the file's data to be on stable storage before returning.

    On macOS ``fsync`` only moves the data to the drive, which may keep it in
    a volatile cache; ``F_FULLFSYNC`` asks the drive to flush as well. Where
    that is not supported (some network filesystems), fall back to ``fsync``.
    """
    if sys.platform == "darwin":
        try:
            import fcntl

            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except (ImportError, OSError):
            pass
    os.fsync(fd)


def _sync_dir(path: str) -> None:
    """Make a new file's *name* durable: sync the directory that holds it.

    Syncing a file does not make its directory entry durable; after a power
    loss the records could be on disk in a file that has no name. Windows
    has no directory handle to sync and does not need one for this.
    """
    if os.name == "nt":
        return
    folder = os.path.dirname(os.path.abspath(path))
    try:
        fd = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass  # a filesystem that cannot sync a directory: nothing more to do
    finally:
        os.close(fd)


class PalaWriter:
    """Emits the PALA-1 inference profile to an append-only byte container.

    Thread-safe: a single lock guards the sequence counter, the head, and the
    file handle, so concurrent serving threads cannot interleave a record's
    header and body or race the chain link.

    ``time_trust`` defaults to ``TIME_UNSYNCED`` — honest for a host whose NTP
    state the library has not verified (a real ``wall_clock_ns`` is recorded,
    but no external-sync claim is made). Pass ``TIME_NTP_SYNCED`` only where the
    deployment actually knows the clock is synchronized; per core §5/§7.4 an
    unjustified confident timestamp is a verification violation.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        boot_id: bytes | None = None,
        time_trust: int = TIME_UNSYNCED,
        assurance_tier: int = TIER_A,
        rotation: RotationPolicy | None = None,
        durability: Durability | str = Durability.RECORD,
        lifecycle: bool = True,
        payload_keys: PayloadKeyStore | None = None,
    ) -> None:
        if boot_id is not None and len(boot_id) != 16:
            raise ValueError("boot_id must be 16 bytes")
        self._init_durability(durability)
        self._init_payload_keys(payload_keys, segment=None)
        # r8: WRITER_OPEN after this writer's first GENESIS or BOOT, and
        # WRITER_CLOSE as its last record — so a stop that was not a close
        # (a crash, a power cut) is visible as the missing second half.
        self._lifecycle = lifecycle
        self._open_marked = False
        self._close_marked = False
        self._boot_id = boot_id if boot_id is not None else os.urandom(16)
        self._time_trust = time_trust
        self._tier = assurance_tier
        self._lock = threading.Lock()
        self._seq = 0
        self._head = ZERO32
        self._started = False
        self._resume_boot_pending = False
        self._recovered_tail_bytes = 0
        self._recovered_tail_offset = 0
        self._open_spans: set[bytes] = set()
        # The derived root over every record from seq 0, kept as the chain
        # grows (see chain_root()). A new chain starts at record 0, so the
        # frontier is known from the first record on.
        self._frontier: MerkleFrontier | None = MerkleFrontier()
        self._frontier_gap: str | None = None
        self._frontier_deferred: tuple[str, int] | None = None
        self._frontier_pending: list[bytes] = []
        if os.path.exists(path) and os.path.getsize(path) > 0:
            # A fresh writer on a non-empty file would append a second GENESIS
            # and corrupt the chain silently. Refuse; resuming is explicit.
            raise ValueError(
                "path already holds records — use PalaWriter.open_existing() "
                "to resume the chain (core §4.2: BOOT is the cross-boot link)"
            )
        self._path = os.fspath(path)
        self._xlock = _acquire_chain_lock(path)
        try:
            self._fh = open(path, "ab", buffering=0)  # noqa: SIM115 — closed in close()
            if self._durability.mode != "os":
                _sync_dir(self._path)  # the new file's name, before its first record
            self._init_rotation(rotation, seg_records=0, seg_first_seq=0,
                                seg_prev_head=ZERO32, seg_bytes=0)
        except BaseException:
            self._xlock.release()
            raise

    def _init_payload_keys(
        self, store: PayloadKeyStore | None, *, segment: bytes | None
    ) -> None:
        """How a tool's payload digest is written (profile r10, §12).

        With a store, keyed: under a key derived for the one record from
        the key of the segment being written. Without one, the unkeyed
        SHA-256 of r3. ``segment`` is the hash of the first record of the
        file being written, which names its key in the store; a new file
        learns it when its first record is committed.
        """
        self._payload_keys = store
        self._seg_ident = segment
        self._seg_payload_key: tuple[int, bytes] | None = None

    @property
    def payload_digest_mode(self) -> str:
        """``keyed`` or ``plain``: the form of payload digest this writer emits."""
        return "plain" if self._payload_keys is None else "keyed"

    def payload_key_id(self) -> int | None:
        """The ``key_id`` of the key of the segment being written.

        ``None`` for a writer that emits unkeyed digests, and before the
        chain has its first record. Takes the key from the store, or makes
        it, if this segment has not used one yet.
        """
        with self._lock:
            if self._payload_keys is None or self._seg_ident is None:
                return None
            return self._segment_key_locked()[0]

    def _segment_key_locked(self) -> tuple[int, bytes]:
        if self._seg_payload_key is None:
            assert self._payload_keys is not None and self._seg_ident is not None
            key_id, key, created = self._payload_keys.for_segment(self._seg_ident)
            if created:
                import logging

                logging.getLogger(__name__).info(
                    "payload digests of the segment at %s are keyed under a new key, "
                    "key_id %d", self._path, key_id)
            self._seg_payload_key = (key_id, key)
        return self._seg_payload_key

    def _payload_tlvs_locked(self, digest: bytes) -> list[tuple[int, bytes]]:
        """The payload-digest TLVs of the record about to be written.

        Called under the writer's lock, when the record's ``seq`` is
        settled: the record key is derived from it.
        """
        if self._payload_keys is None:
            return [(EVT_PAYLOAD_DIGEST, digest)]
        key_id, key = self._segment_key_locked()
        k = record_key(key, self._seq, self._boot_id, RT_EVENT)
        return [
            (EVT_PAYLOAD_KEYED, keyed_digest(k, digest)),
            (EVT_PAYLOAD_KEY_ID, struct.pack("<I", key_id)),
        ]

    def _init_durability(self, durability: Durability | str) -> None:
        self._durability = Durability.parse(durability)
        self._unsynced = False
        self._sync_timer: threading.Timer | None = None

    def _sync_after_write_locked(self) -> None:
        """Apply the durability policy to the record just written.

        Called with the lock held, after the writer's state has moved past
        the record: the record is in the file whatever happens here, so a
        sync that fails must not leave the writer behind its own file — the
        next record would fork the chain. The error is raised to the caller,
        who then knows the record was written and its durability was not
        confirmed.
        """
        mode = self._durability.mode
        if mode == "os":
            return
        if mode == "record":
            _sync_file(self._fh.fileno())
            return
        self._unsynced = True
        if self._sync_timer is None:
            # One timer per batch, started by its first record: the batch is
            # synced max_delay_s after that record even if no other follows.
            timer = threading.Timer(self._durability.max_delay_s, self._sync_batch)
            timer.daemon = True
            self._sync_timer = timer
            timer.start()

    def _sync_batch(self) -> None:
        with self._lock:
            self._sync_timer = None
            if self._unsynced and not self._fh.closed:
                try:
                    _sync_file(self._fh.fileno())
                    self._unsynced = False
                except OSError:
                    # No caller to tell from a timer thread. Leave the batch
                    # marked unsynced: the next record starts a new timer,
                    # and close() syncs and raises.
                    pass

    def _sync_now_locked(self) -> None:
        """Sync whatever is unsynced, before the file is closed or left."""
        if self._sync_timer is not None:
            self._sync_timer.cancel()
            self._sync_timer = None
        if self._durability.mode != "os" and not self._fh.closed:
            _sync_file(self._fh.fileno())
            self._unsynced = False

    @property
    def durability(self) -> Durability:
        return self._durability

    def _init_rotation(
        self,
        rotation: RotationPolicy | None,
        *,
        seg_records: int,
        seg_first_seq: int,
        seg_prev_head: bytes,
        seg_bytes: int,
        base_path: str | None = None,
    ) -> None:
        self._rotation = rotation
        self._base_path = base_path if base_path is not None else self._path
        self._seg_records = seg_records
        self._seg_first_seq = seg_first_seq
        self._seg_prev_head = seg_prev_head
        self._seg_bytes = seg_bytes
        self._seg_started_mono = _monotonic()
        self._seg_index = 0
        self._rotation_due = False
        # Ordinal of the segment being written, counting the GENESIS
        # segment as 0 — SEG_INDEX of the next cut's continuation record is
        # this plus one. None when a resumed writer cannot tell (see
        # _segment_ordinal); the next cut then declares nothing rather
        # than a number it does not know.
        if not hasattr(self, "_seg_ordinal"):
            self._seg_ordinal: int | None = 0
        self._manifest_entries: list[dict] = []
        if rotation is None:
            return
        mp = self._manifest_path()
        if os.path.exists(mp):
            with open(mp, encoding="utf-8") as fh:
                mf = json.load(fh)
            if mf.get("format") != SEGMENTS_FORMAT:
                raise ValueError(
                    f"{mp} is not a {SEGMENTS_FORMAT} manifest — refusing to "
                    "extend a history this writer cannot read"
                )
            self._manifest_entries = list(mf.get("segments", []))
            self._fold_back_unfinished_cut()

    def _fold_back_unfinished_cut(self) -> None:
        """Undo a cut that recorded its closed segment but never produced
        the successor.

        A cut writes the manifest first and then renames the successor
        into place (``_rotate_core``). A crash between the two leaves the
        manifest saying this file is closed while nothing follows it. The
        file's last record is still the head the manifest names, so
        nothing was written after the cut began: the cut did not happen.
        The entry is removed and the writer carries on in this file —
        resuming here while the manifest calls it closed would put records
        in a segment the manifest says ended.
        """
        if not self._manifest_entries:
            return
        last = self._manifest_entries[-1]
        if (
            last.get("file") == os.path.basename(self._path)
            and last.get("head") == self._head.hex()
        ):
            successor = self._successor_of_head(last["head"])
            if successor is not None:
                # The cut finished: this segment really is closed, and
                # writing on would fork the chain at its head.
                raise ValueError(
                    f"{os.path.basename(self._path)} is a closed segment; the chain "
                    f"continues in {os.path.basename(successor)} — resume there"
                )
            import logging

            self._manifest_entries.pop()
            if self._manifest_entries:
                self._write_manifest()
            else:
                os.remove(self._manifest_path())
            logging.getLogger("palimpsests.audit").warning(
                "an unfinished segment cut was folded back: %s was recorded as "
                "closed, but no successor exists; writing continues in it",
                os.path.basename(self._path),
            )

    def _successor_of_head(self, head_hex: str) -> str | None:
        """A segment file of this chain whose first record follows ``head_hex``."""
        base = os.path.basename(self._base_path)
        folder = os.path.dirname(self._base_path) or "."
        for name in sorted(os.listdir(folder)):
            stem, dot, suffix = name.rpartition(".")
            if not (dot and suffix.isdigit() and stem == base):
                continue
            path = os.path.join(folder, name)
            try:
                with open(path, "rb") as fh:
                    fixed = fh.read(FIXED_HEADER_LEN)
            except OSError:
                continue
            if len(fixed) == FIXED_HEADER_LEN and fixed[:4] == MAGIC and (
                fixed[_PREV_HASH].hex() == head_hex
            ):
                return path
        return None

    def _manifest_path(self) -> str:
        return f"{self._base_path}.segments.json"

    @classmethod
    def open_existing(
        cls,
        path: str | os.PathLike[str],
        *,
        rotation: RotationPolicy | None = None,
        boot_id: bytes | None = None,
        time_trust: int = TIME_UNSYNCED,
        assurance_tier: int = TIER_A,
        recover_torn_tail: bool = True,
        durability: Durability | str = Durability.RECORD,
        lifecycle: bool = True,
        payload_keys: PayloadKeyStore | None = None,
    ) -> PalaWriter:
        """Resume an existing chain: adopt its tail head and seq (core §4.2).

        Takes the chain's writer lock first — before the scan, and before
        any torn tail is truncated: truncating a file another process is
        appending to would destroy records it just wrote.
        """
        lock = _acquire_chain_lock(path)
        try:
            return cls._open_existing_locked(
                path,
                lock,
                rotation=rotation,
                boot_id=boot_id,
                time_trust=time_trust,
                assurance_tier=assurance_tier,
                recover_torn_tail=recover_torn_tail,
                durability=durability,
                lifecycle=lifecycle,
                payload_keys=payload_keys,
            )
        except BaseException:
            lock.release()
            raise

    @classmethod
    def _open_existing_locked(
        cls,
        path: str | os.PathLike[str],
        lock: ExclusiveLock,
        *,
        rotation: RotationPolicy | None,
        boot_id: bytes | None,
        time_trust: int,
        assurance_tier: int,
        recover_torn_tail: bool,
        durability: Durability | str,
        lifecycle: bool = True,
        payload_keys: PayloadKeyStore | None = None,
    ) -> PalaWriter:
        size = os.path.getsize(path)
        if size == 0:
            raise ValueError("file is empty — use PalaWriter(path) to start a new chain")
        first_header: bytes | None = None
        first_body = b""
        last_header: bytes | None = None
        # For a file that starts after seq 0 (a segment), the frontier
        # continues from the one recorded when its predecessor was closed:
        # known from the first header, then every record hash in the file
        # is appended in order during this one scan. A whole chain is
        # deferred instead — see below.
        frontier: MerkleFrontier | None = None
        frontier_gap: str | None = None
        record_count = 0
        last_seq = 0
        last_end = 0
        off = 0
        with open(path, "rb") as fh:
            while off < size:
                if size - off < FIXED_HEADER_LEN:
                    break
                fixed = fh.read(FIXED_HEADER_LEN)
                if fixed[:4] != MAGIC:
                    break
                hlen, seq, body_len = _header_len(fixed), _seq_of(fixed), _body_len(fixed)
                if hlen < FIXED_HEADER_LEN or off + hlen + body_len > size:
                    break
                rest = fh.read(hlen - FIXED_HEADER_LEN)
                if first_header is None:
                    first_body = fh.read(body_len)
                else:
                    fh.seek(body_len, os.SEEK_CUR)
                last_header = fixed + rest
                if first_header is None:
                    first_header = last_header
                    # A whole chain (seq 0) is not hashed here: resuming a
                    # large file is common, asking it for its root is not,
                    # and hashing every header tripled the resume time at
                    # a million records. Its frontier is built on first use
                    # (see _materialize_frontier_locked). A later segment
                    # is bounded by its rotation policy, so it is hashed now.
                    if Header.decode(first_header).seq != 0:
                        frontier, frontier_gap = _starting_frontier(path, first_header)
                if frontier is not None:
                    frontier.append(record_hash(last_header))
                record_count += 1
                last_seq = seq
                off += hlen + body_len
                last_end = off
            if last_header is None:
                raise ValueError(
                    "no complete record found — this is not a resumable chain"
                )
            torn = size - last_end
            if torn:
                fh.seek(last_end)
                tail_region = fh.read(torn)
                if MAGIC in tail_region[1:]:
                    raise ValueError(
                        f"damage at offset {last_end} is followed by further "
                        "record magic — mid-stream damage, not a torn tail; "
                        "refusing to truncate (investigate with the verifier)"
                    )
                if not recover_torn_tail:
                    raise ValueError(
                        f"{torn} torn byte(s) after the last complete record "
                        f"at offset {last_end}; pass recover_torn_tail=True "
                        "to truncate and record the recovery"
                    )
        if torn:
            os.truncate(path, last_end)

        w = cls.__new__(cls)
        if boot_id is not None and len(boot_id) != 16:
            raise ValueError("boot_id must be 16 bytes")
        w._init_durability(durability)
        w._lifecycle = lifecycle
        w._open_marked = False
        w._close_marked = False
        w._boot_id = boot_id if boot_id is not None else os.urandom(16)
        w._time_trust = time_trust
        w._tier = assurance_tier
        w._lock = threading.Lock()
        w._seq = last_seq + 1
        w._head = record_hash(last_header)
        w._started = True
        w._resume_boot_pending = True
        w._recovered_tail_bytes = torn
        w._recovered_tail_offset = last_end
        w._open_spans = set()
        w._path = os.fspath(path)
        w._xlock = lock
        w._fh = open(path, "ab", buffering=0)  # noqa: SIM115 — closed in close()
        first = Header.decode(first_header)
        # The segment being resumed keeps the payload key it was using.
        w._init_payload_keys(
            payload_keys,
            segment=record_hash(first_header) if payload_keys is not None else None,
        )
        w._frontier, w._frontier_gap = frontier, frontier_gap
        w._frontier_pending = []
        w._frontier_deferred = (w._path, record_count) if first.seq == 0 else None
        w._seg_ordinal = _segment_ordinal(w._path, first, first_body)
        base = None
        if rotation is not None:
            stem, dot, suffix = w._path.rpartition(".")
            if dot and suffix.isdigit():
                candidate = f"{stem}.segments.json"
                if os.path.exists(candidate):
                    try:
                        with open(candidate, encoding="utf-8") as mfh:
                            mf = json.load(mfh)
                        entries = mf.get("segments", [])
                        if mf.get("format") == SEGMENTS_FORMAT and entries and (
                            entries[-1].get("head") == first.prev_hash.hex()
                            # or this very file is the last one closed: a cut
                            # that did not finish (see _init_rotation)
                            or entries[-1].get("file") == os.path.basename(w._path)
                        ):
                            base = stem
                    except (OSError, ValueError):
                        base = None
        w._init_rotation(
            rotation,
            seg_records=record_count,
            seg_first_seq=first.seq,
            seg_prev_head=first.prev_hash,
            seg_bytes=last_end,
            base_path=base,
        )
        return w

    # ─── the one place a record is written ──────────────────────────────────

    def _emit(
        self,
        record_type: int,
        *,
        tlvs: list[tuple[int, bytes]] | None = None,
        body: bytes = b"",
        span_id: bytes = ZERO16,
        parent_span_id: bytes = ZERO16,
        return_seq: bool = False,
        body_fn: Callable[[], bytes] | None = None,
    ) -> bytes | tuple[int, bytes]:
        with self._lock:
            if not self._started:
                if record_type != RT_GENESIS:
                    raise RuntimeError("the first record MUST be GENESIS")
                self._started = True
            elif record_type == RT_GENESIS:
                raise RuntimeError("GENESIS may only be the first record")
            if self._resume_boot_pending:
                if record_type != RT_BOOT:
                    raise RuntimeError(
                        "the first record after a resume MUST be BOOT — "
                        "the cross-boot link (core §4.2)"
                    )
                self._resume_boot_pending = False

            if body_fn is not None:
                # A body that depends on the record's own seq: built here,
                # where no other record can take that seq.
                body = body_fn()
            seq, rh = self._write_locked(
                record_type, tlvs=tlvs, body=body,
                span_id=span_id, parent_span_id=parent_span_id,
            )
            if (
                self._lifecycle
                and not self._open_marked
                and record_type in (RT_GENESIS, RT_BOOT)
            ):
                # Right behind the record that starts this writer's part of
                # the chain, under the same lock: nothing can come between.
                self._open_marked = True
                self._write_locked(
                    RT_EVENT,
                    tlvs=self._origin(ROLE_NATIVE),
                    body=self._event_body(KIND_WRITER_OPEN, detail=_WRITER_ID),
                )
            self._maybe_rotate_locked()
            # The seq is read here, under the lock that wrote the record. A
            # caller reading ``writer.seq - 1`` afterwards can see another
            # thread's record instead — and bind a result to the wrong call.
            return (seq, rh) if return_seq else rh

    def _write_locked(
        self,
        record_type: int,
        *,
        tlvs: list[tuple[int, bytes]] | None = None,
        body: bytes = b"",
        span_id: bytes = ZERO16,
        parent_span_id: bytes = ZERO16,
    ) -> tuple[int, bytes]:
        """One record onto the file, and into the writer's state. No rotation."""
        seq = self._seq
        header_bytes, rh = self._encode_locked(
            record_type, tlvs=tlvs, body=body,
            span_id=span_id, parent_span_id=parent_span_id,
        )
        self._fh.write(header_bytes + body)
        self._commit_locked(record_type, header_bytes, body, rh, span_id)
        self._sync_after_write_locked()
        return seq, rh

    def _encode_locked(
        self,
        record_type: int,
        *,
        tlvs: list[tuple[int, bytes]] | None,
        body: bytes,
        span_id: bytes,
        parent_span_id: bytes,
    ) -> tuple[bytes, bytes]:
        """The next record's header bytes and hash — written nowhere yet."""
        wall = time.time_ns() if self._time_trust != TIME_UNKNOWN else 0
        header = Header(
            record_type=record_type,
            seq=self._seq,
            boot_id=self._boot_id,
            prev_hash=self._head,
            assurance_tier=self._tier,
            time_trust=self._time_trust,
            span_id=span_id,
            parent_span_id=parent_span_id,
            monotonic_ns=time.monotonic_ns(),
            wall_clock_ns=wall,
            key_id=0,
            body_len=len(body),
            body_digest=body_digest_of(body) if body else ZERO32,
            tlvs=tlvs or [],
        )
        header_bytes = header.encode()
        return header_bytes, record_hash(header_bytes)

    def _commit_locked(
        self, record_type: int, header_bytes: bytes, body: bytes, rh: bytes, span_id: bytes
    ) -> None:
        """Advance the writer past a record that is now on disk."""
        self._head = rh
        if self._frontier is not None:
            self._frontier.append(rh)
        elif self._frontier_deferred is not None:
            self._frontier_pending.append(rh)
            if len(self._frontier_pending) >= _FRONTIER_PENDING_LIMIT:
                self._materialize_frontier_locked()
        self._seq += 1
        if self._seg_ident is None and self._payload_keys is not None:
            self._seg_ident = rh  # the first record of the file being written
        if record_type == RT_SPAN_START:
            self._open_spans.add(span_id)
        elif record_type == RT_SPAN_END:
            self._open_spans.discard(span_id)
        self._seg_records += 1
        self._seg_bytes += len(header_bytes) + len(body)

    @staticmethod
    def _event_body(
        kind: int,
        *,
        blob_digest: bytes | None = None,
        token_count: int | None = None,
        detail: str | None = None,
    ) -> bytes:
        tlvs: list[tuple[int, bytes]] = [(EVT_KIND, struct.pack("<H", kind))]
        if blob_digest is not None:
            if len(blob_digest) != 32:
                raise ValueError("blob_digest must be 32 bytes")
            tlvs.append((EVT_BLOB_DIGEST, blob_digest))
        if token_count is not None:
            tlvs.append((EVT_TOKEN_COUNT, struct.pack("<I", token_count)))
        if detail is not None:
            tlvs.append((EVT_DETAIL, _detail(detail)))
        return encode_tlvs(tlvs)

    @staticmethod
    def _append_source(tlvs: list[tuple[int, bytes]], source: int) -> None:
        """Append ``EVT_SOURCE`` for non-default sources (r5; value 2, r7).

        The default value is expressed by absence: r3/r4 emitters and
        this writer with ``source=SOURCE_PARSED_FROM_WIRE`` produce the
        same bytes.
        """
        if source not in (SOURCE_PARSED_FROM_WIRE, SOURCE_REPORTED_BY_CLIENT,
                          SOURCE_DERIVED_FROM_TELEMETRY):
            raise ValueError(
                "source must be SOURCE_PARSED_FROM_WIRE, SOURCE_REPORTED_BY_CLIENT "
                "or SOURCE_DERIVED_FROM_TELEMETRY"
            )
        if source != SOURCE_PARSED_FROM_WIRE:
            tlvs.append((EVT_SOURCE, struct.pack("<H", source)))

    @staticmethod
    def _origin(role: str, *extra: tuple[int, bytes]) -> list[tuple[int, bytes]]:
        return [(TLV_ORIGIN_ROLE, role.encode("utf-8")), *extra]

    # ─── chain structure ────────────────────────────────────────────────────

    def genesis(self) -> bytes:
        """Open the chain. MUST be the first record (core §4.2)."""
        return self._emit(RT_GENESIS)

    def boot(self) -> bytes:
        """Mark a boot; its ``prev_hash`` is the cross-boot link (core §4.2)."""
        return self._emit(RT_BOOT)

    def session_start(self, session_id: str, *, role: str = ROLE_NATIVE) -> bytes:
        """Open a session span; returns the ``span_id`` to scope its records."""
        span = session_span_id(session_id)
        self._emit(RT_SPAN_START, tlvs=self._origin(role), span_id=span)
        return span

    def session_end(self, span_id: bytes) -> bytes:
        """Close a session span (core §3.1: duration is derived at read time)."""
        return self._emit(RT_SPAN_END, span_id=span_id)

    # ─── §3 events ──────────────────────────────────────────────────────────

    def model_load(
        self,
        model_digest: bytes,
        config_digest: bytes,
        *,
        role: str = ROLE_NATIVE,
        detail: str | None = None,
        span_id: bytes = ZERO16,
    ) -> bytes:
        """A model became the active origin (EVT_KIND MODEL_LOAD)."""
        if len(model_digest) != 32 or len(config_digest) != 32:
            raise ValueError("model_digest and config_digest must be 32 bytes")
        origin = self._origin(
            role,
            (TLV_ORIGIN_MODEL_DIGEST, model_digest),
            (TLV_ORIGIN_CONFIG_DIGEST, config_digest),
        )
        body = self._event_body(KIND_MODEL_LOAD, detail=detail)
        return self._emit(RT_EVENT, tlvs=origin, body=body, span_id=span_id)

    def model_unload(self, *, role: str = ROLE_NATIVE, detail: str | None = None) -> bytes:
        body = self._event_body(KIND_MODEL_UNLOAD, detail=detail)
        return self._emit(RT_EVENT, tlvs=self._origin(role), body=body)

    def kv_save(
        self, blob_digest: bytes, *, span_id: bytes = ZERO16, detail: str | None = None
    ) -> bytes:
        """Session state serialized (EVT_KIND KV_SAVE; blob digest recorded)."""
        body = self._event_body(KIND_KV_SAVE, blob_digest=blob_digest, detail=detail)
        return self._emit(RT_EVENT, tlvs=self._origin(ROLE_KV_STORE), body=body, span_id=span_id)

    def kv_restore(self, blob_digest: bytes, *, span_id: bytes = ZERO16) -> bytes:
        """Session state restored (EVT_KIND KV_RESTORE; blob digest recorded)."""
        body = self._event_body(KIND_KV_RESTORE, blob_digest=blob_digest)
        return self._emit(RT_EVENT, tlvs=self._origin(ROLE_KV_STORE), body=body, span_id=span_id)

    def prefix_copy(self, token_count: int, *, span_id: bytes = ZERO16) -> bytes:
        body = self._event_body(KIND_PREFIX_COPY, token_count=token_count)
        return self._emit(RT_EVENT, tlvs=self._origin(ROLE_SCHEDULER), body=body, span_id=span_id)

    def prefix_warm(self, *, token_count: int | None = None) -> bytes:
        body = self._event_body(KIND_PREFIX_WARM, token_count=token_count)
        return self._emit(RT_EVENT, tlvs=self._origin(ROLE_SCHEDULER), body=body)

    def reports_refused(
        self,
        route: str,
        *,
        empty: int,
        wrong: int,
        accepted: int = 0,
        rejected: int = 0,
        role: str = ROLE_NATIVE,
    ) -> bytes:
        """Record that reports to ``route`` did not get in (EVENT kind 14, r9).

        A client whose reports are turned away looks normal from its own
        side, and the counts lived only in the serving process's memory.
        They are what the serving layer saw so far on that route: refused
        before being read (for an empty credential, for a wrong one), read
        and rejected, and accepted. Metadata only — nothing of a request
        that did not get in is recorded.
        """
        encoded = route.encode("utf-8")
        if not encoded or len(encoded) > 64:
            raise ValueError("route must be 1..64 UTF-8 bytes")
        for name, value in (("empty", empty), ("wrong", wrong), ("accepted", accepted),
                            ("rejected", rejected)):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**32:
                raise ValueError(f"{name} must be an integer in 0..2**32-1")
        if empty + wrong + rejected == 0:
            raise ValueError("no report was refused or rejected: there is nothing to record")
        body = encode_tlvs([
            (EVT_KIND, struct.pack("<H", KIND_REPORTS_REFUSED)),
            (EVT_ROUTE, encoded),
            (EVT_REFUSED_EMPTY, struct.pack("<I", empty)),
            (EVT_REFUSED_WRONG, struct.pack("<I", wrong)),
            (EVT_ACCEPTED, struct.pack("<I", accepted)),
            (EVT_REJECTED, struct.pack("<I", rejected)),
        ])
        return self._emit(RT_EVENT, tlvs=self._origin(role), body=body)

    def recovery_truncated_tail(self, *, role: str = ROLE_NATIVE) -> bytes:
        """Record that resume removed a torn trailing record (profile §3, kind 7)."""
        if not self._recovered_tail_bytes:
            raise RuntimeError("no torn tail was recovered by this writer")
        body = self._event_body(
            KIND_RECOVERY_TRUNCATED_TAIL,
            detail=(
                f"resume truncated {self._recovered_tail_bytes} torn tail "
                f"byte(s) at offset {self._recovered_tail_offset}"
            ),
        )
        return self._emit(RT_EVENT, tlvs=self._origin(role), body=body)

    # ─── §4 safety ──────────────────────────────────────────────────────────

    def guard_prefix_release(
        self, holder_seq: int, consumer_count: int, *, span_id: bytes = ZERO16,
        return_seq: bool = False,
    ) -> bytes | tuple[int, bytes]:
        detail = f"holder {holder_seq}: {consumer_count} live consumer(s)"
        body = self._event_body(KIND_GUARD_PREFIX_RELEASE, detail=detail)
        return self._emit(
            RT_SAFETY, tlvs=self._origin(ROLE_SCHEDULER), body=body, span_id=span_id,
            return_seq=return_seq,
        )

    def guard_state_reject(
        self, *, detail: str | None = None, span_id: bytes = ZERO16,
        return_seq: bool = False,
    ) -> bytes | tuple[int, bytes]:
        body = self._event_body(KIND_GUARD_STATE_REJECT, detail=detail)
        return self._emit(
            RT_SAFETY, tlvs=self._origin(ROLE_KV_STORE), body=body, span_id=span_id,
            return_seq=return_seq,
        )

    def incident_candidate(
        self,
        category: int,
        severity: int,
        *,
        recoverable: bool | None = None,
        ref_seq: int | None = None,
        ref_hash: bytes | None = None,
        detail: str | None = None,
        role: str = ROLE_NATIVE,
        return_seq: bool = False,
    ) -> bytes | tuple[int, bytes]:
        """Record that a pre-registered trigger fired (SAFETY kind 102)."""
        if (ref_seq is None) != (ref_hash is None):
            raise ValueError("ref_seq and ref_hash must be given together")
        if ref_hash is not None and len(ref_hash) != 32:
            raise ValueError("ref_hash must be 32 bytes")
        tlvs: list[tuple[int, bytes]] = [
            (EVT_KIND, struct.pack("<H", KIND_INCIDENT_CANDIDATE)),
            (EVT_CATEGORY, struct.pack("<H", category)),
            (EVT_SEVERITY, struct.pack("<H", severity)),
        ]
        if recoverable is not None:
            tlvs.append((EVT_RECOVERABLE, b"\x01" if recoverable else b"\x00"))
        if ref_seq is not None and ref_hash is not None:
            tlvs.append((EVT_REF_SEQ, struct.pack("<Q", ref_seq)))
            tlvs.append((EVT_REF_HASH, ref_hash))
        if detail is not None:
            tlvs.append((EVT_DETAIL, _detail(detail)))
        # ``return_seq``: an OVERSIGHT_ACK names its candidate by seq and hash,
        # and the seq has to be the one read under the lock that wrote it.
        return self._emit(
            RT_SAFETY, tlvs=self._origin(role), body=encode_tlvs(tlvs),
            return_seq=return_seq,
        )

    def oversight_ack(
        self,
        candidate_seq: int,
        candidate_hash: bytes,
        disposition: int,
        operator_id: bytes,
        *,
        role: str = ROLE_NATIVE,
    ) -> bytes:
        """Record a disposition for a candidate (SAFETY kind 103)."""
        if len(candidate_hash) != 32:
            raise ValueError("candidate_hash must be 32 bytes")
        if len(operator_id) != 16:
            raise ValueError("operator_id must be 16 bytes (pseudonymous)")
        if disposition not in (DISP_ACKNOWLEDGED, DISP_DISMISSED, DISP_ESCALATED):
            raise ValueError("disposition must be 0, 1 or 2")
        body = encode_tlvs(
            [
                (EVT_KIND, struct.pack("<H", KIND_OVERSIGHT_ACK)),
                (EVT_REF_SEQ, struct.pack("<Q", candidate_seq)),
                (EVT_REF_HASH, candidate_hash),
                (EVT_DISPOSITION, struct.pack("<H", disposition)),
                (EVT_OPERATOR_ID, operator_id),
            ]
        )
        return self._emit(RT_SAFETY, tlvs=self._origin(role), body=body)

    # ─── r3: tool-loop records ───────────────────────────────────────────────

    def tool_call(
        self,
        name: str,
        *,
        args_digest: bytes | None = None,
        detail: str | None = None,
        span_id: bytes = ZERO16,
        role: str = ROLE_NATIVE,
        source: int = SOURCE_PARSED_FROM_WIRE,
        return_seq: bool = False,
    ) -> bytes | tuple[int, bytes]:
        """Record a dispatched tool invocation (EVENT kind 8, r3).

        ``return_seq=True`` returns ``(seq, record_hash)``, the seq taken
        under the writer's lock — what a caller needs to bind the result
        to this call when other threads write to the same chain.
        """
        raw = name.encode("utf-8")
        if not raw or len(raw) > _TOOL_NAME_MAX:
            raise ValueError(f"tool name must be 1..{_TOOL_NAME_MAX} UTF-8 bytes")
        tlvs: list[tuple[int, bytes]] = [
            (EVT_KIND, struct.pack("<H", KIND_TOOL_CALL)),
            (EVT_TOOL_NAME, raw),
        ]
        at = len(tlvs)
        if args_digest is not None and len(args_digest) != 32:
            raise ValueError("args_digest must be 32 bytes")
        if detail is not None:
            tlvs.append((EVT_DETAIL, _detail(detail)))
        self._append_source(tlvs, source)
        return self._emit(
            RT_EVENT, tlvs=self._origin(role), span_id=span_id, return_seq=return_seq,
            body_fn=lambda: self._tool_body_locked(tlvs, at, args_digest),
        )

    def _tool_body_locked(
        self, tlvs: list[tuple[int, bytes]], at: int, digest: bytes | None
    ) -> bytes:
        """A tool event's body, its payload digest set in where r3 has it."""
        if digest is None:
            return encode_tlvs(tlvs)
        return encode_tlvs(tlvs[:at] + self._payload_tlvs_locked(digest) + tlvs[at:])

    def tool_result(
        self,
        call_seq: int,
        call_hash: bytes,
        outcome: int,
        *,
        result_digest: bytes | None = None,
        span_id: bytes = ZERO16,
        role: str = ROLE_NATIVE,
        source: int = SOURCE_PARSED_FROM_WIRE,
    ) -> bytes:
        """Record a returned/failed/abandoned invocation (EVENT kind 9, r3)."""
        if len(call_hash) != 32:
            raise ValueError("call_hash must be 32 bytes")
        if outcome not in (
            OUTCOME_OK, OUTCOME_ERROR, OUTCOME_TIMEOUT, OUTCOME_CANCELLED, OUTCOME_UNOBSERVED
        ):
            raise ValueError(
                "outcome must be 0..4 (ok/error/timeout/cancelled/unobserved)"
            )
        tlvs: list[tuple[int, bytes]] = [
            (EVT_KIND, struct.pack("<H", KIND_TOOL_RESULT)),
            (EVT_REF_SEQ, struct.pack("<Q", call_seq)),
            (EVT_REF_HASH, call_hash),
            (EVT_OUTCOME, struct.pack("<H", outcome)),
        ]
        at = len(tlvs)
        if result_digest is not None and len(result_digest) != 32:
            raise ValueError("result_digest must be 32 bytes")
        self._append_source(tlvs, source)
        return self._emit(
            RT_EVENT, tlvs=self._origin(role), span_id=span_id,
            body_fn=lambda: self._tool_body_locked(tlvs, at, result_digest),
        )

    def tools_offered_no_call(
        self,
        count: int,
        tools_digest: bytes,
        *,
        span_id: bytes = ZERO16,
        role: str = ROLE_NATIVE,
        detail: str | None = None,
    ) -> bytes:
        """Record an offer the completion left untouched (EVENT kind 10, r4)."""
        if not 0 <= count <= 0xFFFF:
            raise ValueError("count must fit u16")
        if len(tools_digest) != 32:
            raise ValueError("tools_digest must be 32 bytes")
        tlvs: list[tuple[int, bytes]] = [
            (EVT_KIND, struct.pack("<H", KIND_TOOLS_OFFERED_NO_CALL)),
            (EVT_TOOLS_OFFERED, struct.pack("<H", count)),
            (EVT_TOOLS_DIGEST, tools_digest),
        ]
        if detail is not None:
            tlvs.append((EVT_DETAIL, _detail(detail)))
        return self._emit(
            RT_EVENT, tlvs=self._origin(role), body=encode_tlvs(tlvs), span_id=span_id
        )

    def guard_tool_loop_limit(
        self,
        iterations: int,
        *,
        call_seq: int | None = None,
        call_hash: bytes | None = None,
        span_id: bytes = ZERO16,
        role: str = ROLE_NATIVE,
        return_seq: bool = False,
    ) -> bytes | tuple[int, bytes]:
        """Record that the tool-loop cap refused further dispatches (SAFETY 104, r3)."""
        if (call_seq is None) != (call_hash is None):
            raise ValueError("call_seq and call_hash must be given together")
        if call_hash is not None and len(call_hash) != 32:
            raise ValueError("call_hash must be 32 bytes")
        tlvs: list[tuple[int, bytes]] = [
            (EVT_KIND, struct.pack("<H", KIND_GUARD_TOOL_LOOP_LIMIT)),
            (EVT_TOKEN_COUNT, struct.pack("<I", iterations)),
        ]
        if call_seq is not None and call_hash is not None:
            tlvs.append((EVT_REF_SEQ, struct.pack("<Q", call_seq)))
            tlvs.append((EVT_REF_HASH, call_hash))
        return self._emit(
            RT_SAFETY, tlvs=self._origin(role), body=encode_tlvs(tlvs), span_id=span_id,
            return_seq=return_seq,
        )

    # ─── r2: documented erasure ──────────────────────────────────────────────

    def key_shred(
        self,
        key_id: int,
        reason: int = REASON_UNSPECIFIED,
        *,
        target_seqs: list[int] | None = None,
        detail: str | None = None,
    ) -> bytes:
        """Note a key's destruction, with the erasure documented (§8)."""
        tlvs: list[tuple[int, bytes]] = [(SHRED_REASON, struct.pack("<H", reason))]
        if target_seqs:
            tlvs.append(
                (SHRED_TARGET_SEQS, b"".join(struct.pack("<Q", t) for t in target_seqs))
            )
        if detail is not None:
            tlvs.append((SHRED_DETAIL, _detail(detail)))
        return self._emit(
            RT_KEY_SHRED,
            tlvs=[(TLV_SHRED_KEY_ID, struct.pack("<I", key_id))],
            body=encode_tlvs(tlvs),
        )

    # ─── §5 aggregate ────────────────────────────────────────────────────────

    def aggregate(
        self,
        window_ns: int,
        *,
        requests: int,
        tokens_prefill: int,
        tokens_decode: int,
        prefill_saved: int,
        sessions_open: int,
    ) -> bytes:
        """Serving statistics for a window (cleartext; core §3.2)."""
        body = encode_tlvs(
            [
                (AGG_WINDOW_NS, struct.pack("<Q", window_ns)),
                (AGG_SAMPLE_COUNT, struct.pack("<I", requests)),
                (AGG_REQUESTS, struct.pack("<I", requests)),
                (AGG_TOKENS_PREFILL, struct.pack("<Q", tokens_prefill)),
                (AGG_TOKENS_DECODE, struct.pack("<Q", tokens_decode)),
                (AGG_PREFILL_SAVED, struct.pack("<Q", prefill_saved)),
                (AGG_SESSIONS_OPEN, struct.pack("<I", sessions_open)),
            ]
        )
        return self._emit(RT_AGGREGATE, tlvs=self._origin(ROLE_NATIVE), body=body)

    def shed(self, shed_class: int, count: int, window_ns: int) -> bytes:
        """Record that records were dropped under saturation (core §3.3)."""
        tlvs = [
            (TLV_SHED_CLASS, struct.pack("<H", shed_class)),
            (TLV_SHED_COUNT, struct.pack("<I", count)),
            (TLV_SHED_WINDOW_NS, struct.pack("<Q", window_ns)),
        ]
        return self._emit(RT_SHED, tlvs=tlvs)

    # ─── anchoring ──────────────────────────────────────────────────────────

    def anchor(self) -> bytes:
        """Note the current head in-chain, and return the head to store."""
        anchored = self._head
        self._emit(RT_ANCHOR, tlvs=[(TLV_ANCHOR_HEAD, anchored)])
        return self._head

    # ─── state / lifecycle ──────────────────────────────────────────────────

    @property
    def head(self) -> bytes:
        return self._head

    @property
    def head_hex(self) -> str:
        return self._head.hex()

    @property
    def seq(self) -> int:
        return self._seq

    @property
    def recovered_tail_bytes(self) -> int:
        return self._recovered_tail_bytes

    @property
    def boot_id(self) -> bytes:
        return self._boot_id

    @property
    def path(self) -> str:
        return self._path

    def _materialize_frontier_locked(self) -> None:
        """Build a deferred frontier: rescan the resumed file, then replay
        the hashes of the records written since. Called with the lock held."""
        source, count = self._frontier_deferred
        f = MerkleFrontier()
        with open(source, "rb") as fh:
            for _ in range(count):
                fixed = fh.read(FIXED_HEADER_LEN)
                hlen, body_len = _header_len(fixed), _body_len(fixed)
                f.append(record_hash(fixed + fh.read(hlen - FIXED_HEADER_LEN)))
                fh.seek(body_len, os.SEEK_CUR)
        for rh in self._frontier_pending:
            f.append(rh)
        self._frontier = f
        self._frontier_deferred = None
        self._frontier_pending = []

    def chain_root(self) -> bytes:
        """The derived root over every record from seq 0 to the last one written.

        The §4.3 tree over record hashes in seq order — the value
        ``pala consistency`` lands on and ``SEG_PRIOR_ROOT`` is defined
        as (retention-continuation design). Kept incrementally, so it
        stays available after earlier segments are deleted.

        Raises :class:`FrontierUnavailable` when the writer cannot know
        it: it resumed on a later segment and no earlier frontier was
        recorded for it (a manifest from before frontiers were kept, or
        none at all). A root over only the records this writer can see
        would be a different number under the same name, so none is
        given.
        """
        with self._lock:
            if self._frontier_deferred is not None:
                self._materialize_frontier_locked()
            if self._frontier is None:
                raise FrontierUnavailable(self._frontier_gap or "no frontier")
            if self._frontier.count != self._seq:
                raise FrontierUnavailable(
                    f"frontier covers {self._frontier.count} records, the chain "
                    f"has {self._seq} — refusing to state a root"
                )
            return self._frontier.root()

    def rotate(self, next_path: str | os.PathLike[str]) -> bytes:
        """Cut the container at a record boundary; continue in a new file."""
        p = os.fspath(next_path)
        with self._lock:
            if not self._started:
                raise ValueError("nothing to rotate: the chain has no records yet")
            if self._open_spans:
                raise ValueError(
                    f"rotation blocked: {len(self._open_spans)} span(s) opened by "
                    "this writer are still open — close them, rotate, reopen"
                )
            return self._rotate_core(p)

    def _rotate_core(self, p: str, *, detail: str | None = None) -> bytes:
        if os.path.exists(p) and os.path.getsize(p) > 0:
            raise ValueError(
                "next_path already holds bytes — a rotation starts an empty "
                "segment; appending to a foreign file would interleave chains"
            )
        closed = {
            "file": os.path.basename(self._path),
            "first_seq": self._seg_first_seq,
            "last_seq": self._seq - 1,
            "records": self._seg_records,
            "head": self._head.hex(),
            "prev_head": self._seg_prev_head.hex(),
        }
        if self._frontier_deferred is not None:
            self._materialize_frontier_locked()  # the source file is still here
        if self._frontier is not None:
            # What a writer resuming on the *next* segment needs to keep
            # stating the root over every record since seq 0 — including
            # after this segment and its predecessors are deleted under a
            # retention policy. The count and a handful of subtree roots;
            # the root is recorded beside it for a reader that only wants
            # the value.
            closed["frontier"] = self._frontier.to_bytes().hex()
            closed["root"] = self._frontier.root().hex()

        # The successor's first record: SEGMENT_CONTINUATION (inference
        # profile §3.2, r6), declaring the predecessor, its own ordinal, the
        # retention floor and the derived root of everything before it.
        # Staged before anything on disk changes.
        continuation = self._continuation_locked(detail)
        head_at_cut = self._head

        # Order matters for a crash at any point of the cut:
        #   1. the manifest records the closed segment — a crash after this
        #      and before 2 leaves a "closed" segment with no successor,
        #      which open_existing folds back (the cut did not happen);
        #   2. the successor appears atomically, already holding its
        #      continuation record (written to a temporary file, flushed,
        #      renamed into place) — so no segment ever exists empty or
        #      with a torn first record, and "first record of a
        #      writer-made segment" always means this record (design §1,
        #      open issue 3);
        #   3. the writer moves to it.
        if self._rotation is not None:
            self._manifest_entries.append(closed)
            self._write_manifest()
        tmp = f"{p}.tmp"
        with open(tmp, "wb") as fh:
            if continuation is not None:
                fh.write(continuation[0] + continuation[1])
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
        # The segment being left: its last records reach the disk before the
        # writer lets go of it, and the successor's name before anything
        # depends on it.
        self._sync_now_locked()
        self._fh.close()
        self._fh = open(p, "ab", buffering=0)  # noqa: SIM115 — closed in close()
        if self._durability.mode != "os":
            _sync_dir(p)
        self._path = p
        self._seg_prev_head = self._head
        self._seg_first_seq = self._seq
        self._seg_records = 0
        self._seg_bytes = 0
        self._seg_started_mono = _monotonic()
        self._seg_ordinal = None if self._seg_ordinal is None else self._seg_ordinal + 1
        # A new segment, a new payload key: deleting the segment that was
        # just closed and destroying its key are then one act (§12.1).
        self._seg_ident = None
        self._seg_payload_key = None
        if continuation is not None:
            header_bytes, body, rh = continuation
            # Committed, never re-checked for rotation: a continuation that
            # could itself trigger a cut would loop forever under
            # max_records=1.
            self._commit_locked(RT_EVENT, header_bytes, body, rh, ZERO16)
        # The head *at the cut* — the closed segment's — is what a caller
        # anchors; the continuation record already belongs to the next one.
        return head_at_cut

    def _continuation_locked(self, detail: str | None) -> tuple[bytes, bytes, bytes] | None:
        """The successor's SEGMENT_CONTINUATION, staged — or None, logged.

        Every tag is a MUST (profile §3.2), so the record is written only
        when the writer knows all of them. Two things it can fail to know,
        both only after a resume onto a segment an older writer made: the
        segment's ordinal, and the root over everything before it (no
        recorded frontier). Then the cut declares nothing rather than a
        guess, and says so in the log.
        """
        import logging

        no_root = self._frontier_deferred is None and self._frontier is None
        if self._seg_ordinal is None or no_root:
            why = (
                "ordinal unknown"
                if self._seg_ordinal is None
                else (self._frontier_gap or "no frontier")
            )
            logging.getLogger("palimpsests.audit").warning(
                "segment cut at seq %d carries no SEGMENT_CONTINUATION: this writer "
                "resumed on a segment it cannot place (%s)",
                self._seq,
                why,
            )
            return None
        if self._frontier_deferred is not None:
            self._materialize_frontier_locked()
        if self._rotation is not None:
            retention = self._rotation.retention_s or 0
            text = detail if detail is not None else self._rotation.describe()
        else:
            retention = 0
            text = detail
        tlvs: list[tuple[int, bytes]] = [
            (EVT_KIND, struct.pack("<H", KIND_SEGMENT_CONTINUATION))
        ]
        if text:
            tlvs.append((EVT_DETAIL, _detail(text)))
        tlvs += [
            (SEG_PREDECESSOR_HEAD, self._head),
            (SEG_INDEX, struct.pack("<I", self._seg_ordinal + 1)),
            (SEG_RETENTION_S, struct.pack("<Q", retention)),
            (SEG_PRIOR_ROOT, self._frontier.root()),
        ]
        body = encode_tlvs(tlvs)
        header_bytes, rh = self._encode_locked(
            RT_EVENT, tlvs=self._origin(ROLE_NATIVE), body=body,
            span_id=ZERO16, parent_span_id=ZERO16,
        )
        return header_bytes, body, rh

    def _maybe_rotate_locked(self) -> None:
        pol = self._rotation
        if pol is None:
            return
        due = self._rotation_due
        if not due and pol.max_records is not None:
            due = self._seg_records >= pol.max_records
        if not due and pol.max_bytes is not None:
            due = self._seg_bytes >= pol.max_bytes
        if not due and pol.max_age_s is not None:
            due = _monotonic() - self._seg_started_mono >= pol.max_age_s
        if not due:
            return
        if self._open_spans:
            self._rotation_due = True
            return
        self._rotation_due = False
        self._rotate_core(self._next_segment_path())

    def _next_segment_path(self) -> str:
        """A name no segment of this chain has had — not merely a free one.

        The first free index is not enough: once a retention policy has
        deleted ``base.00001``, that name is free again, and reusing it
        would give a new segment the name the manifest already records
        for an old one. So the next index is past every index this chain
        has used: the writer's own count, the segment it is on, and every
        file the manifest lists.
        """
        used = [self._seg_index]
        if self._seg_ordinal is not None:
            used.append(self._seg_ordinal)
        for name in [os.path.basename(self._path)] + [
            e.get("file", "") for e in self._manifest_entries
        ]:
            stem, dot, suffix = name.rpartition(".")
            if dot and suffix.isdigit() and stem == os.path.basename(self._base_path):
                used.append(int(suffix))
        n = max(used) + 1
        while os.path.exists(f"{self._base_path}.{n:05d}"):
            n += 1
        self._seg_index = n
        return f"{self._base_path}.{n:05d}"

    def _write_manifest(self) -> None:
        import palimpsests

        pol = self._rotation
        assert pol is not None
        manifest = {
            "format": SEGMENTS_FORMAT,
            "tool": {"name": "palimpsests", "version": palimpsests.__version__},
            "source_head": self._manifest_entries[-1]["head"],
            "rotation": {
                k: v
                for k, v in (
                    ("max_records", pol.max_records),
                    ("max_bytes", pol.max_bytes),
                    ("max_age_s", pol.max_age_s),
                )
                if v is not None
            },
            "segments": self._manifest_entries,
        }
        mp = self._manifest_path()
        tmp = f"{mp}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            if self._durability.mode != "os":
                # The cut's first step is "the manifest records the closed
                # segment" (see _rotate_core): that has to be true on disk,
                # not only in the page cache, before the successor appears.
                fh.flush()
                _sync_file(fh.fileno())
        os.replace(tmp, mp)
        if self._durability.mode != "os":
            _sync_dir(mp)

    def close(self) -> None:
        """Sync what the policy has not synced yet, release the file and the
        lock. Idempotent. If the last sync fails the error is raised — after
        the file and the lock are released, so a failing disk cannot keep
        the chain locked."""
        with self._lock:
            if self._fh.closed:
                return
            try:
                if self._lifecycle and self._open_marked and not self._close_marked:
                    # The last record this writer writes (r8). No rotation
                    # after it: a new segment would put a record behind it.
                    self._close_marked = True
                    self._write_locked(
                        RT_EVENT,
                        tlvs=self._origin(ROLE_NATIVE),
                        body=self._event_body(KIND_WRITER_CLOSE),
                    )
                self._sync_now_locked()
            finally:
                self._fh.close()
                self._xlock.release()

    def __enter__(self) -> PalaWriter:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
