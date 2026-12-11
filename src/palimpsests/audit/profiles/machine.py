# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""The machine profile of PALA-1: its numbers, and its bodies both ways.

``docs/specs/pala-1/profiles/machine.md`` is the text. The profile is a
draft (r1): the numbers below are what the draft allocates and what
``embedded/pala/log`` writes, and a later revision may still change
them.

Decoding never fails on what it does not know: an unknown tag is kept
as bytes, an unknown field type is reported as unknown, and a body that
is not a TLV sequence decodes to ``None``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from palimpsests.audit.pala.codec import (
    RT_EVENT,
    RT_SAFETY,
    MalformedRecord,
    decode_tlvs,
    encode_tlvs,
)

# ---- body tags -----------------------------------------------------------
EVT_KIND = 0x0001  # shared with the inference profile
EVT_DETAIL = 0x0004  # shared with the inference profile
SEG_PREDECESSOR_HEAD = 0x0012
SEG_INDEX = 0x0013
MCH_NAME = 0x0100
MCH_VERSION = 0x0101
MCH_IMAGE_DIGEST = 0x0102
MCH_CONFIG_DIGEST = 0x0103
MCH_PREV_VERSION = 0x0104
MCH_PREV_IMAGE_DIGEST = 0x0105
MCH_PREV_CONFIG_DIGEST = 0x0106
MCH_AUTHORISED = 0x0107
MCH_FIELD = 0x0108
MCH_EXPORT_UPTO = 0x0110
MCH_EXPORT_HEAD = 0x0111
MCH_RECEIVER = 0x0112
MCH_RECEIVER_TIME_NS = 0x0113
MCH_RETIRED_FROM = 0x0118
MCH_RETIRED_TO = 0x0119
MCH_RETIRED_TOTAL = 0x011A
MCH_NOT_CARRIED_TOTAL = 0x011B
MCH_ORIG_HEADER = 0x0120
MCH_ORIG_BODY = 0x0121

# ---- kinds ---------------------------------------------------------------
KIND_SEGMENT_CONTINUATION = 11
KIND_SOFTWARE_STATE = 200
KIND_SOFTWARE_CHANGED = 201
KIND_CONFIG_CHANGED = 202
KIND_INTERVENTION = 203
KIND_EXPORT_ACK = 204
KIND_NOTE = 205
KIND_RETIRED = 206
KIND_CARRIED = 207
KIND_DECISION = 300  # in a SAFETY record

KIND_NAMES = {
    KIND_SEGMENT_CONTINUATION: "SEGMENT_CONTINUATION",
    KIND_SOFTWARE_STATE: "SOFTWARE_STATE",
    KIND_SOFTWARE_CHANGED: "SOFTWARE_CHANGED",
    KIND_CONFIG_CHANGED: "CONFIG_CHANGED",
    KIND_INTERVENTION: "INTERVENTION",
    KIND_EXPORT_ACK: "EXPORT_ACK",
    KIND_NOTE: "NOTE",
    KIND_RETIRED: "RETIRED",
    KIND_CARRIED: "CARRIED",
    KIND_DECISION: "DECISION",
}

#: The kinds a storage layer carries over before it erases them (§3.3).
CARRIED_KINDS = frozenset(
    {KIND_SOFTWARE_CHANGED, KIND_CONFIG_CHANGED, KIND_INTERVENTION, KIND_EXPORT_ACK}
)

SHED_CLASS_NAMES = {1: "NOTE", 2: "DECISION", 3: "other"}
AUTHORISED_NAMES = {0: "no", 1: "yes", 2: "the device could not tell"}

# ---- MCH_FIELD -----------------------------------------------------------
F_INT, F_UINT, F_BOOL, F_TEXT, F_BYTES = 1, 2, 3, 4, 5
FIELD_TYPE_NAMES = {F_INT: "int", F_UINT: "uint", F_BOOL: "bool", F_TEXT: "text",
                    F_BYTES: "bytes"}
_NAME_FIRST = "abcdefghijklmnopqrstuvwxyz"
_NAME_REST = _NAME_FIRST + "0123456789_"


@dataclass(frozen=True)
class Field:
    """One named value. ``type_name`` is ``"unknown"`` for a type this
    reader does not know; ``value`` is then the raw bytes."""

    name: str
    type: int
    value: object

    @property
    def type_name(self) -> str:
        return FIELD_TYPE_NAMES.get(self.type, "unknown")

    def shown(self) -> str:
        if self.type == F_BOOL:
            return "true" if self.value else "false"
        if self.type == F_TEXT:
            return f'"{self.value}"'
        if isinstance(self.value, bytes):
            text = self.value.hex()
            return text if self.type == F_BYTES else f"<unknown type {self.type}: {text}>"
        return str(self.value)


def field_name_ok(name: str) -> bool:
    return (
        1 <= len(name) <= 31
        and name[0] in _NAME_FIRST
        and all(c in _NAME_REST for c in name)
    )


def encode_field(name: str, value: object, *, unsigned: bool = False) -> bytes:
    """The value of one ``MCH_FIELD`` TLV. ``bool`` → type 3, ``int`` →
    type 1 (type 2 with ``unsigned``), ``str`` → type 4, ``bytes`` → 5."""
    if not field_name_ok(name):
        raise ValueError(f"not a field name: {name!r}")
    raw_name = name.encode("ascii")
    if isinstance(value, bool):
        kind, raw = F_BOOL, bytes([1 if value else 0])
    elif isinstance(value, int):
        kind = F_UINT if unsigned else F_INT
        raw = value.to_bytes(8, "little", signed=not unsigned)
    elif isinstance(value, str):
        kind, raw = F_TEXT, value.encode("utf-8")
        if len(raw) > 120:
            raise ValueError("a text field holds at most 120 bytes")
    elif isinstance(value, bytes | bytearray):
        kind, raw = F_BYTES, bytes(value)
        if len(raw) > 64:
            raise ValueError("a bytes field holds at most 64 bytes")
    else:
        raise TypeError(f"no field type for {type(value).__name__}: there is no float type")
    return bytes([kind, len(raw_name)]) + raw_name + raw


def decode_field(raw: bytes) -> Field | None:
    """One ``MCH_FIELD`` value, or ``None`` when it is not one."""
    if len(raw) < 3:
        return None
    kind, n = raw[0], raw[1]
    if not 1 <= n <= 31 or len(raw) < 2 + n:
        return None
    try:
        name = raw[2 : 2 + n].decode("ascii")
    except UnicodeDecodeError:
        return None
    value = raw[2 + n :]
    if kind in (F_INT, F_UINT) and len(value) == 8:
        return Field(name, kind, int.from_bytes(value, "little", signed=kind == F_INT))
    if kind == F_BOOL and len(value) == 1:
        return Field(name, kind, value[0] != 0)
    if kind == F_TEXT:
        return Field(name, kind, value.decode("utf-8", errors="replace"))
    if kind == F_BYTES:
        return Field(name, kind, value)
    # a type this reader does not know, or a known one of the wrong size
    return Field(name, kind if kind not in FIELD_TYPE_NAMES else 0, value)


# ---- bodies --------------------------------------------------------------
@dataclass
class Body:
    """A decoded ``EVENT`` or ``SAFETY`` body of this profile."""

    kind: int
    tlvs: list[tuple[int, bytes]]
    fields: list[Field] = field(default_factory=list)

    @property
    def kind_name(self) -> str:
        return KIND_NAMES.get(self.kind, f"kind {self.kind}")

    def raw(self, tag: int) -> bytes | None:
        for t, v in self.tlvs:
            if t == tag:
                return v
        return None

    def text(self, tag: int) -> str | None:
        v = self.raw(tag)
        return None if v is None else v.decode("utf-8", errors="replace")

    def uint(self, tag: int, size: int) -> int | None:
        v = self.raw(tag)
        return int.from_bytes(v, "little") if v is not None and len(v) == size else None

    def digest(self, tag: int) -> str | None:
        v = self.raw(tag)
        return v.hex() if v is not None and len(v) == 32 else None

    @property
    def name(self) -> str | None:
        return self.text(MCH_NAME)


def decode_body(record_type: int, body: bytes) -> Body | None:
    """The body of an ``EVENT`` or ``SAFETY`` record under this profile,
    or ``None``: another record type, not a TLV sequence, or no
    ``EVT_KIND`` first."""
    if record_type not in (RT_EVENT, RT_SAFETY) or not body:
        return None
    try:
        tlvs = decode_tlvs(body)
    except MalformedRecord:
        return None
    if not tlvs or tlvs[0][0] != EVT_KIND or len(tlvs[0][1]) != 2:
        return None
    out = Body(kind=int.from_bytes(tlvs[0][1], "little"), tlvs=tlvs)
    for tag, value in tlvs:
        if tag == MCH_FIELD:
            decoded = decode_field(value)
            if decoded is not None:
                out.fields.append(decoded)
    return out


def encode_body(kind: int, tlvs: list[tuple[int, bytes]] | None = None,
                fields: list[bytes] | None = None) -> bytes:
    """A body: ``EVT_KIND`` first, then ``tlvs`` in the order given, then
    one ``MCH_FIELD`` per entry of ``fields`` (from :func:`encode_field`)."""
    out = [(EVT_KIND, kind.to_bytes(2, "little"))]
    out.extend(tlvs or [])
    out.extend((MCH_FIELD, f) for f in fields or [])
    return encode_tlvs(out)
