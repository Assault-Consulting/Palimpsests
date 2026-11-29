# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""The keyed payload digest of the inference profile (r10, section 12).

A tool's arguments or result are digested (section 11), and that digest
is written under a key that exists for one record only::

    info  = "PALA-1/inference/payload-key" || seq (u64 LE) || boot_id (16)
            || record_type (u16 LE)
    k     = HMAC-SHA-256(K, info || 0x01)
    keyed = HMAC-SHA-256(k, d)

``K`` is a segment key: 32 random bytes kept outside the log, in a
:class:`PayloadKeyStore`. Someone who holds the chain and not the key can
no longer confirm a guessed value, and equal values no longer give equal
digests. The holder of ``K`` proves one record by handing over its value
and its ``k``; nothing about any other record follows from that.

Standard library only: ``hmac``, ``hashlib``, ``os``.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import struct
from pathlib import Path

__all__ = [
    "KEY_LEN",
    "LABEL",
    "PayloadKeyStore",
    "check_disclosure",
    "keyed_digest",
    "record_key",
]

log = logging.getLogger(__name__)

#: The first bytes of ``info`` (profile section 12.1).
LABEL = b"PALA-1/inference/payload-key"
#: A segment key, a record key, a digest and a keyed digest are this long.
KEY_LEN = 32

_KEY_FILE = re.compile(r"\A([0-9a-f]{8})-([0-9a-f]{32})\.key\Z")


def record_key(segment_key: bytes, seq: int, boot_id: bytes, record_type: int) -> bytes:
    """``k`` for one record: HKDF-Expand of the segment key over its header fields."""
    if len(segment_key) != KEY_LEN:
        raise ValueError("a segment key is 32 bytes")
    if len(boot_id) != 16:
        raise ValueError("boot_id is 16 bytes")
    info = LABEL + struct.pack("<Q", seq) + boot_id + struct.pack("<H", record_type)
    return hmac.new(segment_key, info + b"\x01", hashlib.sha256).digest()


def keyed_digest(k: bytes, digest: bytes) -> bytes:
    """The value of ``EVT_PAYLOAD_KEYED``: HMAC of the section 11 digest under ``k``."""
    if len(k) != KEY_LEN:
        # HMAC pads a short key with zeros, so keys of other lengths exist
        # that compute the same digest. The length is what makes k one value.
        raise ValueError("a record key is 32 bytes")
    if len(digest) != KEY_LEN:
        raise ValueError("a payload digest is 32 bytes")
    return hmac.new(k, digest, hashlib.sha256).digest()


def check_disclosure(recorded: bytes, k: bytes, digest: bytes) -> bool:
    """Whether a record's keyed digest is that of ``digest`` under ``k``.

    Raises ``ValueError`` for a ``k`` or a digest that is not 32 bytes:
    refused, not tried (profile section 12.3).
    """
    return hmac.compare_digest(keyed_digest(k, digest), recorded)


class PayloadKeyStore:
    """Segment keys on disk: one file per key, outside the chain's directory.

    A key file is ``<key_id, 8 hex>-<segment, 32 hex>.key`` and holds the 32
    bytes of the key. The segment is named by the hash of its first record,
    so a writer that resumes a segment finds the key it was using, and a
    writer on another chain never does.

    ``key_id`` is random and non-zero, not a counter: a store that was lost
    and begun again must not hand out an id the chain has already used for
    another key, and a counter that restarts at 1 would.

    The key protects against a party that holds the chain and not this
    host. It is not hidden from a process running as the same user, which
    sees the arguments themselves.
    """

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self._dir = Path(directory)

    @property
    def directory(self) -> Path:
        return self._dir

    def _files(self) -> list[tuple[int, str, Path]]:
        try:
            names = sorted(os.listdir(self._dir))
        except FileNotFoundError:
            return []
        found = []
        for name in names:
            match = _KEY_FILE.match(name)
            if match:
                found.append((int(match.group(1), 16), match.group(2), self._dir / name))
        return found

    @staticmethod
    def _read(path: Path) -> bytes | None:
        try:
            key = path.read_bytes()
        except OSError:
            return None
        return key if len(key) == KEY_LEN else None

    def key_ids(self) -> list[int]:
        """The ids of the keys this store holds, in order."""
        return sorted(key_id for key_id, _, _ in self._files())

    def load(self, key_id: int) -> bytes | None:
        """The key with this id, or ``None`` if the store does not hold it."""
        for found, _, path in self._files():
            if found == key_id:
                return self._read(path)
        return None

    def path_of(self, key_id: int) -> Path | None:
        """The file that holds this key, or ``None``."""
        for found, _, path in self._files():
            if found == key_id:
                return path
        return None

    def for_segment(self, segment: bytes) -> tuple[int, bytes, bool]:
        """``(key_id, key, created)`` for the segment whose first record hashes to ``segment``.

        The key the segment already has, or a new one under a new id. A
        key file that cannot be read as 32 bytes is left where it is and
        not used: its id is not given to another key.
        """
        name = segment.hex()[:32]
        taken = set()
        for key_id, seg, path in self._files():
            taken.add(key_id)
            if seg == name:
                key = self._read(path)
                if key is not None:
                    return key_id, key, False
                log.warning("payload key file %s is not a 32-byte key; it is not used", path)
        self._dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._dir, 0o700)
        except OSError:  # pragma: no cover - a filesystem without modes
            pass
        while True:
            key_id = int.from_bytes(os.urandom(4), "little")
            if key_id != 0 and key_id not in taken:
                break
        key = os.urandom(KEY_LEN)
        final = self._dir / f"{key_id:08x}-{name}.key"
        tmp = self._dir / f".{key_id:08x}-{name}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(key)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, final)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return key_id, key, True
