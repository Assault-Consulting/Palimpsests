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
import json
import logging
import os
import re
import stat
import struct
from pathlib import Path

__all__ = [
    "KEY_LEN",
    "LABEL",
    "PayloadKeyStore",
    "check_disclosure",
    "complete_pending_shreds",
    "keyed_digest",
    "record_key",
    "shred_payload_key",
]

log = logging.getLogger(__name__)

#: The first bytes of ``info`` (profile section 12.1).
LABEL = b"PALA-1/inference/payload-key"
#: A segment key, a record key, a digest and a keyed digest are this long.
KEY_LEN = 32

_KEY_FILE = re.compile(r"\A([0-9a-f]{8})-([0-9a-f]{32})\.key\Z")
#: A key being destroyed (``.shred``: the destruction is not yet noted on
#: the chain) and a key destroyed (``.shredded``). Both keep the id taken.
_MARK_FILE = re.compile(r"\A([0-9a-f]{8})-([0-9a-f]{32})\.(shred|shredded)\Z")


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
        """The key in this file, or ``None`` with a warning that says why not.

        A key is read only from a regular file that is not a link, that
        nobody but its owner can read or write (where the platform has
        such modes), that holds exactly 32 bytes, and that is still the
        file that was looked at when it is opened. A file that fails any
        of these is left where it is and not used.
        """
        why = None
        key = b""
        try:
            before = os.lstat(path)
            if stat.S_ISLNK(before.st_mode):
                why = "it is a link, and a key is read only from a file of its own"
            elif not stat.S_ISREG(before.st_mode):
                why = "it is not a regular file"
            elif os.name == "posix" and before.st_mode & 0o077:
                why = (f"others can read or write it (mode {before.st_mode & 0o777:o}); "
                       f"make it the owner's alone: chmod 600 {path}")
            else:
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_BINARY", 0))
                try:
                    opened = os.fstat(fd)
                    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                        why = "it was replaced between being looked at and being opened"
                    else:
                        key = os.read(fd, KEY_LEN + 1)
                        if len(key) != KEY_LEN:
                            why = "it does not hold exactly 32 bytes"
                finally:
                    os.close(fd)
        except OSError as e:
            why = f"it cannot be read ({e.strerror or e})"
        if why is not None:
            log.warning("payload key file %s is not used: %s", path, why)
            return None
        return key

    def _marks(self) -> list[tuple[int, str, str, Path]]:
        try:
            names = sorted(os.listdir(self._dir))
        except FileNotFoundError:
            return []
        found = []
        for name in names:
            match = _MARK_FILE.match(name)
            if match:
                found.append((int(match.group(1), 16), match.group(2), match.group(3),
                              self._dir / name))
        return found

    def shredded(self) -> list[int]:
        """The ids of keys this store destroyed, or is in the middle of destroying."""
        return sorted({key_id for key_id, _, _, _ in self._marks()})

    def pending_shreds(self) -> list[tuple[int, dict]]:
        """Destructions begun and not yet noted on the chain: ``(key_id, note)``."""
        out = []
        for key_id, _, state, path in self._marks():
            if state == "shred":
                try:
                    note = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    note = {}
                out.append((key_id, note if isinstance(note, dict) else {}))
        return out

    def begin_shred(self, key_id: int, *, reason: int = 0, detail: str | None = None) -> None:
        """Mark a key for destruction and destroy it. The mark comes first.

        After this returns the key file is gone and a ``.shred`` mark says
        the destruction has still to be noted on the chain. Raises
        ``KeyError`` for an id the store holds no key and no mark for.
        """
        path = self.path_of(key_id)
        mark = next((m for m in self._marks() if m[0] == key_id), None)
        if path is None and mark is None:
            raise KeyError(f"no payload key with key_id {key_id} in {self._dir}")
        if mark is None:
            assert path is not None
            intent = path.with_suffix(".shred")
            tmp = intent.with_name("." + intent.name + ".tmp")
            tmp.write_text(json.dumps({"reason": reason, "detail": detail}), encoding="utf-8")
            os.replace(tmp, intent)
            _sync_dir(self._dir)
        if path is not None:
            # Overwritten before it is unlinked: little on a journalling or
            # copy-on-write filesystem, and it costs nothing to do.
            try:
                with open(path, "r+b") as fh:
                    fh.write(bytes(KEY_LEN))
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError:
                pass
            os.unlink(path)
            _sync_dir(self._dir)
        if self.path_of(key_id) is not None:  # pragma: no cover - a filesystem that lies
            raise OSError(f"the key file of key_id {key_id} is still there")

    def finish_shred(self, key_id: int) -> None:
        """The destruction is on the chain: the mark becomes permanent."""
        for found, _, state, path in self._marks():
            if found == key_id and state == "shred":
                os.replace(path, path.with_suffix(".shredded"))
                _sync_dir(self._dir)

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
        taken = set(self.shredded())  # a destroyed key's id is never given again
        for key_id, seg, path in self._files():
            taken.add(key_id)
            if seg == name:
                key = self._read(path)
                if key is not None:
                    return key_id, key, False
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
            _sync_dir(self._dir)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return key_id, key, True


def _sync_dir(path: Path) -> None:
    """A directory's entries to stable storage, where the platform can."""
    if os.name != "posix":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def shred_payload_key(writer, store: PayloadKeyStore, key_id: int, *, reason: int = 0,
                      detail: str | None = None) -> bytes:
    """Destroy a segment key and note it on the chain. Returns the note's record hash.

    In this order, so that the record states what was done and not what
    was meant: the destruction is marked in the store, the key file is
    destroyed and checked to be gone, a ``KEY_SHRED`` record with this
    ``key_id`` is written, the mark is made permanent. A stop between the
    second step and the third leaves the mark, and
    :func:`complete_pending_shreds` writes the record at the next start.

    The record declares the destruction of *this store's* copy. Any other
    copy of the key - a backup, a snapshot - is the deployment's to
    destroy; nothing on the chain can show that it was.
    """
    store.begin_shred(key_id, reason=reason, detail=detail)
    rh = writer.key_shred(key_id, reason, detail=detail)
    store.finish_shred(key_id)
    return rh


def complete_pending_shreds(writer, store: PayloadKeyStore) -> list[int]:
    """Note on the chain every destruction the store began and did not see noted.

    For a process that stopped between destroying a key and writing its
    ``KEY_SHRED``. If it stopped after the record and before the mark was
    made permanent, the destruction is noted a second time - a second
    true statement, which is the lesser fault than none.
    """
    done = []
    for key_id, note in store.pending_shreds():
        store.begin_shred(key_id)  # finishes a destruction that stopped before the unlink
        reason = note.get("reason") if isinstance(note.get("reason"), int) else 0
        detail = note.get("detail") if isinstance(note.get("detail"), str) else None
        writer.key_shred(key_id, reason, detail=detail)
        store.finish_shred(key_id)
        done.append(key_id)
    return done
