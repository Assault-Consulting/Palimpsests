# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""A receiver for a machine's log: take what the device has, check it,
keep it, and confirm it.

The device side is ``embedded/pala/log/pala_link.h``: lines of ASCII
that begin with ``PALA ``, over a serial port or anything else that
carries bytes both ways. Every other line on the port is a console's and
is passed over.

One visit:

1. ask the device where its log stands;
2. ask for the records from the last one this store holds — that one
   again, so that the device's copy of it can be compared with ours: a
   device that gives a different record for that ``seq`` is not the
   device this store was taken from, and nothing is kept or confirmed;
3. check what came: the transfer by its length and CRC, the records by
   the core's rules, each body by the digest in its header;
4. write the new records to the store as one more piece;
5. only then confirm to the device the last record kept, by its hash.

The order matters: a device may erase what is confirmed, so nothing is
confirmed before it is on this side's disk.

Nothing here authenticates either side. The store is as trustworthy as
the port it was filled through.
"""
from __future__ import annotations

import os
import queue
import re
import shlex
import subprocess
import threading
import time
import zlib
from palimpsests.audit._header_fields import field as _header_field
from palimpsests.audit.machine_report import _read_pieces
from palimpsests.audit.pala.codec import (
    Header,
    MalformedRecord,
    body_digest_of,
    iter_records,
    record_hash,
)
from palimpsests.audit.pala.verify import verify_headers
from pathlib import Path

_seq_of = _header_field("seq")
_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
PIECE_GLOB = "piece-*.pala"


class TransportError(Exception):
    """The device could not be reached or did not answer."""


class Refused(Exception):
    """What the device gave was not kept: the reason is the message."""


# ---- transports ---------------------------------------------------------------
class ExecTransport:
    """A program's standard input and output: a simulator, an emulator, or
    a command that carries the bytes to a device somewhere else."""

    def __init__(self, command: str | list[str], *, env: dict | None = None) -> None:
        argv = shlex.split(command) if isinstance(command, str) else list(command)
        try:
            self._proc = subprocess.Popen(  # noqa: S603 - the operator's own command
                argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
        except OSError as e:
            raise TransportError(f"cannot start {argv[0]!r}: {e}") from e
        self._lines: queue.Queue[bytes | None] = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        for line in self._proc.stdout:  # type: ignore[union-attr]
            self._lines.put(line)
        self._lines.put(None)

    def send(self, data: bytes) -> None:
        try:
            self._proc.stdin.write(data)  # type: ignore[union-attr]
            self._proc.stdin.flush()  # type: ignore[union-attr]
        except OSError as e:
            raise TransportError(f"the program on the other end is gone: {e}") from e

    def readline(self, timeout: float) -> bytes | None:
        try:
            line = self._lines.get(timeout=timeout)
        except queue.Empty:
            return None
        if line is None:
            raise TransportError("the program on the other end ended")
        return line

    def close(self) -> None:
        try:
            self._proc.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()


class SerialTransport:
    """A serial port, through pyserial (``pip install pyserial``)."""

    def __init__(self, port: str, baud: int = 115200) -> None:
        try:
            import serial  # type: ignore[import-not-found]
        except ImportError as e:
            raise TransportError(
                "a serial port needs the pyserial package: pip install pyserial") from e
        try:
            self._port = serial.Serial(port, baud, timeout=0.2)
        except (OSError, ValueError) as e:
            raise TransportError(f"cannot open {port}: {e}") from e
        self._buf = b""

    def send(self, data: bytes) -> None:
        try:
            self._port.write(data)
            self._port.flush()
        except OSError as e:
            raise TransportError(f"cannot write to the port: {e}") from e

    def readline(self, timeout: float) -> bytes | None:
        deadline = time.monotonic() + timeout
        while b"\n" not in self._buf:
            if time.monotonic() >= deadline:
                return None
            try:
                self._buf += self._port.read(4096)
            except OSError as e:
                raise TransportError(f"cannot read the port: {e}") from e
        line, _, self._buf = self._buf.partition(b"\n")
        return line + b"\n"

    def close(self) -> None:
        self._port.close()


# ---- the exchange -------------------------------------------------------------
def _ours(transport, timeout: float) -> list[str] | None:
    """The next line that is the device's answer, as words after ``PALA``;
    ``None`` when none came in time. Lines of a console are passed over."""
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        raw = transport.readline(left)
        if raw is None:
            return None
        text = raw.decode("ascii", errors="replace").strip()
        if text.startswith("PALA "):
            return text.split()[1:]


def _status(transport, timeout: float, attempts: int) -> dict[str, int]:
    """Where the device's log stands. A device that has just been powered
    is still starting, and may lose what it was sent before its port was
    ready, so the question is asked again: after 3 seconds, then 6, 12
    and so on. Each asking costs the device an answer, so not more often."""
    deadline = time.monotonic() + timeout * attempts
    wait = 3.0
    while time.monotonic() < deadline:
        transport.send(b"PALA STATUS\n")
        again = min(deadline, time.monotonic() + wait)
        wait *= 2
        while time.monotonic() < again:
            words = _ours(transport, again - time.monotonic())
            if words is None:
                break
            if words[0] != "STATUS":
                continue
            try:
                return {k: int(v) for k, v in (w.split("=", 1) for w in words[1:])}
            except ValueError:
                break
    raise TransportError("the device did not answer PALA STATUS")


def _export(transport, from_seq: int, timeout: float, attempts: int) -> bytes:
    why = "no answer"
    for _ in range(attempts):
        transport.send(f"PALA EXPORT {from_seq}\n".encode())
        data = bytearray()
        while True:
            words = _ours(transport, timeout)
            if words is None:
                why = "the answer stopped before its end"
                break
            if words[0] == "DATA" and len(words) == 2:
                try:
                    data += bytes.fromhex(words[1])
                except ValueError:
                    pass  # a damaged line: the length and the CRC will say so
            elif words[0] == "END" and len(words) == 4:
                try:
                    size, crc, rc = int(words[1]), int(words[2], 16), int(words[3][3:])
                except ValueError:
                    why = "an END line that cannot be read"
                    break
                if rc != 0:
                    raise TransportError(f"the device could not export: rc={rc}")
                if size == len(data) and crc == zlib.crc32(bytes(data)):
                    return bytes(data)
                why = (f"{len(data)} bytes arrived and the device sent {size}"
                       if size != len(data) else "the CRC of what arrived is not the device's")
                break
            elif words[0] == "ERR":
                raise TransportError("the device did not take the request: " + " ".join(words[1:]))
    raise TransportError(f"the export did not arrive whole in {attempts} attempts: {why}")


def _ack(transport, upto: int, head: bytes, receiver: str, now_ns: int,
         timeout: float) -> int:
    transport.send(f"PALA ACK {upto} {head.hex()} {receiver} {now_ns}\n".encode())
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        words = _ours(transport, deadline - time.monotonic())
        if words is None:
            break
        if words[0] == "ERR":
            raise TransportError("the device did not take the confirmation: "
                                 + " ".join(words[1:]))
        if words[0] == "ACKED" and len(words) == 3 and words[1] == str(upto):
            try:
                return int(words[2][3:])
            except ValueError:
                break
    raise TransportError("the device did not answer the confirmation")


def pull(transport, store: Path, receiver: str, *, ack: bool = True,
         timeout: float = 10.0, attempts: int = 3, now_ns: int | None = None) -> dict:
    """One visit. Returns what happened; raises :class:`TransportError`
    when the device cannot be talked to and :class:`Refused` when what it
    gave is not kept."""
    if not _NAME.match(receiver):
        raise ValueError("a receiver's name is 1 to 64 of A-Z a-z 0-9 . _ -")
    store = Path(store)
    store.mkdir(parents=True, exist_ok=True)
    held, _pieces, disagree = _read_pieces(sorted(store.glob(PIECE_GLOB)))
    if disagree:
        raise Refused(f"the store disagrees with itself about seq {disagree[0]}")
    last = max(held) if held else None

    status = _status(transport, timeout, attempts)
    result = {"device": status, "store": str(store), "held_before": len(held),
              "last_held_before": last, "records": 0, "first_seq": None, "last_seq": None,
              "head": None, "piece": None, "joined": None, "absent_before_piece": 0,
              "acknowledged": False, "ack_rc": None, "outcome": "nothing new"}
    if last is not None and status.get("next", 0) <= last:
        raise Refused(
            f"the device's next seq is {status.get('next')} and this store already holds "
            f"seq {last}: it is not the device this store was taken from")

    data = _export(transport, 0 if last is None else last, timeout, attempts)
    try:
        records = list(iter_records(data))
    except MalformedRecord as e:
        raise Refused(f"what the device gave is not a sequence of records: {e}") from e
    if not records:
        raise Refused("the device gave no records")
    headers = [raw for raw, _ in records]
    seqs = [_seq_of(raw) for raw in headers]
    if seqs != list(range(seqs[0], seqs[0] + len(seqs))):
        raise Refused("the device gave records whose seq does not run on")
    first_prev = bytes(_header_field("prev_hash")(headers[0]))
    verdict = verify_headers(headers, start_prev=None if seqs[0] == 0 else first_prev)
    if not verdict.chain_ok or verdict.violations:
        where = (verdict.breaks or [s for s, _ in verdict.violations] or [seqs[0]])[0]
        raise Refused(f"what the device gave does not hold together at seq {where}")
    for raw, body in records:
        header = Header.decode(raw)
        if header.body_len and body_digest_of(body) != header.body_digest:
            raise Refused(f"the body of seq {header.seq} does not match its header")

    # the join with what is held
    if last is not None:
        if seqs[0] == last:
            if records[0] != held[last]:
                raise Refused(
                    f"the device's record at seq {last} is not the record this store holds: "
                    "it is not the device this store was taken from")
            result["joined"] = True
            records, seqs = records[1:], seqs[1:]
        elif seqs[0] == last + 1 and first_prev == record_hash(held[last][0]):
            result["joined"] = True
        elif seqs[0] > last:
            # the device erased what lay between before this visit; its own
            # records say how much, and the report reads them
            result["joined"] = False
            result["absent_before_piece"] = seqs[0] - last - 1
        else:
            raise Refused("the device gave records from before the one asked for")
    elif seqs[0] != 0:
        result["joined"] = False
        result["absent_before_piece"] = seqs[0]

    upto, head = last, record_hash(held[last][0]) if last is not None else None
    if records:
        name = f"piece-{seqs[0]:010d}-{seqs[-1]:010d}.pala"
        tmp = store / (name + ".part")
        with open(tmp, "wb") as f:
            for raw, body in records:
                f.write(raw)
                f.write(body)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, store / name)
        upto, head = seqs[-1], record_hash(records[-1][0])
        result.update(records=len(records), first_seq=seqs[0], last_seq=seqs[-1],
                      piece=name, outcome="taken")
    result["head"] = head.hex() if head else None

    confirmed = status.get("upto", 0) if status.get("acked") else -1
    if ack and upto is not None and upto > confirmed:
        rc = _ack(transport, upto, head, receiver, time.time_ns() if now_ns is None else now_ns,
                  timeout)
        result["ack_rc"] = rc
        result["acknowledged"] = rc == 0
        if rc != 0:
            result["outcome"] = "kept, not confirmed"
    return result
