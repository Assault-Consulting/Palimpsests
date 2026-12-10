# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Seed inputs for fuzz_pala_c.c, from the frozen vectors.

Standard library only. The seeds are derived, so they are written at run
time and not committed.

    python fuzz/make_pala_c_corpus.py OUT_DIR
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(out: Path) -> None:
    vectors = json.loads(
        (ROOT / "docs" / "specs" / "pala-1" / "test-vectors.json").read_text(encoding="utf-8")
    )
    headers = [bytes.fromhex(r["header_hex"]) for r in vectors["records"]]
    anchor = bytes.fromhex(vectors["anchor_head"])
    framed = b"".join(len(h).to_bytes(2, "little") + h for h in headers)
    out.mkdir(parents=True, exist_ok=True)
    # The verifier's view: flags, then optional anchor and start, then headers.
    (out / "chain").write_bytes(b"\x04" + framed)
    (out / "chain-anchored").write_bytes(b"\x05" + anchor + framed)
    (out / "chain-mid").write_bytes(
        b"\x06" + bytes.fromhex(vectors["records"][4]["record_hash"])
        + b"".join(len(h).to_bytes(2, "little") + h for h in headers[5:])
    )
    # Recovery's view: two bytes that size its buffer, then a container. The
    # vector headers declare bodies the vectors do not carry, so the seed is
    # a container of headers with their body lengths set to zero. Changing
    # a header changes its hash, so this chain does not link: it is a seed
    # for the walk over record boundaries, not a sound log.
    bare = b"".join(h[:120] + bytes(4) + bytes(32) + h[156:] for h in headers)
    (out / "container").write_bytes(b"\xff\x03" + bare)
    # The flash port's view: a program unit, then the life of a device with
    # two regions, one step per byte (the low three bits say which step).
    def step(op: int, arg: int = 0) -> bytes:
        return bytes([arg << 3 | op])

    write, cut, boot, erase, damage = step(0, 20), step(4, 6), step(5), step(6), step(7, 9)
    (out / "flash-turns").write_bytes(
        b"\x03" + boot + write * 12 + erase + write * 12 + boot + erase + write * 12
    )
    (out / "flash-power-lost").write_bytes(
        b"\x83" + boot + write * 8 + cut + write + boot + write * 6 + cut + boot + write * 4
    )
    (out / "flash-damaged").write_bytes(b"\x00" + boot + write * 6 + damage + boot + write * 3)
    # The encoder's view: 140 bytes of fields, then type/length/value items.
    for record, header in zip(vectors["records"], headers, strict=True):
        fields = (
            header[8:10] + header[10:12] + header[12:20] + header[20:36] + header[36:68]
            + header[68:84] + header[84:100] + header[100:108] + header[108:116]
            + header[116:120] + header[120:124] + header[124:148]
        )
        assert len(fields) == 140
        (out / f"header-{record['label']}").write_bytes(fields + header[156:])


if __name__ == "__main__":
    main(Path(sys.argv[1]))
