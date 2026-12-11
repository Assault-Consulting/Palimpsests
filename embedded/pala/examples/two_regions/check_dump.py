# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Check what the example printed on the serial port.

    pip install palimpsests
    python check_dump.py monitor1.log [monitor2.log ...]

Give it the saved serial output of one or more power-ups, in order. Each
time the example prints a region's records, this reads them, and at the
end it says whether everything it was shown is one chain: every record in
place, none changed between two printings, none missing in between.
"""

from __future__ import annotations

import base64
import re
import sys
from palimpsests.audit.pala.codec import Header, iter_records, record_hash
from palimpsests.audit.pala.verify import verify_headers
from pathlib import Path


def dumps(text: str):
    """Each printed region: (name, bytes), in the order printed."""
    name, lines = None, []
    for line in text.splitlines():
        line = line.strip()
        begin = re.fullmatch(r"PALA-BEGIN ([ab])", line)
        end = re.fullmatch(r"PALA-END ([ab]) rc (-?\d+) bytes (\d+)", line)
        if begin:
            name, lines = begin.group(1), []
        elif end and name == end.group(1):
            data = base64.b64decode("".join(lines))
            if int(end.group(2)) == 0 and len(data) == int(end.group(3)):
                yield name, data
            else:
                print(f"  a printing of region {name} is incomplete or was refused: skipped")
            name = None
        elif name is not None and re.fullmatch(r"[A-Za-z0-9+/=]+", line):
            lines.append(line)
        # anything else between the markers is the system's own log: ignored


def main(paths: list[str]) -> int:
    seen: dict[int, tuple[bytes, bytes]] = {}
    printings = cut_short = 0
    for path in paths:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        cut_short += len(re.findall(r"PALA-BEGIN", text)) - len(re.findall(r"PALA-END", text))
        for name, data in dumps(text):
            printings += 1
            for header, body in iter_records(data):
                seq = Header.decode(header).seq
                if seq in seen and seen[seq] != (header, body):
                    print(f"FAILED: record {seq} differs between two printings (region {name})")
                    return 1
                seen[seq] = (header, body)
    if not seen:
        print("no records found: is this the serial output of the example?")
        return 2
    order = sorted(seen)
    missing = [s for s in range(order[0], order[-1] + 1) if s not in seen]
    headers = [seen[s][0] for s in order]
    first = Header.decode(headers[0])
    result = verify_headers(headers, start_prev=None if first.seq == 0 else first.prev_hash)
    boots = len({Header.decode(h).boot_id for h in headers})
    segments = sum(1 for s in order if seen[s][1][:6] == b"\x01\x00\x02\x00\x0b\x00")
    print(f"{printings} printings of a region read, {cut_short} cut short by a power loss")
    print(f"records {order[0]}..{order[-1]} ({len(order)}), {boots} power-ups, "
          f"{segments} moves to the other region")
    print(f"head {record_hash(headers[-1]).hex()}")
    if missing:
        print(f"FAILED: {len(missing)} records missing, first at {missing[0]}")
        return 1
    if not result.chain_ok or result.violations:
        print(f"FAILED: the chain does not verify: {result.breaks or result.violations}")
        return 1
    print("OK: one chain, nothing missing, nothing changed")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
