# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Put a bag on the record: which files it had and what was in them.

    pala_bag_digest.py seal BAG_DIR     list the bag's files with their sizes
                                        and SHA-256 digests, report the list
                                        to a palimpsests serve, and keep it
                                        beside the bag as BAG_DIR.files.json
    pala_bag_digest.py check BAG_DIR    list the files again and say what
                                        differs from BAG_DIR.files.json
    pala_bag_digest.py list BAG_DIR     print the list as it is now, to
                                        check against the log itself

Run ``seal`` when the recorder has closed the bag. The list does not
name the directory, so a bag may be renamed or moved. Standard library
only; ROS 2 is not needed to run it.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import urllib.request
import uuid
from pathlib import Path

NAME = "rosbag2/bag"


def listing(bag: Path) -> dict:
    files = []
    for path in sorted(p for p in bag.rglob("*") if p.is_file()):
        digest = hashlib.sha256()
        with path.open("rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
        files.append({"path": path.relative_to(bag).as_posix(),
                      "bytes": path.stat().st_size, "sha256": digest.hexdigest()})
    return {"files": files}


def report(events: list[dict]) -> dict:
    url = os.environ.get("PALA_EVENTS_URL", "http://127.0.0.1:11435/v1/pala/events")
    request = urllib.request.Request(
        url,
        data=json.dumps({"events": events}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + os.environ["PALIMPSESTS_SERVE_API_KEY"],
        },
    )
    with urllib.request.urlopen(request, timeout=5) as reply:
        return json.load(reply)


def seal(bag: Path) -> int:
    found = listing(bag)
    if not found["files"]:
        print(f"{bag}: no files", file=sys.stderr)
        return 2
    call_id = uuid.uuid4().hex
    total = sum(f["bytes"] for f in found["files"])
    # Reported first, written beside the bag second: a list on disk that
    # the log never received would look like a sealed bag and not be one.
    reply = report([
        {"type": "tool_call", "id": call_id, "name": NAME, "arguments": found},
        {"type": "tool_result", "call_id": call_id, "outcome": "ok",
         "content": {"files": len(found["files"]), "bytes": total}},
    ])
    kept = bag.with_name(bag.name + ".files.json")
    kept.write_text(json.dumps(found, indent=1) + "\n", encoding="utf-8")
    print(f"sealed {bag.name}: {len(found['files'])} files, {total} bytes, "
          f"record seq {reply['results'][0]['seq']}")
    print(f"the list is in {kept}")
    return 0


def check(bag: Path) -> int:
    kept = bag.with_name(bag.name + ".files.json")
    then = {f["path"]: f for f in json.loads(kept.read_text(encoding="utf-8"))["files"]}
    now = {f["path"]: f for f in listing(bag)["files"]}
    differs = 0
    for path in sorted(then.keys() | now.keys()):
        if path not in now:
            print(f"missing  {path}")
        elif path not in then:
            print(f"added    {path}")
        elif now[path] != then[path]:
            print(f"changed  {path}")
        else:
            continue
        differs += 1
    if differs:
        print(f"{bag.name}: {differs} of {len(then.keys() | now.keys())} files differ "
              f"from {kept.name}")
        return 1
    print(f"{bag.name}: {len(now)} files, all as listed in {kept.name}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in ("seal", "check", "list"):
        print(__doc__, file=sys.stderr)
        return 2
    bag = Path(argv[2])
    if not bag.is_dir():
        print(f"{bag}: not a directory", file=sys.stderr)
        return 2
    if argv[1] == "list":
        print(json.dumps(listing(bag), indent=1))
        return 0
    return seal(bag) if argv[1] == "seal" else check(bag)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
