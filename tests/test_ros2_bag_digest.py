# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""integrations/ros2/pala_bag_digest.py: a bag's files on the record.

The file is standard library only, so it is tested here without ROS 2:
a directory stands in for a bag, and the report goes to a writer in
place of a running server. What is held: the list it reports is the
list the chain commits to, and a byte changed in the bag afterwards
shows both against the list kept beside the bag and against the chain.
"""

from __future__ import annotations

import importlib.util
import json
import pytest
from palimpsests.audit.pala_writer import OUTCOME_OK, PalaWriter, canonical_tool_args_digest
from palimpsests.audit.payload_keys import PayloadKeyStore
from palimpsests.cli import app
from pathlib import Path
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
run = CliRunner().invoke


def _tool():
    path = ROOT / "integrations" / "ros2" / "pala_bag_digest.py"
    spec = importlib.util.spec_from_file_location("pala_bag_digest", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def sealed(tmp_path, monkeypatch):
    """A bag of two files, sealed into a chain: (tool, bag, log, keys, seq)."""
    tool = _tool()
    bag = tmp_path / "run1"
    bag.mkdir()
    (bag / "run1_0.mcap").write_bytes(bytes(range(256)) * 40)
    (bag / "metadata.yaml").write_text("rosbag2_bagfile_information:\n  version: 9\n")
    log, keys = tmp_path / "chain" / "serve.pala", tmp_path / "keys"
    log.parent.mkdir()
    reported = {}

    def report(events):
        call, result = events
        assert (call["type"], result["type"]) == ("tool_call", "tool_result")
        assert result["call_id"] == call["id"] and result["outcome"] == "ok"
        with PalaWriter(log, payload_keys=PayloadKeyStore(keys)) as w:
            w.genesis()
            w.boot()
            seq, head = w.tool_call(call["name"], return_seq=True,
                                    args_digest=canonical_tool_args_digest(call["arguments"]))
            w.tool_result(seq, head, OUTCOME_OK)
        reported["seq"] = seq
        return {"results": [{"seq": seq}, {}]}

    monkeypatch.setattr(tool, "report", report)
    assert tool.seal(bag) == 0
    return tool, bag, log, keys, reported["seq"]


def _check(log: Path, keys: Path, seq: int, value: Path):
    return run(app, ["pala", "payload-check", str(log), "--seq", str(seq),
                     "--value", str(value), "--keys", str(keys)])


def test_the_list_kept_beside_the_bag_is_the_one_the_chain_commits_to(sealed, tmp_path) -> None:
    tool, bag, log, keys, seq = sealed
    kept = bag.with_name("run1.files.json")
    listed = json.loads(kept.read_text())["files"]
    assert [f["path"] for f in listed] == ["metadata.yaml", "run1_0.mcap"]
    assert listed[1]["bytes"] == 256 * 40 and len(listed[1]["sha256"]) == 64
    ok = _check(log, keys, seq, kept)
    assert ok.exit_code == 0 and "MATCH" in ok.output
    assert tool.check(bag) == 0

    # moved and renamed, the bag is still the bag that was sealed
    moved = bag.rename(tmp_path / "elsewhere")
    now = tmp_path / "now.json"
    now.write_text(json.dumps(tool.listing(moved)))
    assert _check(log, keys, seq, now).exit_code == 0


def test_a_byte_changed_in_the_bag_shows_against_the_list_and_the_chain(
    sealed, tmp_path, capsys
) -> None:
    tool, bag, log, keys, seq = sealed
    data = bag / "run1_0.mcap"
    changed = bytearray(data.read_bytes())
    changed[5000] ^= 1
    data.write_bytes(bytes(changed))
    capsys.readouterr()
    assert tool.check(bag) == 1
    assert "changed  run1_0.mcap" in capsys.readouterr().out

    # the list rewritten to agree with the changed bag does not agree with the chain
    kept = bag.with_name("run1.files.json")
    kept.write_text(json.dumps(tool.listing(bag)))
    assert tool.check(bag) == 0
    bad = _check(log, keys, seq, kept)
    assert bad.exit_code == 1 and "MISMATCH" in bad.output


def test_a_file_added_or_removed_shows(sealed, capsys) -> None:
    tool, bag, *_ = sealed
    (bag / "run1_1.mcap").write_bytes(b"later")
    (bag / "metadata.yaml").unlink()
    capsys.readouterr()
    assert tool.check(bag) == 1
    out = capsys.readouterr().out
    assert "added    run1_1.mcap" in out and "missing  metadata.yaml" in out
    assert "2 of 3 files differ" in out


def test_a_list_is_not_kept_when_the_report_was_not_taken(tmp_path, monkeypatch) -> None:
    tool = _tool()
    bag = tmp_path / "run2"
    bag.mkdir()
    (bag / "a.mcap").write_bytes(b"x")

    def refuse(events):
        raise OSError("connection refused")

    monkeypatch.setattr(tool, "report", refuse)
    with pytest.raises(OSError):
        tool.seal(bag)
    assert not bag.with_name("run2.files.json").exists()

    empty = tmp_path / "empty"
    empty.mkdir()
    assert tool.seal(empty) == 2 and tool.main(["x", "seal", str(tmp_path / "none")]) == 2
