# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""`palimpsests machine pull`: one visit of a receiver to a device.

The device here is a small program of this file's own that serves a
chain over its standard input and output in the lines of
embedded/pala/log/pala_link.h, and can be told to misbehave. The visits
to the C library itself are in tests/test_embedded_c.py.
"""
from __future__ import annotations

import importlib.util
import json
import pytest
import sys
from palimpsests.audit import machine_pull as mp
from palimpsests.audit.machine_report import build_machine_report
from palimpsests.audit.pala.codec import record_hash
from palimpsests.audit.testing import alter_body
from palimpsests.cli import app
from pathlib import Path
from typer.testing import CliRunner

# The device of tests/test_machine_report.py writes the chains served here.
_spec = importlib.util.spec_from_file_location(
    "_machine_report_tests", Path(__file__).with_name("test_machine_report.py"))
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)
Device = _module.Device

runner = CliRunner()

# A device: serves the records of FILE. What it was told is appended to LOG.
_DEVICE = r'''
import sys, zlib, json
sys.path.insert(0, sys.argv[5])
from palimpsests.audit.pala.codec import iter_records, record_hash
from palimpsests.audit._header_fields import field
path, log, mode, first = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
recs = [(h, b) for h, b in iter_records(open(path, "rb").read())]
seq = field("seq")
recs = [(h, b) for h, b in recs if seq(h) >= first]
acked, upto, exports = 0, 0, 0
def say(text):
    sys.stdout.write(text + "\n"); sys.stdout.flush()
say("I (27) boot: a console line before anything was asked")
for line in sys.stdin:
    open(log, "a").write(line)
    words = line.split()
    if mode == "silent" or words[:1] != ["PALA"]:
        continue
    say("W (99) wifi: a console line between two of ours")
    if words[1] == "STATUS":
        nxt = seq(recs[-1][0]) + 1
        say(f"PALA STATUS next={nxt} first={seq(recs[0][0])} acked={acked} upto={upto} "
            "retired=0 not_carried=0 stopped=0")
    elif words[1] == "EXPORT":
        exports += 1
        data = b"".join(h + b for h, b in recs if seq(h) >= int(words[2]))
        sent = data
        if mode == "lossy" and exports == 1:
            sent = data[:64] + data[96:]          # a line lost on the way
        if mode == "always-lossy":
            sent = data[:-1]
        for at in range(0, len(sent), 32):
            say("PALA DATA " + sent[at:at + 32].hex())
            if at == 64:
                say("E (140) spi: a console line in the middle of the records")
        say(f"PALA END {len(data)} {zlib.crc32(data):08x} rc=0")
    elif words[1] == "ACK":
        mine = {seq(h): record_hash(h).hex() for h, _ in recs}
        rc = 0 if mine.get(int(words[2])) == words[3] and mode != "refuses-ack" else -2
        if rc == 0:
            acked, upto = 1, int(words[2])
        say(f"PALA ACKED {words[2]} rc={rc}")
'''


@pytest.fixture
def device(tmp_path):
    script = tmp_path / "device.py"
    script.write_text(_DEVICE, encoding="utf-8")
    src = str(Path(mp.__file__).resolve().parents[2])

    def make(chain: Path, mode: str = "ok", first: int = 0) -> list[str]:
        return [sys.executable, str(script), str(chain), str(tmp_path / "heard.log"), mode,
                str(first), src]

    make.heard = lambda: (tmp_path / "heard.log").read_text() if (
        tmp_path / "heard.log").exists() else ""
    return make


def _visit(command, store, **kw):
    transport = mp.ExecTransport(command)
    try:
        return mp.pull(transport, store, "station-7", timeout=5, **kw)
    finally:
        transport.close()


def _chain(tmp_path, decisions: int, name: str = "dev.pala") -> tuple[Device, Path]:
    d = Device()
    d.power_up()
    for n in range(decisions):
        d.decision(n)
    return d, d.piece(tmp_path / name)


def test_a_first_visit_takes_everything_and_confirms_the_last_record(tmp_path, device):
    d, chain = _chain(tmp_path, 5)
    store = tmp_path / "store"
    res = _visit(device(chain), store, now_ns=1_765_400_000 * 10**9)
    assert res["outcome"] == "taken" and res["records"] == 7 and res["joined"] is None
    assert (res["first_seq"], res["last_seq"]) == (0, 6) and res["head"] == d.head.hex()
    assert res["acknowledged"] is True and res["ack_rc"] == 0
    assert (store / res["piece"]).read_bytes() == chain.read_bytes()
    heard = device.heard().splitlines()
    assert heard == ["PALA STATUS", "PALA EXPORT 0",
                     f"PALA ACK 6 {d.head.hex()} station-7 1765400000000000000"]
    rep = build_machine_report(sorted(store.glob("*.pala")), expected_head=d.head)
    assert rep["verdict"] == "sound"


def test_a_later_visit_asks_from_the_last_record_held_and_joins_on_it(tmp_path, device):
    d, chain = _chain(tmp_path, 5)
    store = tmp_path / "store"
    _visit(device(chain), store)
    for n in range(4):
        d.decision(100 + n)
    d.piece(chain)
    res = _visit(device(chain), store)
    assert res["outcome"] == "taken" and res["joined"] is True
    assert (res["first_seq"], res["last_seq"], res["records"]) == (7, 10, 4)
    assert "PALA EXPORT 6" in device.heard()
    assert sorted(p.name for p in store.glob("*.pala")) == [
        "piece-0000000000-0000000006.pala", "piece-0000000007-0000000010.pala"]
    rep = build_machine_report(sorted(store.glob("*.pala")), expected_head=d.head)
    assert rep["verdict"] == "sound" and rep["chain"]["records"] == 11

    # nothing new: nothing written; confirmed again only because this device forgot
    before = sorted(store.iterdir())
    res = _visit(device(chain), store)
    assert res["outcome"] == "nothing new" and res["records"] == 0 and res["piece"] is None
    assert res["acknowledged"] is True and sorted(store.iterdir()) == before


def test_without_confirmation_the_device_is_told_nothing(tmp_path, device):
    _, chain = _chain(tmp_path, 3)
    res = _visit(device(chain), tmp_path / "store", ack=False)
    assert res["outcome"] == "taken" and res["acknowledged"] is False and res["ack_rc"] is None
    assert "ACK" not in device.heard()


def test_a_line_lost_on_the_way_is_asked_for_again(tmp_path, device):
    d, chain = _chain(tmp_path, 6)
    res = _visit(device(chain, "lossy"), tmp_path / "store")
    assert res["outcome"] == "taken" and res["head"] == d.head.hex()
    assert device.heard().count("PALA EXPORT 0") == 2

    with pytest.raises(mp.TransportError, match="did not arrive whole in 3 attempts"):
        _visit(device(chain, "always-lossy"), tmp_path / "store2")
    assert list((tmp_path / "store2").glob("*.pala")) == []


def test_another_device_is_refused_and_nothing_is_kept_or_confirmed(tmp_path, device):
    _, chain = _chain(tmp_path, 5)
    store = tmp_path / "store"
    _visit(device(chain), store)
    before = {p.name: p.read_bytes() for p in store.iterdir()}
    heard = len(device.heard())

    other = Device()                      # the same seqs, other records
    other.power_up("9.9")
    for n in range(9):
        other.decision(n)
    with pytest.raises(mp.Refused, match="not the device this store was taken from"):
        _visit(device(other.piece(tmp_path / "other.pala")), store)
    assert {p.name: p.read_bytes() for p in store.iterdir()} == before
    assert "ACK" not in device.heard()[heard:]

    short = Device()                      # a device with fewer records than the store holds
    short.power_up()
    with pytest.raises(mp.Refused, match="next seq is 2"):
        _visit(device(short.piece(tmp_path / "short.pala")), store)


def test_records_that_do_not_hold_together_are_refused(tmp_path, device):
    _, chain = _chain(tmp_path, 5)
    bad = tmp_path / "bad.pala"
    bad.write_bytes(alter_body(chain.read_bytes(), seq=3))
    with pytest.raises(mp.Refused, match="body of seq 3"):
        _visit(device(bad), tmp_path / "s1")
    assert list((tmp_path / "s1").glob("*.pala")) == [] and "ACK" not in device.heard()

    from palimpsests.audit.testing import break_link
    bad.write_bytes(break_link(chain.read_bytes(), seq=4))
    with pytest.raises(mp.Refused, match="does not hold together at seq 4"):
        _visit(device(bad), tmp_path / "s2")


def test_what_the_device_no_longer_holds_is_noted_not_refused(tmp_path, device):
    d, chain = _chain(tmp_path, 5)
    store = tmp_path / "store"
    _visit(device(chain), store)                     # holds 0..6
    for n in range(8):
        d.decision(n)
    d.piece(chain)
    res = _visit(device(chain, first=10), store)     # the device begins at 10 now
    assert res["outcome"] == "taken" and res["joined"] is False
    assert res["absent_before_piece"] == 3 and res["first_seq"] == 10
    rep = build_machine_report(sorted(store.glob("*.pala")))
    assert rep["absent"]["records"] == 3 and len(rep["chain"]["parts"]) == 2


def test_a_device_that_does_not_answer_or_refuses_the_confirmation(tmp_path, device):
    d, chain = _chain(tmp_path, 2)
    transport = mp.ExecTransport(device(chain, "silent"))
    try:
        with pytest.raises(mp.TransportError, match="did not answer PALA STATUS"):
            mp.pull(transport, tmp_path / "s", "station-7", timeout=0.3, attempts=2)
    finally:
        transport.close()

    res = _visit(device(chain, "refuses-ack"), tmp_path / "s2")
    assert res["outcome"] == "kept, not confirmed" and res["ack_rc"] == -2
    assert res["acknowledged"] is False and (tmp_path / "s2" / res["piece"]).exists()

    with pytest.raises(ValueError, match="receiver's name"):
        mp.pull(None, tmp_path / "s3", "station 7")
    with pytest.raises(mp.TransportError, match="cannot start"):
        mp.ExecTransport([str(tmp_path / "no-such-program")])
    assert record_hash(d.records[-1][0]) == d.head


def test_the_command_and_its_exit_codes(tmp_path, device):
    import shlex

    d, chain = _chain(tmp_path, 4)
    store = tmp_path / "store"
    cmd = shlex.join(device(chain))
    res = runner.invoke(app, ["machine", "pull", "--store", str(store), "--exec", cmd,
                              "--receiver", "station-7"])
    assert res.exit_code == 0, res.output
    assert "taken:  6 records, seq 0..5" in res.output
    assert "confirmed to the device up to seq 5 as station-7" in res.output
    assert f"head:   {d.head.hex()}" in res.output

    # the store is a directory `machine report` reads
    res = runner.invoke(app, ["machine", "report", str(store), "--anchor", d.head.hex()])
    assert res.exit_code == 0 and "Verdict on the chain: SOUND" in res.output

    res = runner.invoke(app, ["machine", "pull", "--store", str(store), "--exec", cmd, "--json"])
    assert res.exit_code == 0
    data = json.loads(res.output)
    assert data["outcome"] == "nothing new" and data["last_held_before"] == 5

    res = runner.invoke(app, ["machine", "pull", "--store", str(tmp_path / "s2"), "--exec",
                              shlex.join(device(chain, "refuses-ack"))])
    assert res.exit_code == 1 and "NOT CONFIRMED" in res.output

    other = Device()
    other.power_up("9.9")
    for n in range(9):
        other.decision(n)
    res = runner.invoke(app, ["machine", "pull", "--store", str(store), "--exec",
                              shlex.join(device(other.piece(tmp_path / "o.pala")))])
    assert res.exit_code == 1 and "refused" in res.output

    res = runner.invoke(app, ["machine", "pull", "--store", str(store), "--timeout", "0.3",
                              "--exec", shlex.join(device(chain, "silent"))])
    assert res.exit_code == 3
    res = runner.invoke(app, ["machine", "pull", "--store", str(store)])
    assert res.exit_code == 3 and "exactly one of --port and --exec" in res.output
    res = runner.invoke(app, ["machine", "pull", "--store", str(store), "--exec", cmd,
                              "--receiver", "station 7"])
    assert res.exit_code == 3
