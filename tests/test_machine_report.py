# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""`palimpsests machine report`: what a machine's log says.

The chains here are written by a small device of this file's own, record
by record, with the profile's encoder — so that each test states exactly
which records exist and the reader is held to exactly those. The reading
of chains written by the C library is in tests/test_embedded_c.py.
"""
from __future__ import annotations

import json
from palimpsests.audit.machine_report import FORMAT, build_machine_report, render_text
from palimpsests.audit.pala.codec import (
    RT_BOOT,
    RT_EVENT,
    RT_GENESIS,
    RT_SAFETY,
    RT_SHED,
    TLV_ORIGIN_ROLE,
    TLV_SHED_CLASS,
    TLV_SHED_COUNT,
    TLV_SHED_WINDOW_NS,
    ZERO32,
    Header,
    body_digest_of,
    record_hash,
)
from palimpsests.audit.profiles import machine as m
from palimpsests.audit.testing import alter_body, break_link
from palimpsests.cli import app
from pathlib import Path
from typer.testing import CliRunner

runner = CliRunner()
IMAGE_A, IMAGE_B = b"\x0a" * 32, b"\x0b" * 32
CONFIG_A, CONFIG_B = b"\xca" * 32, b"\xcb" * 32


class Device:
    """Writes a chain the way the profile says a device does."""

    def __init__(self) -> None:
        self.records: list[tuple[bytes, bytes]] = []
        self.prev = ZERO32
        self.boot_id = b""
        self.t = 0
        self._boots = 0

    def _write(self, record_type: int, body: bytes = b"", tlvs=None, role: str | None = None):
        tlvs = list(tlvs or [])
        if role:
            tlvs.insert(0, (TLV_ORIGIN_ROLE, role.encode()))
        self.t += 1_000_000
        header = Header(
            record_type=record_type, seq=len(self.records), boot_id=self.boot_id,
            prev_hash=self.prev, monotonic_ns=self.t, body_len=len(body),
            body_digest=body_digest_of(body) if body else ZERO32, tlvs=tlvs,
        ).encode()
        self.records.append((header, body))
        self.prev = record_hash(header)
        return len(self.records) - 1

    def event(self, kind: int, tlvs=None, fields=None, *, safety: bool = False,
              role: str = "controller") -> int:
        return self._write(RT_SAFETY if safety else RT_EVENT,
                           m.encode_body(kind, tlvs, fields), role=role)

    def power_up(self, version: str = "1.0", image: bytes = IMAGE_A,
                 config: bytes = CONFIG_A, *, state: bool = True) -> None:
        self._boots += 1
        self.boot_id = bytes([self._boots]) * 16
        self.t = 0
        self._write(RT_BOOT if self.records else RT_GENESIS)
        if state:
            self.state(version, image, config)

    def state(self, version: str, image: bytes, config: bytes) -> int:
        return self.event(m.KIND_SOFTWARE_STATE, [
            (m.MCH_NAME, b"arm-controller"), (m.MCH_VERSION, version.encode()),
            (m.MCH_IMAGE_DIGEST, image), (m.MCH_CONFIG_DIGEST, config)])

    def changed(self, version: str, prev: str, image=IMAGE_A, prev_image=IMAGE_A) -> int:
        return self.event(m.KIND_SOFTWARE_CHANGED, [
            (m.MCH_NAME, b"arm-controller"), (m.MCH_VERSION, version.encode()),
            (m.MCH_IMAGE_DIGEST, image), (m.MCH_PREV_VERSION, prev.encode()),
            (m.MCH_PREV_IMAGE_DIGEST, prev_image)])

    def decision(self, distance: int, outcome: str = "stop") -> int:
        return self.event(m.KIND_DECISION, [(m.MCH_NAME, b"protective_stop")], [
            m.encode_field("distance_mm", distance), m.encode_field("limit_mm", 500),
            m.encode_field("zone_clear", distance > 500), m.encode_field("outcome", outcome),
        ], safety=True)

    def intervention(self, authorised: int, session: int) -> int:
        return self.event(m.KIND_INTERVENTION, [
            (m.MCH_NAME, b"service_port"), (m.MCH_AUTHORISED, bytes([authorised]))],
            [m.encode_field("role", "technician"),
             m.encode_field("session", session, unsigned=True)])

    def setting(self, name: str, old: int, new: int) -> int:
        return self.event(m.KIND_CONFIG_CHANGED, [(m.MCH_NAME, name.encode())],
                          [m.encode_field("from", old), m.encode_field("to", new)])

    def note(self, name: str = "battery") -> int:
        return self.event(m.KIND_NOTE, [(m.MCH_NAME, name.encode())],
                          [m.encode_field("millivolts", 24000, unsigned=True)])

    def shed(self, klass: int, count: int) -> int:
        return self._write(RT_SHED, tlvs=[
            (TLV_SHED_CLASS, klass.to_bytes(2, "little")),
            (TLV_SHED_COUNT, count.to_bytes(4, "little")),
            (TLV_SHED_WINDOW_NS, (5_000_000).to_bytes(8, "little"))])

    def ack(self, upto: int, head: bytes | None = None) -> int:
        return self.event(m.KIND_EXPORT_ACK, [
            (m.MCH_EXPORT_UPTO, upto.to_bytes(8, "little")),
            (m.MCH_EXPORT_HEAD, head or record_hash(self.records[upto][0])),
            (m.MCH_RECEIVER, b"station-7"),
            (m.MCH_RECEIVER_TIME_NS, (1_765_400_000 * 10**9).to_bytes(8, "little"))])

    def retired(self, lo: int | None, hi: int | None, total: int, not_carried: int = 0) -> int:
        tlvs = []
        if lo is not None:
            tlvs += [(m.MCH_RETIRED_FROM, lo.to_bytes(8, "little")),
                     (m.MCH_RETIRED_TO, hi.to_bytes(8, "little"))]
        tlvs += [(m.MCH_RETIRED_TOTAL, total.to_bytes(8, "little")),
                 (m.MCH_NOT_CARRIED_TOTAL, not_carried.to_bytes(4, "little"))]
        return self.event(m.KIND_RETIRED, tlvs, role="native")

    def carry(self, seq: int, *, body: bytes | None = None) -> int:
        header, original = self.records[seq]
        return self.event(m.KIND_CARRIED, [
            (m.MCH_ORIG_HEADER, header),
            (m.MCH_ORIG_BODY, original if body is None else body)], role="native")

    def piece(self, path: Path, first: int = 0, last: int | None = None) -> Path:
        last = len(self.records) - 1 if last is None else last
        path.write_bytes(b"".join(h + b for h, b in self.records[first:last + 1]))
        return path

    @property
    def head(self) -> bytes:
        return self.prev


def _codes(report: dict) -> list[str]:
    return [a["code"] for a in report["advisories"]]


def test_a_whole_chain_with_its_anchor_is_sound_and_says_what_happened(tmp_path):
    d = Device()
    d.power_up()
    d.decision(400)
    d.decision(380)
    d.setting("speed_limit_mm_s", 250, 300)
    d.intervention(1, 7)
    d.note()
    d.shed(1, 12)
    d.power_up("1.1", IMAGE_B)
    d.changed("1.1", "1.0", IMAGE_B, IMAGE_A)
    d.decision(900, "go")
    rep = build_machine_report([d.piece(tmp_path / "all.pala")], expected_head=d.head)
    assert rep["format"] == FORMAT and rep["verdict"] == "sound" and rep["reasons"] == []
    assert rep["chain"]["records"] == 12 and rep["chain"]["head"] == d.head.hex()
    assert rep["power_ups"] == 2 and rep["absent"]["records"] == 0 and _codes(rep) == []
    assert rep["roles"] == {"controller": 9}

    history = rep["software"]["history"]
    assert [(h["from_seq"], h["to_seq"], h["version"]) for h in history] == [
        (1, 8, "1.0"), (9, 11, "1.1")]
    assert history[1]["image_digest"] == IMAGE_B.hex()
    (change,) = rep["software"]["changes"]
    assert (change["seq"], change["version"], change["previous"]["version"]) == (10, "1.1", "1.0")
    assert change["previous"]["image_digest"] == IMAGE_A.hex()

    first = rep["decisions"][0]
    assert (first["seq"], first["boot"], first["function"], first["outcome"]) == (
        2, 1, "protective_stop", "stop")
    assert first["fields"] == [
        {"name": "distance_mm", "type": "int", "value": 400},
        {"name": "limit_mm", "type": "int", "value": 500},
        {"name": "zone_clear", "type": "bool", "value": False},
        {"name": "outcome", "type": "text", "value": "stop"}]
    assert [d_["outcome"] for d_ in rep["decisions"]] == ["stop", "stop", "go"]
    assert rep["decisions"][2]["boot"] == 2
    (setting,) = rep["config_changes"]
    assert setting["name"] == "speed_limit_mm_s"
    assert [f["value"] for f in setting["fields"]] == [250, 300]
    (touch,) = rep["interventions"]
    assert (touch["channel"], touch["authorised"]) == ("service_port", "yes")
    assert touch["fields"][1] == {"name": "session", "type": "uint", "value": 7}
    assert rep["notes"] == {"total": 1, "by_name": {"battery": 1}}
    assert rep["shed"] == [{"seq": 7, "boot": 1, "class_code": 1, "class": "NOTE",
                            "count": 12, "window_ns": 5_000_000}]

    text = render_text(rep)
    assert "Verdict on the chain: SOUND" in text
    assert "version 1.0 -> 1.1" in text and "protective_stop: outcome stop × 2" in text
    assert 'distance_mm=900  limit_mm=500  zone_clear=true  outcome="go"' in text
    assert "does not state that a machine conforms" in text


def test_without_an_anchor_the_verdict_is_partial_and_a_wrong_anchor_is_a_violation(tmp_path):
    d = Device()
    d.power_up()
    d.decision(1)
    piece = d.piece(tmp_path / "a.pala")
    rep = build_machine_report([piece])
    assert rep["verdict"] == "partial" and "no anchor" in rep["reasons"][0]
    rep = build_machine_report([piece], expected_head=b"\x01" * 32)
    assert rep["verdict"] == "violation" and rep["chain"]["anchor"]["matches"] is False


def test_pieces_taken_at_different_times_join_into_one_chain(tmp_path):
    d = Device()
    d.power_up()
    for n in range(6):
        d.decision(n)
    first = d.piece(tmp_path / "1.pala", 0, 4)
    d.ack(4)
    for n in range(6):
        d.decision(100 + n)
    second = d.piece(tmp_path / "2.pala", 3)   # overlaps the first by two records
    rep = build_machine_report([second, first], expected_head=d.head)
    assert rep["verdict"] == "sound" and rep["chain"]["records"] == len(d.records)
    assert len(rep["chain"]["parts"]) == 1 and len(rep["decisions"]) == 12
    (ack,) = rep["exports"]
    assert (ack["upto"], ack["receiver"], ack["head_matches_held_record"]) == (
        4, "station-7", True)
    assert rep["absent"]["confirmed_upto"] == 4
    assert "confirmed up to seq 4, at 2025-12-10 20:53:20 UTC" in render_text(rep)

    # the later piece alone: one chain, checked from what its first record states
    rep = build_machine_report([second])
    assert rep["verdict"] == "partial" and rep["absent"]["ranges"][0]["to"] == 2
    assert rep["chain"]["parts"][0]["starts"] == "prev_hash of its first record"
    assert _codes(rep) == ["erased_without_record"]


def test_pieces_that_disagree_about_a_record_are_a_violation(tmp_path):
    d = Device()
    d.power_up()
    d.decision(1)
    d.decision(2)
    good = d.piece(tmp_path / "good.pala")
    other = tmp_path / "other.pala"
    other.write_bytes(alter_body(good.read_bytes(), seq=2))
    rep = build_machine_report([good, other])
    assert rep["verdict"] == "violation" and rep["chain"]["pieces_disagree"] == [2]

    rep = build_machine_report([other])
    assert rep["verdict"] == "violation" and rep["chain"]["body_mismatches"] == [2]
    broken = tmp_path / "broken.pala"
    broken.write_bytes(break_link(good.read_bytes(), seq=2))
    rep = build_machine_report([broken])
    assert rep["verdict"] == "violation" and rep["chain"]["breaks"]


def test_a_ring_that_said_what_it_erased_is_accounted_for(tmp_path):
    """Records 0..9 went. The device carried the intervention among them
    and recorded the erasure. The reader shows the intervention from the
    copy, says where it read it, and raises nothing."""
    d = Device()
    d.power_up()
    d.decision(1)
    touched = d.intervention(0, 3)
    for n in range(6):
        d.decision(n)
    assert len(d.records) == 10
    copy = d.carry(touched)
    d.retired(0, 9, 10)
    d.state("1.0", IMAGE_A, CONFIG_A)
    d.decision(50)
    rep = build_machine_report([d.piece(tmp_path / "tail.pala", 10)], expected_head=d.head)
    assert rep["verdict"] == "partial" and _codes(rep) == []
    assert rep["absent"]["records"] == 10 and rep["absent"]["device_retired_total"] == 10
    assert rep["absent"]["ranges"] == [{"from": 0, "to": 9, "records": 10,
                                        "erasure_recorded": True,
                                        "within_device_count": True}]
    (touch,) = rep["interventions"]
    assert (touch["seq"], touch["carried_in"], touch["authorised"]) == (touched, copy, "no")
    assert rep["carried"] == [{"seq": copy, "original_seq": touched,
                               "original_kind": "INTERVENTION", "original_held": False,
                               "intact": True}]
    text = render_text(rep)
    assert f"seq {touched} (erased; read from the copy at seq {copy})" in text
    assert "the device recorded erasing them" in text

    # with the original held too, the copy is checked against it and not shown twice
    rep = build_machine_report([d.piece(tmp_path / "all.pala")], expected_head=d.head)
    assert rep["verdict"] == "sound" and len(rep["interventions"]) == 1
    assert "carried_in" not in rep["interventions"][0]
    assert rep["carried"][0]["original_held"] is True and rep["carried"][0]["intact"] is True


def test_the_profiles_advisories_each_fire_on_what_they_name(tmp_path):
    # software that differs with no record of a change
    d = Device()
    d.power_up("1.0")
    d.decision(1)
    d.power_up("1.1", IMAGE_B)
    d.decision(2)
    rep = build_machine_report([d.piece(tmp_path / "a.pala")], expected_head=d.head)
    assert _codes(rep) == ["software_differs_without_record"]
    assert rep["verdict"] == "sound"  # an advisory is not a verdict
    assert rep["advisories"][0]["seq"] == 4

    # ... accounted for by an intervention in between
    d = Device()
    d.power_up("1.0")
    d.intervention(1, 1)
    d.power_up("1.1", IMAGE_B)
    d.decision(2)
    assert _codes(build_machine_report([d.piece(tmp_path / "b.pala")])) == []

    # ... or not yet answerable: the differing state is the last record held
    d = Device()
    d.power_up("1.0")
    d.power_up("1.1", IMAGE_B)
    assert _codes(build_machine_report([d.piece(tmp_path / "c.pala")])) == []

    # records of a power-up before any statement of the software
    d = Device()
    d.power_up(state=False)
    d.decision(1)
    d.decision(2)
    rep = build_machine_report([d.piece(tmp_path / "d.pala")])
    assert _codes(rep) == ["boot_without_software_state"]
    assert rep["software"]["history"] == []
    assert "no statement of installed software is held" in render_text(rep)

    # a confirmation naming a hash that is not the record's
    d = Device()
    d.power_up()
    d.decision(1)
    d.ack(2, head=b"\x77" * 32)
    rep = build_machine_report([d.piece(tmp_path / "e.pala")])
    assert _codes(rep) == ["export_head_mismatch"]
    assert "THE HASH NAMED IS NOT THE HASH OF THE RECORD HELD" in render_text(rep)

    # more absent than the device's count covers; and a count that went back
    d = Device()
    d.power_up()
    for n in range(8):
        d.decision(n)
    d.retired(0, 3, 9)
    d.retired(None, None, 4)
    rep = build_machine_report([d.piece(tmp_path / "f.pala", 8)])
    assert _codes(rep) == ["retired_total_went_back", "erased_without_record"]
    assert rep["absent"]["ranges"][0]["erasure_recorded"] is False
    assert "do not account for them" in render_text(rep)

    # a carried copy whose body is not the body its header names
    d = Device()
    d.power_up()
    touched = d.intervention(1, 1)
    d.carry(touched, body=b"\x01\x00\x02\x00\xcb\x00")
    rep = build_machine_report([d.piece(tmp_path / "g.pala", 3)])
    assert "carried_copy_differs" in _codes(rep) and rep["interventions"] == []
    assert "of which 1 do not match" in render_text(rep)


def test_what_the_reader_does_not_know_it_shows_and_does_not_fail_on(tmp_path):
    d = Device()
    d.power_up()
    d.event(m.KIND_NOTE, [(m.MCH_NAME, b"odd"), (0x7F00, b"a tag from a later revision")],
            [bytes([9, 5]) + b"speed" + b"\x01\x02\x03"])
    d.event(250, [(m.MCH_NAME, b"a kind from a later revision")])
    d.decision(3)
    rep = build_machine_report([d.piece(tmp_path / "a.pala")], expected_head=d.head)
    assert rep["verdict"] == "sound" and rep["notes"]["by_name"] == {"odd": 1}
    assert len(rep["decisions"]) == 1 and _codes(rep) == []

    body = m.decode_body(RT_EVENT, d.records[2][1])
    assert [(f.name, f.type_name, f.value) for f in body.fields] == [
        ("speed", "unknown", b"\x01\x02\x03")]
    assert m.decode_body(RT_EVENT, b"not a tlv sequence") is None
    assert m.decode_body(RT_BOOT, b"") is None


def test_field_names_and_types_are_held_to_the_profile():
    import pytest

    for bad in ("", "9volts", "Volts", "a-b", "x" * 32):
        with pytest.raises(ValueError):
            m.encode_field(bad, 1)
    with pytest.raises(TypeError):
        m.encode_field("ratio", 0.5)
    with pytest.raises(ValueError):
        m.encode_field("text", "x" * 121)
    for value, unsigned in ((-5, False), (2**63, True), (True, False), ("stop", False),
                            (b"\x00\x01", False)):
        decoded = m.decode_field(m.encode_field("v_1", value, unsigned=unsigned))
        assert (decoded.name, decoded.value) == ("v_1", value)


def test_the_command_writes_text_or_json_and_is_not_a_gate(tmp_path):
    d = Device()
    d.power_up()
    d.decision(1)
    for n in range(30):
        d.intervention(n % 3, n)
    piece = d.piece(tmp_path / "a.pala")
    res = runner.invoke(app, ["machine", "report", str(piece), "--anchor", d.head.hex()])
    assert res.exit_code == 0, res.output
    assert "Verdict on the chain: SOUND" in res.output
    assert "(10 earlier interventions not shown; --limit 0 shows all)" in res.output
    res = runner.invoke(app, ["machine", "report", str(piece), "--limit", "0"])
    assert "not shown" not in res.output and "session=0" in res.output

    res = runner.invoke(app, ["machine", "report", str(piece), "--json"])
    assert res.exit_code == 0
    data = json.loads(res.output)
    assert data["format"] == FORMAT and data["verdict"] == "partial"
    assert len(data["interventions"]) == 30

    # a violation is a finding inside the document; the exit code is still 0
    bad = tmp_path / "bad.pala"
    bad.write_bytes(alter_body(piece.read_bytes(), seq=2))
    res = runner.invoke(app, ["machine", "report", str(bad), "--json"])
    assert res.exit_code == 0 and json.loads(res.output)["verdict"] == "violation"

    out = tmp_path / "r.txt"
    res = runner.invoke(app, ["machine", "report", str(piece), "-o", str(out)])
    assert res.exit_code == 0 and "Machine log" in out.read_text(encoding="utf-8")

    assert runner.invoke(app, ["machine", "report", str(tmp_path / "none")]).exit_code == 3
    assert runner.invoke(app, ["machine", "report", str(piece), "--anchor", "zz"]).exit_code == 3
    empty = tmp_path / "empty.pala"
    empty.write_bytes(b"")
    res = runner.invoke(app, ["machine", "report", str(empty), "--json"])
    assert json.loads(res.output)["verdict"] == "empty"
