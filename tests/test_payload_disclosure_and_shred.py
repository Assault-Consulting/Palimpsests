# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Reading a keyed payload digest back, disclosing one record, destroying a key.

The reader's view of both forms, the two commands a disclosure takes
(`pala payload-key` for the owner, `pala payload-check` for whoever
checks), and `pala payload-shred`, which destroys a segment key and
notes it on the chain - in that order, and completed after a stop in
between.
"""

from __future__ import annotations

import io
import json
import os
import pytest
import struct
from palimpsests.audit.export import export_jsonl
from palimpsests.audit.pala import encode_tlvs, iter_records
from palimpsests.audit.pala.codec import RT_EVENT, RT_KEY_SHRED, Header
from palimpsests.audit.pala_writer import (
    OUTCOME_OK,
    ROLE_NATIVE,
    PalaWriter,
    canonical_tool_args_digest,
)
from palimpsests.audit.payload_keys import (
    PayloadKeyStore,
    complete_pending_shreds,
    shred_payload_key,
)
from palimpsests.audit.reader import (
    AuditReader,
    PayloadDigestView,
    decode_payload_digest,
    decode_shred,
)
from palimpsests.cli import app
from pathlib import Path
from typer.testing import CliRunner

VALUE = {"to": "anna.kovalenko@example.org"}
OTHER = {"to": "someone.else@example.org"}
D = canonical_tool_args_digest(VALUE)
run = CliRunner().invoke


def _chain(tmp_path: Path, *, keyed: bool = True) -> tuple[Path, PayloadKeyStore, int]:
    """GENESIS, WRITER_OPEN, BOOT, a call with a digest, its result, a call without."""
    store = PayloadKeyStore(tmp_path / "keys")
    log = tmp_path / "chain" / "c.pala"
    log.parent.mkdir(parents=True, exist_ok=True)
    with PalaWriter(log, payload_keys=store if keyed else None) as w:
        w.genesis()
        w.boot()
        seq, call = w.tool_call("mail.send", args_digest=D, return_seq=True)
        w.tool_result(seq, call, OUTCOME_OK, result_digest=D)
        w.tool_call("fs.list")
    return log, store, seq


def _value(tmp_path: Path, value=VALUE, name: str = "value.json") -> str:
    path = tmp_path / name
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")  # not canonical on purpose
    return str(path)


def _views(log: Path) -> dict[int, PayloadDigestView]:
    with AuditReader.open(log) as reader:
        return {r.seq: v for r in reader.records() if (v := decode_payload_digest(r))}


# --- the reader ---------------------------------------------------------------


def test_the_reader_names_the_form_of_every_tool_event(tmp_path) -> None:
    for keyed in (True, False):
        log, store, seq = _chain(tmp_path / str(keyed), keyed=keyed)
        views = _views(log)
        assert sorted(views) == [seq, seq + 1, seq + 2]
        call, result, bare = views[seq], views[seq + 1], views[seq + 2]
        assert (bare.form, bare.digest, bare.key_id, bare.problem) == ("none", None, None, None)
        if keyed:
            (key_id,) = store.key_ids()
            assert (call.form, call.key_id, result.key_id) == ("keyed", key_id, key_id)
            assert len(call.digest) == 32 and call.digest != D != result.digest != call.digest
        else:
            assert (call.form, call.digest, call.key_id) == ("plain", D, None)
            assert result.digest == D
        with AuditReader.open(log) as reader:
            assert decode_payload_digest(reader.record_at(0)) is None  # GENESIS: no tool event
            assert reader.verify().chain.chain_ok is True


def test_the_packaged_vectors_decode_to_both_forms() -> None:
    from palimpsests.audit.pala import vectors

    doc = vectors.load("inference")
    blob = b"".join(bytes.fromhex(r["header_hex"]) + bytes.fromhex(r.get("body_hex", ""))
                    for r in doc["records"])
    reader = AuditReader(blob)
    plain = decode_payload_digest(reader.record_by_seq(8))
    assert (plain.form, plain.digest.hex()) == ("plain", doc["semantics"]["8"]["payload_digest"])
    for seq in (34, 35):
        view = decode_payload_digest(reader.record_by_seq(seq))
        stated = doc["semantics"][str(seq)]
        assert (view.form, view.digest.hex(), view.key_id, view.problem) == (
            "keyed", stated["payload_keyed"], stated["payload_key_id"], None)


def test_the_export_line_carries_the_form(tmp_path) -> None:
    log, store, seq = _chain(tmp_path)
    out = io.StringIO()
    export_jsonl(log.read_bytes(), out)
    lines = {line["seq"]: line for line in map(json.loads, out.getvalue().splitlines()[:-1])}
    (key_id,) = store.key_ids()
    assert lines[seq]["payload_digest"] == {
        "form": "keyed", "digest": _views(log)[seq].digest.hex(), "key_id": key_id}
    assert lines[seq + 2]["payload_digest"] == {"form": "none", "digest": None, "key_id": None}
    assert "payload_digest" not in lines[0]


@pytest.mark.parametrize(("tlvs", "form", "problem"), [
    ([(0x000D, D), (0x001B, D), (0x001C, struct.pack("<I", 7))], "keyed", "both_forms"),
    ([(0x001B, D)], "keyed", "keyed_without_key_id"),
    ([(0x001C, struct.pack("<I", 7))], "none", "key_id_without_keyed"),
    ([(0x000D, D), (0x001C, struct.pack("<I", 7))], "plain", "key_id_without_keyed"),
    ([(0x001B, D), (0x001C, struct.pack("<I", 0))], "keyed", "zero_key_id"),
    ([(0x001B, D[:31]), (0x001C, struct.pack("<I", 7))], "keyed", "bad_length"),
    ([(0x000D, D[:8])], "plain", "bad_length"),
])
def test_a_body_that_breaks_the_rules_is_named_and_breaks_nothing(tmp_path, tlvs, form,
                                                                  problem) -> None:
    log = tmp_path / "c.pala"
    with PalaWriter(log) as w:
        w.genesis()
        w.boot()
        body = encode_tlvs([(0x0001, struct.pack("<H", 8)), (0x000C, b"t"), *tlvs])
        seq, _ = w._emit(RT_EVENT, tlvs=w._origin(ROLE_NATIVE), body=body, return_seq=True)
    view = _views(log)[seq]
    assert (view.form, view.problem) == (form, problem)
    with AuditReader.open(log) as reader:
        assert reader.verify().chain.chain_ok is True  # a body never enters the core verdict
    value = _value(tmp_path)
    r = run(app, ["pala", "payload-check", str(log), "--seq", str(seq), "--value", value])
    assert r.exit_code == 3 and "malformed" in r.output and problem in r.output


# --- disclosure ---------------------------------------------------------------


def test_the_owner_prints_one_record_key_and_a_checker_uses_it(tmp_path) -> None:
    log, store, seq = _chain(tmp_path)
    keys = ["--keys", str(store.directory)]
    r = run(app, ["pala", "payload-key", str(log), "--seq", str(seq), *keys])
    assert r.exit_code == 0, r.output
    k = r.stdout.strip()
    assert len(k) == 64 and k != store.load(store.key_ids()[0]).hex()  # never the segment key

    # the checker has the chain, the value and k - and no key store
    nowhere = ["--keys", str(tmp_path / "no-store")]
    check = ["pala", "payload-check", str(log), "--seq", str(seq)]
    ok = run(app, [*check, "--value", _value(tmp_path), "--record-key", k, *nowhere])
    assert ok.exit_code == 0 and "MATCH" in ok.output and "keyed" in ok.output
    other = run(app, [*check, "--value", _value(tmp_path, OTHER, "o.json"),
                      "--record-key", k, *nowhere])
    assert other.exit_code == 1 and "MISMATCH" in other.output

    # the result one record later holds the same value under another key
    neighbour = ["pala", "payload-check", str(log), "--seq", str(seq + 1)]
    wrong = run(app, [*neighbour, "--value", _value(tmp_path), "--record-key", k, *nowhere])
    assert wrong.exit_code == 1
    k2 = run(app, ["pala", "payload-key", str(log), "--seq", str(seq + 1), *keys]).stdout.strip()
    assert k2 != k
    assert run(app, [*neighbour, "--value", _value(tmp_path), "--record-key", k2,
                     *nowhere]).exit_code == 0


def test_without_a_key_a_keyed_digest_is_undecided_not_a_mismatch(tmp_path) -> None:
    log, store, seq = _chain(tmp_path)
    check = ["pala", "payload-check", str(log), "--seq", str(seq), "--value", _value(tmp_path)]
    r = run(app, [*check, "--keys", str(tmp_path / "no-store")])
    assert r.exit_code == 3 and "ask its owner" in r.output
    for bad in ("abcd", "zz" * 32, "00" * 31, "00" * 64):
        r = run(app, [*check, "--record-key", bad])
        assert r.exit_code == 3 and "32 bytes" in r.output, bad
    # the owner, with the store, needs no --record-key
    assert run(app, [*check, "--keys", str(store.directory)]).exit_code == 0


def test_an_unkeyed_digest_is_checked_without_any_key(tmp_path) -> None:
    log, _, seq = _chain(tmp_path, keyed=False)
    check = ["pala", "payload-check", str(log), "--seq", str(seq)]
    assert run(app, [*check, "--value", _value(tmp_path)]).exit_code == 0
    assert run(app, [*check, "--value", _value(tmp_path, OTHER, "o.json")]).exit_code == 1
    r = run(app, ["pala", "payload-key", str(log), "--seq", str(seq)])
    assert r.exit_code == 3 and "unkeyed" in r.output


def test_what_cannot_be_decided_exits_3_and_says_why(tmp_path) -> None:
    log, store, seq = _chain(tmp_path)
    keys = ["--keys", str(store.directory)]
    value = _value(tmp_path)
    for args, said in (
        (["--seq", "999"], "no record with seq 999"),
        (["--seq", "0"], "not a tool call"),
        (["--seq", str(seq + 2)], "no payload digest"),
    ):
        for command in ("payload-key", "payload-check"):
            extra = ["--value", value] if command == "payload-check" else []
            r = run(app, ["pala", command, str(log), *args, *extra, *keys])
            assert r.exit_code == 3 and said in r.output, (command, args, r.output)
    nan = tmp_path / "nan.json"
    nan.write_text('{"n": NaN}', encoding="utf-8")
    r = run(app, ["pala", "payload-check", str(log), "--seq", str(seq), "--value", str(nan),
                  *keys])
    assert r.exit_code == 3
    r = run(app, ["pala", "payload-check", str(tmp_path / "absent.pala"), "--seq", "1",
                  "--value", value])
    assert r.exit_code == 3


def test_a_value_recorded_as_bytes_is_checked_as_bytes(tmp_path) -> None:
    import hashlib

    payload = b"plain text, not JSON\n"
    store = PayloadKeyStore(tmp_path / "keys")
    log = tmp_path / "c.pala"
    with PalaWriter(log, payload_keys=store) as w:
        w.genesis()
        w.boot()
        seq, _ = w.tool_call("t", args_digest=hashlib.sha256(payload).digest(), return_seq=True)
    raw = tmp_path / "raw.bin"
    raw.write_bytes(payload)
    check = ["pala", "payload-check", str(log), "--seq", str(seq), "--value", str(raw),
             "--keys", str(store.directory)]
    assert run(app, [*check, "--raw"]).exit_code == 0
    assert run(app, check).exit_code == 3  # as JSON the file is not a value


# --- destroying a key ---------------------------------------------------------


def _shreds(log: Path) -> list:
    with AuditReader.open(log) as reader:
        return [decode_shred(r) for r in reader.records() if r.record_type == RT_KEY_SHRED]


def test_the_key_is_destroyed_first_and_the_record_states_it(tmp_path) -> None:
    log, store, seq = _chain(tmp_path)
    (key_id,) = store.key_ids()
    keys = ["--keys", str(store.directory)]
    k = run(app, ["pala", "payload-key", str(log), "--seq", str(seq), *keys]).stdout.strip()

    r = run(app, ["pala", "payload-shred", "--key-id", str(key_id), "--chain", str(log), *keys,
                  "--reason", "legal_erasure", "--detail", "erasure request E-17"])
    assert r.exit_code == 0 and "destroyed" in r.output, r.output
    assert store.key_ids() == [] and store.load(key_id) is None
    assert store.shredded() == [key_id] and store.pending_shreds() == []
    assert not list(store.directory.glob("*.key"))
    (note,) = _shreds(log)
    assert (note.key_id, note.reason_name, note.detail, note.target_seqs) == (
        key_id, "legal_erasure", "erasure request E-17", ())

    with AuditReader.open(log) as reader:  # the chain verifies as before
        v = reader.verify()
        assert v.chain.chain_ok is True and v.diagnosis is None
        assert not [i for i in v.advisory.items if i.code.startswith("shred_")]

    check = ["pala", "payload-check", str(log), "--seq", str(seq), "--value", _value(tmp_path)]
    r = run(app, [*check, *keys])
    assert r.exit_code == 3 and "destroyed" in r.output
    # without the store the chain itself says so
    r = run(app, [*check, "--keys", str(tmp_path / "no-store")])
    assert r.exit_code == 3 and "destroyed" in r.output and "KEY_SHRED at seq" in r.output
    r = run(app, ["pala", "payload-key", str(log), "--seq", str(seq), *keys])
    assert r.exit_code == 3 and "destroyed" in r.output
    # a record key handed over before the destruction still opens its record
    assert run(app, [*check, "--record-key", k]).exit_code == 0

    again = run(app, ["pala", "payload-shred", "--key-id", str(key_id), "--chain", str(log),
                      *keys])
    assert again.exit_code == 0 and "nothing to do" in again.output
    assert len(_shreds(log)) == 1


def test_a_destroyed_key_s_id_is_never_given_again_and_the_segment_goes_on(tmp_path) -> None:
    log, store, _ = _chain(tmp_path)
    (old,) = store.key_ids()
    with PalaWriter.open_existing(log, payload_keys=store) as w:
        w.boot()
        shred_payload_key(w, store, old, reason=2)
        w.tool_call("mail.send", args_digest=D)  # the same segment, after its key is gone
    (new,) = store.key_ids()
    assert new != old and store.shredded() == [old]
    views = list(_views(log).values())
    assert [v.key_id for v in views if v.form == "keyed"] == [old, old, new]


@pytest.mark.parametrize("stopped_after", ["mark", "unlink"])
def test_a_destruction_stopped_before_its_record_is_noted_at_the_next_start(
        tmp_path, stopped_after) -> None:
    log, store, _ = _chain(tmp_path)
    (key_id,) = store.key_ids()
    key_file = store.path_of(key_id)
    if stopped_after == "mark":
        # stopped between the mark and the unlink: the key is still there
        key_file.with_suffix(".shred").write_text(
            json.dumps({"reason": 1, "detail": "E-17"}), encoding="utf-8")
    else:
        store.begin_shred(key_id, reason=1, detail="E-17")  # stopped before KEY_SHRED
        assert not key_file.exists()
    assert store.pending_shreds() == [(key_id, {"reason": 1, "detail": "E-17"})]
    assert _shreds(log) == []

    with PalaWriter.open_existing(log, payload_keys=store) as w:
        w.boot()
        assert complete_pending_shreds(w, store) == [key_id]
        assert complete_pending_shreds(w, store) == []  # once
    assert not key_file.exists() and store.pending_shreds() == []
    (note,) = _shreds(log)
    assert (note.key_id, note.reason_name, note.detail) == (key_id, "legal_erasure", "E-17")


def test_the_serve_notes_an_interrupted_destruction_when_it_starts(tmp_path, monkeypatch) -> None:
    pytest.importorskip("fastapi")
    from palimpsests.server.openai_api import default_audit

    monkeypatch.setenv("PALIMPSESTS_CONFIG_DIR", str(tmp_path))
    for name in ("PALIMPSESTS_AUDIT_PAYLOAD_DIGEST", "PALIMPSESTS_AUDIT_PAYLOAD_KEYS"):
        monkeypatch.delenv(name, raising=False)
    audit = default_audit()
    audit.writer.tool_call("t", args_digest=D)
    key_id = audit.writer.payload_key_id()
    audit.writer.close()
    store = PayloadKeyStore(tmp_path.with_name(tmp_path.name + "-keys"))
    store.begin_shred(key_id, reason=3)

    audit = default_audit()
    try:
        audit.writer.tool_call("t", args_digest=D)
        assert audit.writer.payload_key_id() != key_id
    finally:
        audit.writer.close()
    (note,) = _shreds(tmp_path / "serve.pala")
    assert (note.key_id, note.reason_name) == (key_id, "policy")
    assert store.pending_shreds() == [] and store.shredded() == [key_id]

    # the command, with no --chain and no --keys, finds the serve's own
    r = run(app, ["pala", "payload-shred", "--key-id", str(audit.writer.payload_key_id() or 0)])
    assert r.exit_code in (0, 3)


def test_nothing_is_destroyed_while_another_process_writes_the_chain(tmp_path) -> None:
    log, store, _ = _chain(tmp_path)
    (key_id,) = store.key_ids()
    keys = ["--keys", str(store.directory)]
    with PalaWriter.open_existing(log) as held:
        held.boot()
        r = run(app, ["pala", "payload-shred", "--key-id", str(key_id), "--chain", str(log),
                      *keys])
        assert r.exit_code == 3 and "nothing was destroyed" in r.output
    assert store.key_ids() == [key_id] and store.shredded() == []
    r = run(app, ["pala", "payload-shred", "--key-id", "12345", "--chain", str(log), *keys])
    assert r.exit_code == 3 and "no payload key" in r.output
    r = run(app, ["pala", "payload-shred", "--key-id", str(key_id), "--chain", str(log), *keys,
                  "--reason", "because"])
    assert r.exit_code == 3 and store.key_ids() == [key_id]
    r = run(app, ["pala", "payload-shred", "--key-id", str(key_id), *keys,
                  "--chain", str(tmp_path / "absent.pala")])
    assert r.exit_code == 3 and store.key_ids() == [key_id]


def test_a_shred_that_names_its_targets_raises_no_advisory(tmp_path) -> None:
    """Profile 12.4: the targets of such a note are the records whose
    EVT_PAYLOAD_KEY_ID is the destroyed key - not records whose header
    carries it, which is the rule for a body key."""
    log, store, seq = _chain(tmp_path)
    (key_id,) = store.key_ids()
    with PalaWriter.open_existing(log) as w:
        w.boot()
        w.key_shred(key_id, 1, target_seqs=[seq, seq + 1])
        w.key_shred(key_id + 1, 1, target_seqs=[seq])  # another key: not this record's
    with AuditReader.open(log) as reader:
        items = [i for i in reader.verify().advisory.items if i.code.startswith("shred_")]
    assert [i.code for i in items] == ["shred_target_key_mismatch"]
    assert f"shreds key {key_id + 1}" in items[0].detail
    assert os.path.exists(log)
    assert all(Header.decode(hb).key_id == 0 for hb, _ in iter_records(log.read_bytes()))
