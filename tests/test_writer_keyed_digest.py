# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""The writer and the serve emit keyed payload digests (inference profile r10, §12).

What is checked here is what the profile promises of the form and what
the task of keeping keys adds: one value never gives one digest twice, a
record key opens its record and no other, the unkeyed form is still byte
for byte what r9 wrote, and the keys are where the chain is not.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import pytest
import struct
import sys
import tarfile
import threading
from palimpsests.audit.pala import decode_tlvs, encode_tlvs, iter_records, verify_headers
from palimpsests.audit.pala.codec import RT_EVENT, Header
from palimpsests.audit.pala_writer import (
    OUTCOME_OK,
    PalaWriter,
    RotationPolicy,
    canonical_tool_args_digest,
)
from palimpsests.audit.payload_keys import (
    LABEL,
    PayloadKeyStore,
    check_disclosure,
    keyed_digest,
    record_key,
)
from palimpsests.audit.profiles.inference import (
    EVT_DETAIL,
    EVT_KIND,
    EVT_OUTCOME,
    EVT_PAYLOAD_DIGEST,
    EVT_PAYLOAD_KEY_ID,
    EVT_PAYLOAD_KEYED,
    EVT_REF_HASH,
    EVT_REF_SEQ,
    EVT_SOURCE,
    EVT_TOOL_NAME,
)
from pathlib import Path

VALUE = {"to": "anna.kovalenko@example.org"}
D = canonical_tool_args_digest(VALUE)


def _tools(path: Path) -> list[tuple[Header, dict[int, bytes]]]:
    """Every record that carries a tool name or refers to a call, with its header."""
    out = []
    for hb, body in iter_records(path.read_bytes()):
        if not body:
            continue
        tlvs = dict(decode_tlvs(body))
        if EVT_TOOL_NAME in tlvs or EVT_OUTCOME in tlvs:
            out.append((Header.decode(hb), tlvs))
    return out


def _by_hand(key: bytes, header: Header, digest: bytes) -> bytes:
    """Section 12.1 with hmac and hashlib, nothing of the package."""
    info = (LABEL + struct.pack("<Q", header.seq) + header.boot_id
            + struct.pack("<H", header.record_type))
    k = hmac.new(key, info + b"\x01", hashlib.sha256).digest()
    return hmac.new(k, digest, hashlib.sha256).digest()


def _keyed_chain(tmp_path: Path, name: str = "c.pala", calls: int = 2):
    store = PayloadKeyStore(tmp_path / "keys")
    log = tmp_path / "chain" / name
    log.parent.mkdir(exist_ok=True)
    with PalaWriter(log, payload_keys=store) as w:
        w.genesis()
        w.boot()
        for _ in range(calls):
            seq, call = w.tool_call("mail.send", args_digest=D, return_seq=True)
            w.tool_result(seq, call, OUTCOME_OK, result_digest=D)
    return log, store


# --- the form ----------------------------------------------------------------


def test_a_keyed_record_is_section_12_over_its_own_header(tmp_path) -> None:
    log, store = _keyed_chain(tmp_path)
    res = verify_headers([hb for hb, _ in iter_records(log.read_bytes())])
    assert res.chain_ok is True and res.violations == []
    records = _tools(log)
    assert len(records) == 4
    for header, tlvs in records:
        assert EVT_PAYLOAD_DIGEST not in tlvs
        key_id = struct.unpack("<I", tlvs[EVT_PAYLOAD_KEY_ID])[0]
        assert key_id != 0 and header.record_type == RT_EVENT and header.key_id == 0
        key = store.load(key_id)
        assert tlvs[EVT_PAYLOAD_KEYED] == _by_hand(key, header, D)


def test_one_value_gives_a_different_digest_in_every_record_and_every_chain(tmp_path) -> None:
    first, _ = _keyed_chain(tmp_path, "a.pala")
    second, _ = _keyed_chain(tmp_path, "b.pala")
    digests = [t[EVT_PAYLOAD_KEYED] for log in (first, second) for _, t in _tools(log)]
    assert len(digests) == 8 == len(set(digests))
    assert D not in digests
    # two chains, two segments, two keys
    ids = {t[EVT_PAYLOAD_KEY_ID] for log in (first, second) for _, t in _tools(log)}
    assert len(ids) == 2


def test_a_record_key_opens_its_record_and_not_the_next(tmp_path) -> None:
    log, store = _keyed_chain(tmp_path)
    (h0, t0), _, (h2, t2), _ = _tools(log)
    key = store.load(struct.unpack("<I", t0[EVT_PAYLOAD_KEY_ID])[0])
    k0 = record_key(key, h0.seq, h0.boot_id, h0.record_type)
    assert check_disclosure(t0[EVT_PAYLOAD_KEYED], k0, D) is True
    assert check_disclosure(t2[EVT_PAYLOAD_KEYED], k0, D) is False  # same value, next call
    other = canonical_tool_args_digest({"to": "someone.else@example.org"})
    assert check_disclosure(t0[EVT_PAYLOAD_KEYED], k0, other) is False
    for wrong in (k0[:31], k0 + bytes(32), b""):
        with pytest.raises(ValueError, match="32 bytes"):
            check_disclosure(t0[EVT_PAYLOAD_KEYED], wrong, D)
    with pytest.raises(ValueError, match="32 bytes"):
        keyed_digest(k0, D[:31])


def test_the_keyed_tags_stand_where_the_unkeyed_one_stood(tmp_path) -> None:
    store = PayloadKeyStore(tmp_path / "keys")
    order = {}
    for name, keys in (("plain", None), ("keyed", store)):
        log = tmp_path / f"{name}.pala"
        with PalaWriter(log, payload_keys=keys) as w:
            w.genesis()
            w.boot()
            w.tool_call("fs.read", args_digest=D, detail="x", source=1)
        body = next(b for _, b in iter_records(log.read_bytes())
                    if b and EVT_TOOL_NAME in dict(decode_tlvs(b)))
        order[name] = [tag for tag, _ in decode_tlvs(body)]
    assert order["plain"] == [EVT_KIND, EVT_TOOL_NAME, EVT_PAYLOAD_DIGEST, EVT_DETAIL, EVT_SOURCE]
    assert order["keyed"] == [EVT_KIND, EVT_TOOL_NAME, EVT_PAYLOAD_KEYED, EVT_PAYLOAD_KEY_ID,
                              EVT_DETAIL, EVT_SOURCE]


def test_without_a_store_the_bodies_are_what_r9_wrote(tmp_path) -> None:
    """The unkeyed form, body for body: the encoding of r3-r9 written out here."""
    log = tmp_path / "plain.pala"
    with PalaWriter(log) as w:
        assert w.payload_digest_mode == "plain" and w.payload_key_id() is None
        w.genesis()
        w.boot()
        seq, call = w.tool_call("fs.read", args_digest=D, detail="why", source=1,
                                return_seq=True)
        w.tool_result(seq, call, OUTCOME_OK, result_digest=D, source=1)
        w.tool_call("fs.list")  # no digest: no payload tag of either form
    bodies = [b for _, b in iter_records(log.read_bytes())
              if b and {EVT_TOOL_NAME, EVT_OUTCOME} & set(dict(decode_tlvs(b)))]
    assert bodies[0] == encode_tlvs([
        (EVT_KIND, struct.pack("<H", 8)), (EVT_TOOL_NAME, b"fs.read"),
        (EVT_PAYLOAD_DIGEST, D), (EVT_DETAIL, b"why"), (EVT_SOURCE, struct.pack("<H", 1))])
    assert bodies[1] == encode_tlvs([
        (EVT_KIND, struct.pack("<H", 9)), (EVT_REF_SEQ, struct.pack("<Q", seq)),
        (EVT_REF_HASH, call), (EVT_OUTCOME, struct.pack("<H", 0)),
        (EVT_PAYLOAD_DIGEST, D), (EVT_SOURCE, struct.pack("<H", 1))])
    assert bodies[2] == encode_tlvs([
        (EVT_KIND, struct.pack("<H", 8)), (EVT_TOOL_NAME, b"fs.list")])
    assert not (tmp_path / "keys").exists()


def test_an_event_without_a_digest_takes_no_key(tmp_path) -> None:
    store = PayloadKeyStore(tmp_path / "keys")
    with PalaWriter(tmp_path / "c.pala", payload_keys=store) as w:
        w.genesis()
        w.boot()
        w.tool_call("fs.list")
    assert store.key_ids() == []  # no key was made for a chain that digested nothing
    (_, tlvs), = _tools(tmp_path / "c.pala")
    assert EVT_PAYLOAD_KEYED not in tlvs and EVT_PAYLOAD_KEY_ID not in tlvs


def test_calls_from_many_threads_each_carry_the_key_of_their_own_seq(tmp_path) -> None:
    store = PayloadKeyStore(tmp_path / "keys")
    log = tmp_path / "c.pala"
    with PalaWriter(log, payload_keys=store) as w:
        w.genesis()
        w.boot()

        def work() -> None:
            for _ in range(25):
                w.tool_call("fs.read", args_digest=D)

        threads = [threading.Thread(target=work) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    records = _tools(log)
    assert len(records) == 200 and len(store.key_ids()) == 1
    key = store.load(store.key_ids()[0])
    assert all(t[EVT_PAYLOAD_KEYED] == _by_hand(key, h, D) for h, t in records)


# --- keys over a chain's life ------------------------------------------------


def test_a_restart_on_the_same_segment_uses_the_same_key(tmp_path) -> None:
    log, store = _keyed_chain(tmp_path, calls=1)
    with PalaWriter.open_existing(log, payload_keys=PayloadKeyStore(store.directory)) as w:
        w.boot()
        w.tool_call("mail.send", args_digest=D)
    records = _tools(log)
    assert len({t[EVT_PAYLOAD_KEY_ID] for _, t in records}) == 1 == len(store.key_ids())
    assert len({h.boot_id for h, _ in records}) == 2
    key = store.load(store.key_ids()[0])
    header, tlvs = records[-1]
    k = record_key(key, header.seq, header.boot_id, header.record_type)
    assert check_disclosure(tlvs[EVT_PAYLOAD_KEYED], k, D) is True


def test_a_cut_takes_a_new_key_and_the_old_one_still_opens_its_records(tmp_path) -> None:
    store = PayloadKeyStore(tmp_path / "keys")
    base = tmp_path / "chain" / "serve.pala"
    base.parent.mkdir()
    with PalaWriter(base, payload_keys=store, rotation=RotationPolicy(max_records=6)) as w:
        w.genesis()
        w.boot()
        for _ in range(12):
            w.tool_call("mail.send", args_digest=D)
    segments = sorted(p for p in base.parent.iterdir() if ".pala" in p.name
                      and not p.name.endswith((".json", ".lock")))
    assert len(segments) >= 3
    used: list[int] = []
    for segment in segments:
        ids = {struct.unpack("<I", t[EVT_PAYLOAD_KEY_ID])[0] for _, t in _tools(segment)}
        assert len(ids) <= 1  # one key per segment
        for header, tlvs in _tools(segment):
            key = store.load(struct.unpack("<I", tlvs[EVT_PAYLOAD_KEY_ID])[0])
            assert tlvs[EVT_PAYLOAD_KEYED] == _by_hand(key, header, D)
        used.extend(ids)
    assert len(used) == len(set(used)) >= 3  # and never the same key for two
    assert set(used) <= set(store.key_ids())


def test_a_lost_key_is_replaced_under_a_new_id_and_no_shred_is_written(tmp_path) -> None:
    log, store = _keyed_chain(tmp_path, calls=1)
    (old,) = store.key_ids()
    store.path_of(old).unlink()
    with PalaWriter.open_existing(log, payload_keys=store) as w:
        w.boot()
        w.tool_call("mail.send", args_digest=D)
    (new,) = store.key_ids()
    assert new != old and store.load(old) is None
    ids = [struct.unpack("<I", t[EVT_PAYLOAD_KEY_ID])[0] for _, t in _tools(log)]
    assert ids == [old, old, new]
    types = [Header.decode(hb).record_type for hb, _ in iter_records(log.read_bytes())]
    assert 0x0060 not in types  # KEY_SHRED: a key that is missing was not destroyed


def test_a_key_file_that_is_not_a_key_is_left_alone_and_its_id_not_reused(tmp_path) -> None:
    log, store = _keyed_chain(tmp_path, calls=1)
    (old,) = store.key_ids()
    store.path_of(old).write_bytes(b"short")
    with PalaWriter.open_existing(log, payload_keys=store) as w:
        w.boot()
        w.tool_call("mail.send", args_digest=D)
    assert len(store.key_ids()) == 2 and store.load(old) is None
    assert store.path_of(old).read_bytes() == b"short"


# --- where the keys are ------------------------------------------------------


def test_a_key_is_a_file_of_its_owner_and_not_among_the_chain_files(tmp_path) -> None:
    log, store = _keyed_chain(tmp_path)
    (key_id,) = store.key_ids()
    path = store.path_of(key_id)
    assert path.parent == tmp_path / "keys" and len(path.read_bytes()) == 32
    assert path.name.startswith(f"{key_id:08x}-") and path.suffix == ".key"
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
    assert not [p.name for p in log.parent.iterdir() if p.suffix in (".key", ".tmp")]
    key = path.read_bytes()
    assert key not in log.read_bytes()
    assert not list(path.parent.glob("*.tmp"))


def test_a_bundle_never_carries_a_key(tmp_path) -> None:
    from palimpsests.audit.pala.bundle import assemble_bundle

    log, store = _keyed_chain(tmp_path)
    key = store.load(store.key_ids()[0])
    out = tmp_path / "bundle.tar"
    assemble_bundle(log, out)
    with tarfile.open(out) as tar:
        names = tar.getnames()
        blob = b"".join(tar.extractfile(m).read() for m in tar.getmembers() if m.isfile())
    assert not [n for n in names if n.endswith(".key") or "payload-keys" in n]
    assert key not in blob and key.hex().encode() not in blob


# --- the vectors -------------------------------------------------------------


def test_the_packaged_vectors_hold_two_keyed_records_the_writer_would_write() -> None:
    from palimpsests.audit.pala import vectors

    doc = vectors.load("inference")
    assert doc["profile_revision"] == "r10" and len(doc["records"]) == 37
    stated = doc["semantics"]["payload_key"]
    key = bytes.fromhex(stated["segment_key_hex"])
    for seq in ("34", "35"):
        record = doc["records"][int(seq)]
        header = Header.decode(bytes.fromhex(record["header_hex"]))
        tlvs = dict(decode_tlvs(bytes.fromhex(record["body_hex"])))
        digest = hashlib.sha256(stated["values"][seq].encode("utf-8")).digest()
        assert tlvs[EVT_PAYLOAD_KEYED] == _by_hand(key, header, digest)
        assert tlvs[EVT_PAYLOAD_KEYED].hex() == doc["semantics"][seq]["payload_keyed"]
        assert struct.unpack("<I", tlvs[EVT_PAYLOAD_KEY_ID])[0] == stated["key_id"] == 1
        k = record_key(key, header.seq, header.boot_id, header.record_type)
        assert k.hex() == stated["record_key_hex"][seq]
        assert EVT_PAYLOAD_DIGEST not in tlvs
    # the unkeyed pair of r3 is still there, unkeyed
    assert "payload_digest" in doc["semantics"]["8"] and "payload_digest" in doc["semantics"]["9"]


# --- the serve ---------------------------------------------------------------

fastapi = pytest.importorskip("fastapi")

from palimpsests.server.chain_config import (  # noqa: E402
    PAYLOAD_DIGEST_VAR,
    PAYLOAD_KEYS_VAR,
    payload_keys_from_env,
)
from palimpsests.server.openai_api import (  # noqa: E402
    ServeChainUnavailable,
    _payload_digest_status,
    default_audit,
)


def _keys(config: Path) -> Path:
    """Where the serve keeps its keys by default: beside the configuration directory."""
    return config.with_name(config.name + "-keys")


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("PALIMPSESTS_CONFIG_DIR", str(tmp_path))
    for name in (PAYLOAD_DIGEST_VAR, PAYLOAD_KEYS_VAR):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def test_the_serve_writes_keyed_digests_unless_told_otherwise(config, monkeypatch) -> None:
    audit = default_audit()
    try:
        assert audit.writer.payload_digest_mode == "keyed"
        audit.writer.tool_call("fs.read", args_digest=D)
        stated = _payload_digest_status(audit)
        assert stated == {"mode": "keyed", "key_id": audit.writer.payload_key_id(),
                          "keys": str(_keys(config))}
        assert json.dumps(stated)  # nothing in it but what a status can carry
    finally:
        audit.writer.close()
    (_, tlvs), = _tools(config / "serve.pala")
    assert EVT_PAYLOAD_KEYED in tlvs and EVT_PAYLOAD_DIGEST not in tlvs
    assert [p.suffix for p in (_keys(config)).iterdir()] == [".key"]
    # beside the configuration directory, so nothing under it is a key
    assert not list(config.rglob("*.key")) and _keys(config).parent == config.parent

    monkeypatch.setenv(PAYLOAD_DIGEST_VAR, "plain")
    audit = default_audit()
    try:
        assert _payload_digest_status(audit) == {"mode": "plain"}
        audit.writer.tool_call("fs.read", args_digest=D)
    finally:
        audit.writer.close()
    assert EVT_PAYLOAD_DIGEST in _tools(config / "serve.pala")[-1][1]  # one chain, both forms


@pytest.mark.parametrize("value", ["keyd", "sha256", "1"])
def test_a_typo_stops_the_serve_and_does_not_become_plain(config, monkeypatch, value) -> None:
    monkeypatch.setenv(PAYLOAD_DIGEST_VAR, value)
    with pytest.raises(ServeChainUnavailable, match=PAYLOAD_DIGEST_VAR):
        default_audit()
    assert not (config / "serve.pala").exists()


def test_keys_in_the_chain_s_own_directory_stop_the_serve(config, monkeypatch) -> None:
    monkeypatch.setenv(PAYLOAD_KEYS_VAR, str(config))
    with pytest.raises(ServeChainUnavailable, match="travel with it"):
        default_audit()
    monkeypatch.setenv(PAYLOAD_KEYS_VAR, str(config / "sub" / ".."))
    with pytest.raises(ServeChainUnavailable, match=PAYLOAD_KEYS_VAR):
        default_audit()
    # a directory beneath the chain's is copied with it just the same
    monkeypatch.setenv(PAYLOAD_KEYS_VAR, str(config / "payload-keys"))
    with pytest.raises(ServeChainUnavailable, match="lies inside"):
        default_audit()
    assert not (config / "serve.pala").exists()
    elsewhere = config.parent / "elsewhere"
    store = payload_keys_from_env({PAYLOAD_KEYS_VAR: str(elsewhere)}, config, _keys(config))
    assert store.directory == elsewhere
    assert payload_keys_from_env({PAYLOAD_DIGEST_VAR: " Plain "}, config, config / "k") is None


def test_a_restarted_serve_keeps_the_key_of_its_segment(config) -> None:
    ids = []
    for _ in range(2):
        audit = default_audit()
        try:
            audit.writer.tool_call("fs.read", args_digest=D)
            ids.append(audit.writer.payload_key_id())
        finally:
            audit.writer.close()
    assert ids[0] == ids[1] and len(list((_keys(config)).iterdir())) == 1


def test_doctor_reads_the_form_and_looks_for_the_key(config) -> None:
    from palimpsests import doctor

    def codes(stated):
        return [(f.level, f.code) for f in doctor._payload_digest_findings(stated)]

    assert codes(None) == []
    assert codes({"mode": "plain"}) == [(doctor.WARN, "payload_digest_plain")]
    audit = default_audit()
    try:
        audit.writer.tool_call("fs.read", args_digest=D)
        stated = _payload_digest_status(audit)
    finally:
        audit.writer.close()
    assert codes(stated) == [(doctor.OK, "payload_digest_keyed")]
    key = next((_keys(config)).iterdir())
    if os.name == "posix":
        key.chmod(0o644)
        assert codes(stated)[-1] == (doctor.WARN, "payload_key_readable_by_others")
    key.unlink()
    assert codes(stated)[-1] == (doctor.FAIL, "payload_key_missing")
    # a serve on another machine: the directory is not here, nothing to look at
    assert codes({**stated, "keys": str(config / "nowhere")}) == [
        (doctor.OK, "payload_digest_keyed")]


def test_the_start_line_names_the_form_and_never_a_key(config) -> None:
    import subprocess

    env = {**os.environ, "PALIMPSESTS_CONFIG_DIR": str(config)}
    code = (
        "from palimpsests.server.openai_api import default_audit, _payload_digest_status\n"
        "a = default_audit(); a.writer.tool_call('t', args_digest=bytes(32))\n"
        "print(_payload_digest_status(a)); a.writer.close()\n"
    )
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True,
                         text=True, check=True).stdout
    key = next((_keys(config)).iterdir()).read_bytes()
    assert "'mode': 'keyed'" in out and key.hex() not in out
