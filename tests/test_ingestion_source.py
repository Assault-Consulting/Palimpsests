# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""The r5 source mark and the ingestion surface, end to end.

Two properties carry the revision: the default is expressed by absence
(a wire-parsed record's bytes are identical to r4 output), and a
client-reported record is forever distinguishable (``EVT_SOURCE = 1``)
while binding by seq+hash exactly as wire-parsed pairs do.
"""
from __future__ import annotations

import pytest
import struct

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from palimpsests.audit.pala import decode_tlvs, iter_records  # noqa: E402
from palimpsests.audit.pala_writer import (  # noqa: E402
    EVT_SOURCE,
    OUTCOME_OK,
    SOURCE_REPORTED_BY_CLIENT,
    PalaWriter,
)
from palimpsests.engine.messages import ChatChunk  # noqa: E402
from palimpsests.server.openai_api import create_app  # noqa: E402


def _plain_chat(**kwargs):
    yield ChatChunk(delta="just text")
    yield ChatChunk(delta="", done=True, finish_reason="stop")


def _last_body_tlvs(path):
    _, body = list(iter_records(path.read_bytes()))[-1]
    return dict(decode_tlvs(body))


# ─── writer: absence is the default, presence is the report ──────────────


def test_wire_parsed_default_emits_no_source_tag(tmp_path):
    p = tmp_path / "wire.pala"
    with PalaWriter(p) as w:
        w.genesis()
        w.boot()
        call = w.tool_call("t")
        w.tool_result(w.seq - 1, call, OUTCOME_OK)
    tlvs = _last_body_tlvs(p)
    assert EVT_SOURCE not in tlvs  # r4-byte-identical by construction


def test_reported_source_round_trips(tmp_path):
    p = tmp_path / "rep.pala"
    with PalaWriter(p) as w:
        w.genesis()
        w.boot()
        call = w.tool_call("t", source=SOURCE_REPORTED_BY_CLIENT)
        w.tool_result(
            w.seq - 1, call, OUTCOME_OK, source=SOURCE_REPORTED_BY_CLIENT
        )
    tlvs = _last_body_tlvs(p)
    assert struct.unpack("<H", tlvs[EVT_SOURCE])[0] == SOURCE_REPORTED_BY_CLIENT


def test_invalid_source_is_refused(tmp_path):
    p = tmp_path / "bad.pala"
    with PalaWriter(p) as w:
        w.genesis()
        w.boot()
        with pytest.raises(ValueError):
            w.tool_call("t", source=7)


# ─── the ingestion surface ───────────────────────────────────────────────


def _audited_app(tmp_path):
    from palimpsests.audit.pala_writer import PalaWriter as PW
    from palimpsests.providers.native.audit import NativeAudit

    log = tmp_path / "ingest.pala"
    audit = NativeAudit(PW(log))
    app = create_app(chat_fn=_plain_chat, models_fn=lambda: [], audit=audit)
    return log, audit, TestClient(app)


def test_reported_pair_lands_marked_and_bound(tmp_path):
    from palimpsests.audit.reader import AuditReader

    log, audit, client = _audited_app(tmp_path)
    r1 = client.post(
        "/v1/pala/events",
        json={
            "events": [
                {
                    "type": "tool_call",
                    "id": "c1",
                    "name": "shell.exec",
                    "arguments": {"cmd": "ls"},
                }
            ]
        },
    )
    assert r1.status_code == 200
    call_entry = r1.json()["results"][0]
    assert call_entry["id"] == "c1" and "record_hash" in call_entry

    # The result arrives in a later request — the pending map spans them.
    r2 = client.post(
        "/v1/pala/events",
        json={
            "events": [
                {
                    "type": "tool_result",
                    "call_id": "c1",
                    "outcome": "ok",
                    "content": "file-a\nfile-b",
                }
            ]
        },
    )
    assert r2.status_code == 200
    assert "record_hash" in r2.json()["results"][0]
    audit.writer.close()

    with AuditReader.open(log) as reader:
        ver = reader.verify()
        marked = [
            dr
            for dr in reader.records()
            if dr.kind_name in ("TOOL_CALL", "TOOL_RESULT")
        ]
    assert ver.chain.chain_ok is True
    assert len(marked) == 2
    for dr in marked:
        tlvs = dict(dr.body_tlvs)
        assert struct.unpack("<H", tlvs[EVT_SOURCE])[0] == SOURCE_REPORTED_BY_CLIENT
    # the reported result resolved to its reported call: no dangling refs
    codes = {i.code for i in ver.advisory.items}
    assert "reference_unresolved" not in codes
    assert "reference_hash_mismatch" not in codes


def test_unknown_call_id_is_a_per_event_error(tmp_path):
    log, audit, client = _audited_app(tmp_path)
    before = audit.writer.seq
    r = client.post(
        "/v1/pala/events",
        json={"events": [{"type": "tool_result", "call_id": "ghost"}]},
    )
    assert r.status_code == 200
    assert r.json()["results"][0]["error"] == "unknown call_id"
    assert audit.writer.seq == before  # nothing was written
    audit.writer.close()


def test_ingestion_without_audit_is_503():
    client = TestClient(create_app(chat_fn=_plain_chat, models_fn=lambda: []))
    r = client.post("/v1/pala/events", json={"events": [{"type": "tool_call"}]})
    assert r.status_code == 503


def test_ingestion_sits_behind_the_bearer(tmp_path):
    from palimpsests.audit.pala_writer import PalaWriter as PW
    from palimpsests.providers.native.audit import NativeAudit

    audit = NativeAudit(PW(tmp_path / "auth.pala"))
    app = create_app(
        chat_fn=_plain_chat, models_fn=lambda: [], audit=audit, api_key="sk-x"
    )
    client = TestClient(app)
    assert client.post("/v1/pala/events", json={"events": []}).status_code == 401
    ok = client.post(
        "/v1/pala/events",
        json={"events": [{"type": "tool_call", "id": "a", "name": "t"}]},
        headers={"Authorization": "Bearer sk-x"},
    )
    assert ok.status_code == 200
    audit.writer.close()


def test_a_reported_result_without_an_outcome_is_unobserved_not_ok(tmp_path):
    """r6: a client that does not state an outcome has not stated success."""
    from palimpsests.audit.reader import AuditReader

    log, audit, client = _audited_app(tmp_path)
    calls = [{"type": "tool_call", "id": f"c{i}", "name": "shell.exec"} for i in range(3)]
    assert client.post("/v1/pala/events", json={"events": calls}).status_code == 200
    results = [
        {"type": "tool_result", "call_id": "c0", "outcome": "ok", "content": "a"},
        {"type": "tool_result", "call_id": "c1", "content": "b"},  # no outcome stated
        {"type": "tool_result", "call_id": "c2", "outcome": "unobserved", "content": "c"},
    ]
    r = client.post("/v1/pala/events", json={"events": results})
    assert r.status_code == 200 and all("record_hash" in e for e in r.json()["results"])
    audit.writer.close()
    with AuditReader.open(log) as reader:
        outcomes = [dr.outcome_name for dr in reader.records() if dr.kind_name == "TOOL_RESULT"]
    assert outcomes == ["ok", "unobserved", "unobserved"]


# ─── what a reported result's content is digested as ─────────────────────


def test_result_content_is_digested_in_a_form_a_checker_can_reproduce(tmp_path):
    """Text as its UTF-8 bytes; any other JSON value in its canonical form.

    Before 0.16.1 a content that was not a string was digested as Python's
    own text of it (``{'status': 'sent'}``), which no checker outside this
    code could reproduce.
    """
    import io
    import json
    from hashlib import sha256
    from palimpsests.audit.export import export_jsonl
    from palimpsests.audit.pala_writer import canonical_tool_args_digest

    log, audit, client = _audited_app(tmp_path)
    contents = ["permission denied", {"status": "sent", "n": 1.0}, ["a", 2], 7, None,
                {"deep": float("nan")}]
    for i, content in enumerate(contents):
        body = json.dumps({"events": [
            {"type": "tool_call", "id": f"c{i}", "name": f"tool_{i}", "arguments": {"i": i}},
            {"type": "tool_result", "call_id": f"c{i}", "outcome": "ok", "content": content},
        ]})  # json.dumps writes NaN as a bare token, which the serve's parser lets through
        r = client.post("/v1/pala/events", content=body,
                        headers={"content-type": "application/json"})
        assert r.status_code == 200 and "error" not in json.dumps(r.json()), r.text
    audit.writer.close()

    out = io.StringIO()
    export_jsonl(log.read_bytes(), out)
    lines = [json.loads(line) for line in out.getvalue().splitlines()[:-1]]
    calls = [line for line in lines if line["kind_name"] == "TOOL_CALL"]
    results = [line for line in lines if line["kind_name"] == "TOOL_RESULT"]

    # the export names the tool and what a result answers, without TLV hex
    assert [c["tool_name"] for c in calls] == [f"tool_{i}" for i in range(len(contents))]
    assert all("tool_name" not in r for r in results)
    for call, result in zip(calls, results, strict=True):
        assert (result["ref_seq"], result["ref_hash"]) == (call["seq"], call["record_hash"])
        assert "ref_seq" not in call
    assert all("tool_name" not in line and "ref_seq" not in line
               for line in lines if line["kind_name"] not in ("TOOL_CALL", "TOOL_RESULT"))

    digests = [r["payload_digest"]["digest"] for r in results]
    assert digests[0] == sha256(b"permission denied").hexdigest()
    for content, digest in zip(contents[1:5], digests[1:5], strict=True):
        assert digest == canonical_tool_args_digest(content).hex(), content
    assert digests[1] == sha256(b'{"n":1,"status":"sent"}').hexdigest()
    assert digests[1] != sha256(str(contents[1]).encode()).hexdigest()
    # a value with no canonical form: the result is recorded, with no digest
    assert results[5]["payload_digest"] == {"form": "none", "digest": None, "key_id": None}
