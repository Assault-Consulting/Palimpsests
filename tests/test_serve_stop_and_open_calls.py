# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""What a stopping serve says about calls that have no result yet.

A call parsed from the wire belongs to a conversation the serve carried;
when the serve stops it is abandoned, and is closed as ``cancelled``. A
call a client reported runs in another process: the serve stopping says
nothing about it. No result is written, the call stays open, and the
reader names it. Found by killing the program that commanded a simulated
robot: the log said ``cancelled`` for a motion that had completed.
"""
from __future__ import annotations

import logging
import pytest
from palimpsests.audit.pala_writer import OUTCOME_OK, PalaWriter
from palimpsests.audit.reader import ADVISORY_CODES, AuditReader

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402
from palimpsests.engine.messages import ChatChunk  # noqa: E402
from palimpsests.providers.native.audit import NativeAudit  # noqa: E402
from palimpsests.server.openai_api import create_app  # noqa: E402

CODE = "tool_call_unanswered"


def _unanswered(log, *, warm: bool = False) -> list[int]:
    with AuditReader.open(log) as reader:
        if warm:
            list(reader.records())
        return [a.at_seq for a in reader.verify().advisory.items if a.code == CODE]


def _tools(log) -> list[tuple[str, str | None, str | None]]:
    with AuditReader.open(log) as reader:
        return [(d.kind_name, d.outcome_name, d.source_name) for d in reader.records()
                if d.kind_name in ("TOOL_CALL", "TOOL_RESULT")]


def _event(client: TestClient, *events: dict) -> dict:
    reply = client.post("/v1/pala/events", json={"events": list(events)})
    assert reply.status_code == 200, reply.text
    return reply.json()


def test_a_reported_call_is_left_open_when_the_serve_stops(tmp_path, caplog) -> None:
    log = tmp_path / "s.pala"
    audit = NativeAudit(PalaWriter(log))
    app = create_app(chat_fn=lambda **k: iter(()), models_fn=lambda: [], audit=audit)
    client = TestClient(app)
    answered = _event(
        client,
        {"type": "tool_call", "id": "a", "name": "arm.move", "arguments": {"x": 1}},
        {"type": "tool_result", "call_id": "a", "outcome": "ok", "content": "done"},
    )
    left = _event(client, {"type": "tool_call", "id": "b", "name": "arm.move",
                           "arguments": {"x": 2}})
    open_seq = left["results"][0]["seq"]
    assert client.get("/v1/pala/status").json()["pending_calls"] == 1

    with caplog.at_level(logging.WARNING, logger="palimpsests.serve"):
        app.state.cancel_pending()
    audit.writer.close()

    assert _tools(log) == [
        ("TOOL_CALL", None, "reported-by-client"),
        ("TOOL_RESULT", "ok", "reported-by-client"),
        ("TOOL_CALL", None, "reported-by-client"),
    ]
    assert _unanswered(log) == [open_seq] != [answered["results"][0]["seq"]]
    assert "1 call(s) a client reported had no result" in caplog.text


def _tool_chat_fn(**kwargs):
    yield ChatChunk(
        delta='<tool_call>{"name": "write", "arguments": {"path": "x"}}</tool_call>'
    )
    yield ChatChunk(delta="", done=True, finish_reason="stop")


def test_a_wire_parsed_call_is_still_closed_as_cancelled(tmp_path) -> None:
    """The serve's own conversations are its to close: unchanged. In one
    chain with a reported call, each gets what this process knows of it."""
    log = tmp_path / "w.pala"
    audit = NativeAudit(PalaWriter(log))
    app = create_app(chat_fn=_tool_chat_fn, models_fn=lambda: ["demo"], audit=audit)
    client = TestClient(app)
    reply = client.post("/v1/chat/completions", json={
        "model": "demo", "messages": [{"role": "user", "content": "hi"}],
        "tools": [{"type": "function", "function": {"name": "write"}}],
    })
    assert reply.json()["choices"][0]["finish_reason"] == "tool_calls"
    reported = _event(client, {"type": "tool_call", "id": "b", "name": "arm.move",
                               "arguments": {}})["results"][0]["seq"]
    app.state.cancel_pending()
    audit.writer.close()

    assert _tools(log) == [
        ("TOOL_CALL", None, "parsed-from-wire"),
        ("TOOL_CALL", None, "reported-by-client"),
        ("TOOL_RESULT", "cancelled", "parsed-from-wire"),
    ]
    assert _unanswered(log) == [reported]


@pytest.mark.parametrize("warm", [False, True])
def test_the_reader_names_each_call_without_a_result_and_no_other(tmp_path, warm) -> None:
    log = tmp_path / "r.pala"
    writer = PalaWriter(log)
    writer.genesis()
    first = writer.tool_call("a", return_seq=True)
    second = writer.tool_call("b", return_seq=True)
    third = writer.tool_call("c", return_seq=True)
    writer.tool_result(second[0], second[1], OUTCOME_OK)
    writer.close()
    assert _unanswered(log, warm=warm) == [first[0], third[0]]

    # Answered later, in another boot: the note goes away.
    writer = PalaWriter.open_existing(log)
    writer.boot()
    writer.tool_result(first[0], first[1], OUTCOME_OK)
    writer.tool_result(third[0], third[1], OUTCOME_OK)
    writer.close()
    assert _unanswered(log, warm=warm) == []


def test_the_note_is_a_note(tmp_path) -> None:
    log = tmp_path / "n.pala"
    writer = PalaWriter(log)
    writer.genesis()
    writer.tool_call("a")
    writer.close()
    with AuditReader.open(log) as reader:
        report = reader.verify()
    assert CODE in ADVISORY_CODES
    assert report.chain.chain_ok and not report.chain.violations
    (item,) = [a for a in report.advisory.items if a.code == CODE]
    assert "how the call ended was not recorded" in item.detail
