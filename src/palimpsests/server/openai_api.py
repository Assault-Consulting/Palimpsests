# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""An OpenAI-compatible endpoint over the engine — the same interface,
with an evidence trail.

``POST /v1/chat/completions`` (streaming and not) and ``GET /v1/models``,
in the request/response shapes the ecosystem already speaks, served by
whatever engine is active — so any existing client connects by changing
one base URL. Everything the engine records (sessions, operations, guard
refusals) is recorded exactly as for any other caller: compatibility is
the door; the audit trail is what is behind it.

Scope, stated rather than implied: chat, streaming, and function calling
in the one convention documented in ``tool_calls`` (Hermes/Qwen
``<tool_call>`` blocks). With ``tools`` present, streaming assembles the
reply first and replays it as SSE — tool_calls-shape correctness over
first-token latency, in this version. ``usage`` carries the engine's
reported counters where the level reports them (level 1 does), zeros
where it does not yet.

Visibility limitation, measured rather than assumed (smoke-run #189,
``docs/specs/pala-1/independent-runs/oleksandr/ws-e-opencode-smoke/``):
the audited tool loop — kind 8 ``TOOL_CALL`` / kind 9 ``TOOL_RESULT`` —
exists only for *structured* calls that cross this endpoint. A client
whose model narrates the call as text, and which then parses and
executes it locally, bypasses any server-side recorder by definition;
#189 pinned that as model × prompt behaviour (a heavy client system
prompt suppressed structured calling on every local model tried), not
an adapter defect. A terminal can render both modes identically — the
chain is the witness. No prose-mining here, ever: extracting "calls"
the model never committed as structure would fabricate evidence.
Accepted follow-up directions are recorded in ADR-0005.

One of them ships here as the ingestion surface (profile r5):
``POST /v1/pala/events`` lets a client that runs its loop in text
report its tool events onto the same chain — recorded as kinds 8/9
carrying ``EVT_SOURCE = reported-by-client``, an evidence-quality mark
that keeps them forever distinguishable from events this process parsed
off its own wire. The chain then proves the report happened, what it
digested, and when — never that the tool actually ran. Bearer-guarded
like every route.

Authentication is opt-in: this
binds to localhost by default and is a local tool — pass ``--api-key``
(or set ``PALIMPSESTS_SERVE_API_KEY``) the moment anything beyond your
own shell can reach the port.

The module is import-safe without the ``serve`` extra; constructing the
app is what requires FastAPI.
"""
from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from palimpsests.audit.canonical_json import DuplicateKeys
from palimpsests.audit.canonical_json import loads as _json_loads
from palimpsests.engine.messages import ChatChunk
from palimpsests.server.tool_calls import parse_tool_calls, tools_system_message

ChatFn = Callable[..., Iterator[ChatChunk]]
ModelsFn = Callable[[], Sequence[str]]


@dataclass(frozen=True)
class _Deps:
    chat_fn: ChatFn
    models_fn: ModelsFn


def _default_deps() -> _Deps:
    from palimpsests.core import chat as core_chat
    from palimpsests.core import init_app, list_models

    ctx = init_app()

    def chat_fn(**kwargs) -> Iterator[ChatChunk]:
        return core_chat(ctx, **kwargs)

    def models_fn() -> list[str]:
        return [m.name for m in list_models(ctx)]

    return _Deps(chat_fn=chat_fn, models_fn=models_fn)


def create_app(
    *,
    chat_fn: ChatFn | None = None,
    models_fn: ModelsFn | None = None,
    audit=None,
    api_key: str | None = None,
):
    """Build the FastAPI app. Dependencies are injectable for tests.

    ``audit`` is an optional ``NativeAudit`` adapter: with it, the
    endpoint records the tool loop it mediates into a PALA-1 chain —
    ``TOOL_CALL`` when tool calls are handed to the client (the dispatch
    boundary this process directly observes), ``TOOL_RESULT`` when the
    client posts the results back, hash-bound to their calls —
    structured calls only; the module docstring states the text-mode
    visibility limit. Works on
    every engine level, because the recording boundary is the endpoint
    itself, not the engine.

    ``api_key``, when given, requires ``Authorization: Bearer <key>`` on
    every request — the serve-side answer to the level-2 exposure caveat
    in SECURITY.md.
    """
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse, StreamingResponse

    if api_key is not None and not api_key:
        raise ValueError("api_key must be a non-empty string when given")

    deps: _Deps | None = (
        _Deps(chat_fn=chat_fn, models_fn=models_fn)
        if chat_fn is not None and models_fn is not None
        else None
    )

    app = FastAPI(title="Palimpsests", docs_url=None, redoc_url=None)

    # An engine that cannot be reached is not a bug in this process, and
    # a traceback is the wrong way to say so: a clean-room run of the
    # serve answered GET /v1/models with a 500 because Ollama was not
    # running, which tells an operator nothing and tells a client to
    # retry a broken server. Map the engine's own vocabulary onto the
    # OpenAI error shape instead, so a compatible client surfaces the
    # sentence rather than choking on it.
    #
    # Scope, stated rather than implied: this covers failures raised
    # before a response starts. A stream that dies mid-body cannot be
    # given a status it has already sent — that case ends the SSE and is
    # visible in the chain, not here.
    from palimpsests.providers.errors import (
        EngineError,
        EngineUnavailable,
        ModelNotFound,
    )

    @app.exception_handler(EngineError)
    async def _engine_error(request, exc):
        if isinstance(exc, EngineUnavailable):
            status, etype, code = 503, "server_error", "engine_unavailable"
        elif isinstance(exc, ModelNotFound):
            status, etype, code = 404, "invalid_request_error", "model_not_found"
        else:
            status, etype, code = 502, "server_error", "engine_error"
        return JSONResponse(
            status_code=status,
            content={"error": {"message": str(exc), "type": etype, "code": code}},
        )

    if api_key is not None:
        import hmac

        # Bearer auth on every endpoint. Constant-time compare; the 401
        # body follows the OpenAI error shape so compatible clients
        # surface it instead of choking on it. This is the level-2
        # exposure mitigation from SECURITY.md, applied to serve.
        @app.middleware("http")
        async def _require_bearer(request, call_next):
            supplied = request.headers.get("authorization", "")
            expected = f"Bearer {api_key}"
            if not hmac.compare_digest(supplied, expected):
                if (
                    request.url.path.startswith("/v1/pala/hooks/")
                    and supplied.strip() in ("", "Bearer")
                ):
                    # The one refusal worth naming in our own log. An agent's
                    # HTTP hook that names an environment variable in its
                    # header but not in `allowedEnvVars` sends an empty
                    # bearer — silently, and since a hook never blocks the
                    # agent, nothing on that side shows every report being
                    # refused. Measured on Claude Code 2.1.288.
                    import logging

                    event = tool = "?"
                    try:  # metadata only — never the tool's input or output
                        hook = _json_loads(await request.body())
                        event = str(hook.get("hook_event_name", "?"))
                        tool = str(hook.get("tool_name", "?"))
                    except (ValueError, AttributeError, RecursionError):
                        pass
                    logging.getLogger("palimpsests.serve").warning(
                        "hook report refused: empty bearer on %s (event %s, tool %s, "
                        "id %s) — if the agent's hook header uses "
                        "$PALIMPSESTS_SERVE_API_KEY, list that variable in the "
                        "hook's allowedEnvVars",
                        request.url.path, event, tool,
                        str(hook.get("tool_use_id", "?")) if event != "?" else "?",
                    )
                return JSONResponse(
                    status_code=401,
                    content={
                        "error": {
                            "message": "Incorrect API key provided.",
                            "type": "invalid_request_error",
                            "code": "invalid_api_key",
                        }
                    },
                )
            return await call_next(request)

    # R1 — what reached this serve, per ingestion route. A client whose
    # reports are refused, or never sent, looks normal from its own side:
    # a hook never blocks the agent, and a plugin logs the failure and
    # lets the tool run. These counters make that visible to the operator
    # (GET /v1/pala/status) without writing anything to the chain.
    # Registered after the bearer check, so it is the outer middleware and
    # sees that check's refusals too. Counts requests, not records.
    import threading
    from fastapi import Depends, Request
    from palimpsests.server.dry_run import DryAudit, is_dry_run

    ingest_routes = (
        "/v1/pala/hooks/claude", "/v1/pala/hooks/codex", "/v1/pala/events", "/v1/traces",
    )
    ingest_stats = {
        route: {
            "accepted": 0,
            "refused": {"empty_bearer": 0, "wrong_bearer": 0},
            "rejected": 0,
            "dry_run": 0,
            "last_accepted_ns": None,
            "last_refused_ns": None,
        }
        for route in ingest_routes
    }
    stats_lock = threading.Lock()
    # Routes whose first refusal of this run is already on the chain (r9).
    refusal_on_chain: set[str] = set()
    rejection_on_chain: set[str] = set()
    # Rejected reports, per route. Apart from the status's "rejected", which
    # counts requests and so includes a rejected dry run: a dry run is a
    # check, not a report, and nothing about it is ever written.
    rejected_reports: dict[str, int] = {}
    # route -> the counts its last record carried, so the stop says more
    # only where there is more to say
    last_recorded: dict[str, tuple[int, int, int, int]] = {}

    def _record_refusals(route: str) -> None:
        """Put a route's refusal counts on the chain (profile r9, kind 14).

        The counters above live in this process's memory: a serve that is
        stopped takes them with it, and a client that was turned away for
        the whole run leaves a chain that looks merely quiet. Metadata
        only: the route and four counts, nothing of a request that did not
        get in.
        """
        if audit is None:
            return
        with stats_lock:
            entry = ingest_stats[route]
            empty, wrong = entry["refused"]["empty_bearer"], entry["refused"]["wrong_bearer"]
            accepted, rejected = entry["accepted"], rejected_reports.get(route, 0)
        if empty + wrong + rejected:
            try:
                audit.reports_refused(
                    route, empty=empty, wrong=wrong, accepted=accepted, rejected=rejected
                )
                last_recorded[route] = (empty, wrong, accepted, rejected)
            except (ValueError, OSError):
                # The chain is closed (a request that arrived as the serve
                # stopped) or the disk refused the write. The refusal has
                # been answered and counted; failing to note it must not
                # turn a 401 into a 500.
                pass

    @app.middleware("http")
    async def _count_ingest(request, call_next):
        entry = ingest_stats.get(request.url.path)
        if entry is None or request.method != "POST":
            return await call_next(request)
        try:
            response = await call_next(request)
        except Exception:
            # A report that broke the handler did not get in either. It is
            # counted and noted like any other rejection, and the error
            # goes on to be answered as the 500 it is.
            with stats_lock:
                entry["rejected"] += 1
                first = False
                if not is_dry_run(request):
                    rejected_reports[request.url.path] = (
                        rejected_reports.get(request.url.path, 0) + 1)
                    first = request.url.path not in rejection_on_chain
                    rejection_on_chain.add(request.url.path)
            if first:
                _record_refusals(request.url.path)
            raise
        now = time.time_ns()
        first_refusal = first_rejection = False
        with stats_lock:
            if response.status_code == 401:
                supplied = request.headers.get("authorization", "").strip()
                reason = "empty_bearer" if supplied in ("", "Bearer") else "wrong_bearer"
                entry["refused"][reason] += 1
                entry["last_refused_ns"] = now
                # The first refusal on a route goes onto the chain at once,
                # so it is there even if this process is then killed; the
                # rest are summed up when the serve stops. A bounded
                # number of records per route per run: a stranger hammering
                # the port cannot grow the chain.
                if request.url.path not in refusal_on_chain:
                    refusal_on_chain.add(request.url.path)
                    first_refusal = True
            elif 200 <= response.status_code < 300:
                if is_dry_run(request):
                    entry["dry_run"] += 1  # a check, not a report: nothing was recorded
                else:
                    entry["accepted"] += 1
                    entry["last_accepted_ns"] = now
            else:
                entry["rejected"] += 1
                # Like the first refusal: on the chain at once, the rest at
                # the stop. A report that was read and rejected is a report
                # whose events are not on the chain.
                if not is_dry_run(request):
                    rejected_reports[request.url.path] = (
                        rejected_reports.get(request.url.path, 0) + 1)
                    if request.url.path not in rejection_on_chain:
                        rejection_on_chain.add(request.url.path)
                        first_rejection = True
        if first_rejection and audit is not None:
            import logging

            _record_refusals(request.url.path)
            logging.getLogger("palimpsests.serve").warning(
                "a report to %s was read and rejected (HTTP %s) — recorded on the "
                "audit chain; further rejections on this route are counted and "
                "summed up when the serve stops (GET /v1/pala/status shows them now)",
                request.url.path, response.status_code,
            )
        if first_refusal and audit is not None:
            import logging

            _record_refusals(request.url.path)
            logging.getLogger("palimpsests.serve").warning(
                "a report to %s was refused by the key check — recorded on the audit "
                "chain; further refusals on this route are counted and summed up "
                "when the serve stops (GET /v1/pala/status shows them now)",
                request.url.path,
            )
        return response

    # Dispatched tool calls awaiting results: id -> the TOOL_CALL's
    # (seq, hash, source), so a later request's results bind to their
    # calls — and so a result carries the same evidence-quality mark the
    # call did. A pair whose halves disagree about their own provenance
    # would be a reader's problem forever.
    pending: dict[str, tuple[int, bytes, int]] = {}

    if audit is not None:
        def _cancel_pending() -> None:
            """Close the dispatched calls this process can speak for.

            A call parsed from the wire belongs to a conversation this
            serve carried: when the serve stops, that conversation is
            over and the call is abandoned, which is what ``cancelled``
            means (profile section 3.1).

            A call a client reported, or one derived from its telemetry,
            runs in another process. This serve stopping says nothing
            about it: the tool may be running still, and may finish. No
            result is written for it. The call stays in the chain as a
            call with no result, which is all this process knows.
            """
            import logging
            from palimpsests.audit.pala_writer import (
                OUTCOME_CANCELLED,
                SOURCE_PARSED_FROM_WIRE,
            )

            if not pending:
                return
            left_open = 0
            for seq, call_hash, source in pending.values():
                if source != SOURCE_PARSED_FROM_WIRE:
                    left_open += 1
                    continue
                audit.tool_result(
                    seq, call_hash, OUTCOME_CANCELLED, None, None, source=source
                )
            pending.clear()
            if left_open:
                logging.getLogger("palimpsests.serve").warning(
                    "%d call(s) a client reported had no result when the serve "
                    "stopped; no result is recorded for them",
                    left_open,
                )

        refusals_summed = False

        def _sum_up_refusals() -> None:
            """One closing record per route that turned away more than it has
            already said — the counts as they stand when the serve stops."""
            nonlocal refusals_summed
            if refusals_summed:
                return
            refusals_summed = True
            for route in ingest_routes:
                with stats_lock:
                    entry = ingest_stats[route]
                    now = (entry["refused"]["empty_bearer"], entry["refused"]["wrong_bearer"],
                           entry["accepted"], rejected_reports.get(route, 0))
                # say more only if there is more to say than the last record
                # this route got
                if (route in refusal_on_chain or route in rejection_on_chain) and (
                    now != last_recorded.get(route)
                ):
                    _record_refusals(route)

        def _on_stop() -> None:
            _cancel_pending()
            _sum_up_refusals()

        app.router.on_shutdown.append(_on_stop)
        app.state.cancel_pending = _on_stop

    def _deps() -> _Deps:
        nonlocal deps
        if deps is None:
            deps = _default_deps()
        return deps

    @app.get("/v1/models")
    def models():
        data = [
            {"id": name, "object": "model", "owned_by": "palimpsests"}
            for name in _deps().models_fn()
        ]
        return {"object": "list", "data": data}

    @app.post("/v1/chat/completions")
    def chat_completions(body: dict):
        model = body.get("model")
        messages = body.get("messages")
        if not model or not isinstance(messages, list) or not messages:
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "message": "'model' and a non-empty 'messages' list are required",
                        "type": "invalid_request_error",
                    }
                },
            )
        stream = bool(body.get("stream", False))
        completion_id = f"chatcmpl-{uuid.uuid4().hex[:24]}"
        created = int(time.time())

        tools = body.get("tools") or []
        outgoing = list(messages)
        if tools:
            outgoing = [tools_system_message(tools), *outgoing]
        if audit is not None:
            _record_tool_results(audit, messages, pending)

        chunks = _deps().chat_fn(
            model=model,
            messages=outgoing,
            context_size=int(body.get("max_context") or 8192),
        )

        if tools:
            text_parts: list[str] = []
            finish = "stop"
            p_tok = c_tok = None
            for c in chunks:
                if c.delta:
                    text_parts.append(c.delta)
                if c.done:
                    if c.finish_reason:
                        finish = c.finish_reason
                    p_tok, c_tok = c.prompt_tokens, c.completion_tokens
            calls, remaining = parse_tool_calls("".join(text_parts))
            if not calls and audit is not None and not _structured_traffic(messages):
                from palimpsests.audit.pala_writer import (
                    canonical_tool_names_digest,
                )

                names = [
                    (t.get("function") or {}).get("name", "")
                    for t in tools
                    if isinstance(t, dict)
                ]
                audit.tools_offered_no_call(
                    len(names), canonical_tool_names_digest(names), None
                )
            if calls and audit is not None:
                for pc in calls:
                    from palimpsests.audit.pala_writer import (
                        SOURCE_PARSED_FROM_WIRE,
                    )

                    seq, rh = audit.tool_called(
                        pc.name,
                        _args_digest(pc.arguments),
                        None,
                    )
                    pending[pc.id] = (seq, rh, SOURCE_PARSED_FROM_WIRE)
            if stream:
                return StreamingResponse(
                    _sse_prebuilt(
                        completion_id=completion_id,
                        created=created,
                        model=model,
                        content=remaining if not calls else None,
                        tool_calls=[pc.as_openai() for pc in calls] or None,
                        finish="tool_calls" if calls else finish,
                    ),
                    media_type="text/event-stream",
                )
            message: dict = {"role": "assistant"}
            if calls:
                message["content"] = remaining or None
                message["tool_calls"] = [pc.as_openai() for pc in calls]
                finish = "tool_calls"
            else:
                message["content"] = remaining
            return {
                "id": completion_id,
                "object": "chat.completion",
                "created": created,
                "model": model,
                "choices": [
                    {"index": 0, "message": message, "finish_reason": finish}
                ],
                "usage": _usage(p_tok, c_tok),
            }

        if stream:
            return StreamingResponse(
                _sse(chunks, completion_id=completion_id, created=created, model=model),
                media_type="text/event-stream",
            )

        text_parts: list[str] = []
        finish = "stop"
        p_tok = c_tok = None
        for c in chunks:
            if c.delta:
                text_parts.append(c.delta)
            if c.done:
                if c.finish_reason:
                    finish = c.finish_reason
                p_tok, c_tok = c.prompt_tokens, c.completion_tokens
        return {
            "id": completion_id,
            "object": "chat.completion",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "".join(text_parts)},
                    "finish_reason": finish,
                }
            ],
            "usage": _usage(p_tok, c_tok),
        }

    if audit is not None:
        from palimpsests.server.agent_hooks import HookIngest

        hooks = HookIngest(audit, pending)
        codex_hooks = HookIngest(audit, pending, client="codex")
    else:
        hooks = codex_hooks = None

    @app.get("/v1/pala/status")
    def pala_status():
        """What reached this serve, and the chain it writes (R1).

        Per ingestion route: requests accepted, refused by the bearer check
        (an empty bearer apart from a wrong one) and rejected otherwise, with
        the time of the last of each. With the pending calls and the chain's
        length and head, an operator can tell "nothing was sent" from "it
        was sent and refused" from "it arrived" — the three cases a client
        shows identically. Behind the same bearer as every route; reads
        state, writes nothing. The shape is ``pala-serve-status/1``,
        public and open to added keys (``docs/SERVE-SURFACE.md``).
        """
        with stats_lock:
            ingest = {
                route: {**e, "refused": dict(e["refused"])}
                for route, e in ingest_stats.items()
            }
        chain = None
        if audit is not None:
            chain = {
                "records": audit.writer.seq,
                "head": audit.writer.head_hex,
                # When a record this serve wrote is on stable storage:
                # record, group:<seconds> or os (docs/WRITER-SURFACE.md §4).
                "durability": str(getattr(audit.writer, "durability", "unknown")),
                # The file being written: the chain's first file until it is
                # cut, then the current segment.
                "segment": os.path.basename(str(getattr(audit.writer, "path", ""))) or None,
                # The thresholds the chain is cut at, and the retention
                # declared for closed segments; null when it is not cut.
                "rotation": _rotation_status(getattr(audit, "rotation", None)),
                # plain or keyed (inference profile r10, section 12), and
                # for keyed the key_id in use and where the keys are kept.
                "payload_digest": _payload_digest_status(audit),
            }
        return {
            "format": "pala-serve-status/1",
            "auth_required": api_key is not None,
            "ingest": ingest,
            "pending_calls": len(pending),
            "chain": chain,
        }

    async def _report_body(request):
        """The body of a report, read here rather than by the framework.

        A framework's parser returns one value for an object that repeats
        a key, and the repetition is gone. Read with ``loads``, such an
        object stays marked: at the level of the report itself it is
        refused, and inside a tool's arguments or result it is recorded
        without a digest (inference profile §11).
        """
        try:
            return _json_loads(await request.body())
        except RecursionError:
            message = "the body is nested too deeply to read"
        except ValueError as e:  # not JSON, or not UTF-8
            message = f"the body is not JSON: {e}"
        return JSONResponse(
            status_code=400,
            content={"error": {"message": message, "type": "invalid_request_error"}},
        )

    _report_body.__annotations__["request"] = Request
    report_body = Depends(_report_body)

    def _dry_form() -> str:
        """The form of payload digest a real report would be written with."""
        writer = getattr(audit, "writer", None)
        return getattr(writer, "payload_digest_mode", "plain")

    def _dry_hook(body: dict, client: str):
        """The hook route's real handling, against nothing: see dry_run."""
        from palimpsests.server.agent_hooks import HookIngest

        dry = DryAudit(_dry_form())
        status, reply = HookIngest(dry, dict(pending), client=client).handle(body)
        return JSONResponse(
            status_code=status,
            content={"dry_run": True, "would_record": dry.would_record, "reply": reply},
        )

    def claude_hook(request, body=report_body):
        """Agent tool hooks in the Claude schema (Claude Code HTTP hooks).

        See ``palimpsests.server.agent_hooks``. Every reply the agent sees
        carries no decision, so the tool always proceeds.
        """
        if hooks is None:
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "message": "no audit chain configured on this server",
                        "type": "server_error",
                    }
                },
            )
        if isinstance(body, JSONResponse):
            return body
        if is_dry_run(request):
            return _dry_hook(body, "claude")
        status, reply = hooks.handle(body)
        return JSONResponse(status_code=status, content=reply)

    def codex_hook(request, body=report_body):
        """Agent tool hooks from Codex, forwarded by its command hook.

        Same schema as Claude Code; different outcome rule — Codex has no
        failure event, so its results record ``unobserved`` (r6). Codex
        runs only command hooks, so ``integrations/agent-hooks/
        palimpsests_hook.py`` forwards the event here.
        """
        if codex_hooks is None:
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "message": "no audit chain configured on this server",
                        "type": "server_error",
                    }
                },
            )
        if isinstance(body, JSONResponse):
            return body
        if is_dry_run(request):
            return _dry_hook(body, "codex")
        status, reply = codex_hooks.handle(body)
        return JSONResponse(status_code=status, content=reply)

    # The handlers take the Request to read the dry-run header; its
    # annotation is set as the class itself, for the reason given at the
    # traces route below.
    for _handler, _path in ((claude_hook, "/v1/pala/hooks/claude"),
                            (codex_hook, "/v1/pala/hooks/codex")):
        _handler.__annotations__["request"] = Request
        app.post(_path)(_handler)

    if audit is not None:
        from palimpsests.server.otel_traces import TraceIngest

        traces_ingest = TraceIngest(audit)
    else:
        traces_ingest = None

    from fastapi.responses import Response

    async def otlp_traces(request):
        """OTLP/HTTP trace export — the GenAI tool spans, onto the chain.

        See ``palimpsests.server.otel_traces``. Only ``execute_tool`` spans
        are recorded, one call/result pair each, marked
        ``reported-by-client``; the rest of the trace is accepted and not
        kept — this is not a trace backend. JSON and protobuf, optionally
        gzip; the reply uses the request's encoding, and reports dropped
        tool spans as OTLP ``partialSuccess`` rather than as an error, so an
        exporter does not retry what will never be recorded.
        """
        from palimpsests.server.otel_traces import OtlpUnavailable, decode_otlp

        if traces_ingest is None:
            return JSONResponse(
                status_code=503,
                content={"error": {"message": "no audit chain configured on this server",
                                   "type": "server_error"}},
            )
        ctype = request.headers.get("content-type", "")
        try:
            batch = decode_otlp(
                await request.body(), ctype, request.headers.get("content-encoding")
            )
        except OtlpUnavailable as e:
            return JSONResponse(status_code=415, content={"error": {"message": str(e)}})
        except ValueError as e:
            status = 415 if "Content-Type" in str(e) else 400
            return JSONResponse(status_code=status, content={"error": {"message": str(e)}})
        if is_dry_run(request):
            from palimpsests.server.otel_traces import TraceIngest

            dry = DryAudit(_dry_form())
            TraceIngest(dry).record(batch)
            return {"dry_run": True, "would_record": dry.would_record,
                    "dropped_spans": batch.dropped, "dropped_reason": batch.dropped_reason}
        traces_ingest.record(batch)
        if ctype.split(";")[0].strip().lower() == "application/x-protobuf":
            from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
                ExportTraceServiceResponse,
            )

            reply = ExportTraceServiceResponse()
            if batch.dropped:
                reply.partial_success.rejected_spans = batch.dropped
                reply.partial_success.error_message = batch.dropped_reason or ""
            return Response(reply.SerializeToString(), media_type="application/x-protobuf")
        if batch.dropped:
            return {"partialSuccess": {"rejectedSpans": str(batch.dropped),
                                       "errorMessage": batch.dropped_reason}}
        return {}

    # The raw body is what OTLP needs, so the handler takes the Request. Its
    # annotation is set here, as the class itself: this module defers
    # annotations to strings and imports FastAPI only inside create_app, so a
    # written ``request: Request`` would not resolve, and FastAPI would read
    # ``request`` as a body field and answer 422.
    otlp_traces.__annotations__["request"] = Request
    app.post("/v1/traces")(otlp_traces)

    def ingest_events(request, body=report_body):
        """Client-reported tool events, onto the same chain (r5).

        The constructive half of the visibility limit: each reported
        call and result lands as a kind 8/9 record carrying
        ``EVT_SOURCE = reported-by-client`` — never to be confused with
        events parsed from the wire this process mediated. Append-only
        honesty: events are processed in order and each write is final,
        so a batch with a bad entry returns per-event errors alongside
        the results that did land — there is no unwriting. Reported
        results bind to reported calls through the same pending map the
        wire path uses; a reported call left unresolved at shutdown is
        cancelled like a wire one.
        """
        if audit is None:
            return JSONResponse(
                status_code=503,
                content={
                    "error": {
                        "message": "no audit chain configured on this server",
                        "type": "server_error",
                    }
                },
            )
        if isinstance(body, JSONResponse):
            return body
        if not isinstance(body, dict) or isinstance(body, DuplicateKeys):
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "message": "the body must be one JSON object with no key twice",
                        "type": "invalid_request_error",
                    }
                },
            )
        events = body.get("events")
        if not isinstance(events, list) or not events:
            return JSONResponse(
                status_code=400,
                content={
                    "error": {
                        "message": "'events' must be a non-empty list",
                        "type": "invalid_request_error",
                    }
                },
            )
        from hashlib import sha256
        from palimpsests.audit.pala_writer import (
            OUTCOME_CANCELLED,
            OUTCOME_ERROR,
            OUTCOME_OK,
            OUTCOME_TIMEOUT,
            OUTCOME_UNOBSERVED,
            SOURCE_REPORTED_BY_CLIENT,
            _tool_payload_digest,
        )

        outcomes = {
            "ok": OUTCOME_OK,
            "error": OUTCOME_ERROR,
            "timeout": OUTCOME_TIMEOUT,
            "cancelled": OUTCOME_CANCELLED,
            "unobserved": OUTCOME_UNOBSERVED,
        }
        dry = DryAudit(_dry_form()) if is_dry_run(request) else None
        # On a dry run the same loop runs against a recorder that writes
        # nothing and a copy of the pending calls.
        audit_, pending_ = (dry, dict(pending)) if dry is not None else (audit, pending)
        results: list[dict] = []
        for ev in events:
            if not isinstance(ev, dict):
                results.append({"error": "event must be an object"})
                continue
            if isinstance(ev, DuplicateKeys):
                # two "id" or two "name": which call this is depends on the reader
                results.append({"error": "invalid event: it repeats a key and reads two ways"})
                continue
            etype = ev.get("type")
            try:
                if etype == "tool_call":
                    call_id = str(ev["id"])
                    name = str(ev["name"])
                    if "args_digest" in ev:
                        digest = bytes.fromhex(ev["args_digest"])
                    elif "arguments" in ev:
                        digest = _args_digest(ev["arguments"])
                    else:
                        digest = None
                    seq, rh = audit_.tool_called(
                        name, digest, None, source=SOURCE_REPORTED_BY_CLIENT
                    )
                    pending_[call_id] = (seq, rh, SOURCE_REPORTED_BY_CLIENT)
                    results.append(
                        {"id": call_id, "seq": seq, "record_hash": rh.hex()}
                    )
                elif etype == "tool_result":
                    call_id = str(ev["call_id"])
                    # Read, not taken: the call leaves `pending` only once
                    # its result is written, so an event refused below
                    # (an unknown outcome, a digest that is not hex) leaves
                    # the call open for a corrected report.
                    ref = pending_.get(call_id)
                    if ref is None:
                        results.append({"id": call_id, "error": "unknown call_id"})
                        continue
                    # A client that does not state an outcome has not stated
                    # success: absent means "unobserved" (profile r6 §3.1),
                    # not "ok".
                    outcome = outcomes.get(str(ev.get("outcome", "unobserved")))
                    if outcome is None:
                        results.append({"id": call_id, "error": "unknown outcome"})
                        continue
                    if "result_digest" in ev:
                        digest = bytes.fromhex(ev["result_digest"])
                    elif "content" in ev:
                        content = ev["content"]
                        if isinstance(content, str):
                            # Text is digested as its UTF-8 bytes: what every
                            # shipped integration sends, and what a checker
                            # reproduces from the text alone.
                            digest = sha256(content.encode("utf-8")).digest()
                        else:
                            # Any other JSON value has one canonical form
                            # (profile section 11), as arguments do; one
                            # with none is recorded without a digest.
                            digest = _tool_payload_digest(content)
                    else:
                        digest = None
                    rh = audit_.tool_result(
                        ref[0], ref[1], outcome, digest, None, source=ref[2],
                    )
                    del pending_[call_id]
                    results.append({"id": call_id, "record_hash": rh.hex()})
                else:
                    results.append({"error": f"unknown event type: {etype!r}"})
            except (KeyError, ValueError, TypeError) as exc:
                results.append({"error": f"invalid event: {exc}"})
        if dry is not None:
            # No seq and no record hash: nothing was written to refer to.
            shown = [{k: v for k, v in r.items() if k not in ("seq", "record_hash")}
                     for r in results]
            return {"dry_run": True, "would_record": dry.would_record, "results": shown}
        return {"results": results}

    ingest_events.__annotations__["request"] = Request
    app.post("/v1/pala/events")(ingest_events)

    return app


def _structured_traffic(messages: list) -> bool:
    """True if the request already shows a structured tool loop."""
    for m in messages:
        if not isinstance(m, dict):
            continue
        if m.get("role") == "tool" or m.get("tool_calls"):
            return True
    return False


def _usage(prompt_tokens: int | None, completion_tokens: int | None) -> dict:
    """OpenAI usage block; zeros where the engine reported nothing."""
    p, c = prompt_tokens or 0, completion_tokens or 0
    return {"prompt_tokens": p, "completion_tokens": c, "total_tokens": p + c}


def _sse(
    chunks: Iterator[ChatChunk], *, completion_id: str, created: int, model: str
) -> Iterator[str]:
    """Render engine chunks as OpenAI chat.completion.chunk SSE events."""

    def event(delta: dict, finish: str | None) -> str:
        payload = {
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        }
        return f"data: {json.dumps(payload)}\n\n"

    yield event({"role": "assistant"}, None)
    for c in chunks:
        if c.delta:
            yield event({"content": c.delta}, None)
        if c.done:
            yield event({}, c.finish_reason or "stop")
    yield "data: [DONE]\n\n"


def _args_digest(arguments: dict) -> bytes | None:
    from palimpsests.audit.pala_writer import _tool_payload_digest

    return _tool_payload_digest(arguments)


def _record_tool_results(audit, messages: list, pending: dict) -> None:
    """Bind incoming role:"tool" messages to their recorded calls.

    Outcome 4, ``unobserved`` (profile r6 §3.1): a ``role: tool`` message is
    a string the client sends back — it may hold the tool's output or its
    error message, and nothing on the wire says which. This vantage sees a
    return and cannot see a failure, so it records exactly that. Records
    written before r6 said ``ok`` here, which the profile defines as a
    return, never a success.
    """
    from hashlib import sha256
    from palimpsests.audit.pala_writer import OUTCOME_UNOBSERVED

    for m in messages:
        if not isinstance(m, dict) or m.get("role") != "tool":
            continue
        ref = pending.pop(m.get("tool_call_id"), None)
        if ref is None:
            continue
        content = str(m.get("content", ""))
        audit.tool_result(
            ref[0], ref[1], OUTCOME_UNOBSERVED,
            sha256(content.encode("utf-8")).digest(), None, source=ref[2],
        )


def _sse_prebuilt(
    *,
    completion_id: str,
    created: int,
    model: str,
    content: str | None,
    tool_calls: list | None,
    finish: str,
) -> Iterator[str]:
    """Replay an already-assembled completion as OpenAI SSE chunks."""

    def event(delta: dict, fin: str | None) -> str:
        payload = {
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": fin}],
        }
        return f"data: {json.dumps(payload)}\n\n"

    yield event({"role": "assistant"}, None)
    if tool_calls:
        indexed = [{"index": i, **tc} for i, tc in enumerate(tool_calls)]
        yield event({"tool_calls": indexed}, None)
    elif content:
        yield event({"content": content}, None)
    yield event({}, finish)
    yield "data: [DONE]\n\n"


#: The serve's durability policy: record (default), group, group:<seconds>, os.
DURABILITY_VAR = "PALIMPSESTS_AUDIT_DURABILITY"


def _threshold(value: float) -> str:
    """A rotation threshold as the start-up line prints it: every digit.

    ``16MiB`` is 16777216 bytes and is printed so, not as ``1.67772e+07`` —
    an operator compares this line with what they set.
    """
    return str(int(value)) if float(value).is_integer() else f"{value:g}"


def _payload_digest_status(audit) -> dict:
    """The form of payload digest the serve writes, as the status route states it.

    The ``key_id`` of the key of the segment being written and the
    directory the keys are in — never a key.
    """
    writer = audit.writer
    mode = getattr(writer, "payload_digest_mode", "plain")
    if mode != "keyed":
        return {"mode": mode}
    store = getattr(audit, "payload_keys", None)
    return {
        "mode": mode,
        "key_id": writer.payload_key_id(),
        "keys": str(store.directory) if store is not None else None,
    }


def _rotation_status(policy) -> dict | None:
    """A rotation policy as the status route states it, or ``None``."""
    if policy is None:
        return None
    stated = {
        "max_bytes": policy.max_bytes,
        "max_records": policy.max_records,
        "max_age_s": policy.max_age_s,
        "retention_s": policy.retention_s,
    }
    return {k: v for k, v in stated.items() if v is not None}


class ServeChainUnavailable(RuntimeError):
    """The serve cannot open its own audit chain, and so does not start."""


def default_manifest_path() -> str:
    """Where the manifest of the serve's segments is, once the chain is cut."""
    from palimpsests.core import default_config_dir

    return str(default_config_dir() / "serve.pala.segments.json")


def default_audit():
    """The endpoint's own PALA-1 chain at ``<config>/serve.pala``.

    Raises :class:`ServeChainUnavailable` rather than returning ``None``.
    It used to swallow every failure and return ``None``, and the serve
    then ran without its record — announced by one entry point, silent
    in the other. With a writer lock on the chain that would have turned
    a second serve on the same config directory into a serve with no
    audit at all. A serve whose chain cannot be opened does not start,
    and says why.
    """
    from palimpsests.audit.pala_writer import ChainLocked, Durability, PalaWriter
    from palimpsests.core import default_config_dir
    from palimpsests.providers.native.audit import NativeAudit

    # Every record on stable storage before the call that wrote it returns,
    # unless the operator says otherwise — and says it in a way that is
    # visible afterwards: the status route and `palimpsests doctor` report
    # the policy in force. A value that cannot be read stops the serve; a
    # typo must not quietly become the weaker setting.
    spelled = os.environ.get(DURABILITY_VAR) or "record"
    try:
        durability = Durability.parse(spelled)
    except ValueError as exc:
        raise ServeChainUnavailable(
            f"{DURABILITY_VAR}={spelled!r} is not a durability policy ({exc}); "
            "use record, group, group:<seconds> or os"
        ) from exc

    # Whether the chain is cut into segments as it grows, and the retention
    # declared for the closed ones. Read like the durability policy: a
    # value that cannot be read stops the serve.
    from palimpsests.server.chain_config import (
        default_payload_keys_dir,
        live_chain_path,
        payload_keys_from_env,
        rotation_from_env,
    )

    try:
        rotation = rotation_from_env(os.environ)
    except ValueError as exc:
        raise ServeChainUnavailable(str(exc)) from exc

    base = default_config_dir() / "serve.pala"
    # The digests of tool arguments and results are keyed unless the
    # operator asks for the unkeyed form; the keys live in a directory of
    # their own, never the chain's.
    try:
        payload_keys = payload_keys_from_env(
            os.environ, base.parent, default_payload_keys_dir())
    except ValueError as exc:
        raise ServeChainUnavailable(str(exc)) from exc
    try:
        # A chain that was ever cut is continued at its live segment,
        # whatever the policy is now: the first file is a closed segment,
        # and appending to it would fork the chain.
        path = live_chain_path(base)
    except ValueError as exc:
        raise ServeChainUnavailable(
            f"cannot tell which file of the serve's audit chain to continue: {exc}"
        ) from exc
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > 0:
            writer = PalaWriter.open_existing(path, rotation=rotation, durability=durability,
                                              payload_keys=payload_keys)
        else:
            writer = PalaWriter(path, rotation=rotation, durability=durability,
                                payload_keys=payload_keys)
    except ChainLocked as exc:
        raise ServeChainUnavailable(
            f"{exc}. A second serve needs a chain of its own: start it with "
            "PALIMPSESTS_CONFIG_DIR set to another directory."
        ) from exc
    except (OSError, ValueError) as exc:
        raise ServeChainUnavailable(
            f"cannot open the serve's audit chain at {path}: {exc}. "
            f"`palimpsests pala verify {path}` shows what is wrong with it; "
            "the serve does not start without its chain."
        ) from exc
    audit = NativeAudit(writer)
    audit.rotation = rotation  # for the status route and the startup line
    audit.payload_keys = payload_keys
    if payload_keys is not None:
        # A key destroyed by `pala payload-shred` whose KEY_SHRED was not
        # written - the command was stopped in between - is noted now.
        from palimpsests.audit.payload_keys import complete_pending_shreds

        complete_pending_shreds(writer, payload_keys)
    return audit


def main() -> None:
    """Console-script entry point: ``palimpsests-serve``."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Serve the OpenAI-compatible endpoint over the active engine."
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=11435)
    parser.add_argument(
        "--api-key",
        default=os.environ.get("PALIMPSESTS_SERVE_API_KEY") or None,
        help=(
            "require this bearer key on every request "
            "(default: $PALIMPSESTS_SERVE_API_KEY if set)"
        ),
    )
    parser.add_argument(
        "--print-opencode-config",
        action="store_true",
        help="print an opencode.json provider block for this endpoint and exit",
    )
    args = parser.parse_args()
    if args.print_opencode_config:
        print(_opencode_config(args.host, args.port, args.api_key))
        print(
            "# OpenCode also needs an auth.json entry for this provider id\n"
            "# (~/.local/share/opencode/auth.json):\n"
            '#   {"palimpsests": {"type": "api", "key": "'
            + (args.api_key or "sk-local")
            + '"}}\n'
            "# The key is checked by serve only when --api-key is set;\n"
            "# OpenCode requires the entry to exist either way.",
            file=sys.stderr,
        )
        return
    # Resolve the engine dependencies BEFORE anything else this function
    # does — before importing the server runtime, and well before binding
    # the port. They open the encrypted audit log, which refuses to
    # degrade silently when SQLCipher is absent (core.open_audit_log);
    # that refusal used to surface as a 500 on the first GET /v1/models,
    # minutes later, to a client that shows the user nothing. The
    # OpenCode traffic run hit exactly that: the serve announced itself,
    # then no model could be listed. The guidance the exception already
    # carries is worth reading, so print it here and exit.
    #
    # Ordering matters twice over: a misconfigured audit log is a
    # configuration error the operator can fix, while a missing uvicorn
    # is an install error with a different remedy — reporting the one
    # that is actually wrong means checking ours before importing theirs.
    # CI caught this: the coverage job installs the dev extra, which has
    # fastapi but not uvicorn, so the import raised before the preflight
    # could run.
    run_serve(args.host, args.port, args.api_key)


_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def run_serve(host: str, port: int, api_key: str | None) -> None:
    """Start the endpoint — the one start-up both entry points use.

    ``palimpsests-serve`` and ``palimpsests serve`` used to start the
    endpoint by two separate code paths, and only the first took a key: the
    subcommand had no ``--api-key`` and ignored ``PALIMPSESTS_SERVE_API_KEY``,
    so a serve started as the documentation described ran without
    authentication. Both now come here.

    Order: the engine's audit log (a misconfiguration the operator can fix),
    then the server runtime, then the chain; on the way out, dispatched calls
    that never came back are closed as ``cancelled`` and the chain is closed.
    """
    from palimpsests.audit import AuditIntegrityError

    try:
        _default_deps()
    except AuditIntegrityError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1) from e

    import uvicorn

    try:
        audit = default_audit()
    except ServeChainUnavailable as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1) from e
    policy = audit.writer.durability
    if policy.mode != "record":
        lost = (
            "the kernel decides when — typically up to half a minute"
            if policy.mode == "os"
            else f"up to {policy.max_delay_s:g} s"
        )
        print(
            f"warning: audit durability is '{policy}' ({DURABILITY_VAR}): a loss of "
            f"power can remove the last records written ({lost}) and leave a chain "
            "that still verifies; keep an anchor outside this host",
            file=sys.stderr,
        )
    digest = _payload_digest_status(audit)
    if digest["mode"] == "keyed":
        print(
            f"payload digests are keyed (key_id {digest['key_id']}); keys are kept in "
            f"{digest['keys']} — not with the chain, and not to be handed over with it",
            file=sys.stderr,
        )
    else:
        from palimpsests.server.chain_config import PAYLOAD_DIGEST_VAR

        print(
            f"warning: payload digests are unkeyed ({PAYLOAD_DIGEST_VAR}=plain): whoever "
            "holds the chain can confirm a guessed tool argument or result",
            file=sys.stderr,
        )
    rotation = _rotation_status(getattr(audit, "rotation", None))
    if rotation is not None:
        print(
            "audit chain is cut into segments at "
            + ", ".join(f"{k}={_threshold(v)}" for k, v in rotation.items()
                        if k != "retention_s")
            + (f"; declared retention {rotation['retention_s']} s"
               if "retention_s" in rotation else "; no retention declared")
            + f". Writing {os.path.basename(audit.writer.path)}; verify the set with "
            f"`palimpsests pala segment-verify {default_manifest_path()}`",
            file=sys.stderr,
        )
    if api_key is None and host not in _LOCAL_HOSTS:
        print(
            f"warning: serving on {host} without a key — anything that can reach "
            "this port can use the endpoint and write to its audit chain; pass "
            "--api-key or set PALIMPSESTS_SERVE_API_KEY",
            file=sys.stderr,
        )
    app = create_app(audit=audit, api_key=api_key)
    stop = _HeldStopSignals()
    try:
        uvicorn.run(app, host=host, port=port)
    finally:
        cancel = getattr(app.state, "cancel_pending", None)
        if cancel is not None:
            cancel()
        audit.writer.close()
        # The head to anchor is the head *after* the close: closing wrote one
        # more record (WRITER_CLOSE, profile r8), so a head read from
        # /v1/pala/status while the serve ran is one record short of this.
        print(
            f"audit chain closed: {audit.writer.seq} record(s), head "
            f"{audit.writer.head_hex}",
            file=sys.stderr,
        )
        stop.release()


class _HeldStopSignals:
    """Holds a request to terminate until the chain is closed.

    uvicorn shuts down on SIGTERM (and SIGBREAK on Windows), puts back the
    handlers it found and raises the signal again. With the default handler
    the process ends there, inside ``uvicorn.run``: the chain was left
    without ``WRITER_CLOSE``, and an orderly stop by a service manager read
    as a crash. While this is held, the signal uvicorn raises again is
    noted instead; ``release`` puts the earlier handlers back and raises it,
    so the process still ends the way the signal ends it.

    SIGINT is left alone: it raises ``KeyboardInterrupt``, which already
    passes through the ``finally`` that closes the chain.
    """

    def __init__(self) -> None:
        self._noted: list[int] = []
        self._previous: dict[int, object] = {}
        if threading.current_thread() is not threading.main_thread():
            return  # handlers can be set from the main thread only
        for name in ("SIGTERM", "SIGBREAK"):
            signum = getattr(signal, name, None)
            if signum is None:
                continue
            try:
                self._previous[signum] = signal.signal(signum, self._note)
            except (OSError, ValueError):
                continue

    def _note(self, signum: int, _frame: object) -> None:
        self._noted.append(signum)

    def release(self) -> None:
        for signum, handler in self._previous.items():
            try:
                signal.signal(signum, handler)  # type: ignore[arg-type]
            except (OSError, ValueError, TypeError):
                continue
        self._previous = {}
        if self._noted:
            signal.raise_signal(self._noted[0])


def _opencode_config(host: str, port: int, api_key: str | None) -> str:
    """The opencode.json provider block for this endpoint, as JSON text."""
    try:
        model_ids = list(_default_deps().models_fn())
    except Exception:
        model_ids = []
    if not model_ids:
        model_ids = ["MODEL_ID"]
    options: dict = {"baseURL": f"http://{host}:{port}/v1"}
    if api_key:
        options["apiKey"] = api_key
    return json.dumps(
        {
            "$schema": "https://opencode.ai/config.json",
            "provider": {
                "palimpsests": {
                    "npm": "@ai-sdk/openai-compatible",
                    "name": "Palimpsests (local, audited)",
                    "options": options,
                    "models": {m: {"name": m} for m in model_ids},
                }
            },
        },
        indent=2,
    )
