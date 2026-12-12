# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0

"""Command-line interface — a thin typer shell over ``core``.

Deliberately thin: every command resolves app state and delegates to a
``core`` function. All orchestration (registry, audit, context fitting)
lives in ``core`` so it is testable without going through argument
parsing, and so a downstream embedder can call the same functions
without a terminal.

Commands:
    palimpsests demo                an audited agent turn + verify, in seconds
    palimpsests serve               OpenAI-compatible endpoint over the engine
    palimpsests models              list models on the active engine
    palimpsests engine list         show known engines + active marker
    palimpsests engine use <id>     switch the active engine
    palimpsests chat <model>        one-shot chat (prompt via -m/stdin)
    palimpsests audit verify        check the audit log's hash chain
    palimpsests pala verify <file>  verify a PALA-1 stream (experimental)
    palimpsests pala export <file>  export a PALA-1 stream as JSONL (pala2json)
    palimpsests pala selftest       verify this build against the packaged vectors
    palimpsests pala bundle <file>  assemble the evidence bundle (records+proofs)
    palimpsests pala segment <file> split a chain into retention-ready segments
    palimpsests pala consistency <file> --first N   emit a prefix-consistency proof
    palimpsests pala consistency-verify <proof>     verify one against its roots
"""
from __future__ import annotations

import json
import os
import palimpsests
import struct
import sys
import typer
from dataclasses import asdict
from palimpsests.audit import AuditIntegrityError
from palimpsests.audit.anchors import (
    AnchorAttempt,
    AnchorSourceError,
    ChainedAnchorSource,
    FileAnchor,
    ManualAnchor,
)
from palimpsests.audit.export import export_jsonl
from palimpsests.audit.pala import (
    KNOWN_RECORD_TYPES,
    MalformedRecord,
    body_digest_of,
    iter_records,
    verify_headers,
)
from palimpsests.audit.pala.incremental import IncrementalVerifier
from palimpsests.core import (
    AUDIT_DB_NAME,
    AppContext,
    chat,
    default_config_dir,
    init_app,
    list_engines,
    list_models,
    open_audit_log,
    select_engine,
)
from palimpsests.demo import demo as demo_cmd
from palimpsests.providers import EngineError
from pathlib import Path

#: The core is frozen at v1.0; the profile revision is read, not written.
SPEC_VERSION = "v1.0"


def _versions() -> str:
    """One line: package, frozen core spec, and the profile revision.

    The profile revision is *read* from the packaged companion vectors
    (``profile_revision``), never written here as a constant: a constant
    goes stale the first time the profile gains a revision, and the one
    place that cannot go stale is the artefact that revision produced.
    The core spec version is a constant because the core is frozen —
    that is what "frozen" means.
    """
    try:
        from importlib.metadata import version as _dist_version

        pkg = _dist_version("palimpsests")
    except Exception:  # pragma: no cover - metadata missing in odd installs
        pkg = palimpsests.__version__
    profile = "unknown"
    try:
        from palimpsests.audit.pala import vectors as _vectors

        profile = _vectors.load("inference").get("profile_revision", "unknown")
    except Exception:  # pragma: no cover - the vectors ship in the wheel
        pass
    return f"palimpsests {pkg} · PALA-1 {SPEC_VERSION} (core, frozen) · inference {profile}"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(_versions())
        raise typer.Exit(code=0)


app = typer.Typer(
    name="palimpsests",
    help="A layered local-LLM inference engine.",
    no_args_is_help=True,
    add_completion=False,
)


@app.callback()
def _root(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Print package, core spec and profile versions, and exit.",
    ),
) -> None:
    """A layered local-LLM inference engine."""


engine_app = typer.Typer(help="Inspect and switch inference engines.", no_args_is_help=True)
app.add_typer(engine_app, name="engine")

audit_app = typer.Typer(help="Inspect and verify the audit log.", no_args_is_help=True)
app.add_typer(audit_app, name="audit")

pala_app = typer.Typer(
    help="Work with PALA-1 audit streams (experimental; the spec is a draft).",
    no_args_is_help=True,
)
app.add_typer(pala_app, name="pala")

app.command("demo")(demo_cmd)


@app.command("serve")
def serve_cmd(
    host: str = typer.Option("127.0.0.1", help="Address to bind (localhost by default)."),
    port: int = typer.Option(11435, help="Port to listen on."),
    api_key: str | None = typer.Option(
        None,
        "--api-key",
        envvar="PALIMPSESTS_SERVE_API_KEY",
        help="Require this bearer key on every request "
        "(default: $PALIMPSESTS_SERVE_API_KEY if set).",
    ),
) -> None:
    """Serve the OpenAI-compatible endpoint over the active engine.

    The same interface the ecosystem already speaks — point any client at
    this base URL — with the difference that everything the engine does is
    on the audit record. Requires the 'serve' extra:
    pip install 'palimpsests[serve]'. Starts exactly as ``palimpsests-serve``
    does, key included.
    """
    try:
        import uvicorn  # noqa: F401 — checked here for a clear message
        from palimpsests.server.openai_api import run_serve
    except ImportError as e:
        typer.secho(
            "error: the serve extra is not installed; "
            "run: pip install 'palimpsests[serve]'",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1) from e
    typer.secho(
        f"serving OpenAI-compatible endpoint on http://{host}:{port}  "
        f"(structured tool loops recorded to serve.pala; "
        f"{'bearer key required' if api_key else 'no key'})",
        fg=typer.colors.GREEN,
    )
    run_serve(host, port, api_key)


@app.command("doctor")
def doctor_cmd(
    integration: str = typer.Argument(
        ..., help="claude-code, codex, opencode, litellm, mcp or otel."
    ),
    url: str = typer.Option("http://127.0.0.1:11435", "--url", help="The serve's base URL."),
    api_key: str | None = typer.Option(
        None,
        "--api-key",
        envvar="PALIMPSESTS_SERVE_API_KEY",
        help="The serve's bearer key (default: $PALIMPSESTS_SERVE_API_KEY if set).",
    ),
    as_json: bool = typer.Option(False, "--json", help="Print the findings as JSON."),
) -> None:
    """Check that an integration's reports reach the serve.

    A client whose reports are refused, or never sent, looks normal from its
    own side. This asks the serve what arrived and what it refused, runs a
    dry run of the integration's route — the real key check and parsing,
    nothing written to the chain — and reads the client's configuration
    where it can. Exit code 1 if anything failed; warnings do not fail.
    """
    from palimpsests import doctor

    if integration not in doctor.ROUTES:
        typer.secho(
            f"error: unknown integration {integration!r}; one of "
            f"{', '.join(doctor.ROUTES)}",
            fg=typer.colors.RED, err=True,
        )
        raise typer.Exit(code=2)
    findings = doctor.diagnose(integration, url=url, api_key=api_key)
    if as_json:
        typer.echo(json.dumps(doctor.to_json(integration, findings), indent=2))
    else:
        marks = {doctor.OK: ("ok  ", typer.colors.GREEN),
                 doctor.WARN: ("warn", typer.colors.YELLOW),
                 doctor.FAIL: ("FAIL", typer.colors.RED)}
        for f in findings:
            mark, colour = marks[f.level]
            typer.secho(f"{mark}  {f.message}  [{f.code}]", fg=colour)
            if f.fix:
                typer.echo(f"      -> {f.fix}")
    raise typer.Exit(code=doctor.exit_code(findings))


def _ctx() -> AppContext:
    """Build the app context, turning engine errors into clean exits."""
    return init_app()


# ─── models ──────────────────────────────────────────────────────────────


@app.command("models")
def models_cmd() -> None:
    """List models available on the active engine."""
    ctx = _ctx()
    try:
        models = list_models(ctx)
    except EngineError as e:
        typer.secho(f"error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from e

    if not models:
        typer.echo("no models found on the active engine")
        return
    for m in models:
        size = f"{m.size_bytes / 1e9:.1f} GB" if m.size_bytes else "?"
        quant = m.quant or "?"
        typer.echo(f"{m.name}\t{size}\t{quant}")


# ─── engine ──────────────────────────────────────────────────────────────


@engine_app.command("list")
def engine_list_cmd() -> None:
    """Show known engines, their control level, and which is active."""
    ctx = _ctx()
    for engine_id, level, installed, active in list_engines(ctx):
        marker = "*" if active else " "
        state = "installed" if installed else "not installed"
        typer.echo(f"{marker} {engine_id}\tL{level}\t{state}")


@engine_app.command("use")
def engine_use_cmd(engine_id: str) -> None:
    """Switch the active engine."""
    ctx = _ctx()
    try:
        select_engine(ctx, engine_id)
    except KeyError as e:
        typer.secho(
            f"error: unknown engine {engine_id!r}", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(code=1) from e
    typer.secho(f"active engine is now {engine_id!r}", fg=typer.colors.GREEN)


# ─── audit ───────────────────────────────────────────────────────────────

# Exit codes are the contract for cron and CI, so they distinguish the
# three outcomes an operator must be able to act on differently. In
# particular a chain that verifies *without* its head anchor is not the
# same fact as a fully-verified one: wholesale replacement of the log
# would not have been detected, and reporting that as success would be
# the same silent over-claim the anchor exists to prevent.
EXIT_VERIFIED = 0
# The check was made and did not hold. The code says that and no more: a
# file cut short by a crash, a text file that was never a log and a log
# someone altered all exit 1, and nothing here can tell them apart — so the
# name does not pick one. It was called TAMPERED until 0.15, which stated a
# cause the tool cannot know; the number is unchanged.
EXIT_VIOLATION = 1
EXIT_PARTIAL = 2
EXIT_UNREADABLE = 3


def __getattr__(name: str):
    # The old name of exit code 1, for anything that imports it. It resolves
    # until 1.0 and says so; the number it names does not change.
    if name == "EXIT_TAMPERED":
        import warnings

        warnings.warn(
            "palimpsests.cli.EXIT_TAMPERED is deprecated since 0.15 and will be "
            "removed in 1.0; use EXIT_VIOLATION (the same value, 1)",
            DeprecationWarning,
            stacklevel=2,
        )
        return EXIT_VIOLATION
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


@audit_app.command("verify")
def audit_verify_cmd(
    json_out: bool = typer.Option(
        False, "--json", help="Emit the verification result as JSON."
    ),
    require_anchor: bool = typer.Option(
        False,
        "--require-anchor",
        help="Treat a missing head anchor as a failure rather than a partial pass.",
    ),
) -> None:
    """Verify the audit log's hash chain, and its head against the anchor.

    Read-only: verification never writes to the log or moves the anchor.

    Exit codes:

    \b
      0  verified   — chain intact and head matches the stored anchor
      1  VIOLATION  — the chain does not verify, or its head does not
                      match the stored anchor. Consistent with a row
                      altered, deleted or reordered, or the history
                      replaced; the check cannot say by what
      2  PARTIAL    — chain intact, but no head anchor was available, so
                      wholesale replacement would not have been detected
                      (use --require-anchor to treat this as failure)
      3  UNREADABLE — the log could not be opened in a trustworthy state
    """
    cfg = default_config_dir()
    db = cfg / AUDIT_DB_NAME
    if not db.exists():
        _fail(json_out, EXIT_UNREADABLE, f"no audit log at {db}")

    try:
        log = open_audit_log(cfg)
    except AuditIntegrityError as e:
        _fail(json_out, EXIT_UNREADABLE, str(e))

    try:
        result = log.verify()
    finally:
        # close() anchors only rows this process wrote; we wrote none, so
        # the anchor is left exactly as we found it.
        log.close()

    if not result.ok:
        code = EXIT_VIOLATION
    elif not result.head_anchored:
        code = EXIT_VIOLATION if require_anchor else EXIT_PARTIAL
    else:
        code = EXIT_VERIFIED

    if json_out:
        payload = asdict(result) | {"exit_code": code}
        typer.echo(json.dumps(payload, indent=2))
        raise typer.Exit(code=code)

    if code == EXIT_VERIFIED:
        typer.secho(
            f"verified: {result.rows_checked} rows, chain intact, "
            "head matches the stored anchor",
            fg=typer.colors.GREEN,
        )
    elif code == EXIT_PARTIAL:
        typer.secho(
            f"PARTIAL: {result.rows_checked} rows, chain intact — "
            "but no head anchor was available, so wholesale replacement "
            "of the log would not have been detected",
            fg=typer.colors.YELLOW,
            err=True,
        )
    else:
        where = (
            f" (first bad row: {result.first_bad_row})"
            if result.first_bad_row is not None
            else ""
        )
        typer.secho(
            f"VIOLATION: {result.reason}{where}",
            fg=typer.colors.RED,
            err=True,
        )
    raise typer.Exit(code=code)


def _fail(json_out: bool, code: int, message: str) -> None:
    """Report a fatal condition in the requested format and exit."""
    if json_out:
        typer.echo(json.dumps({"ok": False, "reason": message, "exit_code": code}))
    else:
        typer.secho(f"error: {message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=code)



# ─── pala (experimental) ─────────────────────────────────────────────────

# WITNESS is read from the frozen header fields directly (§7.6): a stream
# may carry record versions this build cannot fully interpret, and those
# must still be walked and reported, not rejected — so the scan below must
# not go through ``Header.decode``, which claims full interpretation.
_RT_WITNESS = 0x0051


@pala_app.command("verify")
def pala_verify_cmd(
    file: str = typer.Argument(
        ..., help="A PALA-1 file container: records concatenated back-to-back (§2.4)."
    ),
    anchor: str = typer.Option(
        None,
        "--anchor",
        help=(
            "Expected chain head, 64 hex chars, obtained OUTSIDE the file — "
            "an anchor store, or the head covered by the newest witness "
            "receipt. Without it, completeness (tail truncation, wholesale "
            "replacement) is NOT checked."
        ),
    ),
    anchor_file: str = typer.Option(
        None,
        "--anchor-file",
        help=(
            "Read the expected head from a file (a single lowercase-hex line, "
            "'# comment' lines tolerated). Combined with --anchor, the two are "
            "tried in the order given (first that answers wins)."
        ),
    ),
    json_out: bool = typer.Option(
        False, "--json", help="Emit the verification result as JSON."
    ),
) -> None:
    """Verify a PALA-1 stream — the three questions, answered separately.

    Read-only and header-only: no decryption key is needed or used.
    Encrypted bodies are checked against the digest bound into their
    header, never opened.

    \b
      consistency  — do the records chain, with no gaps, no violated
                     MUSTs, and every body matching its header digest?
      completeness — does the chain head match the anchor you supplied?
      witness      — which records claim external witness receipts?
                     (verifying a receipt follows the witness's own
                     protocol — Rekor proof, RFC 3161 — not this tool)

    Exit codes (the same contract as `palimpsests audit verify`):

    \b
      0  verified   — chain intact and head matches --anchor
      1  VIOLATION  — a break, gap, violated MUST, body-digest mismatch,
                      malformed container, or an anchor mismatch. The
                      file was read and does not verify; that includes a
                      file that is no chain at all. The code states the
                      finding, never a cause
      2  PARTIAL    — chain intact, but no --anchor was supplied, so
                      truncation or replacement would not have been
                      detected; or the container holds no records, so
                      nothing was checked (verdict "empty" in --json)
      3  UNREADABLE — the file could not be read, or --anchor is invalid

    An empty file where --anchor says a log should be is a VIOLATION:
    the anchor is missed.
    """
    # Build anchor sources in the order given; the first that answers wins.
    # --anchor keeps its exact validation and messages so its behaviour is
    # unchanged; --anchor-file adds a file source through the same seam.
    sources = []
    if anchor is not None:
        try:
            raw = bytes.fromhex(anchor)
        except ValueError:
            _fail(json_out, EXIT_UNREADABLE, "--anchor is not valid hex")
        if len(raw) != 32:
            _fail(json_out, EXIT_UNREADABLE, "--anchor must be 32 bytes (64 hex chars)")
        sources.append(ManualAnchor(anchor))
    if anchor_file is not None:
        sources.append(FileAnchor(anchor_file))

    anchor_source = None
    if len(sources) == 1:
        anchor_source = sources[0]
    elif len(sources) > 1:
        anchor_source = ChainedAnchorSource(sources)

    expected: bytes | None = None
    anchor_reading = None
    anchor_attempts: list[AnchorAttempt] = []
    if anchor_source is not None:
        try:
            anchor_reading = anchor_source.current_head()
        except AnchorSourceError as e:
            anchor_attempts = [
                AnchorAttempt(e.source_kind, e.source_detail, "error", str(e))
            ]
        else:
            trace = getattr(anchor_source, "last_attempts", None)
            if trace is not None:
                anchor_attempts = list(trace)
            else:
                outcome = "answered" if anchor_reading is not None else "absent"
                anchor_attempts = [
                    AnchorAttempt(
                        anchor_source.source_kind,
                        anchor_source.source_detail,
                        outcome,
                        None,
                    )
                ]
        if anchor_reading is not None:
            expected = anchor_reading.head

    path = Path(file)
    try:
        data = path.read_bytes()
    except OSError as e:
        _fail(json_out, EXIT_UNREADABLE, f"cannot read {path}: {e}")

    headers: list[bytes] = []
    body_mismatches: list[int] = []
    witness_seqs: list[int] = []
    malformed: str | None = None
    try:
        for hb, body in iter_records(data):
            headers.append(hb)
            (rtype,) = struct.unpack_from("<H", hb, 8)
            (seq,) = struct.unpack_from("<Q", hb, 12)
            if rtype == _RT_WITNESS:
                witness_seqs.append(seq)
            if body and body_digest_of(body) != hb[124:156]:
                body_mismatches.append(seq)
    except MalformedRecord as e:
        # A container defect (§2.4): boundaries cannot be trusted past this
        # point. Everything walked before it is still verified below.
        malformed = str(e)

    result = verify_headers(headers, expected_head=expected)

    adv = IncrementalVerifier(known_types=KNOWN_RECORD_TYPES)
    for hb in headers:
        adv.step(hb)
    advisory_items = adv.advisory().items

    consistent = result.chain_ok and not body_mismatches and malformed is None
    # The same rule, in the same order, as the report's ``derive_verdict``
    # (pinned against it by tests/test_report_v2.py): a contradiction first;
    # then a container with no records, which is neither verified nor
    # "intact so far" — nothing was checked (clarification C-8). It exits
    # as PARTIAL does: not a failure, and not a pass to gate on.
    if not consistent or (expected is not None and not result.complete_to_anchor):
        verdict, code = "violation", EXIT_VIOLATION
    elif result.count == 0:
        verdict, code = "empty", EXIT_PARTIAL
    elif expected is None:
        verdict, code = "partial", EXIT_PARTIAL
    else:
        verdict, code = "sound", EXIT_VERIFIED

    if json_out:

        # Compute counts
        violation_seqs = [v[0] for v in result.violations]
        all_issues = (
            result.breaks + result.gaps + violation_seqs + body_mismatches
        )
        first_violation = min(all_issues) if all_issues else None

        counts = {
            "records": result.count,
            "breaks": len(result.breaks),
            "gaps": len(result.gaps),
            "violations": len(result.violations),
            "body_digest_mismatches": len(body_mismatches),
            "uninterpretable": len(result.uninterpretable),
        }

        payload = {
            "file": str(path),
            "verdict": verdict,
            "records": result.count,
            "head": result.head.hex(),
            "counts": counts,
            "first_violation": first_violation,
            "consistency": {
                "ok": consistent,
                "breaks": result.breaks,
                "gaps": result.gaps,
                "violations": result.violations,
                "body_digest_mismatches": body_mismatches,
                "uninterpretable": result.uninterpretable,
                "malformed_container": malformed,
            },
            "completeness": {
                "checked": expected is not None,
                "ok": result.complete_to_anchor,
                "anchor_lag": result.anchor_lag,
                "reason": result.anchor_reason,
            },
            "witness": {
                "records": witness_seqs,
                "note": "receipts are not verified by this tool",
            },
            "anchor_attempts": [
                {
                    "source_kind": a.source_kind,
                    "source_detail": a.source_detail,
                    "outcome": a.outcome,
                    "error": a.error,
                }
                for a in anchor_attempts
            ],
            "advisory": [
                {
                    "code": i.code,
                    "at_seq": i.at_seq,
                    "boot_id": i.boot_id.hex() if i.boot_id is not None else None,
                    "detail": i.detail,
                }
                for i in advisory_items
            ],
            "exit_code": code,
        }
        typer.echo(json.dumps(payload, indent=2))
        raise typer.Exit(code=code)

    if verdict == "empty":
        typer.secho(
            "consistency: the container holds no records — nothing was "
            "checked, and nothing was found intact",
            fg=typer.colors.YELLOW,
            err=True,
        )
    elif consistent:
        extra = (
            f", {len(result.uninterpretable)} uninterpretable record(s) "
            "(chain-checked, not rejected)"
            if result.uninterpretable
            else ""
        )
        typer.secho(
            f"consistency: {result.count} records, chain intact{extra}",
            fg=typer.colors.GREEN,
        )
    else:
        parts: list[str] = []
        if malformed:
            parts.append(f"malformed container: {malformed}")
        if result.breaks:
            parts.append(f"chain breaks at seq {result.breaks}")
        if result.gaps:
            parts.append(f"sequence gaps at seq {result.gaps}")
        if result.violations:
            parts.append(f"violated MUSTs: {result.violations}")
        if body_mismatches:
            parts.append(f"body digest mismatch at seq {body_mismatches}")
        typer.secho(
            "consistency: BROKEN — " + "; ".join(parts),
            fg=typer.colors.RED,
            err=True,
        )

    if anchor_reading is not None:
        origin = anchor_reading.source_kind
        if anchor_reading.source_detail:
            origin = f"{origin} {anchor_reading.source_detail}"
        typer.echo(f"anchor: {anchor_reading.head.hex()[:8]}… from {origin}")

    if expected is None:
        typer.secho(
            "completeness: NOT CHECKED — no --anchor supplied, so tail "
            "truncation or wholesale replacement would not have been detected",
            fg=typer.colors.YELLOW,
            err=True,
        )
    elif result.complete_to_anchor:
        typer.secho(
            "completeness: chain head matches the supplied anchor",
            fg=typer.colors.GREEN,
        )
    else:
        typer.secho(
            f"completeness: FAILED — {result.anchor_reason}",
            fg=typer.colors.RED,
            err=True,
        )

    if witness_seqs:
        typer.echo(
            f"witness: {len(witness_seqs)} WITNESS record(s) at seq "
            f"{witness_seqs} — receipts are not verified by this tool"
        )
    else:
        typer.echo(
            "witness: no WITNESS records — existence at a point in time "
            "is not attested"
        )

    if advisory_items:
        codes = ", ".join(sorted({i.code for i in advisory_items}))
        typer.secho(
            f"advisory: {len(advisory_items)} note(s) — {codes} "
            "(signals, not a verdict; they do not affect the exit code)",
            fg=typer.colors.YELLOW,
        )

    raise typer.Exit(code=code)


@pala_app.command("selftest")
def pala_selftest_cmd() -> None:
    """Verify this installed build against the packaged published vectors.

    Reruns the linked verifier over the vector sets shipped in the wheel
    and compares every published expectation (per-record hashes, chain
    heads, the verify block), plus the one check a vector run alone
    cannot make: that __version__ agrees with the distribution metadata.

    \b
    Exit codes:
      0  sound     — every expectation reproduced
      1  UNSOUND   — a mismatch; the output names it
    """
    from palimpsests.audit.pala.selftest import run_selftest

    result = run_selftest()
    typer.echo("selftest against the packaged published vectors:")
    for line in result.lines:
        typer.echo(line)
    if result.ok:
        typer.secho("sound: this build reproduces the published expectations",
                    fg=typer.colors.GREEN)
        raise typer.Exit(code=0)
    typer.secho("UNSOUND: see the failing line above", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=1)


@pala_app.command("bundle")
def pala_bundle_cmd(
    file: str = typer.Argument(
        ..., help="A PALA-1 file container: records concatenated back-to-back (§2.4)."
    ),
    out: str = typer.Option(
        None, "--out", "-o",
        help="Bundle path (default: <file>.bundle.tar).",
    ),
    from_seq: int = typer.Option(
        None, "--from-seq", help="Inclusive lower bound of the record range."
    ),
    to_seq: int = typer.Option(
        None, "--to-seq", help="Inclusive upper bound of the record range."
    ),
    anchor: str = typer.Option(
        None, "--anchor",
        help="Expected chain head (64 hex chars) from OUTSIDE the file; its "
        "answer and provenance are recorded in the bundle.",
    ),
    anchor_file: str = typer.Option(
        None, "--anchor-file",
        help="Read the expected head from a file (same format as pala verify).",
    ),
) -> None:
    """Assemble the evidence bundle — one file to attach, open, re-verify.

    A plain tar: the range's records (exact source bytes), inclusion
    proofs against chain-carried Merkle roots, the verification verdict
    with anchor provenance, every time claim with its trust level by
    name, and a manifest with the SHA-256 of each member. Derived and
    unsigned: the chain stays authoritative, and everything inside
    re-verifies from the spec alone. A damaged chain bundles too — the
    verdict inside says so; packaging broken evidence is half the point.

    \b
    Exit codes:
      0  assembled
      3  UNREADABLE — the file (or the output path) could not be used
    """
    from palimpsests.audit.pala.bundle import assemble_bundle

    sources = []
    if anchor is not None:
        try:
            raw = bytes.fromhex(anchor)
        except ValueError:
            _fail(False, EXIT_UNREADABLE, "--anchor is not valid hex")
        if len(raw) != 32:
            _fail(False, EXIT_UNREADABLE, "--anchor must be 32 bytes (64 hex chars)")
        sources.append(ManualAnchor(anchor))
    if anchor_file is not None:
        sources.append(FileAnchor(anchor_file))
    anchor_source = None
    if len(sources) == 1:
        anchor_source = sources[0]
    elif len(sources) > 1:
        anchor_source = ChainedAnchorSource(sources)

    out_path = out if out is not None else f"{file}.bundle.tar"
    try:
        res = assemble_bundle(
            file, out_path,
            from_seq=from_seq, to_seq=to_seq, anchor_source=anchor_source,
        )
    except OSError as e:
        typer.echo(f"UNREADABLE: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    typer.echo(
        f"bundled {res.records} record(s) ({res.proven} with inclusion "
        f"proofs) to {res.path}"
    )
    typer.echo(f"source head: {res.head}")
    # ``consistent``, not ``chain_ok``: the header chain alone does not see a
    # body altered after writing. And not the word "sound" — in the report
    # that means checked against an anchor, which a bundle may not have been.
    if not res.consistent:
        typer.secho(
            "consistency inside: BROKEN — bundled for inspection",
            fg=typer.colors.YELLOW, err=True,
        )
    elif res.records == 0:
        typer.secho(
            "consistency inside: nothing to check — no records in the range",
            fg=typer.colors.YELLOW, err=True,
        )
    else:
        typer.secho("consistency inside: holds", fg=typer.colors.GREEN)


@pala_app.command("report")
def pala_report_cmd(
    file: str = typer.Argument(
        ..., help="A PALA-1 file container: records concatenated back-to-back (§2.4)."
    ),
    anchor: str = typer.Option(
        None, "--anchor",
        help="Expected chain head, 64 hex chars, obtained OUTSIDE the file "
        "(same semantics as pala verify).",
    ),
    anchor_file: str = typer.Option(
        None, "--anchor-file",
        help="Read the expected head from a file (same format as pala verify). "
        "Combined with --anchor, the two are tried in the order given.",
    ),
    html: bool = typer.Option(
        False, "--html",
        help="Render one self-contained static HTML page (no JavaScript, no "
        "external assets) instead of JSON.",
    ),
    out: str = typer.Option(
        None, "--out", "-o", help="Write to a file instead of stdout.",
    ),
    health: bool = typer.Option(
        False, "--health",
        help="Add the advisory health section: boots, the widest gap between "
        "anchors, wall-clock steps and drift, open spans. It never changes the verdict.",
    ),
) -> None:
    """The verification report — an attestation document, not a gate.

    Emits ``pala-verification-report/2``: JSON by default, ``--html`` for
    a dependency-free static page. The verdict (sound / partial / empty /
    violation) lives INSIDE the document, produced by the model's one
    verdict rule; anchor failures are *reported* in it, never fatal.

    \b
    Exit codes (deliberately not the verify contract — gating belongs
    to `pala verify`):
      0  the report was produced (whatever it attests)
      3  UNREADABLE — the chain file cannot be read, or --anchor is
         invalid hex

    Deterministic for the same inputs except ``checked_at``, which is
    isolated so two reports of one file diff to a single line — in the
    JSON and in the HTML alike.
    """
    sources = []
    if anchor is not None:
        try:
            raw = bytes.fromhex(anchor)
        except ValueError:
            _fail(False, EXIT_UNREADABLE, "--anchor is not valid hex")
        if len(raw) != 32:
            _fail(False, EXIT_UNREADABLE, "--anchor must be 32 bytes (64 hex chars)")
        sources.append(ManualAnchor(anchor))
    if anchor_file is not None:
        sources.append(FileAnchor(anchor_file))
    anchor_source = None
    if len(sources) == 1:
        anchor_source = sources[0]
    elif len(sources) > 1:
        anchor_source = ChainedAnchorSource(sources)

    from palimpsests.audit.report import build_report
    from palimpsests.audit.report_html import render_html

    try:
        rep = build_report(file, anchor_source=anchor_source, health=health)
    except OSError as e:
        typer.echo(f"UNREADABLE: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    payload = (
        render_html(rep.data).encode("utf-8") if html else rep.to_json_bytes()
    )
    if out is not None:
        try:
            Path(out).write_bytes(payload)
        except OSError as e:
            typer.echo(f"UNREADABLE: {e}", err=True)
            raise typer.Exit(EXIT_UNREADABLE) from e
        typer.echo(f"wrote {out}")
    else:
        sys.stdout.write(payload.decode("utf-8"))


@pala_app.command("segment")
def pala_segment_cmd(
    file: str = typer.Argument(
        ..., help="A PALA-1 file container: records concatenated back-to-back (§2.4)."
    ),
    out_dir: str = typer.Option(
        None, "--out-dir", "-o",
        help="Directory for segment files + segments.json (default: <file>.segments/).",
    ),
    records_per_segment: int = typer.Option(
        100_000, "--records-per-segment", "-n",
        help="Records per segment file (cut strictly at record boundaries).",
    ),
) -> None:
    """Split a chain into retention-ready segments — the cut keeps the proof.

    Writes fixed-size segment files plus segments.json. Every segment
    verifies alone, seeded with its predecessor's head from the
    manifest (pala verify's machinery with a declared mid-chain start);
    deleting expired segments keeps the rest verifiable; concatenating
    all segments reproduces the source byte-for-byte. The manifest is
    derived and unsigned — the segments stay authoritative.

    The cut is faithful, not a judgement: a chain that does not verify
    is segmented as it is, and the command then says so. A source that
    is not a well-formed container — cut mid-record — is refused, and
    nothing is written.

    \b
    Exit codes:
      0  segmented (read the last line: it says whether the set verifies)
      3  UNREADABLE — the file (or the output dir) could not be used, or
         the source is not a well-formed container
    """
    from palimpsests.audit.pala.segments import segment_chain

    target = out_dir if out_dir is not None else f"{file}.segments"
    try:
        res = segment_chain(
            file, target, records_per_segment=records_per_segment
        )
    except (OSError, ValueError) as e:
        typer.echo(f"UNREADABLE: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    typer.echo(
        f"segmented into {len(res.segments)} file(s) in {target} "
        f"(manifest: {res.manifest_path.name})"
    )
    typer.echo(f"source head: {res.source_head}")
    # Said only after it was checked: the set just written, verified as a
    # set. The sentence used to be printed whatever the source was.
    from palimpsests.audit.segment_set import verify_segment_set

    if not res.segments:
        typer.secho(
            "the source holds no records — a manifest with no segments was written",
            fg=typer.colors.YELLOW, err=True,
        )
    elif verify_segment_set(res.manifest_path).consistent:
        typer.secho(
            "every segment verifies alone, seeded from the manifest; "
            "keep segments.json for as long as any segment lives",
            fg=typer.colors.GREEN,
        )
    else:
        typer.secho(
            "the segments do NOT verify — the source does not, and the cut "
            "keeps its damage; keep the source, and run `pala verify` on it",
            fg=typer.colors.YELLOW, err=True,
        )


@pala_app.command("segment-verify")
def pala_segment_verify_cmd(
    manifest: str = typer.Argument(
        ..., help="A pala-segments/1 manifest — <chain>.segments.json, beside its segments."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit the result as JSON."),
) -> None:
    """Verify a chain that was cut into segments, as one set.

    A segment verified alone reports a missing prefix: its first record is
    not a GENESIS. This reads the manifest and verifies every segment still
    on disk from the head the manifest declares for it, checks that each
    segment continues the one before, and includes the segment a running
    writer has not closed yet. A segment deleted under a retention policy
    leaves the set incomplete, not inconsistent.

    \b
    Exit codes:
      0  COMPLETE     — every segment is present and verifies, from a GENESIS
      2  CONSISTENT   — what is present verifies; segments are missing, or
                        the set does not start at a GENESIS
      1  INCONSISTENT — a segment does not verify or does not continue its
                        predecessor
      3  UNREADABLE   — not a manifest
    """
    import json as _json
    from palimpsests.audit.segment_set import verify_segment_set

    try:
        result = verify_segment_set(manifest)
    except (OSError, ValueError) as e:
        typer.echo(f"UNREADABLE: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    if result.complete:
        verdict, code = "complete", EXIT_VERIFIED
    elif result.consistent:
        verdict, code = "consistent", EXIT_PARTIAL
    else:
        verdict, code = "inconsistent", EXIT_VIOLATION
    if as_json:
        typer.echo(_json.dumps({
            "format": "pala-segment-set-verification/1",
            "verdict": verdict,
            "consistent": result.consistent,
            "complete": result.complete,
            "manifest": result.manifest_path,
            "manifest_sha256": result.manifest_sha256.hex(),
            "head": result.head.hex() if result.head is not None else None,
            "absent": result.absent,
            "segments": [
                {
                    "file": c.file,
                    "listed": c.listed,
                    "present": c.present,
                    "verified": c.verified,
                    "head_matches": c.head_matches,
                    "seam_ok": c.seam_ok,
                    "detail": c.detail,
                    "declared_first_seq": c.declared_first_seq,
                    "declared_last_seq": c.declared_last_seq,
                    "declared_head": (c.declared_head.hex()
                                      if c.declared_head is not None else None),
                }
                for c in result.segments
            ],
        }, indent=2))
        raise typer.Exit(code)
    for c in result.segments:
        if not c.present:
            state = "absent"
        elif c.verified and c.seam_ok and c.head_matches is not False:
            state = "ok"
        else:
            state = "FAILS"
        where = (f"seq {c.declared_first_seq}..{c.declared_last_seq}"
                 if c.declared_first_seq is not None and c.declared_last_seq is not None
                 else "being written" if not c.listed else "range not declared")
        line = f"  {state:<6} {c.file}  ({where})"
        typer.echo(line + (f" — {c.detail}" if c.detail else ""))
    head = result.head.hex() if result.head is not None else "none"
    if result.complete:
        typer.secho(
            f"COMPLETE: {len(result.segments)} segment(s), all present, from a GENESIS. "
            f"Head {head}", fg=typer.colors.GREEN)
    elif result.consistent:
        typer.secho(
            f"CONSISTENT, NOT COMPLETE: what is present verifies; {len(result.absent)} "
            f"listed segment(s) are not on disk, or the set does not start at a GENESIS. "
            f"Head {head}", fg=typer.colors.YELLOW)
    else:
        typer.secho(
            "INCONSISTENT: a segment does not verify, or does not continue the one "
            "before it", fg=typer.colors.RED, err=True)
    raise typer.Exit(code)


@pala_app.command("consistency")
def pala_consistency_cmd(
    file: str = typer.Argument(
        ..., help="A PALA-1 file container: records concatenated back-to-back (§2.4)."
    ),
    first: int = typer.Option(
        ..., "--first",
        help="Record COUNT of the archived prefix (seq of its last record + 1).",
    ),
    second: int = typer.Option(
        None, "--second",
        help="Record COUNT of the later state (default: every record present).",
    ),
    out: str = typer.Option(
        None, "--out", "-o", help="Write the proof JSON here (default: stdout)."
    ),
) -> None:
    """Emit a prefix-consistency proof: the first --first records are a
    prefix of the first --second, with O(log n) nodes.

    Derived, unsigned, wire untouched: the tree is PALA-1 §4.3 over every
    record's hash in seq order, computed from headers alone. The document
    is `pala-consistency-proof/1`; re-verify it with `pala consistency-verify`
    against roots held elsewhere (an archive manifest, a receipt).

    \b
    Exit codes:
      0  proof written
      3  UNREADABLE — the file could not be used, or --first/--second are
         outside the records present
    """
    from palimpsests.audit.pala.proofs import consistency_proof
    from palimpsests.audit.reader import AuditReader

    try:
        with AuditReader.open(file) as reader:
            proof = consistency_proof(reader, first, second)
    except OSError as e:
        typer.echo(f"UNREADABLE: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    except IndexError as e:
        typer.echo(f"UNREADABLE: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    text = json.dumps(proof.to_json(), indent=2, sort_keys=True) + "\n"
    if out is None:
        typer.echo(text, nl=False)
    else:
        Path(out).write_text(text, encoding="utf-8")
        typer.echo(
            f"consistency proof {proof.first} -> {proof.second} ({len(proof.path)} nodes) "
            f"written to {out}"
        )


@pala_app.command("consistency-verify")
def pala_consistency_verify_cmd(
    proof: str = typer.Argument(..., help="A pala-consistency-proof/1 JSON document."),
    first_root: str = typer.Option(
        None, "--first-root",
        help="Root of the archived prefix held OUTSIDE the proof (64 hex chars); "
        "must match the proof's first_root.",
    ),
    second_root: str = typer.Option(
        None, "--second-root",
        help="Root of the later state held OUTSIDE the proof (64 hex chars); "
        "must match the proof's second_root.",
    ),
) -> None:
    """Verify a prefix-consistency proof against its roots.

    The proof shows two roots are consistent; where those roots came
    from is the caller's evidence. Pass --first-root / --second-root to
    check the document's roots against ones you hold independently.

    \b
    Exit codes:
      0  CONSISTENT
      1  INCONSISTENT — the path does not connect the roots, or a supplied
         root differs from the document's
      3  UNREADABLE
    """
    import json as _json
    from palimpsests.audit.pala.proofs import ConsistencyProof

    try:
        doc = _json.loads(Path(proof).read_text(encoding="utf-8"))
        cp = ConsistencyProof.from_json(doc)
    except (OSError, ValueError, KeyError, TypeError) as e:
        typer.echo(f"UNREADABLE: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    given_roots = (("first", first_root, cp.first_root), ("second", second_root, cp.second_root))
    for label, given, own in given_roots:
        if given is not None and given.lower() != own.hex():
            typer.secho(
                f"INCONSISTENT: --{label}-root differs from the proof's {label}_root",
                fg=typer.colors.RED, err=True,
            )
            raise typer.Exit(EXIT_VIOLATION)
    if cp.verify():
        typer.secho(
            f"CONSISTENT: records 0..{cp.first - 1} are a prefix of 0..{cp.second - 1}",
            fg=typer.colors.GREEN,
        )
        raise typer.Exit(EXIT_VERIFIED)
    typer.secho("INCONSISTENT: the path does not connect the roots", fg=typer.colors.RED, err=True)
    raise typer.Exit(EXIT_VIOLATION)


def _payload_keys_dir(keys: str | None) -> Path:
    """Where the payload keys are: the option, the serve's setting, or its default."""
    from palimpsests.server.chain_config import PAYLOAD_KEYS_VAR, default_payload_keys_dir

    chosen = keys or (os.environ.get(PAYLOAD_KEYS_VAR) or "").strip()
    return Path(chosen).expanduser() if chosen else default_payload_keys_dir()


def _payload_view(file: str, seq: int):
    """The payload digest view of one record, or an UNDECIDED exit."""
    from palimpsests.audit.reader import AuditReader, decode_payload_digest

    try:
        with AuditReader.open(file) as reader:
            record = reader.record_by_seq(seq)
            view = decode_payload_digest(record) if record is not None else None
            header = record.header if record is not None else None
    except (OSError, ValueError) as e:
        typer.echo(f"UNDECIDED: cannot read {file}: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    if record is None:
        typer.echo(f"UNDECIDED: {file} has no record with seq {seq}", err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    if view is None or header is None:
        typer.echo(f"UNDECIDED: the record at seq {seq} is not a tool call or a tool result",
                   err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    if view.problem is not None:
        typer.echo(f"UNDECIDED: the payload digest at seq {seq} is malformed "
                   f"({view.problem})", err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    return view, header


def _declared_destroyed(file: str, key_id: int) -> int | None:
    """The seq of a KEY_SHRED in this file that names ``key_id``, or None."""
    from palimpsests.audit.pala.codec import RT_KEY_SHRED
    from palimpsests.audit.reader import AuditReader, decode_shred

    with AuditReader.open(file) as reader:
        for record in reader.records():
            if record.record_type == RT_KEY_SHRED:
                note = decode_shred(record)
                if note is not None and note.key_id == key_id:
                    return record.seq
    return None


@pala_app.command("payload-key")
def pala_payload_key_cmd(
    file: str = typer.Argument(..., help="A PALA-1 file container."),
    seq: int = typer.Option(..., "--seq", help="The seq of a TOOL_CALL or TOOL_RESULT."),
    keys: str = typer.Option(
        None, "--keys",
        help="The directory of payload keys (default: the serve's).",
    ),
) -> None:
    """Print the key of ONE record's keyed payload digest — for its owner.

    Whoever receives this key and the value can check that the record
    commits to that value (`pala payload-check --record-key`). The key
    opens this record only: it says nothing about the segment key or
    about any other record. The segment key itself is never printed.

    \b
    Exit codes:
      0  the record key is on stdout, 64 hex characters
      3  UNDECIDED — no such record, not a keyed digest, or the segment
         key is not in the store (lost, or destroyed)
    """
    from palimpsests.audit.payload_keys import PayloadKeyStore, record_key

    view, header = _payload_view(file, seq)
    if view.form != "keyed":
        why = ("is unkeyed: anyone can check it without a key" if view.form == "plain"
               else "carries no payload digest")
        typer.echo(f"UNDECIDED: the record at seq {seq} {why}", err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    store = PayloadKeyStore(_payload_keys_dir(keys))
    if view.key_id in store.shredded():
        typer.echo(f"UNDECIDED: the key with key_id {view.key_id} was destroyed", err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    segment_key = store.load(view.key_id)
    if segment_key is None:
        typer.echo(f"UNDECIDED: no key with key_id {view.key_id} in {store.directory}",
                   err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    typer.echo(record_key(segment_key, header.seq, header.boot_id, header.record_type).hex())


@pala_app.command("payload-check")
def pala_payload_check_cmd(
    file: str = typer.Argument(..., help="A PALA-1 file container."),
    seq: int = typer.Option(..., "--seq", help="The seq of a TOOL_CALL or TOOL_RESULT."),
    value: str = typer.Option(
        ..., "--value",
        help="A file holding the tool's arguments or result, as JSON.",
    ),
    record_key_hex: str = typer.Option(
        None, "--record-key",
        help="The record's key, 64 hex characters, as its owner disclosed it "
        "(`pala payload-key`). Not needed for an unkeyed digest.",
    ),
    raw: bool = typer.Option(
        False, "--raw",
        help="Digest the file's bytes as they are, for a value that was recorded as bytes.",
    ),
    keys: str = typer.Option(
        None, "--keys",
        help="The directory of payload keys, for the owner checking without --record-key.",
    ),
) -> None:
    """Check that a record's payload digest is that of a given value.

    For an unkeyed digest no key is needed. For a keyed one (inference
    profile r10, section 12) the record's key is: disclosed by the owner,
    or derived from the owner's own key store. A MATCH says the record
    commits to this value; it says nothing about any other record.

    \b
    Exit codes:
      0  MATCH
      1  MISMATCH — the record commits to another value, or the key is not
         this record's
      3  UNDECIDED — no digest on the record, no key to check with (lost,
         or destroyed), a key that is not 32 bytes, or a value with no
         canonical form
    """
    import hashlib
    from palimpsests.audit.canonical_json import loads
    from palimpsests.audit.pala_writer import _tool_payload_digest
    from palimpsests.audit.payload_keys import (
        KEY_LEN,
        PayloadKeyStore,
        check_disclosure,
        record_key,
    )

    view, header = _payload_view(file, seq)
    if view.form == "none" or view.digest is None:
        typer.echo(f"UNDECIDED: the record at seq {seq} carries no payload digest", err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    try:
        data = Path(value).read_bytes()
        digest = hashlib.sha256(data).digest() if raw else _tool_payload_digest(
            loads(data.decode("utf-8")))
    except (OSError, ValueError) as e:
        typer.echo(f"UNDECIDED: cannot read the value from {value}: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    if digest is None:
        typer.echo("UNDECIDED: the value has no canonical form (inference profile "
                   "section 11), so no digest of it exists", err=True)
        raise typer.Exit(EXIT_UNREADABLE)

    if view.form == "plain":
        matches = digest == view.digest
    else:
        if record_key_hex is not None:
            try:
                k = bytes.fromhex(record_key_hex.strip())
            except ValueError:
                k = b""
            if len(k) != KEY_LEN:
                typer.echo("UNDECIDED: a record key is 32 bytes (64 hex characters); "
                           "this one is refused, not tried", err=True)
                raise typer.Exit(EXIT_UNREADABLE)
        else:
            store = PayloadKeyStore(_payload_keys_dir(keys))
            segment_key = store.load(view.key_id)
            if segment_key is None:
                declared = _declared_destroyed(file, view.key_id)
                if view.key_id in store.shredded() or declared is not None:
                    where = f" (KEY_SHRED at seq {declared})" if declared is not None else ""
                    why = f"the key with key_id {view.key_id} was destroyed{where}"
                else:
                    why = (f"this digest is keyed (key_id {view.key_id}) and no key was "
                           "given; ask its owner for the record key")
                typer.echo(f"UNDECIDED: {why}", err=True)
                raise typer.Exit(EXIT_UNREADABLE)
            k = record_key(segment_key, header.seq, header.boot_id, header.record_type)
        matches = check_disclosure(view.digest, k, digest)
    if matches:
        typer.secho(f"MATCH: the record at seq {seq} commits to this value "
                    f"({view.form} digest)", fg=typer.colors.GREEN)
        raise typer.Exit(EXIT_VERIFIED)
    typer.secho(f"MISMATCH: the record at seq {seq} does not commit to this value"
                + (" under this key" if view.form == "keyed" else ""),
                fg=typer.colors.RED, err=True)
    raise typer.Exit(EXIT_VIOLATION)


_SHRED_REASONS = {"unspecified": 0, "legal_erasure": 1, "retention_expiry": 2, "policy": 3}


@pala_app.command("payload-shred")
def pala_payload_shred_cmd(
    key_id: int = typer.Option(..., "--key-id", help="The key_id of the segment key to destroy."),
    chain: str = typer.Option(
        None, "--chain",
        help="The chain file to note the destruction in (default: the serve's live segment).",
    ),
    keys: str = typer.Option(
        None, "--keys", help="The directory of payload keys (default: the serve's)."
    ),
    reason: str = typer.Option(
        "unspecified", "--reason",
        help="unspecified, legal_erasure, retention_expiry or policy.",
    ),
    detail: str = typer.Option(
        None, "--detail", help="A ticket or request reference, at most 200 bytes. Metadata only."
    ),
) -> None:
    """Destroy the key of a segment's keyed payload digests, and note it on the chain.

    After this, nobody can check the payload digests written under that
    key - except a party that was handed a record key earlier. The key
    file is destroyed FIRST and checked to be gone; a KEY_SHRED record
    with this key_id is written after, so the record states what was
    done. It cannot be undone.

    The serve holds its chain while it runs: stop it first. A destruction
    interrupted before its record was written is noted at the next start
    of the serve, or of this command.

    This destroys the copy in this key store. Backups, snapshots and any
    other copy of the key are yours to destroy; the record cannot show
    that they were.

    \b
    Exit codes:
      0  destroyed and noted (or already destroyed)
      3  nothing done — no such key, the chain is being written by another
         process, or it could not be opened
    """
    from palimpsests.audit.pala_writer import ChainLocked, PalaWriter
    from palimpsests.audit.payload_keys import (
        PayloadKeyStore,
        complete_pending_shreds,
        shred_payload_key,
    )

    if reason not in _SHRED_REASONS:
        typer.echo(f"error: --reason is one of {', '.join(_SHRED_REASONS)}", err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    store = PayloadKeyStore(_payload_keys_dir(keys))
    known = key_id in store.key_ids() or key_id in store.shredded()
    if not known:
        typer.echo(f"error: no payload key with key_id {key_id} in {store.directory}", err=True)
        raise typer.Exit(EXIT_UNREADABLE)
    if chain is None:
        from palimpsests.core import default_config_dir
        from palimpsests.server.chain_config import live_chain_path

        try:
            chain = str(live_chain_path(default_config_dir() / "serve.pala"))
        except ValueError as e:
            typer.echo(f"error: {e}", err=True)
            raise typer.Exit(EXIT_UNREADABLE) from e
    try:
        writer = PalaWriter.open_existing(chain)
    except ChainLocked as e:
        typer.echo(f"error: {e}. Stop the serve, then run this again: nothing was destroyed.",
                   err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    except (OSError, ValueError) as e:
        typer.echo(f"error: cannot open {chain}: {e}. Nothing was destroyed.", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    with writer:
        writer.boot()
        if writer.recovered_tail_bytes:
            writer.recovery_truncated_tail()
        finished = complete_pending_shreds(writer, store)
        if key_id in store.key_ids():
            shred_payload_key(writer, store, key_id, reason=_SHRED_REASONS[reason],
                              detail=detail)
            typer.echo(f"destroyed: the key with key_id {key_id}; KEY_SHRED written to {chain}")
        elif key_id in finished:
            typer.echo(f"noted: the key with key_id {key_id} was already destroyed; its "
                       f"KEY_SHRED is now written to {chain}")
        else:
            typer.echo(f"nothing to do: the key with key_id {key_id} was destroyed before")


@pala_app.command("export")
def pala_export_cmd(
    file: str = typer.Argument(
        ..., help="A PALA-1 file container: records concatenated back-to-back (§2.4)."
    ),
    out: str = typer.Option(
        None,
        "--out",
        "-o",
        help="Write the export here (default: stdout).",
    ),
    from_seq: int = typer.Option(
        None,
        "--from-seq",
        help="Inclusive lower bound: only export records with seq >= this value.",
    ),
    to_seq: int = typer.Option(
        None,
        "--to-seq",
        help="Inclusive upper bound: only export records with seq <= this value.",
    ),
) -> None:
    """Export a PALA-1 stream as JSONL — the pala2json converter (§1.1).

    One JSON line per record, in chain order, then one summary line
    (record count, chain head, chain_ok, source digest, tool version).
    The export is DERIVED and carries no signature: the binary log is
    authoritative, and every line names its record by seq and
    record_hash so any claim can be re-verified against the record it
    came from. Deterministic: same container bytes, same export bytes.

    Damaged chains export too — the summary reports what verification
    found; inspecting broken evidence is half the point. Read-only and
    header-only: encrypted bodies export as present-but-opaque.

    Use --from-seq and --to-seq to restrict the export to an inclusive
    seq range.  Both flags are optional; when omitted the full log is
    exported.

    \b
    Exit codes:
      0  exported
      3  UNREADABLE — the file (or the output path) could not be used
    """
    path = Path(file)
    try:
        data = path.read_bytes()
    except OSError as e:
        typer.echo(f"UNREADABLE: cannot read {path}: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e
    try:
        range_kw: dict[str, int] = {}
        if from_seq is not None:
            range_kw["from_seq"] = from_seq
        if to_seq is not None:
            range_kw["to_seq"] = to_seq
        if out is None:
            export_jsonl(data, sys.stdout, **range_kw)
        else:
            with open(out, "w", encoding="utf-8", newline="\n") as fh:
                count = export_jsonl(data, fh, **range_kw)
            typer.echo(f"exported {count} record(s) to {out}", err=True)
    except OSError as e:
        typer.echo(f"UNREADABLE: cannot write {out}: {e}", err=True)
        raise typer.Exit(EXIT_UNREADABLE) from e


# ─── chat ────────────────────────────────────────────────────────────────


machine_app = typer.Typer(
    help="Read a machine's log (the machine profile of PALA-1, a draft).",
    no_args_is_help=True,
)
app.add_typer(machine_app, name="machine")


_MACHINE_PIECES = typer.Argument(
    ...,
    help="One or more PALA-1 file containers: the pieces a receiver took from a "
    "device, in any order. They are joined by seq. A directory stands for every "
    "*.pala file in it: the store `machine pull` fills.",
)


@machine_app.command("report")
def machine_report_cmd(
    pieces: list[str] = _MACHINE_PIECES,
    anchor: str = typer.Option(
        None, "--anchor",
        help="Expected head of the chain, 64 hex chars, obtained OUTSIDE the pieces "
        "(same meaning as in pala verify).",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit the report as JSON."),
    limit: int = typer.Option(
        20, "--limit", min=0,
        help="How many entries of each list the text shows, counted from the latest; "
        "0 shows all. The JSON always holds all.",
    ),
    out: str = typer.Option(None, "--out", "-o", help="Write to a file instead of stdout."),
) -> None:
    """What a machine's log says: software, changes, interventions, decisions.

    Joins the pieces by seq, checks them by the core's rules, and reads the
    records of the machine profile (docs/specs/pala-1/profiles/machine.md).
    The profile is a draft, and so are this report and its JSON
    (``pala-machine-report/draft-1``): both may change.

    \b
    Three things are kept apart:
      verdict     — about the chain: sound / partial / empty / violation
      to look at  — the profile's advisories; they never change the verdict
      the rest    — what the records say

    A piece that begins after GENESIS is checked from the prev_hash of its
    own first record: that shows it is one chain, not which chain.

    \b
    Exit codes (those of `pala report`: this is a document, not a gate):
      0  the report was produced, whatever it says
      3  UNREADABLE — a piece cannot be read, or --anchor is invalid
    """
    expected = None
    if anchor is not None:
        try:
            expected = bytes.fromhex(anchor)
        except ValueError:
            _fail(json_out, EXIT_UNREADABLE, "--anchor is not valid hex")
        if len(expected) != 32:
            _fail(json_out, EXIT_UNREADABLE, "--anchor must be 32 bytes (64 hex chars)")

    from palimpsests.audit.machine_report import build_machine_report, render_text

    paths: list[Path] = []
    for p in pieces:
        # a directory is a receiver's store: every piece in it
        paths += sorted(Path(p).glob("*.pala")) if Path(p).is_dir() else [Path(p)]
    try:
        report = build_machine_report(paths, expected_head=expected)
    except OSError as e:
        _fail(json_out, EXIT_UNREADABLE, f"cannot read a piece: {e}")
    text = json.dumps(report, indent=2) + "\n" if json_out else render_text(report, limit=limit)
    if out is not None:
        try:
            Path(out).write_text(text, encoding="utf-8")
        except OSError as e:
            _fail(json_out, EXIT_UNREADABLE, f"cannot write {out}: {e}")
        typer.echo(f"wrote {out}")
    else:
        sys.stdout.write(text)


@machine_app.command("pull")
def machine_pull_cmd(
    store: str = typer.Option(
        ..., "--store", help="Directory the pieces are kept in; created if absent."),
    port: str = typer.Option(
        None, "--port", help="Serial port of the device, e.g. /dev/ttyUSB0 or COM5 "
        "(needs the pyserial package)."),
    baud: int = typer.Option(115200, "--baud", help="Speed of the serial port."),
    exec_cmd: str = typer.Option(
        None, "--exec", help="Instead of a port: a command whose standard input and "
        "output are the line to the device (a simulator, an emulator, a relay)."),
    receiver: str = typer.Option(
        None, "--receiver", help="This receiver's name as the device records it: "
        "1-64 of A-Z a-z 0-9 . _ -  (default: this computer's host name)."),
    no_ack: bool = typer.Option(
        False, "--no-ack", help="Take and keep, but do not confirm to the device."),
    timeout: float = typer.Option(10.0, "--timeout", min=0.1,
                                  help="Seconds to wait for each answer."),
    json_out: bool = typer.Option(False, "--json", help="Emit the result as JSON."),
) -> None:
    """Take a machine's log from the device, check it, keep it, confirm it.

    One visit of a receiver. Asks the device (embedded/pala/log, pala_link)
    for the records after the last one the store holds, checks them by the
    core's rules, writes them to the store as one more piece, and only then
    confirms to the device the last record kept, by its hash. A device may
    erase what is confirmed, so nothing is confirmed before it is on disk.

    The record the store already holds last is asked for again and
    compared: a device that gives a different one is not the device this
    store was taken from, and nothing is kept or confirmed.

    Read the store with `palimpsests machine report STORE`.

    Neither side is authenticated: the store is as trustworthy as the line
    it was filled through. A draft, as the machine profile is.

    \b
    Exit codes:
      0  taken and confirmed, or nothing new
      1  REFUSED — what the device gave was not kept, or the device did
         not accept the confirmation
      3  UNREADABLE — the device could not be reached or did not answer
    """
    import re as _re
    import socket
    from palimpsests.audit import machine_pull as mp

    if (port is None) == (exec_cmd is None):
        _fail(json_out, EXIT_UNREADABLE, "give exactly one of --port and --exec")
    name = receiver or _re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:64] or "receiver"
    try:
        transport = mp.SerialTransport(port, baud) if port else mp.ExecTransport(exec_cmd)
    except mp.TransportError as e:
        _fail(json_out, EXIT_UNREADABLE, str(e))
    try:
        result = mp.pull(transport, Path(store), name, ack=not no_ack, timeout=timeout)
    except mp.TransportError as e:
        _fail(json_out, EXIT_UNREADABLE, str(e))
    except mp.Refused as e:
        _fail(json_out, EXIT_VIOLATION, f"refused: {e}")
    except (ValueError, OSError) as e:
        _fail(json_out, EXIT_UNREADABLE, str(e))
    finally:
        transport.close()

    if json_out:
        typer.echo(json.dumps(result, indent=2))
    else:
        dev = result["device"]
        typer.echo(f"device: next seq {dev.get('next')}, first seq still held "
                   f"{dev.get('first')}, erased unconfirmed so far {dev.get('retired')}")
        if result["records"]:
            typer.echo(f"taken:  {result['records']} records, seq {result['first_seq']}.."
                       f"{result['last_seq']} -> {result['store']}/{result['piece']}")
        else:
            typer.echo("taken:  nothing new")
        if result["joined"] is False:
            typer.echo(f"note:   {result['absent_before_piece']} record(s) before this piece "
                       "are not in the store: the device no longer held them")
        if result["acknowledged"]:
            typer.echo(f"confirmed to the device up to seq "
                       f"{result['last_seq'] if result['records'] else result['last_held_before']}"
                       f" as {name}")
        elif result["ack_rc"] is not None:
            typer.echo(f"NOT CONFIRMED: the device answered rc={result['ack_rc']}")
        elif no_ack:
            typer.echo("not confirmed (--no-ack)")
        typer.echo(f"head:   {result['head']}")
    if result["ack_rc"] not in (None, 0):
        raise typer.Exit(EXIT_VIOLATION)


@app.command("chat")
def chat_cmd(
    model: str = typer.Argument(..., help="Model name, e.g. qwen2.5:7b"),
    message: str = typer.Option(
        None, "--message", "-m", help="Prompt text (or piped via stdin)"
    ),
    context_size: int = typer.Option(
        8192, "--context-size", "-c", help="Token budget for context fitting"
    ),
) -> None:
    """Send one prompt to a model and stream the reply.

    The prompt comes from -m/--message, or from stdin if piped. Output
    streams token by token to stdout.
    """
    ctx = _ctx()

    if message is None:
        if sys.stdin.isatty():
            typer.secho(
                "error: no prompt; pass -m or pipe text via stdin",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(code=1)
        message = sys.stdin.read()

    messages = [{"role": "user", "content": message}]
    try:
        for chunk in chat(
            ctx, model=model, messages=messages, context_size=context_size
        ):
            typer.echo(chunk.delta, nl=False)
    except EngineError as e:
        typer.secho(f"\nerror: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from e
    typer.echo("")  # trailing newline after the stream


def main() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    main()
