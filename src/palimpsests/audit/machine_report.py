# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""What a machine's log says, from the pieces a receiver holds.

A device that keeps its log in a ring gives it out in pieces
(``pala_log_export`` from a ``seq``), and a receiver keeps them. This
module joins the pieces by ``seq``, checks them by the core's rules, and
reads the records of the machine profile
(``docs/specs/pala-1/profiles/machine.md``, a draft): which software ran,
what changed, who intervened, what the safety functions decided, what
the device erased and whether it said so.

Three things are kept apart in the result, as everywhere in this reader:

- the **verdict** is about the chain: do the pieces agree, does every
  record link to the one before it, does every body match its header;
- the **advisories** are the profile's (§5): things the records show
  that a person should look at. They never change the verdict;
- everything else is **what the records say**. Nothing here states that
  a machine conforms to anything.

A piece that begins after ``GENESIS`` is checked from the ``prev_hash``
of its own first record. That shows the piece is one chain; it does not
show which chain, unless the piece before it is held too.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from palimpsests.audit._header_fields import field as _header_field
from palimpsests.audit.pala.codec import (
    RT_BOOT,
    RT_GENESIS,
    RT_SHED,
    TLV_ORIGIN_ROLE,
    TLV_SHED_CLASS,
    TLV_SHED_COUNT,
    TLV_SHED_WINDOW_NS,
    Header,
    MalformedRecord,
    body_digest_of,
    iter_records,
    record_hash,
)
from palimpsests.audit.pala.verify import verify_headers
from palimpsests.audit.profiles import machine as m
from pathlib import Path

FORMAT = "pala-machine-report/draft-1"
PROFILE = "machine (draft r1)"

_seq_of = _header_field("seq")

#: The kinds a control program asks for. A ``SOFTWARE_STATE`` comes
#: before any of them in a power-up (§2.1).
_PROGRAM_KINDS = frozenset(
    {m.KIND_SOFTWARE_CHANGED, m.KIND_CONFIG_CHANGED, m.KIND_INTERVENTION, m.KIND_NOTE,
     m.KIND_DECISION}
)


@dataclass
class _Rec:
    seq: int
    raw: bytes
    body_raw: bytes
    header: Header | None
    body: m.Body | None


def _fields(body: m.Body) -> list[dict]:
    out = []
    for f in body.fields:
        value = f.value.hex() if isinstance(f.value, bytes) else f.value
        out.append({"name": f.name, "type": f.type_name, "value": value})
    return out


def _state(body: m.Body, prev: bool = False) -> dict:
    v, i, c = (
        (m.MCH_PREV_VERSION, m.MCH_PREV_IMAGE_DIGEST, m.MCH_PREV_CONFIG_DIGEST)
        if prev
        else (m.MCH_VERSION, m.MCH_IMAGE_DIGEST, m.MCH_CONFIG_DIGEST)
    )
    return {"version": body.text(v), "image_digest": body.digest(i),
            "config_digest": body.digest(c)}


def _read_pieces(paths: list[Path]):
    held: dict[int, tuple[bytes, bytes]] = {}
    pieces, disagree = [], []
    for path in paths:
        data = Path(path).read_bytes()
        info = {"file": Path(path).name, "records": 0, "first_seq": None, "last_seq": None,
                "malformed": None}
        try:
            for raw, body in iter_records(data):
                seq = _seq_of(raw)
                info["records"] += 1
                if info["first_seq"] is None:
                    info["first_seq"] = seq
                info["last_seq"] = seq
                if held.setdefault(seq, (raw, body)) != (raw, body):
                    disagree.append(seq)
        except MalformedRecord as e:
            info["malformed"] = str(e)
        pieces.append(info)
    return held, pieces, sorted(set(disagree))


def _runs(seqs: list[int]) -> list[tuple[int, int]]:
    runs: list[tuple[int, int]] = []
    for seq in seqs:
        if runs and seq == runs[-1][1] + 1:
            runs[-1] = (runs[-1][0], seq)
        else:
            runs.append((seq, seq))
    return runs


def build_machine_report(paths: list[Path], *, expected_head: bytes | None = None) -> dict:
    """Join the pieces, check them, and read them. Raises ``OSError`` when
    a piece cannot be read; nothing else is fatal."""
    held, pieces, disagree = _read_pieces(paths)
    seqs = sorted(held)
    runs = _runs(seqs)

    # ---- the chain, by the core's rules ---------------------------------
    breaks: list[int] = []
    violations: list[dict] = []
    uninterpretable: list[int] = []
    body_mismatches: list[int] = []
    run_info = []
    head = None
    for first, last in runs:
        headers = [held[s][0] for s in range(first, last + 1)]
        start_prev = None if first == 0 else bytes(_header_field("prev_hash")(headers[0]))
        result = verify_headers(headers, start_prev=start_prev)
        breaks += result.breaks + result.gaps
        codes = dict(result.violation_codes)
        violations += [{"seq": s, "code": codes.get(s), "reason": r}
                       for s, r in result.violations]
        uninterpretable += result.uninterpretable
        head = result.head
        run_info.append({"first_seq": first, "last_seq": last,
                         "starts": "GENESIS" if first == 0 else "prev_hash of its first record",
                         "head": record_hash(headers[-1]).hex()})

    recs: list[_Rec] = []
    for seq in seqs:
        raw, body_raw = held[seq]
        try:
            header = Header.decode(raw)
        except MalformedRecord:
            recs.append(_Rec(seq, raw, body_raw, None, None))
            continue
        if header.body_len and body_digest_of(body_raw) != header.body_digest:
            body_mismatches.append(seq)
        body = None
        if header.key_id == 0:
            body = m.decode_body(header.record_type, body_raw)
        recs.append(_Rec(seq, raw, body_raw, header, body))

    # ---- what the records say -------------------------------------------
    advisories: list[dict] = []
    states: list[dict] = []
    changes: list[dict] = []
    config_changes: list[dict] = []
    interventions: list[dict] = []
    decisions: list[dict] = []
    notes: dict[str, int] = {}
    shed: list[dict] = []
    acks: list[dict] = []
    retired: list[dict] = []
    carried: list[dict] = []
    seen_originals: set[int] = set()
    boots = 0  # the ordinal, among the power-ups held, of the one a record belongs to
    boot_ids: dict[bytes, int] = {}
    continuations = 0
    sealed = 0
    roles: dict[str, int] = {}

    def advise(code: str, seq: int, text: str) -> None:
        advisories.append({"code": code, "seq": seq, "text": text})

    def take(seq: int, boot: int | None, t_ns: int | None, body: m.Body,
             carried_in: int | None) -> None:
        """One record of the control program, original or carried copy."""
        entry = {"seq": seq, "boot": boot, "monotonic_ns": t_ns}
        if carried_in is not None:
            entry["carried_in"] = carried_in
        if body.kind == m.KIND_SOFTWARE_CHANGED:
            changes.append({**entry, "name": body.name, **_state(body),
                            "previous": _state(body, prev=True)})
        elif body.kind == m.KIND_CONFIG_CHANGED:
            item = {**entry, "name": body.name}
            if body.raw(m.MCH_CONFIG_DIGEST) is not None:
                item["config_digest"] = body.digest(m.MCH_CONFIG_DIGEST)
                item["previous_config_digest"] = body.digest(m.MCH_PREV_CONFIG_DIGEST)
            if body.fields:
                item["fields"] = _fields(body)
            config_changes.append(item)
        elif body.kind == m.KIND_INTERVENTION:
            code = body.uint(m.MCH_AUTHORISED, 1)
            interventions.append({**entry, "channel": body.name, "authorised_code": code,
                                  "authorised": m.AUTHORISED_NAMES.get(code, "not stated"),
                                  "fields": _fields(body)})
        elif body.kind == m.KIND_EXPORT_ACK:
            upto = body.uint(m.MCH_EXPORT_UPTO, 8)
            named = body.digest(m.MCH_EXPORT_HEAD)
            matches = None
            if upto in held and named is not None:
                matches = record_hash(held[upto][0]).hex() == named
                if not matches:
                    advise("export_head_mismatch", seq,
                           f"the confirmation names a hash for seq {upto} that is not the "
                           "hash of the record held for that seq")
            when = body.raw(m.MCH_RECEIVER_TIME_NS)
            acks.append({**entry, "upto": upto, "head": named,
                         "receiver": body.text(m.MCH_RECEIVER),
                         "receiver_time_ns": int.from_bytes(when, "little", signed=True)
                         if when is not None and len(when) == 8 else None,
                         "head_matches_held_record": matches})

    prev_state: dict | None = None
    pending_diff: dict | None = None  # a state that differs, waiting for its SOFTWARE_CHANGED
    accounted = False                  # an intervention or a change of settings since prev_state
    state_seen = True
    warned_boot = False
    last_total: int | None = None
    prev_seq: int | None = None

    def close_pending() -> None:
        nonlocal pending_diff
        if pending_diff is not None:
            advise("software_differs_without_record", pending_diff["seq"],
                   "the software found here differs from the software found before, and no "
                   "record of a change or of an intervention accounts for it")
            pending_diff = None

    for rec in recs:
        if prev_seq is not None and rec.seq != prev_seq + 1:
            # records are absent here: nothing is compared across the hole
            pending_diff, prev_state, state_seen, accounted = None, None, True, False
        prev_seq = rec.seq
        header, body = rec.header, rec.body
        if header is None:
            continue
        boots = boot_ids.setdefault(header.boot_id, len(boot_ids) + 1)
        for tag, value in header.tlvs:
            if tag == TLV_ORIGIN_ROLE:
                role = value.decode("utf-8", errors="replace")
                roles[role] = roles.get(role, 0) + 1
        if header.record_type in (RT_GENESIS, RT_BOOT):
            state_seen, warned_boot = False, False
            continue
        if header.record_type == RT_SHED:
            tlvs = dict(header.tlvs)
            klass = int.from_bytes(tlvs.get(TLV_SHED_CLASS, b""), "little")
            shed.append({"seq": rec.seq, "boot": boots, "class_code": klass,
                         "class": m.SHED_CLASS_NAMES.get(klass, f"class {klass}"),
                         "count": int.from_bytes(tlvs.get(TLV_SHED_COUNT, b""), "little"),
                         "window_ns": int.from_bytes(tlvs.get(TLV_SHED_WINDOW_NS, b""),
                                                     "little")})
            continue
        if body is None:
            sealed += header.key_id != 0
            continue
        kind = body.kind

        if kind in _PROGRAM_KINDS and not state_seen and not warned_boot:
            advise("boot_without_software_state", rec.seq,
                   "records of this power-up come before any statement of what software "
                   "is installed")
            warned_boot = True
        if pending_diff is not None and kind != m.KIND_SOFTWARE_CHANGED and (
            kind in _PROGRAM_KINDS or kind in (m.KIND_SOFTWARE_STATE, m.KIND_EXPORT_ACK)
        ):
            close_pending()

        if kind == m.KIND_SEGMENT_CONTINUATION:
            continuations += 1
        elif kind == m.KIND_SOFTWARE_STATE:
            state_seen = True
            state = {"seq": rec.seq, "boot": boots, "name": body.name, **_state(body)}
            same = prev_state is not None and all(
                state[k] == prev_state[k] for k in ("name", "version", "image_digest",
                                                    "config_digest"))
            if prev_state is not None and not same and not accounted:
                pending_diff = state
            if not same:
                states.append(state)
            prev_state, accounted = state, False
        elif kind == m.KIND_SOFTWARE_CHANGED:
            pending_diff = None
            take(rec.seq, boots, header.monotonic_ns, body, None)
        elif kind in (m.KIND_CONFIG_CHANGED, m.KIND_INTERVENTION, m.KIND_EXPORT_ACK):
            if kind != m.KIND_EXPORT_ACK:
                accounted = True
            take(rec.seq, boots, header.monotonic_ns, body, None)
        elif kind == m.KIND_DECISION:
            outcome = next((f.value for f in body.fields if f.name == "outcome"), None)
            decisions.append({"seq": rec.seq, "boot": boots,
                              "monotonic_ns": header.monotonic_ns, "function": body.name,
                              "outcome": outcome if isinstance(outcome, str | int | bool)
                              else None,
                              "fields": _fields(body)})
        elif kind == m.KIND_NOTE:
            notes[body.name or ""] = notes.get(body.name or "", 0) + 1
        elif kind == m.KIND_RETIRED:
            total = body.uint(m.MCH_RETIRED_TOTAL, 8)
            if total is not None and last_total is not None and total < last_total:
                advise("retired_total_went_back", rec.seq,
                       f"the device's count of erased records is {total} here and was "
                       f"{last_total} before")
            if total is not None:
                last_total = total
            retired.append({"seq": rec.seq, "boot": boots,
                            "from": body.uint(m.MCH_RETIRED_FROM, 8),
                            "to": body.uint(m.MCH_RETIRED_TO, 8), "total": total,
                            "not_carried_total": body.uint(m.MCH_NOT_CARRIED_TOTAL, 4),
                            "detail": body.text(m.EVT_DETAIL)})
        elif kind == m.KIND_CARRIED:
            oh, ob = body.raw(m.MCH_ORIG_HEADER), body.raw(m.MCH_ORIG_BODY) or b""
            item = {"seq": rec.seq, "original_seq": None, "original_kind": None,
                    "original_held": False, "intact": False}
            try:
                original = Header.decode(oh or b"")
            except MalformedRecord:
                advise("carried_copy_differs", rec.seq,
                       "the header in this copy is not a header")
                carried.append(item)
                continue
            item["original_seq"] = original.seq
            item["original_held"] = original.seq in held
            item["intact"] = body_digest_of(ob) == original.body_digest
            if not item["intact"]:
                advise("carried_copy_differs", rec.seq,
                       f"the body beside the copied header of seq {original.seq} does not "
                       "match the digest in that header")
            elif item["original_held"] and held[original.seq] != (oh, ob):
                item["intact"] = False
                advise("carried_copy_differs", rec.seq,
                       f"the copy of seq {original.seq} is not the record held for that seq")
            inner = m.decode_body(original.record_type, ob) if item["intact"] else None
            if inner is not None:
                item["original_kind"] = inner.kind_name
                if not item["original_held"] and original.seq not in seen_originals:
                    take(original.seq, None, original.monotonic_ns, inner, rec.seq)
            seen_originals.add(original.seq)
            carried.append(item)
    # A state that differs at the very end of what is held is not reported: the
    # record of the change, if there is one, is the next record the device writes.

    for group in (changes, config_changes, interventions, acks):
        group.sort(key=lambda e: e["seq"])

    # the software history: each state, over the seqs until the next
    history = []
    for at, state in enumerate(states):
        until = states[at + 1]["seq"] - 1 if at + 1 < len(states) else (seqs[-1] if seqs else 0)
        history.append({"from_seq": state["seq"], "to_seq": until,
                        **{k: state[k] for k in ("name", "version", "image_digest",
                                                 "config_digest")}})

    # ---- what is absent, and whether the device said so -------------------
    missing = []
    at = 0
    for first, last in runs:
        if first > at:
            missing.append({"from": at, "to": first - 1})
        at = last + 1
    ranges: list[tuple[int, int]] = []
    for lo, hi in sorted((r["from"], r["to"]) for r in retired
                         if r["from"] is not None and r["to"] is not None):
        if ranges and lo <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(hi, ranges[-1][1]))
        else:
            ranges.append((lo, hi))
    absent = 0
    for hole in missing:
        hole["records"] = hole["to"] - hole["from"] + 1
        absent += hole["records"]
        hole["erasure_recorded"] = any(
            lo <= hole["from"] and hole["to"] <= hi for lo, hi in ranges)
    for hole in missing:
        # the records of earlier erasures go with the regions that held
        # them; the running count in the last one still covers them
        hole["within_device_count"] = absent <= (last_total or 0)
    not_carried = next((r["not_carried_total"] for r in reversed(retired)
                        if r["not_carried_total"] is not None), None)
    confirmed = max((a["upto"] for a in acks if a["upto"] is not None), default=None)
    if absent > (last_total or 0):
        where = seqs[0] if seqs else 0
        advise("erased_without_record", where,
               f"{absent} records are absent from what is held, and the device's own count "
               f"of records it erased unconfirmed is {last_total or 0}")

    # ---- the verdict: about the chain, and nothing else --------------------
    malformed = [p["file"] for p in pieces if p["malformed"]]
    anchor = None
    if expected_head is not None:
        anchor = {"expected": expected_head.hex(), "matches": head == expected_head}
    reasons = []
    if disagree:
        reasons.append(f"the pieces disagree about {len(disagree)} record(s), first at seq "
                       f"{disagree[0]}")
    if breaks:
        reasons.append(f"{len(breaks)} record(s) do not link to the record before them")
    if violations:
        reasons.append(f"{len(violations)} record(s) break a rule of the format")
    if body_mismatches:
        reasons.append(f"{len(body_mismatches)} body(ies) do not match the digest in their "
                       "header")
    if malformed:
        reasons.append("a piece ends in something that is not a record: " + ", ".join(malformed))
    if anchor is not None and not anchor["matches"]:
        reasons.append("the head is not the head named by the anchor")
    if reasons:
        verdict = "violation"
    elif not seqs:
        verdict, reasons = "empty", ["no records"]
    else:
        if anchor is None:
            reasons.append("no anchor was given: records cut from the end would not be "
                           "noticed")
        if absent:
            reasons.append(f"{absent} record(s) are absent; what is held is checked from "
                           "the prev_hash its own first record states")
        if len(runs) > 1:
            reasons.append(f"what is held is in {len(runs)} parts that do not meet")
        verdict = "partial" if reasons else "sound"

    return {
        "format": FORMAT,
        "profile": PROFILE,
        "verdict": verdict,
        "reasons": reasons,
        "pieces": pieces,
        "chain": {
            "records": len(seqs),
            "first_seq": seqs[0] if seqs else None,
            "last_seq": seqs[-1] if seqs else None,
            "head": head.hex() if head is not None and seqs else None,
            "parts": run_info,
            "anchor": anchor,
            "pieces_disagree": disagree,
            "breaks": sorted(set(breaks)),
            "violations": violations,
            "body_mismatches": body_mismatches,
            "uninterpretable": uninterpretable,
        },
        "absent": {
            "records": absent,
            "ranges": missing,
            "device_retired_total": last_total,
            "device_not_carried_total": not_carried,
            "confirmed_upto": confirmed,
        },
        "power_ups": len(boot_ids),
        "segments_continued": continuations,
        "roles": roles,
        "software": {"history": history, "changes": changes},
        "config_changes": config_changes,
        "interventions": interventions,
        "decisions": decisions,
        "notes": {"total": sum(notes.values()), "by_name": notes},
        "shed": shed,
        "exports": acks,
        "retired": retired,
        "carried": carried,
        "bodies_not_readable": sealed,
        "advisories": advisories,
    }


# ---- for a person -----------------------------------------------------------
def _short(digest: str | None) -> str:
    return "not stated" if digest is None else digest[:12] + "…"


def _shown_fields(fields: list[dict]) -> str:
    parts = []
    for f in fields:
        value = f["value"]
        if f["type"] == "text":
            value = f'"{value}"'
        elif f["type"] == "bool":
            value = "true" if value else "false"
        elif f["type"] == "unknown":
            value = f"<a type this reader does not know: {value}>"
        parts.append(f"{f['name']}={value}")
    return "  ".join(parts)


def _where(entry: dict) -> str:
    if "carried_in" in entry:
        return f"seq {entry['seq']} (erased; read from the copy at seq {entry['carried_in']})"
    return f"seq {entry['seq']}, power-up {entry['boot']} of those held"


def render_text(report: dict, *, limit: int = 20) -> str:
    """The report for a person. ``limit`` bounds each list; 0 shows all."""
    out: list[str] = []
    add = out.append

    def listed(items: list) -> list:
        return items if limit == 0 else items[-limit:]

    def cut(items: list, what: str) -> None:
        if limit and len(items) > limit:
            add(f"  ({len(items) - limit} earlier {what} not shown; --limit 0 shows all)")

    chain, absent = report["chain"], report["absent"]
    add(f"Machine log — profile {report['profile']}")
    add("")
    add(f"Verdict on the chain: {report['verdict'].upper()}")
    for reason in report["reasons"]:
        add(f"  - {reason}")
    add("")
    if chain["records"]:
        add(f"Held: {chain['records']} records, seq {chain['first_seq']}..{chain['last_seq']}, "
            f"from {len(report['pieces'])} piece(s), written in {report['power_ups']} power-up(s)")
        add(f"Head: {chain['head']}")
    if absent["records"]:
        for hole in absent["ranges"]:
            if hole["erasure_recorded"]:
                said = "the device recorded erasing them"
            elif hole["within_device_count"]:
                said = ("the device's running count of erasures covers them; the records "
                        "of the earlier erasures went with the regions that held them")
            else:
                said = "the device's records do not account for them"
            add(f"Absent: seq {hole['from']}..{hole['to']} ({hole['records']} records); {said}")
    if absent["device_retired_total"] is not None:
        add(f"The device's count of records it erased before a receiver confirmed them: "
            f"{absent['device_retired_total']}")
    if absent["device_not_carried_total"]:
        add(f"Records due to be carried over that were not: "
            f"{absent['device_not_carried_total']}")
    if absent["confirmed_upto"] is not None:
        add(f"A receiver confirmed the chain up to seq {absent['confirmed_upto']}")

    add("")
    add("Software")
    if not report["software"]["history"]:
        add("  no statement of installed software is held")
    for h in report["software"]["history"]:
        add(f"  seq {h['from_seq']}..{h['to_seq']}: {h['name']} {h['version'] or ''}  "
            f"image {_short(h['image_digest'])}  settings {_short(h['config_digest'])}")
    for c in report["software"]["changes"]:
        prev = c["previous"]
        what = []
        if prev["version"] is not None and prev["version"] != c["version"]:
            what.append(f"version {prev['version']} -> {c['version']}")
        if prev["image_digest"] is not None and prev["image_digest"] != c["image_digest"]:
            what.append(f"image {_short(prev['image_digest'])} -> {_short(c['image_digest'])}")
        if prev["config_digest"] is not None and prev["config_digest"] != c["config_digest"]:
            what.append(f"settings {_short(prev['config_digest'])} -> "
                        f"{_short(c['config_digest'])}")
        add(f"  changed, {_where(c)}: " + ("; ".join(what) or "nothing stated as different"))

    add("")
    add(f"Interventions: {len(report['interventions'])}")
    for i in listed(report["interventions"]):
        add(f"  {_where(i)}: {i['channel']}, authorised: {i['authorised']}  "
            f"{_shown_fields(i['fields'])}".rstrip())
    cut(report["interventions"], "interventions")

    add("")
    add(f"Changes of settings while running: {len(report['config_changes'])}")
    for c in listed(report["config_changes"]):
        if "config_digest" in c:
            detail = (f"settings {_short(c['previous_config_digest'])} -> "
                      f"{_short(c['config_digest'])}")
        else:
            detail = _shown_fields(c.get("fields", []))
        add(f"  {_where(c)}: {c['name']}  {detail}".rstrip())
    cut(report["config_changes"], "changes")

    add("")
    add(f"Decisions of safety functions: {len(report['decisions'])}")
    tally: dict[tuple, int] = {}
    for d in report["decisions"]:
        key = (d["function"], d["outcome"])
        tally[key] = tally.get(key, 0) + 1
    for (function, outcome), count in sorted(tally.items(), key=lambda kv: str(kv[0])):
        add(f"  {function}: outcome {outcome if outcome is not None else 'not stated'} × {count}")
    if report["decisions"]:
        shown = listed(report["decisions"])
        add(f"  the last {len(shown)}:" if len(shown) < len(report["decisions"]) else "  all:")
        for d in shown:
            add(f"    seq {d['seq']}, power-up {d['boot']} of those held, "
                f"{d['monotonic_ns'] / 1e9:.3f} s after it: {d['function']}  "
                f"{_shown_fields(d['fields'])}".rstrip())

    add("")
    notes = report["notes"]
    add(f"Notes: {notes['total']}" + ("" if not notes["by_name"] else " — " + ", ".join(
        f"{name} × {count}" for name, count in sorted(notes["by_name"].items()))))

    add("")
    add(f"Records the device says it could not take: "
        f"{sum(s['count'] for s in report['shed'])}")
    for s in listed(report["shed"]):
        add(f"  seq {s['seq']}, power-up {s['boot']}: {s['count']} of class {s['class']}, "
            f"over {s['window_ns'] / 1e9:.3f} s")
    cut(report["shed"], "such records")

    add("")
    add(f"Confirmations by a receiver: {len(report['exports'])}")
    for a in listed(report["exports"]):
        when = ""
        if a["receiver_time_ns"]:
            stamp = datetime.fromtimestamp(a["receiver_time_ns"] / 1e9, tz=UTC)
            when = f", at {stamp.strftime('%Y-%m-%d %H:%M:%S')} UTC by the receiver's clock"
        match = {True: "the hash named is the hash of the record held",
                 False: "THE HASH NAMED IS NOT THE HASH OF THE RECORD HELD",
                 None: "the record it names is not held"}[a["head_matches_held_record"]]
        add(f"  {_where(a)}: {a['receiver']} confirmed up to seq {a['upto']}{when}; {match}")
    cut(report["exports"], "confirmations")

    add("")
    add(f"Erasures the device recorded: {len(report['retired'])}")
    for r in listed(report["retired"]):
        span = (f"seq {r['from']}..{r['to']}" if r["from"] is not None
                else "no range stated")
        detail = f" — {r['detail']}" if r["detail"] else ""
        add(f"  seq {r['seq']}: {span}; total so far {r['total']}{detail}")
    cut(report["retired"], "erasures")
    copies = report["carried"]
    if copies:
        bad = sum(1 for c in copies if not c["intact"])
        add(f"Copies of erased records carried over: {len(copies)}"
            + (f", of which {bad} do not match" if bad else ", all intact"))
    if report["bodies_not_readable"]:
        add(f"Bodies that are encrypted and were not read: {report['bodies_not_readable']}")

    add("")
    add(f"To look at: {len(report['advisories'])}")
    for a in report["advisories"]:
        add(f"  [{a['code']}] seq {a['seq']}: {a['text']}")

    add("")
    add("This report states what the records say and whether they hold together.")
    add("It does not state that a machine conforms to any rule, and the profile it")
    add("reads is a draft.")
    return "\n".join(out) + "\n"
