# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Inference profile r10, section 12: the keyed payload digest.

The vectors are recomputed here from the text of section 12 with
``hmac`` and ``hashlib`` alone - no writer, no reader, nothing of the
package but the canonicalizer, and that only to hold the four values
this file adds to their canonical form. What a reader written before r10
makes of a chain that carries the new tags is checked at the end.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

PROFILES = Path(__file__).resolve().parents[1] / "docs" / "specs" / "pala-1" / "profiles"
KEYED = PROFILES / "payload-keyed-digest-vectors.json"
PLAIN = PROFILES / "payload-digest-vectors.json"
PROFILE = (PROFILES / "inference.md").read_text(encoding="utf-8")
DOC = json.loads(KEYED.read_text(encoding="utf-8"))

LABEL = b"PALA-1/inference/payload-key"


def _record_key(segment_key: bytes, seq: int, boot_id: bytes, record_type: int) -> bytes:
    info = LABEL + struct.pack("<Q", seq) + boot_id + struct.pack("<H", record_type)
    return hmac.new(segment_key, info + b"\x01", hashlib.sha256).digest()


def _keyed(k: bytes, digest: bytes) -> bytes:
    return hmac.new(k, digest, hashlib.sha256).digest()


def _check(record_digest: bytes, k: bytes, digest: bytes) -> str:
    """A disclosure, checked as section 12.3 says."""
    if len(k) != 32:
        return "refused"
    return "match" if hmac.compare_digest(_keyed(k, digest), record_digest) else "mismatch"


def test_the_label_and_the_keys_are_what_the_profile_says() -> None:
    assert len(LABEL) == 28 and '"PALA-1/inference/payload-key"        (28 bytes, ASCII)' in PROFILE
    assert DOC["label_utf8"].encode("ascii") == LABEL == bytes.fromhex(DOC["label_hex"])
    assert DOC["profile_revision"] == "r10"
    keys = {k["id"]: k for k in DOC["segment_keys"]}
    assert all(len(bytes.fromhex(k["key_hex"])) == 32 and k["key_id"] != 0 for k in keys.values())
    assert len({k["key_id"] for k in keys.values()}) == len(keys) == 2


def test_every_context_derives_its_info_and_its_record_keys() -> None:
    keys = {k["id"]: bytes.fromhex(k["key_hex"]) for k in DOC["segment_keys"]}
    seen = set()
    for ctx in DOC["contexts"]:
        boot_id = bytes.fromhex(ctx["boot_id_hex"])
        record_type = int(ctx["record_type"], 16)
        info = LABEL + struct.pack("<Q", ctx["seq"]) + boot_id + struct.pack("<H", record_type)
        assert len(boot_id) == 16 and len(info) == 54 and info.hex() == ctx["info_hex"]
        assert set(ctx["record_key_hex"]) == set(keys)
        for name, key in keys.items():
            k = _record_key(key, ctx["seq"], boot_id, record_type)
            assert k.hex() == ctx["record_key_hex"][name], (ctx["id"], name)
            seen.add(k)
    # four contexts under two segment keys: eight record keys, none equal
    assert len(seen) == 8
    assert max(c["seq"] for c in DOC["contexts"]) > 2**32


def test_every_case_is_the_hmac_of_the_section_11_digest() -> None:
    plain = json.loads(PLAIN.read_text(encoding="utf-8"))
    eleven = {c["id"]: c.get("sha256") for c in plain["cases"] + plain["deep_cases"]}
    own = {v["id"]: v["sha256"] for v in DOC["values"]}
    record_keys = {(name, c["id"]): bytes.fromhex(k)
                   for c in DOC["contexts"] for name, k in c["record_key_hex"].items()}
    key_ids = {k["id"]: k["key_id"] for k in DOC["segment_keys"]}
    for case in DOC["cases"]:
        table = eleven if case["value_from"] == "payload-digest-vectors.json" else own
        assert case["sha256"] == table[case["value"]], case["value"]
        k = record_keys[case["segment_key"], case["context"]]
        assert _keyed(k, bytes.fromhex(case["sha256"])).hex() == case["keyed_digest"]
        assert case["key_id"] == key_ids[case["segment_key"]]
    # every value section 11 digests has a keyed digest; every one it refuses has none
    covered = {c["value"] for c in DOC["cases"] if c["value_from"] == "payload-digest-vectors.json"}
    assert covered == {i for i, sha in eleven.items() if sha} and len(covered) == 22
    assert {(n["value"]) for n in DOC["no_digest"]} == {i for i, sha in eleven.items() if not sha}
    assert len(DOC["no_digest"]) == 15
    assert DOC["counts"] == {"contexts": 4, "values": 4, "cases": len(DOC["cases"]),
                             "no_digest": 15, "disclosures": len(DOC["disclosures"])}


def test_the_added_values_are_in_canonical_form_already() -> None:
    from palimpsests.audit.canonical_json import canonical_json, loads

    for value in DOC["values"]:
        text = value["canonical_json_text"].encode("utf-8")
        assert canonical_json(loads(value["canonical_json_text"])) == text, value["id"]
        assert hashlib.sha256(text).hexdigest() == value["sha256"]


def test_one_value_never_gives_the_same_digest_twice() -> None:
    """What the unkeyed digest cannot do: the same value in the next
    record, in another boot, or under another segment key is unrelated."""
    by_value: dict[str, set[str]] = {}
    for case in DOC["cases"]:
        by_value.setdefault(case["value"], set()).add(case["keyed_digest"])
    for value in DOC["values"]:
        assert len(by_value[value["id"]]) == 8, value["id"]
    digests = [c["keyed_digest"] for c in DOC["cases"]]
    assert len(set(digests)) == len(digests)
    # and none of them is the unkeyed digest of its value
    assert not {c["keyed_digest"] for c in DOC["cases"]} & {c["sha256"] for c in DOC["cases"]}


def test_disclosures_match_mismatch_and_are_refused_as_stated() -> None:
    expected = {"match": 0, "mismatch": 0, "refused": 0}
    for d in DOC["disclosures"]:
        got = _check(bytes.fromhex(d["record_digest"]), bytes.fromhex(d["record_key_hex"]),
                     bytes.fromhex(d["sha256"]))
        assert got == d["expect"], d["id"]
        expected[got] += 1
    assert expected == {"match": 1, "mismatch": 5, "refused": 2}


def test_the_length_rule_is_what_makes_the_record_key_one_value() -> None:
    """HMAC pads a short key with zeros: without the 32-byte rule a longer
    key opens the same record. The vector says refused; this says why."""
    d = next(x for x in DOC["disclosures"] if x["id"] == "a-key-of-64-bytes")
    long_key, digest = bytes.fromhex(d["record_key_hex"]), bytes.fromhex(d["sha256"])
    assert len(long_key) == 64
    assert _keyed(long_key, digest).hex() == d["record_digest"]  # it would have matched
    assert _check(bytes.fromhex(d["record_digest"]), long_key, digest) == "refused"


def test_the_generator_reproduces_the_file_with_the_standard_library_only(tmp_path) -> None:
    source = (PROFILES / "gen_payload_keyed_digest_vectors.py").read_text(encoding="utf-8")
    imports = set(re.findall(r"(?m)^(?:from|import) ([a-z_\.]+)", source))
    assert imports == {"__future__", "hashlib", "hmac", "json", "struct", "pathlib"}
    shutil.copy(PROFILES / "gen_payload_keyed_digest_vectors.py", tmp_path)
    shutil.copy(PLAIN, tmp_path)
    script = tmp_path / "gen_payload_keyed_digest_vectors.py"
    proc = subprocess.run([sys.executable, "-I", str(script)],
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / KEYED.name).read_bytes() == KEYED.read_bytes()


def test_the_profile_states_the_tags_once_in_each_table_and_names_r10() -> None:
    for tag, name in (("0x001B", "EVT_PAYLOAD_KEYED"), ("0x001C", "EVT_PAYLOAD_KEY_ID")):
        assert len(re.findall(rf"(?m)^\| {tag} \| `{name}` \|", PROFILE)) == 2, tag
    assert "**r10 is the revision Palimpsests 1.0 implements.**" in PROFILE
    # the unkeyed tag keeps its row, word for word
    assert ("| 0x000D | `EVT_PAYLOAD_DIGEST` | 32 bytes — SHA-256 of the canonical tool "
            "arguments (kind 8) or tool result payload (kind 9); the payload itself never "
            "enters the log. *(r3)* |") in PROFILE


# --- a reader written before r10 ---------------------------------------------


def _chain(path: Path, *, keyed: bool) -> bytes:
    from palimpsests.audit.pala import encode_tlvs
    from palimpsests.audit.pala.codec import RT_EVENT
    from palimpsests.audit.pala_writer import (
        EVT_KIND,
        EVT_PAYLOAD_DIGEST,
        EVT_TOOL_NAME,
        KIND_TOOL_CALL,
        OUTCOME_OK,
        ROLE_NATIVE,
        PalaWriter,
    )

    case = next(c for c in DOC["cases"] if c["value"] == "guessable-email"
                and c["segment_key"] == "K1" and c["context"] == "first")
    with PalaWriter(path) as w:
        w.genesis()
        w.boot()
        tlvs = [(EVT_KIND, struct.pack("<H", KIND_TOOL_CALL)), (EVT_TOOL_NAME, b"mail.send")]
        if keyed:
            tlvs += [(0x001B, bytes.fromhex(case["keyed_digest"])),
                     (0x001C, struct.pack("<I", case["key_id"]))]
        else:
            tlvs += [(EVT_PAYLOAD_DIGEST, bytes.fromhex(case["sha256"]))]
        seq, call = w._emit(RT_EVENT, tlvs=w._origin(ROLE_NATIVE), body=encode_tlvs(tlvs),
                            return_seq=True)
        w.tool_result(seq, call, OUTCOME_OK)
    return path.read_bytes()


def test_a_reader_that_does_not_know_the_tags_answers_as_before(tmp_path) -> None:
    """The reader of this commit has no code for 0x001B or 0x001C. On a
    chain that carries them its verdict, its advisories and the pairing of
    call and result are those of the same chain with the unkeyed tag."""
    from palimpsests.audit.export import export_jsonl
    from palimpsests.audit.pala import decode_tlvs, iter_records, verify_headers
    from palimpsests.audit.reader import AuditReader

    answers = []
    for keyed in (False, True):
        blob = _chain(tmp_path / f"{keyed}.pala", keyed=keyed)
        chain = verify_headers([hb for hb, _ in iter_records(blob)])
        assert chain.chain_ok is True and chain.violations == []
        with AuditReader.open(tmp_path / f"{keyed}.pala") as reader:
            v = reader.verify()
            decoded = list(reader.records())
            answers.append((v.chain.chain_ok, v.complete_to_anchor, v.diagnosis is None,
                            repr(v.advisory), len(decoded)))
        out = io.StringIO()
        assert export_jsonl(blob, out) == len(decoded)
        summary = json.loads(out.getvalue().splitlines()[-1])
        assert summary["chain_ok"] is True and summary["consistent"] is True
        bodies = [dict(decode_tlvs(b)) for _, b in iter_records(blob) if b]
        body = next(b for b in bodies if 0x000C in b)  # the record with EVT_TOOL_NAME
        assert (0x001B in body, 0x001C in body, 0x000D in body) == (keyed, keyed, not keyed)
    assert answers[0] == answers[1]
