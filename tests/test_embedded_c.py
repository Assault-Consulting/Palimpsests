# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""The C core in ``embedded/pala`` against the frozen vectors and the Python
reference.

The C code is a second implementation of the header codec and the writer.
It is held to the same bytes: every header in ``test-vectors.json`` must
come out of the C encoder identical, and a chain the C writer produced
must satisfy the Python verifier.

The C verifier is held to the reference the same way: on the frozen
chain, on each demonstration the vectors describe, and on six hundred
chains damaged at random, the two must report the same breaks, gaps,
violations, uninterpretable records, head and anchor answer.

Needs a C compiler. Without one the tests are skipped, unless
``PALA_REQUIRE_CC`` is set, as it is in the CI job that exists to run them.
"""
from __future__ import annotations

import hashlib
import json
import os
import pytest
import re
import shutil
import subprocess
import sys
from palimpsests.audit.pala.codec import Header, iter_records, record_hash
from palimpsests.audit.pala.verify import verify_headers
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
C = ROOT / "embedded" / "pala"
VECTORS = json.loads(
    (ROOT / "docs" / "specs" / "pala-1" / "test-vectors.json").read_text(encoding="utf-8")
)
STRICT = ["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-Wconversion"]


def _compiler() -> str | None:
    # The driver and the file port use POSIX calls (fsync, ftruncate): a
    # compiler found on Windows would not build them.
    if sys.platform == "win32":
        return None
    for name in (os.environ.get("CC"), "cc", "gcc", "clang"):
        if name and shutil.which(name):
            return name
    return None


@pytest.fixture(scope="module")
def tool(tmp_path_factory: pytest.TempPathFactory) -> Path:
    cc = _compiler()
    if cc is None:
        if os.environ.get("PALA_REQUIRE_CC"):
            pytest.fail("PALA_REQUIRE_CC is set and no C compiler was found")
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("embedded") / "pala_tool"
    core = out.with_name("pala_core.o")
    include = f"-I{C / 'include'}"
    ports = f"-I{C / 'ports'}"
    # PALA_SANITIZE builds everything under the address and undefined-
    # behaviour sanitizers, so every test here, the damaged chains
    # included, also checks that the C code stays inside its buffers.
    sanitize = (
        ["-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
        if os.environ.get("PALA_SANITIZE") else []
    )
    # The core is compiled with the flags a firmware project would use; the
    # host-side driver needs POSIX for strtoull and is held to less.
    subprocess.run(
        [cc, *STRICT, "-Os", *sanitize, include, "-c", str(C / "src" / "pala_core.c"),
         "-o", str(core)],
        check=True,
    )
    profile = out.with_name("pala_profile.o")
    subprocess.run(
        [cc, *STRICT, "-Os", *sanitize, include, "-c", str(C / "src" / "pala_profile.c"),
         "-o", str(profile)],
        check=True,
    )
    stdio = out.with_name("pala_stdio.o")
    subprocess.run(
        [cc, *STRICT, "-D_POSIX_C_SOURCE=200809L", "-Os", *sanitize, include, ports, "-c",
         str(C / "ports" / "pala_stdio.c"), "-o", str(stdio)],
        check=True,
    )
    flash = out.with_name("pala_flash.o")
    subprocess.run(
        [cc, *STRICT, "-Os", *sanitize, include, ports, "-c",
         str(C / "ports" / "pala_flash.c"), "-o", str(flash)],
        check=True,
    )
    # The part of the examples that is the same on every chip, held to
    # the flags of firmware as the code it uses is.
    shared = f"-I{C / 'examples' / 'two_regions'}"
    two = out.with_name("pala_two_regions.o")
    subprocess.run(
        [cc, *STRICT, "-Os", *sanitize, include, ports, shared, "-c",
         str(C / "examples" / "two_regions" / "pala_two_regions.c"), "-o", str(two)],
        check=True,
    )
    subprocess.run(
        [cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror", *sanitize,
         include, ports, shared, f"-I{C / 'tools'}", str(C / "tools" / "pala_tool.c"),
         str(core), str(profile), str(stdio), str(flash), str(two), "-o", str(out)],
        check=True,
    )
    return out


def _run(tool: Path, *args: str) -> list[str]:
    done = subprocess.run([str(tool), *args], check=True, capture_output=True, text=True)
    return done.stdout.split("\n")[:-1]


@pytest.mark.parametrize("record", VECTORS["records"], ids=lambda r: r["label"])
def test_the_c_encoder_reproduces_every_frozen_header(tool: Path, record: dict) -> None:
    header = Header.decode(bytes.fromhex(record["header_hex"]))
    args = [
        f"type={header.record_type}", f"tier={header.assurance_tier}",
        f"trust={header.time_trust}", f"seq={header.seq}",
        f"boot={header.boot_id.hex()}", f"prev={header.prev_hash.hex()}",
        f"span={header.span_id.hex()}", f"parent={header.parent_span_id.hex()}",
        f"mono={header.monotonic_ns}", f"wall={header.wall_clock_ns}",
        f"key={header.key_id}", f"blen={header.body_len}",
        f"bdig={header.body_digest.hex()}",
    ]
    args += [f"tlv={t}:{v.hex()}" for t, v in header.tlvs]
    encoded, hashed = _run(tool, "encode", *args)
    assert encoded == record["header_hex"]
    assert hashed == record["record_hash"]


def test_the_vectors_cover_every_record_type_the_header_names() -> None:
    declared = set(re.findall(r"#define PALA_RT_\w+\s+(0x[0-9A-Fa-f]{4})",
                              (C / "include" / "pala_core.h").read_text(encoding="utf-8")))
    assert {r["record_type"].lower() for r in VECTORS["records"]} == {d.lower() for d in declared}


@pytest.mark.parametrize("length", [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 121, 128, 1000])
def test_sha256_agrees_with_hashlib_around_the_block_boundaries(tool: Path, length: int) -> None:
    data = bytes((i * 7 + 3) % 256 for i in range(length))
    assert _run(tool, "sha256", data.hex()) == [hashlib.sha256(data).hexdigest()]


def test_a_chain_written_in_c_satisfies_the_python_verifier(tool: Path, tmp_path: Path) -> None:
    path = tmp_path / "c.pala"
    count, head = _run(tool, "chain", str(path))
    records = list(iter_records(path.read_bytes()))
    headers = [h for h, _ in records]

    result = verify_headers(headers, expected_head=bytes.fromhex(head))
    assert result.chain_ok and not result.violations and not result.uninterpretable
    assert result.count == int(count) == 11
    assert result.complete_to_anchor is True
    assert record_hash(headers[-1]).hex() == head

    decoded = [Header.decode(h) for h in headers]
    assert [d.record_type for d in decoded] == [0x01, 0x10] + [0x12] * 5 + [0x02] + [0x12] * 3
    # Bodies are bound through the header: each digest is of the body as stored.
    for d, (_, body) in zip(decoded, records, strict=True):
        assert d.body_len == len(body)
        assert d.body_digest == (hashlib.sha256(body).digest() if body else bytes(32))
    assert [b for _, b in records[2:7]] == [f"goal {i}".encode() for i in range(5)]
    # The restart: a new boot_id, a clock that is now stated, and the link held.
    assert decoded[6].boot_id != decoded[7].boot_id
    assert decoded[6].wall_clock_ns == 0 and decoded[7].wall_clock_ns != 0
    assert decoded[7].prev_hash == record_hash(headers[6])


def test_the_writer_refuses_what_the_format_forbids(tool: Path) -> None:
    assert _run(tool, "rules") == [
        "first_not_genesis -2",
        "genesis 0",
        "second_genesis -2",
        "clock_without_trust -2",
        "header_over_scratch -1 seq_unchanged 1",
        "resume_not_boot -2",
        "resume_boot 0 next_seq 43",
        "sink_fails -3 started 0 seq 0",
        "scratch_too_small -4",
        "bad_tier -4",
    ]


def test_the_core_asks_nothing_of_the_platform_but_three_memory_functions() -> None:
    source = "".join(
        (C / "src" / name).read_text(encoding="utf-8")
        for name in ("pala_core.c", "pala_profile.c")
    )
    header = "".join(
        (C / "include" / name).read_text(encoding="utf-8")
        for name in ("pala_core.h", "pala_profile.h")
    )
    assert set(re.findall(r"#include <([^>]+)>", source + header)) == {
        "stddef.h", "stdint.h", "string.h",
    }
    assert not re.search(r"\b(malloc|calloc|realloc|free|printf|fopen|time)\s*\(", source)
    called = set(re.findall(r"\b(mem\w+|str\w+)\s*\(", source))
    assert called == {"memcpy", "memset", "memcmp"}


def test_the_example_compiles_with_the_strict_flags_and_its_chain_verifies(
    tool: Path, tmp_path: Path
) -> None:
    cc = _compiler()
    assert cc is not None
    exe, chain = tmp_path / "posix_file", tmp_path / "demo.pala"
    subprocess.run(
        [cc, *STRICT, f"-I{C / 'include'}", str(C / "examples" / "posix_file.c"),
         str(C / "src" / "pala_core.c"), "-o", str(exe)],
        check=True,
    )
    subprocess.run([str(exe), str(chain)], check=True)
    result = verify_headers([h for h, _ in iter_records(chain.read_bytes())])
    assert result.chain_ok and result.count == 3 and not result.violations


# ─── the verifier ────────────────────────────────────────────────────────

_VECTOR_HEADERS = [bytes.fromhex(r["header_hex"]) for r in VECTORS["records"]]
_VIOLATIONS = {
    "prefix_absent", "genesis_not_first", "genesis_prev_hash_nonzero",
    "header_len_mismatch", "malformed_tlv", "time_trust_undefined",
    "time_unknown_with_wall_clock", "empty_body_digest_nonzero",
    "nonempty_body_digest_zero", "encrypted_body_too_short",
}


def _c_verify(tool: Path, tmp: Path, headers: list[bytes], anchor: bytes | None = None,
              start: bytes | None = None) -> dict:
    feed = tmp / "headers.bin"
    feed.write_bytes(b"".join(len(h).to_bytes(4, "little") + h for h in headers))
    out: dict = {"breaks": [], "gaps": [], "violation_codes": [], "uninterpretable": []}
    for line in _run(tool, "verify", str(feed), anchor.hex() if anchor else "-",
                     start.hex() if start else "-"):
        key, _, rest = line.partition(" ")
        if key == "break":
            out["breaks"].append(int(rest))
        elif key == "gap":
            out["gaps"].append(int(rest))
        elif key == "uninterpretable":
            out["uninterpretable"].append(int(rest))
        elif key in _VIOLATIONS:
            out["violation_codes"].append((int(rest), key))
        elif key in ("count", "chain_ok", "halted"):
            out[key] = int(rest)
        elif key in ("anchor", "head"):
            out[key] = rest
        else:
            raise AssertionError(f"unexpected line from the C verifier: {line!r}")
    return out


def _reference(headers: list[bytes], anchor: bytes | None = None,
               start: bytes | None = None) -> dict:
    result = verify_headers(headers, expected_head=anchor, start_prev=start)
    if result.complete_to_anchor is None:
        state = "not_checked"
    elif result.complete_to_anchor:
        state = "complete"
    elif result.anchor_lag is not None:
        state = f"tail {result.anchor_lag}"
    else:
        state = "absent"
    return {
        "breaks": result.breaks, "gaps": result.gaps,
        "violation_codes": result.violation_codes, "uninterpretable": result.uninterpretable,
        "count": result.count, "chain_ok": int(result.chain_ok), "anchor": state,
        "head": result.head.hex(),
    }


def _same(tool: Path, tmp: Path, headers: list[bytes], anchor: bytes | None = None,
          start: bytes | None = None) -> dict:
    c = _c_verify(tool, tmp, headers, anchor, start)
    c.pop("halted")
    assert c == _reference(headers, anchor, start)
    return c


def _next_header(headers: list[bytes], **changes) -> bytes:
    last = Header.decode(headers[-1])
    fields = {"record_type": 0x0012, "seq": last.seq + 1, "boot_id": last.boot_id,
              "prev_hash": record_hash(headers[-1]), "monotonic_ns": last.monotonic_ns + 1}
    fields.update(changes)
    return Header(**fields).encode()


def test_the_c_verifier_passes_the_frozen_chain_complete_to_its_anchor(
    tool: Path, tmp_path: Path
) -> None:
    got = _same(tool, tmp_path, _VECTOR_HEADERS, bytes.fromhex(VECTORS["anchor_head"]))
    assert got["chain_ok"] == 1 and got["count"] == 12 and got["anchor"] == "complete"
    assert got["head"] == VECTORS["chain_head"]


def test_the_c_verifier_reaches_the_verdict_of_each_demonstration(
    tool: Path, tmp_path: Path
) -> None:
    demos, h = VECTORS["demos"], _VECTOR_HEADERS
    anchor = bytes.fromhex(VECTORS["anchor_head"])

    unknown = _same(tool, tmp_path, [*h, _next_header(h, record_type=0x7FFF)])
    assert unknown["chain_ok"] == 1 and unknown["count"] == demos["unknown_record_type"]["count"]
    assert unknown["uninterpretable"] == demos["unknown_record_type"]["uninterpretable_seqs"]

    truncated = _same(tool, tmp_path, h[:-1], anchor)
    assert truncated["chain_ok"] == 1 and truncated["anchor"] == "absent"

    named = demos["stale_anchor"]["anchor_names_seq"]
    stale = _same(tool, tmp_path, h, record_hash(h[named]))
    assert stale["chain_ok"] == 1
    assert stale["anchor"] == f"tail {demos['stale_anchor']['anchor_lag']}"

    gap = _same(tool, tmp_path, [*h, _next_header(h, seq=99)])
    assert gap["chain_ok"] == 0 and gap["gaps"] == demos["seq_gap"]["gaps"]

    headless = _same(tool, tmp_path, h[1:])
    assert headless["chain_ok"] == 0 and headless["breaks"] == []
    assert headless["violation_codes"] == [(0, "prefix_absent")]

    clock = _same(tool, tmp_path, [*h, _next_header(h, wall_clock_ns=1)])
    assert clock["violation_codes"] == [(12, "time_unknown_with_wall_clock")]


def test_the_c_verifier_starts_mid_chain_from_a_given_hash(tool: Path, tmp_path: Path) -> None:
    h = _VECTOR_HEADERS
    ok = _same(tool, tmp_path, h[5:], start=record_hash(h[4]))
    assert ok["chain_ok"] == 1 and ok["count"] == 7
    wrong = _same(tool, tmp_path, h[5:], start=record_hash(h[3]))
    assert wrong["breaks"] == [5]
    assert _same(tool, tmp_path, [], anchor=bytes(32))["anchor"] == "complete"
    assert _same(tool, tmp_path, [], anchor=b"\x01" * 32)["anchor"] == "absent"


def test_a_header_whose_boundary_cannot_be_found_halts_the_c_verifier(
    tool: Path, tmp_path: Path
) -> None:
    h = _VECTOR_HEADERS
    headers = [*h[:3], b"JUNK" + h[3][4:], *h[4:]]
    c = _c_verify(tool, tmp_path, headers)
    assert c["halted"] == 1 and c["count"] == 3 and c["breaks"] == [3]
    _same(tool, tmp_path, headers)


def test_the_c_verifier_agrees_with_the_reference_on_damaged_chains(
    tool: Path, tmp_path: Path
) -> None:
    import random

    rng = random.Random(20261209)
    checked_not_ok = 0
    for _ in range(600):
        headers = [bytearray(x) for x in _VECTOR_HEADERS]
        for _ in range(rng.randint(1, 3)):
            i = rng.randrange(len(headers))
            kind = rng.randrange(9)
            if kind == 0:  # one byte, anywhere
                headers[i][rng.randrange(len(headers[i]))] ^= 1 << rng.randrange(8)
            elif kind == 1:  # a field the verifier reads
                off = rng.choice([4, 6, 8, 10, 11, 12, 36, 108, 116, 120, 124])
                headers[i][off] = rng.randrange(256)
            elif kind == 2:
                del headers[i][rng.randrange(len(headers[i])):]
            elif kind == 3:
                headers[i] += bytes(rng.randrange(256) for _ in range(rng.randint(1, 9)))
            elif kind == 4:
                headers.insert(i, bytearray(headers[i]))
            elif kind == 5 and len(headers) > 1:
                del headers[i]
            elif kind == 6:
                j = rng.randrange(len(headers))
                headers[i], headers[j] = headers[j], headers[i]
            elif kind == 7:  # the declared length, on its own
                headers[i][6:8] = rng.randrange(0, 400).to_bytes(2, "little")
            else:  # a body that is there, or not, against its digest
                headers[i][120:124] = rng.choice([0, 1, 27, 28]).to_bytes(4, "little")
        fed = [bytes(x) for x in headers]
        choice = rng.randrange(4)
        anchor = (None, record_hash(rng.choice(fed)), bytes.fromhex(VECTORS["anchor_head"]),
                  bytes(rng.randrange(256) for _ in range(32)))[choice]
        start = record_hash(_VECTOR_HEADERS[rng.randrange(12)]) if rng.randrange(5) == 0 else None
        checked_not_ok += not _same(tool, tmp_path, fed, anchor, start)["chain_ok"]
    assert checked_not_ok > 300  # the damage was real, not 600 intact chains


def test_a_container_is_walked_by_frozen_fields_and_bodies_are_never_read(
    tool: Path, tmp_path: Path
) -> None:
    path = tmp_path / "c.pala"
    _, head = _run(tool, "chain", str(path))
    lines = _run(tool, "scan", str(path))
    assert lines == ["count 11", "chain_ok 1", "halted 0", "anchor not_checked", f"head {head}"]
    # Cut inside the last record's header: the walk stops there and says so.
    whole = path.read_bytes()
    path.write_bytes(whole[:-40])
    cut = _run(tool, "scan", str(path))
    assert cut[0] == "truncated_or_unparseable" and cut[1] == "count 10"


def test_the_fuzz_harness_builds_and_a_short_run_finds_nothing(tmp_path: Path) -> None:
    """The harness itself must not rot between the nightly runs: built
    here without a fuzzer runtime, over the seeds the workflow uses."""
    cc = _compiler()
    if cc is None:
        if os.environ.get("PALA_REQUIRE_CC"):
            pytest.fail("PALA_REQUIRE_CC is set and no C compiler was found")
        pytest.skip("no C compiler")
    corpus, exe = tmp_path / "corpus", tmp_path / "fuzz_pala_c"
    subprocess.run(
        [sys.executable, str(ROOT / "fuzz" / "make_pala_c_corpus.py"), str(corpus)], check=True
    )
    assert len(list(corpus.iterdir())) == 7 + len(VECTORS["records"])
    subprocess.run(
        [cc, "-std=c99", "-O1", "-Wall", "-Wextra", "-Werror", "-DPALA_FUZZ_STANDALONE",
         f"-I{C / 'include'}", f"-I{C / 'ports'}", str(ROOT / "fuzz" / "fuzz_pala_c.c"),
         str(C / "src" / "pala_core.c"), str(C / "src" / "pala_profile.c"),
         str(C / "ports" / "pala_flash.c"), "-o", str(exe)],
        check=True,
    )
    done = subprocess.run(
        [str(exe), "20000", *sorted(str(p) for p in corpus.iterdir())],
        check=True, capture_output=True, text=True,
    )
    assert done.stdout == "20000 inputs, no finding\n"


# ─── the profile layer ───────────────────────────────────────────────────

_PROFILES = ROOT / "docs" / "specs" / "pala-1" / "profiles"
KEYED = json.loads((_PROFILES / "payload-keyed-digest-vectors.json").read_text(encoding="utf-8"))
INFERENCE = json.loads((_PROFILES / "inference-vectors.json").read_text(encoding="utf-8"))
_SEGMENT_KEYS = {k["id"]: k["key_hex"] for k in KEYED["segment_keys"]}
_CONTEXTS = {c["id"]: c for c in KEYED["contexts"]}
_TOOL_RECORDS = [
    r for r in INFERENCE["records"]
    if INFERENCE["semantics"].get(str(r["seq"]), {}).get("kind") in (8, 9)
]


@pytest.mark.parametrize("key_len", [0, 1, 31, 32, 63, 64, 65, 200])
def test_hmac_agrees_with_the_standard_library(tool: Path, key_len: int) -> None:
    import hmac

    key = bytes((i * 5 + 1) % 256 for i in range(key_len))
    for msg_len in (0, 1, 55, 64, 119, 300):
        msg = bytes((i * 3 + 7) % 256 for i in range(msg_len))
        assert _run(tool, "hmac", key.hex() or "-", msg.hex() or "-") == [
            hmac.new(key, msg, hashlib.sha256).hexdigest()
        ]


def test_every_record_key_of_the_vectors_is_derived(tool: Path) -> None:
    derived = 0
    for context in KEYED["contexts"]:
        for key_id, expected in context["record_key_hex"].items():
            assert _run(
                tool, "reckey", _SEGMENT_KEYS[key_id], str(context["seq"]),
                context["boot_id_hex"], context["record_type"],
            ) == [expected]
            derived += 1
    assert derived == len(KEYED["contexts"]) * len(_SEGMENT_KEYS)


def test_every_keyed_digest_of_the_vectors_is_reproduced(tool: Path) -> None:
    assert len(KEYED["cases"]) == KEYED["counts"]["cases"] == 54
    for case in KEYED["cases"]:
        record_key = _CONTEXTS[case["context"]]["record_key_hex"][case["segment_key"]]
        assert _run(tool, "keyed", record_key, case["sha256"]) == [case["keyed_digest"]]


@pytest.mark.parametrize("disclosure", KEYED["disclosures"], ids=lambda d: d["id"])
def test_a_disclosure_is_decided_as_the_vectors_say(tool: Path, disclosure: dict) -> None:
    answer = {"match": "1", "mismatch": "0", "refused": "-4"}[disclosure["expect"]]
    assert _run(
        tool, "check", disclosure["record_digest"], disclosure["record_key_hex"],
        disclosure["sha256"],
    ) == [answer]


def test_the_merkle_root_is_the_reference_root_for_every_small_tree(tool: Path) -> None:
    from palimpsests.audit.pala.merkle import merkle_root

    leaves = [bytes((i * 11 + j) % 256 for j in range(i % 7)) for i in range(70)]
    for n in (*range(0, 34), 63, 64, 65, 70):
        assert _run(tool, "merkle", *[x.hex() or "-" for x in leaves[:n]]) == [
            merkle_root(leaves[:n]).hex()
        ]
    frozen = VECTORS["merkle"]
    assert len(frozen["leaves"]) == frozen["leaf_count"] == 30
    assert _run(tool, "merkle", *frozen["leaves"]) == [frozen["tree_hash"]]


def _tlvs(body_hex: str) -> dict[int, bytes]:
    from palimpsests.audit.pala.codec import decode_tlvs

    return dict(decode_tlvs(bytes.fromhex(body_hex)))


def _payload_arg(tlvs: dict[int, bytes]) -> str:
    if 0x000D in tlvs:
        return f"plain:{tlvs[0x000D].hex()}"
    if 0x001B in tlvs:
        return f"keyed:{int.from_bytes(tlvs[0x001C], 'little')}:{tlvs[0x001B].hex()}"
    return "none"


@pytest.mark.parametrize("record", _TOOL_RECORDS, ids=lambda r: r["label"])
def test_every_tool_event_body_of_the_inference_vectors_is_reproduced(
    tool: Path, record: dict
) -> None:
    tlvs = _tlvs(record["body_hex"])
    source = str(int.from_bytes(tlvs.get(0x0011, b"\x00\x00"), "little"))
    if int.from_bytes(tlvs[0x0001], "little") == 8:
        detail = tlvs[0x0004].decode() if 0x0004 in tlvs else "-"
        out = _run(tool, "toolcall", tlvs[0x000C].decode(), _payload_arg(tlvs), detail,
                   source, "256")
    else:
        out = _run(tool, "toolresult", str(int.from_bytes(tlvs[0x0008], "little")),
                   tlvs[0x0009].hex(), str(int.from_bytes(tlvs[0x000E], "little")),
                   _payload_arg(tlvs), source, "256")
    assert out == ["0", record["body_hex"]]


def test_the_tool_records_of_the_vectors_cover_both_digest_forms_and_every_source() -> None:
    seen = [_tlvs(r["body_hex"]) for r in _TOOL_RECORDS]
    assert len(seen) == 10
    assert any(0x000D in t for t in seen) and any(0x001B in t for t in seen)
    assert {int.from_bytes(t.get(0x0011, b"\x00\x00"), "little") for t in seen} == {0, 1, 2}


def test_a_tool_event_the_profile_does_not_allow_is_refused(tool: Path) -> None:
    digest, ref = "11" * 32, "22" * 32
    refused = [
        ("toolcall", "x" * 65, "none", "-", "0", "256"),          # name over 64 bytes
        ("toolcall", "t", "none", "d" * 201, "0", "256"),         # detail over 200 bytes
        ("toolcall", "t", "none", "-", "3", "256"),               # a source that does not exist
        ("toolcall", "t", f"keyed:0:{digest}", "-", "0", "256"),  # a keyed digest under key 0
        ("toolresult", "5", ref, "5", "none", "0", "256"),        # an outcome that does not exist
        ("toolresult", "5", ref, "0", f"keyed:0:{digest}", "0", "256"),
    ]
    for args in refused:
        assert _run(tool, *args) == ["-4"], args
    # A buffer one byte short of the body is refused, not overrun.
    whole = _run(tool, "toolcall", "mail.send", f"plain:{digest}", "note", "1", "256")
    size = len(whole[1]) // 2
    assert _run(tool, "toolcall", "mail.send", f"plain:{digest}", "note", "1", str(size)) == whole
    assert _run(tool, "toolcall", "mail.send", f"plain:{digest}", "note", "1",
                str(size - 1)) == ["-1"]


def test_a_chain_from_a_controller_is_read_and_disclosed_by_the_python_reader(
    tool: Path, tmp_path: Path
) -> None:
    from palimpsests.audit.pala.codec import RT_EVENT, RT_MERKLE, decode_tlvs
    from palimpsests.audit.pala.merkle import merkle_root
    from palimpsests.audit.payload_keys import check_disclosure, record_key
    from palimpsests.audit.reader import AuditReader, decode_payload_digest

    segment_key = bytes(range(64, 96))
    args, result = hashlib.sha256(b'{"force":12}').digest(), hashlib.sha256(b"closed").digest()
    path = tmp_path / "machine.pala"
    (call_seq,) = _run(tool, "machine", str(path), segment_key.hex(), args.hex(), result.hex())

    headers = [h for h, _ in iter_records(path.read_bytes())]
    assert verify_headers(headers).chain_ok
    with AuditReader.open(path) as reader:
        records = list(reader.records())
    views = {r.seq: v for r in records if (v := decode_payload_digest(r))}
    assert sorted(views) == [1, 2] and int(call_seq) == 1
    boot_id = Header.decode(headers[1]).boot_id
    for seq, value in ((1, args), (2, result)):
        view = views[seq]
        assert (view.form, view.key_id, view.problem) == ("keyed", 7, None)
        key = record_key(segment_key, seq, boot_id, RT_EVENT)
        assert check_disclosure(view.digest, key, value)
        assert not check_disclosure(view.digest, key, hashlib.sha256(b"other").digest())
    # The key of the call does not open the result.
    assert not check_disclosure(
        views[2].digest, record_key(segment_key, 1, boot_id, RT_EVENT), result
    )

    merkle = Header.decode(headers[3])
    assert merkle.record_type == RT_MERKLE
    tlvs = dict(decode_tlvs(headers[3][156:]))
    assert tlvs[0x0011] == merkle_root([bytes([1, 2, 3, 4]), bytes([5, 6, 7, 8]),
                                        bytes([9, 10, 11, 12])])
    assert int.from_bytes(tlvs[0x0012], "little") == 3


# ─── storage: a log in a file, and what a loss of power leaves ───────────

def _log(tool: Path, path: Path, boot: int, events: int) -> list[str]:
    return _run(tool, "log", str(path), hex(boot), "100", str(events))


def _chain(path: Path) -> tuple[list[Header], list[bytes], object]:
    records = list(iter_records(path.read_bytes()))
    headers = [h for h, _ in records]
    return [Header.decode(h) for h in headers], [b for _, b in records], verify_headers(headers)


def test_a_log_is_begun_then_continued_across_restarts(tool: Path, tmp_path: Path) -> None:
    path = tmp_path / "a.pala"
    assert _log(tool, path, 0xA1, 3) == [
        "new found 0 cut_tail 0 body_ok 1 bad_body_seq 0", "next_seq 4"]
    assert _log(tool, path, 0xB2, 2) == [
        "resumed found 4 cut_tail 0 body_ok 1 bad_body_seq 0", "next_seq 7"]
    assert _log(tool, path, 0xC3, 0) == [
        "resumed found 7 cut_tail 0 body_ok 1 bad_body_seq 0", "next_seq 8"]
    decoded, bodies, result = _chain(path)
    assert result.chain_ok and result.count == 8
    assert [d.record_type for d in decoded] == [0x01, 0x12, 0x12, 0x12, 0x02, 0x12, 0x12, 0x02]
    assert len({d.boot_id for d in decoded}) == 3
    assert bodies[1] == b"event 0 of boot 0xa1" and bodies[5] == b"event 0 of boot 0xb2"


def test_power_lost_at_any_byte_of_the_last_record_costs_that_record_only(
    tool: Path, tmp_path: Path
) -> None:
    """The file is cut at every length from the end of the record before
    the last to one byte short of the whole. Each time the log reopens,
    the cut record is gone, nothing before it has changed, and the chain
    that continues verifies."""
    whole_path = tmp_path / "whole.pala"
    _log(tool, whole_path, 0xA1, 3)
    whole = whole_path.read_bytes()
    records = list(iter_records(whole))
    kept = len(whole) - len(records[-1][0]) - len(records[-1][1])
    assert 0 < kept < len(whole)

    for length in range(kept, len(whole)):
        path = tmp_path / "cut.pala"
        path.write_bytes(whole[:length])
        torn = int(length != kept)
        assert _log(tool, path, 0xB2, 1) == [
            f"resumed found 3 cut_tail {torn} body_ok 1 bad_body_seq 0", "next_seq 5"], length
        after = path.read_bytes()
        assert after[:kept] == whole[:kept]
        decoded, _, result = _chain(path)
        assert result.chain_ok and not result.violations, length
        assert [d.seq for d in decoded] == [0, 1, 2, 3, 4]
        assert [d.record_type for d in decoded] == [0x01, 0x12, 0x12, 0x02, 0x12]


def test_power_lost_inside_the_first_record_leaves_a_log_that_begins_again(
    tool: Path, tmp_path: Path
) -> None:
    whole_path = tmp_path / "whole.pala"
    _log(tool, whole_path, 0xA1, 0)
    whole = whole_path.read_bytes()
    assert len(whole) == 156
    for length in (1, 3, 4, 5, 100, 155):
        path = tmp_path / "cut.pala"
        path.write_bytes(whole[:length])
        assert _log(tool, path, 0xB2, 1)[0] == "new found 0 cut_tail 1 body_ok 1 bad_body_seq 0"
        decoded, _, result = _chain(path)
        assert result.chain_ok and [d.record_type for d in decoded] == [0x01, 0x12]


def test_a_complete_record_with_a_damaged_body_is_kept_and_reported(
    tool: Path, tmp_path: Path
) -> None:
    """Right length, wrong bytes: it may be a cut write, it may be a later
    change. It is not cut away. The header still links, the chain goes on,
    and the port says which record it is."""
    path = tmp_path / "b.pala"
    _log(tool, path, 0xA1, 3)
    data = bytearray(path.read_bytes())
    records = list(iter_records(bytes(data)))
    body_at = sum(len(h) + len(b) for h, b in records[:2]) + len(records[2][0])
    data[body_at] ^= 0x01
    path.write_bytes(bytes(data))
    for last in (False, True):  # in the middle, then as the last record
        assert _log(tool, path, 0xB2, 0) == [
            f"resumed found {4 + last} cut_tail 0 body_ok 0 bad_body_seq 2",
            f"next_seq {5 + last}",
        ]
        assert path.read_bytes()[: len(data)] == bytes(data)
        assert _chain(path)[2].chain_ok
    # As the very last record: the same answer, and still nothing cut.
    tail = tmp_path / "t.pala"
    _log(tool, tail, 0xA1, 2)
    damaged = bytearray(tail.read_bytes())
    damaged[-1] ^= 0x01
    tail.write_bytes(bytes(damaged))
    assert _log(tool, tail, 0xB2, 0)[0] == "resumed found 3 cut_tail 0 body_ok 0 bad_body_seq 2"
    assert tail.read_bytes()[: len(damaged)] == bytes(damaged)


def test_a_broken_chain_is_refused_and_left_exactly_as_found(tool: Path, tmp_path: Path) -> None:
    path = tmp_path / "c.pala"
    _log(tool, path, 0xA1, 3)
    data = bytearray(path.read_bytes())
    first = len(list(iter_records(bytes(data)))[0][0])
    data[first + 36] ^= 0x01  # the second record's prev_hash
    path.write_bytes(bytes(data))
    assert _log(tool, path, 0xB2, 1) == ["refused -2"]
    assert path.read_bytes() == bytes(data)


@pytest.mark.parametrize("content", [
    b"this is not a log at all, and it is longer than one fixed header: " + b"x" * 200,
    b"short",
    b"PAL",  # begins as a record does: a torn first write, and the one case that is cut
])
def test_a_file_that_is_not_a_log_is_not_erased(tool: Path, tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "d.pala"
    path.write_bytes(content)
    out = _log(tool, path, 0xA1, 0)
    if content == b"PAL":
        assert out[0] == "new found 0 cut_tail 1 body_ok 1 bad_body_seq 0"
    else:
        assert out == ["refused -2"] and path.read_bytes() == content


def test_bytes_that_are_not_a_record_after_good_records_stop_the_port(
    tool: Path, tmp_path: Path
) -> None:
    path = tmp_path / "e.pala"
    _log(tool, path, 0xA1, 2)
    good = path.read_bytes()
    for junk in (b"\x00" * 300, b"JUNK", b"\xff" * 7):
        path.write_bytes(good + junk)
        assert _log(tool, path, 0xB2, 1) == ["refused -2"], junk
        assert path.read_bytes() == good + junk


# ─── storage: raw NOR flash, on a simulator that enforces its rules ──────
#
# The simulator aborts if the port programs a unit twice, programs less
# than whole units, or reaches outside its region, so every test below is
# also a test that the port keeps the rules of the strictest flash.

_FLASH_SIZE = 8192


def _flash(tool: Path, image: Path, unit: int, boot: int, events: int,
           cut_at: int = 0, cut_mode: int = 0) -> list[str]:
    return _run(tool, "flash", str(image), str(_FLASH_SIZE), str(unit), hex(boot), str(events),
                str(cut_at), str(cut_mode))


def _flash_export(tool: Path, image: Path, unit: int, out: Path):
    assert _run(tool, "flashexport", str(image), str(_FLASH_SIZE), str(unit), str(out)) == [
        "export 0"]
    return _chain(out)


def _copy_image(src: Path, dst: Path) -> None:
    for suffix in ("", ".programmed", ".unreadable"):
        shutil.copyfile(f"{src}{suffix}", f"{dst}{suffix}")


@pytest.mark.parametrize("unit", [1, 2, 4, 8, 16, 32])
def test_a_log_in_raw_flash_is_begun_continued_and_exported(
    tool: Path, tmp_path: Path, unit: int
) -> None:
    image, out = tmp_path / "flash.img", tmp_path / "out.pala"
    assert _flash(tool, image, unit, 0xA1, 3)[0] == "new found 0 torn 0 bad_slots 0"
    assert _flash(tool, image, unit, 0xB2, 2)[0] == "resumed found 4 torn 0 bad_slots 0"
    decoded, bodies, result = _flash_export(tool, image, unit, out)
    assert result.chain_ok and not result.violations and result.count == 7
    assert [d.record_type for d in decoded] == [0x01, 0x12, 0x12, 0x12, 0x02, 0x12, 0x12]
    assert bodies[1] == b"event 0 of boot 0xa1" and bodies[6] == b"event 1 of boot 0xb2"


@pytest.mark.parametrize("cut_mode", [0, 1], ids=["bits-half-set", "unit-unreadable"])
@pytest.mark.parametrize("unit", [1, 4, 8, 32])
def test_power_lost_during_any_program_step_costs_at_most_the_record_in_progress(
    tool: Path, tmp_path: Path, unit: int, cut_mode: int
) -> None:
    """A power-up writes BOOT and one event. The power is cut during every
    program unit of that in turn, leaving the unit half programmed or, as
    flash with error correction does, unreadable. Each time the next
    power-up finds every record that was complete, loses nothing earlier,
    and continues a chain the Python verifier accepts."""
    base, out = tmp_path / "base.img", tmp_path / "out.pala"
    _flash(tool, base, unit, 0xA1, 2)
    before, _, _ = _flash_export(tool, base, unit, out)
    assert len(before) == 3
    prefix = out.read_bytes()

    probe = tmp_path / "probe.img"
    _copy_image(base, probe)
    units = int(_flash(tool, probe, unit, 0xB2, 1)[1].split()[5])
    assert units > 4

    outcomes = set()
    for cut_at in range(1, units + 1):
        image = tmp_path / "cut.img"
        _copy_image(base, image)
        cut = _flash(tool, image, unit, 0xB2, 1, cut_at, cut_mode)
        assert cut[-1].startswith("rc -3 ") or cut[-1].startswith("rc -1 "), (cut_at, cut)
        again = _flash(tool, image, unit, 0xC3, 1)
        assert again[0].startswith("resumed found ") and again[1].startswith("rc 0 written 1 ")
        decoded, _, result = _flash_export(tool, image, unit, out)
        assert result.chain_ok and not result.violations, cut_at
        assert out.read_bytes()[: len(prefix)] == prefix, cut_at
        types = tuple(d.record_type for d in decoded[3:])
        outcomes.add(types)
        # what the cut power-up finished, then the next power-up's BOOT and event
        assert types in {(0x02, 0x12), (0x02, 0x02, 0x12), (0x02, 0x12, 0x02, 0x12)}, cut_at
        assert [d.seq for d in decoded] == list(range(len(decoded)))
    # the cuts fell before BOOT was sealed, and after it
    assert {(0x02, 0x12), (0x02, 0x02, 0x12)} <= outcomes


def test_a_full_region_refuses_the_record_and_keeps_the_log(tool: Path, tmp_path: Path) -> None:
    image, out = tmp_path / "full.img", tmp_path / "out.pala"
    first = _flash(tool, image, 8, 0xA1, 200)
    rc, written = first[1].split()[1], int(first[1].split()[3])
    assert rc == "-1" and 20 < written < 200
    decoded, _, result = _flash_export(tool, image, 8, out)
    assert result.chain_ok and len(decoded) == written + 1
    snapshot = image.read_bytes()
    # Room is kept for two power-ups to say so in the chain; ordinary
    # records may not use it.
    for boot, found in ((0xB2, written + 1), (0xB3, written + 2)):
        later = _flash(tool, image, 8, boot, 1)
        assert later[0] == f"resumed found {found} torn 0 bad_slots 0"
        assert later[1].startswith("rc -1 written 0 ")
    decoded, _, result = _flash_export(tool, image, 8, out)
    assert result.chain_ok and [d.record_type for d in decoded[-2:]] == [0x02, 0x02]
    snapshot = image.read_bytes()
    # After that a power-up is refused, and not one unit is programmed.
    assert _flash(tool, image, 8, 0xB4, 1) == ["rc -1 written 0 units 0 free 0"]
    assert image.read_bytes() == snapshot


def test_a_region_that_was_never_erased_is_not_written_to(tool: Path, tmp_path: Path) -> None:
    image = tmp_path / "junk.img"
    junk = bytes((i * 131 + 7) % 251 for i in range(_FLASH_SIZE))
    image.write_bytes(junk)
    assert _flash(tool, image, 8, 0xA1, 1) == ["rc -1 written 0 units 0 free 0"]
    assert image.read_bytes() == junk


def test_a_record_changed_in_the_flash_is_refused(tool: Path, tmp_path: Path) -> None:
    """Its seal no longer matches, so the frame reads as unfinished; the
    record after it then links to nothing, and the chain is refused."""
    image = tmp_path / "t.img"
    _flash(tool, image, 8, 0xA1, 3)
    data = bytearray(image.read_bytes())
    at = data.index(b"event 1 of boot")
    data[at] ^= 0x01
    image.write_bytes(bytes(data))
    assert _flash(tool, image, 8, 0xB2, 1) == ["rc -2 written 0 units 0 free 0"]
    assert image.read_bytes() == bytes(data)


# ─── storage: two regions of flash used in turn ──────────────────────────
#
# A full region is followed by the next segment of the same chain in the
# other region, opened by the inference profile's SEGMENT_CONTINUATION
# (section 3.2). The full one is exported and erased; here the test does
# both, as the integrator would.

_TURN_SIZE = 4096
_SEG = {"kind": 0x0001, "head": 0x0012, "index": 0x0013, "retention": 0x0014, "root": 0x0015}


def _turn(tool: Path, image: Path, unit: int, boot: int, events: int,
          cut_at: int = 0, cut_mode: int = 0, retention: int = 0) -> list[str]:
    return _run(tool, "flashturn", str(image), str(_TURN_SIZE), str(unit), hex(boot),
                str(events), str(cut_at), str(cut_mode), str(retention))


def _turn_export(tool: Path, image: Path, unit: int, region: str, out: Path) -> bytes:
    assert _run(tool, "flashturnexport", str(image), str(_TURN_SIZE), str(unit), region,
                str(out)) == ["export 0"]
    return out.read_bytes()


def _erase(image: Path, unit: int, region: str) -> None:
    """What the integrator does to a region whose records have left the device."""
    lo = 0 if region == "a" else _TURN_SIZE
    data = bytearray(image.read_bytes())
    data[lo:lo + _TURN_SIZE] = b"\xff" * _TURN_SIZE
    image.write_bytes(bytes(data))
    for suffix in (".programmed", ".unreadable"):
        side = Path(f"{image}{suffix}")
        marks = bytearray(side.read_bytes())
        marks[lo // unit:(lo + _TURN_SIZE) // unit] = bytes(_TURN_SIZE // unit)
        side.write_bytes(bytes(marks))


def _body_tlvs(body: bytes) -> dict[int, bytes]:
    out, at = {}, 0
    while at < len(body):
        kind, size = int.from_bytes(body[at:at + 2], "little"), int.from_bytes(
            body[at + 2:at + 4], "little")
        out[kind] = body[at + 4:at + 4 + size]
        at += 4 + size
    return out


def _whole(parts: list[bytes]):
    records = [r for part in parts for r in iter_records(part)]
    headers = [h for h, _ in records]
    return headers, [b for _, b in records], verify_headers(headers)


@pytest.mark.parametrize("unit", [1, 8, 32])
def test_a_full_region_is_followed_by_the_next_segment_of_the_same_chain(
    tool: Path, tmp_path: Path, unit: int
) -> None:
    from palimpsests.audit.pala.frontier import MerkleFrontier

    image, out = tmp_path / "two.img", tmp_path / "out.pala"
    first = _turn(tool, image, unit, 0xA1, 25, retention=31536000)
    assert first[0].startswith("region a rc 0 records 0 ") and " blank 1 " in first[0]
    assert first[2:4] == ["new a found 0", "continue in b rc 0"]
    assert first[-1].startswith("rc 0 written 25 ") and first[-1].endswith(" turns 1 in b")

    seg0 = _turn_export(tool, image, unit, "a", out)
    seg1 = _turn_export(tool, image, unit, "b", out)
    headers, bodies, result = _whole([seg0, seg1])
    assert result.chain_ok and not result.violations and result.count == 27
    n0 = len(list(iter_records(seg0)))

    # The first record of the second region says what precedes it.
    cut = Header.decode(headers[n0])
    said = _body_tlvs(bodies[n0])
    assert cut.record_type == 0x12 and cut.seq == n0 and cut.key_id == 0
    assert list(said) == sorted(said) and said[_SEG["kind"]] == (11).to_bytes(2, "little")
    assert 0x0004 not in said  # an ordinary move has nothing to explain
    assert said[_SEG["head"]] == cut.prev_hash == record_hash(headers[n0 - 1])
    assert said[_SEG["index"]] == (1).to_bytes(4, "little")
    assert said[_SEG["retention"]] == (31536000).to_bytes(8, "little")
    tree = MerkleFrontier.from_record_hashes(record_hash(h) for h in headers[:n0])
    assert said[_SEG["root"]] == tree.root()

    # The second region alone: a chain taken up mid-stream, whole from there.
    alone = [h for h, _ in iter_records(seg1)]
    assert verify_headers(alone, start_prev=cut.prev_hash).chain_ok
    assert not verify_headers(alone).chain_ok  # core section 4.2: its first record is no GENESIS

    # The first region has left the device and is erased. A later power-up
    # goes on in the second, fills it, and returns to the first: the root
    # it states covers records this power-up never saw.
    _erase(image, unit, "a")
    more = 10 if unit == 32 else 20  # enough to fill the second region, not the first again
    second = _turn(tool, image, unit, 0xB2, more)
    assert second[0].startswith("region a rc 0 records 0 ") and " blank 1 " in second[0]
    assert second[1].startswith(f"region b rc 0 records {27 - n0} first {n0} last 26 segment 1 ")
    assert second[2] == f"resumed b found {27 - n0}"
    assert second[-1].startswith(f"rc 0 written {more} ") and second[-1].endswith(" turns 1 in a")
    seg1 = _turn_export(tool, image, unit, "b", out)
    seg2 = _turn_export(tool, image, unit, "a", out)
    headers, bodies, result = _whole([seg0, seg1, seg2])
    assert result.chain_ok and not result.violations and result.count == 27 + more + 2
    n1 = n0 + len(list(iter_records(seg1)))
    said = _body_tlvs(bodies[n1])
    assert said[_SEG["index"]] == (2).to_bytes(4, "little")
    assert said[_SEG["head"]] == record_hash(headers[n1 - 1])
    tree = MerkleFrontier.from_record_hashes(record_hash(h) for h in headers[:n1])
    assert said[_SEG["root"]] == tree.root()
    assert len({Header.decode(h).boot_id for h in headers}) == 2


def test_the_other_region_is_not_written_over_while_it_holds_records(
    tool: Path, tmp_path: Path
) -> None:
    image = tmp_path / "two.img"
    _turn(tool, image, 8, 0xA1, 25)
    snapshot = image.read_bytes()[:_TURN_SIZE]
    # Region a was not erased: when b fills, there is nowhere to go.
    stuck = _turn(tool, image, 8, 0xB2, 40)
    assert "continue in a rc -2" in stuck and stuck[-1].startswith("rc -2 ")
    assert image.read_bytes()[:_TURN_SIZE] == snapshot


@pytest.mark.parametrize("cut_mode", [0, 1], ids=["bits-half-set", "unit-unreadable"])
@pytest.mark.parametrize("unit", [4, 8, 32])
def test_power_lost_at_any_step_of_the_move_to_the_next_region_loses_nothing(
    tool: Path, tmp_path: Path, unit: int, cut_mode: int
) -> None:
    """A power-up fills what is left of one region, moves to the other and
    writes there. The power is cut during every program unit of that in
    turn. Each time the next power-up finds the newest records, goes on,
    and the two regions together are one chain the Python verifier
    accepts, with every earlier record as it was."""
    base, out = tmp_path / "base.img", tmp_path / "out.pala"
    # The first region with room for one more event, the second erased.
    fits = 1
    while _turn(tool, tmp_path / f"try{fits}.img", unit, 0xA1, fits)[-1].endswith(" turns 0 in a"):
        fits += 1
    assert _turn(tool, base, unit, 0xA1, fits - 2)[-1].endswith(" turns 0 in a")
    prefix = _turn_export(tool, base, unit, "a", out)

    probe = tmp_path / "probe.img"
    _copy_image(base, probe)
    whole = _turn(tool, probe, unit, 0xB2, 3)
    assert "continue in b rc 0" in whole and whole[-1].startswith("rc 0 written 3 ")
    units = int(whole[-1].split()[5])

    seen = set()
    for cut_at in range(1, units + 1):
        image = tmp_path / "cut.img"
        _copy_image(base, image)
        cut = _turn(tool, image, unit, 0xB2, 3, cut_at, cut_mode)
        assert not cut[-1].startswith("rc 0 "), (cut_at, cut)
        again = _turn(tool, image, unit, 0xC3, 3)
        assert again[-1].startswith("rc 0 written 3 "), (cut_at, again)
        seen.add(again[2].split()[1])  # the region the next power-up opened
        a = _turn_export(tool, image, unit, "a", out)
        b = _turn_export(tool, image, unit, "b", out)
        headers, bodies, result = _whole([a, b])
        assert result.chain_ok and not result.violations, cut_at
        assert a[: len(prefix)] == prefix, cut_at
        decoded = [Header.decode(h) for h in headers]
        assert [d.seq for d in decoded] == list(range(len(decoded))), cut_at
        first_b = len(list(iter_records(a)))
        assert _body_tlvs(bodies[first_b])[_SEG["kind"]] == (11).to_bytes(2, "little"), cut_at
        assert bodies[-1] == b"event 2 of boot 0xc3"
    # the cuts fell before the move was complete, and after it
    assert seen == {"a", "b"}


# ─── the directory as a package ───────────────────────────────────────────
#
# embedded/pala is built three ways: by the commands above, as a plain
# CMake library, and as an ESP-IDF component. ESP-IDF is not on the test
# machines; what is held here is that the lists of files agree, so that a
# source added to one build is not forgotten in the others.


def _cmake_sources() -> set[str]:
    text = (C / "CMakeLists.txt").read_text()
    return set(re.findall(r"(?:src|ports)/[\w/]+\.c", text))


def test_every_portable_source_is_in_the_cmake_list() -> None:
    listed = _cmake_sources()
    on_disk = {p.relative_to(C).as_posix() for d in ("src", "ports") for p in (C / d).rglob("*.c")}
    assert listed == on_disk
    for name in listed:
        assert (C / name).is_file()


def test_the_plain_cmake_library_builds(tmp_path: Path) -> None:
    cmake = shutil.which("cmake")
    if cmake is None:
        pytest.skip("no cmake")
    if sys.platform == "win32":
        # the file port needs fsync and ftruncate, as the tests above do
        pytest.skip("the C code is not built on Windows here")
    build = tmp_path / "build"
    subprocess.run([cmake, "-S", str(C), "-B", str(build), "-DPALA_STDIO_PORT=ON"],
                   check=True, capture_output=True)
    subprocess.run([cmake, "--build", str(build)], check=True, capture_output=True)
    assert list(build.glob("libpala.a")) or list(build.rglob("pala.lib"))


def test_the_esp_idf_manifest_and_example_are_whole() -> None:
    manifest = (C / "idf_component.yml").read_text()
    assert re.search(r'^version: "\d+\.\d+\.\d+"$', manifest, re.M)
    assert 'license: "Apache-2.0"' in manifest and (C / "LICENSE").is_file()
    assert re.search(r'^  path: "embedded/pala"$', manifest, re.M)
    description = re.search(r'^description: "(.*)"$', manifest, re.M).group(1)
    assert len(description) <= 160
    # the host-side test driver does not go to a device
    assert '- "tools/**/*"' in manifest

    example = C / "examples" / "esp_idf_two_regions"
    for name in ("CMakeLists.txt", "partitions.csv", "sdkconfig.defaults", "README.md",
                 "main/CMakeLists.txt", "main/main.c", "main/idf_component.yml"):
        assert (example / name).is_file(), name
    wants = (example / "main" / "idf_component.yml").read_text()
    back = re.search(r'override_path: "(.*)"', wants).group(1)
    # from the example's main directory back to the component it is an example of
    assert (example / "main" / back).resolve() == C.resolve()
    # the partitions the program asks for by name are in the table it ships
    table = (example / "partitions.csv").read_text()
    for name in re.findall(r'"(pala_\w+)"', (example / "main" / "main.c").read_text()):
        assert re.search(rf"^{name},", table, re.M), name


def _as_printed(region: str, data: bytes) -> str:
    """A region's records as the ESP-IDF example prints them on the serial port."""
    import base64

    text = base64.b64encode(data).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return "\n".join([f"PALA-BEGIN {region}", "I (123) wifi: a line of the system's own",
                       *lines, f"PALA-END {region} rc 0 bytes {len(data)}"]) + "\n"


def test_the_example_s_host_script_reads_what_the_board_prints(
    tool: Path, tmp_path: Path
) -> None:
    """check_dump.py is the only part of the ESP-IDF example that runs on
    the host. It is fed two regions written by the C port: whole, they are
    one chain; with a record taken out, or changed between two printings,
    it says so."""
    image, out = tmp_path / "two.img", tmp_path / "out.pala"
    _turn(tool, image, 8, 0xA1, 25)
    a = _turn_export(tool, image, 8, "a", out)
    b = _turn_export(tool, image, 8, "b", out)
    script = C / "examples" / "two_regions" / "check_dump.py"

    def check(*logs: str):
        paths = []
        for n, text in enumerate(logs):
            path = tmp_path / f"monitor{n}.log"
            path.write_text(text)
            paths.append(str(path))
        return subprocess.run([sys.executable, str(script), *paths],
                              capture_output=True, text=True)

    # two power-ups: the first printed region a alone, the second both
    whole = check(_as_printed("a", a), _as_printed("a", a) + _as_printed("b", b)
                  + "PALA-BEGIN b\nQUJD")  # and the power went during a third printing
    assert whole.returncode == 0, whole.stdout + whole.stderr
    assert "records 0..26 (27), 1 power-ups, 1 moves to the other region" in whole.stdout
    assert "3 printings of a region read, 1 cut short by a power loss" in whole.stdout
    assert whole.stdout.rstrip().endswith("OK: one chain, nothing missing, nothing changed")

    records = list(iter_records(a))
    gone = b"".join(h + body for h, body in records[:5] + records[6:])
    missing = check(_as_printed("a", gone), _as_printed("b", b))
    assert missing.returncode == 1 and "FAILED: 1 records missing, first at 5" in missing.stdout

    header, body = records[5]
    other = b"".join(h + x for h, x in records[:5]) + header + body[:-1] + b"!" + b"".join(
        h + x for h, x in records[6:])
    changed = check(_as_printed("a", a), _as_printed("a", other))
    assert changed.returncode == 1 and "record 5 differs between two printings" in changed.stdout

    assert check("nothing of ours here\n").returncode == 2


@pytest.mark.parametrize("cut_mode", [0, 1], ids=["bits-half-set", "unit-unreadable"])
@pytest.mark.parametrize("unit", [1, 8, 32])
def test_the_example_s_shared_part_lives_through_a_series_of_power_cuts(
    tool: Path, tmp_path: Path, unit: int, cut_mode: int
) -> None:
    """examples/two_regions is what the ESP-IDF and STM32 examples run.
    Here it runs on the simulator as a board would: thirty power-ups on
    one image, each cut during a different program unit, some in the
    middle of a move to the other region. What it printed, power-up by
    power-up, is given to check_dump.py as a serial log would be."""
    image = tmp_path / "board.img"
    script = C / "examples" / "two_regions" / "check_dump.py"

    def power_up(boot: int, records: int, cut_at: int = 0) -> list[str]:
        return _run(tool, "tworegions", str(image), str(_TURN_SIZE), str(unit), hex(boot),
                    str(records), str(cut_at), str(cut_mode))

    probe = tmp_path / "probe.img"
    whole = _run(tool, "tworegions", str(probe), str(_TURN_SIZE), str(unit), "0x01", "70",
                 "0", "0")
    assert whole[-1].startswith("PALA stopped rc 0 units ")
    units = int(whole[-1].split()[-1])
    assert sum(line.startswith("PALA continue in") for line in whole) >= 3

    logs, moves, cuts = [], 0, 0
    for n in range(30):
        # early and late: during BOOT, during a move, in the middle of the records
        cut_at = 1 + (n * 7919) % units if n % 3 else 1 + n % 7
        out = power_up(0x10 + n, 70, cut_at)
        assert out[-1].startswith(("PALA stopped rc -3 ", "PALA stopped rc 0 ")), (n, out[-3:])
        cuts += out[-1].startswith("PALA stopped rc -3 ")
        moves += sum(line == "PALA continue in a rc 0" or line == "PALA continue in b rc 0"
                     for line in out)
        path = tmp_path / f"monitor{n:02d}.log"
        path.write_text("\n".join(out) + "\n")
        logs.append(str(path))
    last = power_up(0x77, 5)
    assert last[-1].startswith("PALA stopped rc 0 ")
    final = tmp_path / "monitor99.log"
    final.write_text("\n".join(last) + "\n" + "\n".join(power_up(0x78, 0, 1)) + "\n")
    logs.append(str(final))

    done = subprocess.run([sys.executable, str(script), *logs], capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.rstrip().endswith("OK: one chain, nothing missing, nothing changed")
    said = re.search(r"records 0\.\.(\d+) \(\d+\), (\d+) power-ups, (\d+) moves", done.stdout)
    assert int(said.group(1)) > 300 and int(said.group(2)) >= 20 and int(said.group(3)) >= 3
    assert cuts >= 20 and moves >= 3


def test_a_device_that_keeps_losing_power_on_a_full_region_still_goes_on(
    tool: Path, tmp_path: Path
) -> None:
    """A region is full. Three power-ups in a row die just after they
    began: the first two write their BOOT in the room kept for it, the
    third finds none. It is not refused: the log goes on in the other
    region, whose first record opens the segment and whose second is the
    BOOT of that power-up."""
    unit, image, out = 8, tmp_path / "board.img", tmp_path / "out.pala"

    def power_up(boot: int, records: int, cut_at: int = 0) -> list[str]:
        return _run(tool, "tworegions", str(image), str(_TURN_SIZE), str(unit), hex(boot),
                    str(records), str(cut_at), "0")

    fits = 1
    while not any(line.startswith("PALA continue") for line in _run(
            tool, "tworegions", str(tmp_path / f"t{fits}.img"), str(_TURN_SIZE), str(unit),
            "0x01", str(fits), "0", "0")):
        fits += 1
    assert power_up(0xA1, fits - 1)[-1].startswith("PALA stopped rc 0 ")  # region a is full

    boot_units = (8 + 160 + 8) // unit
    for boot in (0xB1, 0xB2):  # BOOT fits in the room kept for it; the move is cut at once
        died = power_up(boot, 3, boot_units + 1)
        assert f"PALA open a rc 0 resumed 1 found {fits + (boot - 0xB1)}" in died
        assert died[-1].startswith("PALA stopped rc -3 ")
    third = power_up(0xC3, 3)
    assert f"PALA open a rc -1 resumed 1 found {fits + 2}" in third
    assert "PALA continue in b rc 0" in third and third[-1].startswith("PALA stopped rc 0 ")

    a = _turn_export(tool, image, unit, "a", out)
    b = _turn_export(tool, image, unit, "b", out)
    headers, bodies, result = _whole([a, b])
    assert result.chain_ok and not result.violations
    first_b = len(list(iter_records(a)))
    decoded = [Header.decode(h) for h in headers]
    assert [d.seq for d in decoded] == list(range(len(decoded)))
    assert [d.record_type for d in decoded[first_b - 2:first_b + 2]] == [0x02, 0x02, 0x12, 0x02]
    opening = _body_tlvs(bodies[first_b])
    assert opening[_SEG["kind"]] == (11).to_bytes(2, "little") and list(opening) == sorted(opening)
    # the record says why this power-up does not begin with BOOT
    assert opening[0x0004] == b"opened at power-up: the region before had no room for BOOT"
    assert decoded[first_b].boot_id == decoded[first_b + 1].boot_id == bytes([0xC3]) * 16
    assert decoded[first_b - 1].boot_id == bytes([0xB2]) * 16
    assert [body for body in bodies[first_b + 2:]] == [b"tick 0", b"tick 1", b"tick 2"]

    # the next power-up reads that segment back and goes on in it
    fourth = power_up(0xD4, 1)
    assert "PALA open b rc 0 resumed 1 found 5" in fourth
    assert fourth[-1].startswith("PALA stopped rc 0 ")

    # and the Python reader has nothing to say against it
    from palimpsests.audit.reader import AuditReader

    whole = tmp_path / "whole.pala"
    whole.write_bytes(a + b)
    with AuditReader.open(whole) as reader:
        report = reader.verify()
    codes = {item.code for item in report.advisory.items}
    assert not {c for c in codes if c.startswith("continuation_")}, codes
    assert "mono_regression_in_boot" not in codes


def test_the_zephyr_module_and_example_are_whole() -> None:
    """Zephyr is not on the test machines. What is held: the two module
    descriptions lead to the same build files, those name sources that
    exist, and the example asks for partitions its overlays define."""
    for root, prefix in ((C, ""), (ROOT, "embedded/pala/")):
        text = (root / "zephyr" / "module.yml").read_text()
        assert re.search(r"^name: pala$", text, re.M)
        assert (root / re.search(r"^  cmake: (.+)$", text, re.M).group(1)).samefile(C / "zephyr")
        assert re.search(r"^  kconfig: (.+)$", text, re.M).group(1) == f"{prefix}zephyr/Kconfig"
    build = (C / "zephyr" / "CMakeLists.txt").read_text()
    named = re.findall(r"\.\./((?:src|ports)/[\w/]+\.c)", build)
    assert set(named) == {"src/pala_core.c", "src/pala_profile.c", "ports/pala_flash.c",
                          "ports/zephyr/pala_zephyr_flash.c"}
    for name in named:
        assert (C / name).is_file(), name
    for symbol in re.findall(r"CONFIG_(PALA\w*)", build):
        assert re.search(rf"^(?:menu)?config {symbol}$", (C / "zephyr" / "Kconfig").read_text(),
                         re.M), symbol

    example = C / "examples" / "zephyr_two_regions"
    main = (example / "src" / "main.c").read_text()
    overlays = sorted((example / "boards").glob("*.overlay"))
    assert len(overlays) == 2 and overlays[0].read_text() == overlays[1].read_text()
    for label in re.findall(r"PARTITION_ID\((pala_\w+)\)", main):
        assert f"{label}:" in overlays[0].read_text(), label
    assert "CONFIG_PALA=y" in (example / "prj.conf").read_text()

