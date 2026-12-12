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
    # The machine's log, on top of the flash port.
    logdir = f"-I{C / 'log'}"
    mlog = out.with_name("pala_log.o")
    link = out.with_name("pala_link.o")
    for src, obj in (("pala_log.c", mlog), ("pala_link.c", link)):
        subprocess.run(
            [cc, *STRICT, "-Os", *sanitize, include, ports, logdir, "-c",
             str(C / "log" / src), "-o", str(obj)],
            check=True,
        )
    subprocess.run(
        [cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror", *sanitize,
         include, ports, shared, logdir, f"-I{C / 'tools'}", str(C / "tools" / "pala_tool.c"),
         str(core), str(profile), str(stdio), str(flash), str(two), str(mlog), str(link),
         "-o", str(out)],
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
    return set(re.findall(r"(?:src|ports|log)/[\w/]+\.c", text))


def test_every_portable_source_is_in_the_cmake_list() -> None:
    listed = _cmake_sources()
    on_disk = {p.relative_to(C).as_posix() for d in ("src", "ports", "log")
               for p in (C / d).rglob("*.c")}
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

    for example in (C / "examples" / "esp_idf_two_regions",
                    C / "examples" / "esp_idf_machine_log"):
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
    named = re.findall(r"\.\./((?:src|ports|log)/[\w/]+\.c)", build)
    assert set(named) == {"src/pala_core.c", "src/pala_profile.c", "ports/pala_flash.c",
                          "ports/zephyr/pala_zephyr_flash.c", "log/pala_log.c",
                          "log/pala_link.c"}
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



# ---- the machine's log -----------------------------------------------------
#
# embedded/pala/log on two simulated regions: what a control program gets
# from one call each, what a full store does, and what a receiver ends up
# holding. The numbers are those of docs/specs/pala-1/profiles/machine.md.

_K = {"state": 200, "changed": 201, "config": 202, "intervention": 203, "ack": 204,
      "note": 205, "retired": 206, "carried": 207, "decision": 300}


def _mlog(tool: Path, image: Path, script: str, *, boot: int = 1, size: int = 32768,
          unit: int = 8, version: str = "2.4.1", config: str = "limits-a", mode: str = "ring",
          cut_at: int = 0, cut_mode: int = 0, erase_cut: int = 0,
          out: Path | None = None) -> tuple[list[str], dict[str, int]]:
    lines = _run(tool, "mlog", str(image), str(size), str(unit), hex(boot), version, config,
                 mode, str(cut_at), str(cut_mode), str(erase_cut), script,
                 str(out if out else image.with_suffix(".unused")))
    words = lines[-1].split()
    status = {}
    for i, word in enumerate(words):
        if word in ("next", "first", "acked", "upto", "retired", "not_carried", "stopped"):
            status[word] = int(words[i + 1])
    at = words.index("lost")
    status["lost"] = tuple(int(w) for w in words[at + 1:at + 4])
    done = lines[-2].split()
    status["done"], status["refused"], status["units"] = int(done[1]), int(done[3]), int(done[5])
    return lines, status


def _mtlvs(body: bytes) -> list[tuple[int, bytes]]:
    out, at = [], 0
    while at + 4 <= len(body):
        size = int.from_bytes(body[at + 2:at + 4], "little")
        out.append((int.from_bytes(body[at:at + 2], "little"), body[at + 4:at + 4 + size]))
        at += 4 + size
    assert at == len(body)
    return out


def _mkind(header: Header, body: bytes) -> int | None:
    if header.record_type not in (0x12, 0x40) or body[:4] != b"\x01\x00\x02\x00":
        return None
    return int.from_bytes(body[4:6], "little")


def _mfields(body: bytes) -> list[tuple[str, object]]:
    out = []
    for tag, value in _mtlvs(body):
        if tag != 0x0108:
            continue
        kind, n = value[0], value[1]
        name, raw = value[2:2 + n].decode(), value[2 + n:]
        if kind == 1:
            out.append((name, int.from_bytes(raw, "little", signed=True)))
        elif kind == 2:
            out.append((name, int.from_bytes(raw, "little")))
        elif kind == 3:
            out.append((name, bool(raw[0])))
        else:
            out.append((name, raw.decode() if kind == 4 else raw))
    return out


def _mread(path: Path):
    """The records of an export, and the core's verdict on them: from
    GENESIS, or from the prev_hash of the first record when the device
    no longer holds the beginning."""
    records = [(Header.decode(h), h, b) for h, b in iter_records(path.read_bytes())]
    first = records[0][0]
    result = verify_headers([h for _, h, _ in records],
                            start_prev=None if first.seq == 0 else first.prev_hash)
    assert result.chain_ok and not result.violations, result.violations[:3]
    for header, _, body in records:
        assert header.key_id == 0
        if header.body_len:
            assert hashlib.sha256(body).digest() == header.body_digest
    return records


def test_a_control_program_says_what_happened_in_one_call_each(
    tool: Path, tmp_path: Path
) -> None:
    image, out = tmp_path / "m.img", tmp_path / "m.pala"
    lines, st = _mlog(tool, image, "d2,c1,i2,n1,r,b2,e", out=out)
    assert lines[0] == "start 0" and st["done"] == 7 and st["refused"] == 2
    assert st["lost"] == (0, 0, 0)  # a call that was wrong is not a record that was lost
    records = _mread(out)
    assert [h.record_type for h, _, _ in records[:2]] == [0x01, 0x12]
    kinds = [_mkind(h, b) for h, _, b in records]
    assert kinds == [None, 200, 300, 300, 202, 203, 203, 205, 202]
    assert all(h.record_type == (0x40 if k == 300 else 0x12)
               for (h, _, _), k in zip(records[1:], kinds[1:], strict=True))

    state = dict(_mtlvs(records[1][2]))
    assert state[0x0100] == b"arm-controller" and state[0x0101] == b"2.4.1"
    assert state[0x0102] == hashlib.sha256(b"the program as it lies in memory").digest()
    assert state[0x0103] == hashlib.sha256(b"limits-a").digest()

    decision = records[2][2]
    assert dict(_mtlvs(decision))[0x0100] == b"protective_stop"
    assert _mfields(decision) == [("distance_mm", 400), ("limit_mm", 500), ("zone_clear", False),
                                  ("outcome", "stop")]
    assert _mfields(records[3][2])[0] == ("distance_mm", 399)
    assert dict(_mtlvs(records[4][2]))[0x0100] == b"speed_limit_mm_s"
    assert _mfields(records[4][2]) == [("from", 250), ("to", 300)]
    assert [dict(_mtlvs(records[n][2]))[0x0107] for n in (5, 6)] == [b"\x00", b"\x01"]
    assert _mfields(records[5][2]) == [("role", "technician"), ("session", 0)]
    assert _mfields(records[7][2]) == [("millivolts", 24000)]
    replaced = dict(_mtlvs(records[8][2]))
    assert replaced[0x0103] == hashlib.sha256(b"settings, replaced").digest()
    assert replaced[0x0106] == state[0x0103]
    # every record names who wrote it
    assert all(b"controller" in h for _, h, _ in records[1:])


def test_software_that_differs_from_the_last_power_up_is_recorded(
    tool: Path, tmp_path: Path
) -> None:
    image, out = tmp_path / "m.img", tmp_path / "m.pala"
    _mlog(tool, image, "d1", boot=1)
    _mlog(tool, image, "d1", boot=2)                       # the same: nothing to say
    _mlog(tool, image, "d1", boot=3, version="2.5.0")      # a new version
    _mlog(tool, image, "r", boot=4, version="2.5.0")       # settings replaced while running
    # ... and found in force at the next power-up: that was recorded when it happened
    _mlog(tool, image, "d1", boot=5, version="2.5.0", config="settings, replaced")
    _, st = _mlog(tool, image, "e", boot=6, version="2.5.0", config="limits-b", out=out)
    records = _mread(out)
    kinds = [_mkind(h, b) for h, _, b in records]
    assert kinds.count(200) == 6 and kinds.count(201) == 2
    first, second = [dict(_mtlvs(b)) for h, _, b in records if _mkind(h, b) == 201]
    assert (first[0x0101], first[0x0104]) == (b"2.5.0", b"2.4.1")
    assert first[0x0103] == first[0x0106]  # the settings were the same
    assert second[0x0106] == hashlib.sha256(b"settings, replaced").digest()
    assert second[0x0103] == hashlib.sha256(b"limits-b").digest()
    # each follows the statement of what was found, in the same power-up
    for at, kind in enumerate(kinds):
        if kind == 201:
            assert kinds[at - 1] == 200 and records[at - 2][0].record_type == 0x02


@pytest.mark.parametrize("unit", [1, 8, 32])
def test_a_full_store_makes_room_and_says_what_it_erased(
    tool: Path, tmp_path: Path, unit: int
) -> None:
    """Nothing is exported. Three power-ups write far more than two
    regions hold. The oldest records go; that they went is on the
    record, the total of it is right, notes did not crowd out the rest,
    and the rare records that matter were carried over whole."""
    image, out = tmp_path / "m.img", tmp_path / "m.pala"
    originals = {}
    for boot in (1, 2, 3):
        # what was written, taken before the ring turns: the test's own copy
        _, st = _mlog(tool, image, "i3,c2,e", boot=boot, unit=unit, version=f"2.4.{boot}",
                      out=out)
        for header, raw, body in _mread(out):
            if _mkind(header, body) in (201, 202, 203):
                originals[header.seq] = (raw, body)
        lines, st = _mlog(tool, image, "d60,n200,d80,e", boot=0x10 + boot, unit=unit,
                          version=f"2.4.{boot}", out=out)
        assert lines[0] == "start 0" and st["done"] >= 140 + 20
    records = _mread(out)
    first = records[0][0]
    assert first.seq > 300 and st["first"] == first.seq
    # every record below the first one here was erased unconfirmed, and counted once
    assert st["retired"] == first.seq
    assert _mkind(first, records[0][2]) == 11  # a region begins by saying what precedes it

    kinds = [_mkind(h, b) for h, _, b in records]
    retired = [dict(_mtlvs(b)) for h, _, b in records if _mkind(h, b) == 206]
    assert retired and int.from_bytes(retired[-1][0x011A], "little") == st["retired"]
    assert int.from_bytes(retired[-1][0x0119], "little") == first.seq - 1
    assert st["not_carried"] == int.from_bytes(retired[-1][0x011B], "little")

    # notes: a bounded share of each region, the rest counted as lost
    assert 0 < kinds.count(205) < 80 and st["refused"] > 100
    shed = [h for h, _, _ in records if h.record_type == 0x30]
    assert shed and all(h.body_len == 0 for h in shed)

    # each region says what software wrote it
    for at, kind in enumerate(kinds):
        if kind == 11:
            assert 200 in kinds[at + 1:at + 4]

    # what was carried over is the original, byte for byte
    here = {h.seq for h, _, _ in records}
    carried = {}
    for header, _, body in records:
        if _mkind(header, body) == 207:
            tlvs = dict(_mtlvs(body))
            original = Header.decode(tlvs[0x0120])
            assert hashlib.sha256(tlvs[0x0121]).digest() == original.body_digest
            assert original.seq not in carried, "carried twice into what is here"
            carried[original.seq] = (tlvs[0x0120], tlvs[0x0121])
    gone = {seq for seq in originals if seq not in here}
    assert len(gone) >= 10 and set(carried) <= gone
    for seq in carried:
        assert carried[seq] == originals[seq]
    # the room for them is bounded, and what did not fit is counted
    assert len(gone - set(carried)) == st["not_carried"] <= 2


def test_a_receiver_that_confirms_what_it_took_ends_with_one_chain(
    tool: Path, tmp_path: Path
) -> None:
    """A station takes what the device has, confirms it, and comes back.
    The device turns through its regions many times in between. What the
    station holds in the end is one chain from GENESIS with nothing
    missing, and the device never had to record an erasure."""
    image, out = tmp_path / "m.img", tmp_path / "m.pala"
    held: dict[int, bytes] = {}
    bodies: dict[int, bytes] = {}
    for boot in range(1, 9):
        # between two visits it writes less than one region holds: what the
        # ring comes round to has always been confirmed
        lines, st = _mlog(tool, image, "d50,i1,e+,a,d20", boot=boot, out=out)
        assert lines[0] == "start 0" and lines[2].endswith(" 0") and st["refused"] == 0
        for header, raw, body in ((Header.decode(h), h, b)
                                  for h, b in iter_records(out.read_bytes())):
            assert held.setdefault(header.seq, raw) == raw
            bodies[header.seq] = body
        out.unlink()
    assert st["retired"] == 0 and st["not_carried"] == 0 and st["first"] > 300
    assert sorted(held) == list(range(len(held)))
    result = verify_headers([held[seq] for seq in sorted(held)])
    assert result.chain_ok and not result.violations and result.count == len(held) > 500
    kinds = [_mkind(Header.decode(held[s]), bodies[s]) for s in sorted(held)]
    # seven confirmations: the eighth was written after the last visit
    assert kinds.count(204) == 7 and 206 not in kinds and 207 not in kinds
    # a confirmation names the record it covers by its hash
    for seq in sorted(held):
        if kinds[seq] == 204:
            tlvs = dict(_mtlvs(bodies[seq]))
            upto = int.from_bytes(tlvs[0x0110], "little")
            assert tlvs[0x0111] == record_hash(held[upto]) and upto == seq - 1
            assert tlvs[0x0112] == b"station-7"

    # a hash that is not the device's own confirms nothing
    lines, st2 = _mlog(tool, image, "A", boot=0x20)
    assert lines[1].endswith(" -2") and st2["upto"] == st["upto"]


def test_a_log_told_to_stop_erases_nothing_and_counts_what_it_refused(
    tool: Path, tmp_path: Path
) -> None:
    image, out = tmp_path / "m.img", tmp_path / "m.pala"
    lines, st = _mlog(tool, image, "d400,n3", mode="stop", size=8192)
    assert lines[0] == "start 0" and st["stopped"] == 1 and st["first"] == 0
    assert st["lost"][0] == 3 and st["lost"][1] > 300 and st["done"] + st["refused"] == 403
    full = st["next"]
    # more power-ups than there is room to record: the log opens all the same
    for boot in range(2, 9):
        lines, st = _mlog(tool, image, "d2", mode="stop", size=8192, boot=boot)
        assert lines[0] == "start 0" and st["stopped"] == 1 and st["refused"] == 2
    assert st["first"] == 0 and st["retired"] == 0 and st["next"] - full <= 4

    # a receiver takes it and confirms: recording goes on, and says what was lost
    lines, st = _mlog(tool, image, "e,a,d3,e+", mode="stop", size=8192, boot=0x30, out=out)
    assert lines[1:4] == ["export 0", f"ack {st['upto']} 0", "export 0"]
    assert st["stopped"] == 0 and st["done"] == 3 and st["lost"] == (0, 0, 0)
    assert st["retired"] == 0
    held = {}
    for h, _ in iter_records(out.read_bytes()):
        held[Header.decode(h).seq] = h
    assert sorted(held) == list(range(len(held)))
    result = verify_headers([held[seq] for seq in sorted(held)])
    assert result.chain_ok and not result.violations
    after = [Header.decode(held[seq]) for seq in sorted(held) if seq > st["upto"] - 1]
    assert 0x30 in [h.record_type for h in after]  # SHED: what this power-up could not record


def test_an_erase_that_the_power_cut_short_is_done_again(tool: Path, tmp_path: Path) -> None:
    """The power goes half way through erasing a region. Its beginning
    reads as blank and the rest still holds old records. The next
    power-up does not write there before erasing it whole."""
    image, out = tmp_path / "m.img", tmp_path / "m.pala"
    _, st = _mlog(tool, image, "d100", size=8192)   # both regions used, back in the first
    before = st["next"]
    lines, st = _mlog(tool, image, "d100", size=8192, boot=2, erase_cut=1)
    assert lines[-2].endswith("power 0")
    lines, st = _mlog(tool, image, "d100,e", size=8192, boot=3, out=out)
    assert lines[0] == "start 0" and st["refused"] == 0 and st["next"] > before + 100
    records = _mread(out)
    assert st["retired"] == records[0][0].seq


@pytest.mark.parametrize("unit,cut_mode", [(1, 0), (8, 0), (8, 1), (32, 0), (32, 1)])
def test_the_machine_log_through_a_series_of_power_cuts(
    tool: Path, tmp_path: Path, unit: int, cut_mode: int
) -> None:
    """Thirty power-ups on one image, most of them cut during a program
    unit chosen across the whole power-up, some during an erase; a
    station takes and confirms what it can in between. Every power-up
    opens the log. What the device holds in the end is one chain; what
    the station holds agrees with it record for record; and no record is
    missing that the device's own count of erasures does not cover."""
    image, out = tmp_path / "m.img", tmp_path / "m.pala"
    scripts = ["d30,n30,i2,c1,d40", "d5,i1", "n50,d3,r", "d70", "i3,c2,d20,e+,a,d30",
               "d10,e+,a,d50,n20"]
    _, whole = _mlog(tool, tmp_path / "probe.img", scripts[0], size=8192, unit=unit)
    held: dict[int, tuple[bytes, bytes]] = {}

    def take() -> None:
        if out.exists():
            for h, b in iter_records(out.read_bytes()):
                assert held.setdefault(Header.decode(h).seq, (h, b)) == (h, b)
            out.unlink()

    cuts = 0
    for n in range(30):
        cut_at = 1 + (n * 7919) % whole["units"] if n % 4 else 0
        lines, st = _mlog(tool, image, scripts[n % len(scripts)], size=8192, unit=unit,
                          boot=2 + n, version=f"1.{n // 7}", config=f"limits-{n // 5}",
                          cut_at=cut_at, cut_mode=cut_mode, erase_cut=(n % 5 == 3) * (1 + n % 2),
                          out=out)
        assert lines[0] in ("start 0", "start -3"), (n, lines)
        cuts += lines[-2].endswith("power 0")
        take()
    lines, st = _mlog(tool, image, "d3,e", size=8192, unit=unit, boot=0xF0, out=out)
    assert lines[:2] == ["start 0", "export 0"] and cuts >= 10
    records = _mread(out)
    assert st["first"] == records[0][0].seq
    take()

    seqs = sorted(held)
    for a, b in zip(seqs, seqs[1:], strict=False):
        if b == a + 1:
            assert Header.decode(held[b][0]).prev_hash == record_hash(held[a][0])
    total, ranges = 0, []
    for seq in seqs:
        header, body = Header.decode(held[seq][0]), held[seq][1]
        kind = _mkind(header, body)
        if kind == 206:
            tlvs = dict(_mtlvs(body))
            value = int.from_bytes(tlvs[0x011A], "little")
            assert value >= total
            total = value
            if 0x0118 in tlvs:
                ranges.append((int.from_bytes(tlvs[0x0118], "little"),
                               int.from_bytes(tlvs[0x0119], "little")))
        elif kind == 207:
            tlvs = dict(_mtlvs(body))
            original = Header.decode(tlvs[0x0120])
            assert original.seq < seq
            assert hashlib.sha256(tlvs[0x0121]).digest() == original.body_digest
            if original.seq in held:
                assert held[original.seq] == (tlvs[0x0120], tlvs[0x0121])
    missing = [seq for seq in range(seqs[-1] + 1) if seq not in held]
    assert total == st["retired"] and len(missing) <= total
    assert not missing or missing[-1] <= max(to for _, to in ranges)


def test_the_python_report_reads_what_the_c_library_wrote(tool: Path, tmp_path: Path) -> None:
    """Two implementations of the profile, written apart: the C library
    writes, `palimpsests machine report` reads. First a ring nobody
    visits, then a device a station visits at every power-up."""
    from palimpsests.audit.machine_report import build_machine_report, render_text

    image = tmp_path / "ring.img"
    pieces = []
    for boot in (1, 2, 3):
        piece = tmp_path / f"ring{boot}.pala"
        _, st = _mlog(tool, image, "i3,c2,d60,n200,d80,r,e", boot=boot,
                      version=f"2.4.{boot}", out=piece)
        pieces.append(piece)
    rep = build_machine_report(pieces)
    assert rep["verdict"] == "partial" and rep["advisories"] == []
    assert rep["chain"]["last_seq"] == st["next"] - 1 and rep["power_ups"] == 3
    assert rep["absent"]["device_retired_total"] == st["retired"] > 300
    assert rep["absent"]["records"] <= st["retired"]
    assert all(hole["erasure_recorded"] for hole in rep["absent"]["ranges"])
    assert [h["version"] for h in rep["software"]["history"]] == ["2.4.1", "2.4.2", "2.4.3"]
    assert [c["version"] for c in rep["software"]["changes"]] == ["2.4.2", "2.4.3"]
    # every intervention and change of settings ever written is read, held or carried
    assert len(rep["interventions"]) == 9 and len(rep["config_changes"]) == 9
    assert [i["authorised"] for i in rep["interventions"][:3]] == [
        "no", "yes", "the device could not tell"]
    assert any("carried_in" in i for i in rep["interventions"])
    assert all(c["intact"] for c in rep["carried"]) and rep["carried"]
    decision = rep["decisions"][-1]
    assert decision["function"] == "protective_stop" and decision["outcome"] == "stop"
    assert [f["name"] for f in decision["fields"]] == ["distance_mm", "limit_mm", "zone_clear",
                                                       "outcome"]
    assert rep["notes"]["by_name"].keys() == {"battery"}
    assert sum(s["count"] for s in rep["shed"]) > 100
    assert {s["class"] for s in rep["shed"]} == {"NOTE"}
    assert set(rep["roles"]) == {"controller", "native"}
    assert "To look at: 0" in render_text(rep)

    image, held = tmp_path / "visited.img", tmp_path / "visited.pala"
    for boot in range(1, 6):
        _mlog(tool, image, "d50,i1,e+,a,d20", boot=boot, out=held)
    _, st = _mlog(tool, image, "e+", boot=9, out=held)
    head = [h for h, _ in iter_records(held.read_bytes())][-1]
    rep = build_machine_report([held], expected_head=record_hash(head))
    assert rep["verdict"] == "sound" and rep["advisories"] == []
    assert rep["chain"]["first_seq"] == 0 and rep["absent"]["records"] == 0
    assert st["first"] > 0  # the device itself no longer holds the beginning
    assert len(rep["exports"]) == 5 and rep["absent"]["confirmed_upto"] == st["upto"]
    assert all(a["head_matches_held_record"] and a["receiver"] == "station-7"
               for a in rep["exports"])
    assert rep["retired"] == [] and len(rep["decisions"]) == 350


def _served(tool: Path, image: Path, script: str, boot: int, version: str = "2.4.1") -> list[str]:
    """The command of a simulated device that runs `script` and then serves
    its log to a receiver on its standard input and output."""
    return [str(tool), "mlink", str(image), "32768", "8", hex(boot), version, "limits-a",
            "ring", "0", "0", "0", script, str(image.with_suffix(".unused"))]


def test_a_receiver_visits_the_c_library_over_the_link(tool: Path, tmp_path: Path) -> None:
    """`palimpsests machine pull` against pala_link, on a line shared with
    a console. Six visits with less written between two of them than a
    region holds: the store ends as one chain from GENESIS, the device
    recorded every confirmation and never an erasure."""
    import os
    from palimpsests.audit import machine_pull as mp
    from palimpsests.audit.machine_report import build_machine_report

    image, store = tmp_path / "dev.img", tmp_path / "store"
    results = []
    for boot in range(1, 7):
        env = dict(os.environ, PALA_LINK_DROP="3") if boot == 2 else None  # a line is lost once
        transport = mp.ExecTransport(_served(tool, image, "i1,d60", boot, f"2.4.{boot}"), env=env)
        try:
            results.append(mp.pull(transport, store, "station-7", timeout=20))
        finally:
            transport.close()
    assert all(r["outcome"] == "taken" and r["acknowledged"] for r in results)
    assert results[0]["joined"] is None and all(r["joined"] for r in results[1:])
    # each visit found the confirmation of the one before on the device
    for before, after in zip(results, results[1:], strict=False):
        assert after["device"]["acked"] == 1
        assert after["device"]["upto"] == before["last_seq"]
    last = results[-1]
    assert last["device"]["retired"] == 0 and last["device"]["first"] > 0
    rep = build_machine_report(sorted(store.glob("*.pala")),
                               expected_head=bytes.fromhex(last["head"]))
    assert rep["verdict"] == "sound" and rep["advisories"] == []
    assert rep["chain"]["first_seq"] == 0 and rep["chain"]["last_seq"] == last["last_seq"]
    assert len(rep["decisions"]) == 360 and len(rep["interventions"]) == 6
    assert len(rep["exports"]) == 5 and len(rep["software"]["changes"]) == 5
    assert all(a["head_matches_held_record"] for a in rep["exports"])

    # another device with a store that is not its own: refused, nothing kept
    before = sorted(p.name for p in store.iterdir())
    transport = mp.ExecTransport(_served(tool, tmp_path / "other.img", "d400", 1))
    try:
        with pytest.raises(mp.Refused, match="not the device this store was taken from"):
            mp.pull(transport, store, "station-7", timeout=20)
    finally:
        transport.close()
    assert sorted(p.name for p in store.iterdir()) == before


def test_a_receiver_that_comes_too_seldom_sees_what_the_device_erased(
    tool: Path, tmp_path: Path
) -> None:
    """More is written between two visits than a region holds. The ring
    erases records no receiver took. The device's count of them is
    exactly the number of records the store lacks, and the report raises
    nothing: the device said what it did."""
    from palimpsests.audit import machine_pull as mp
    from palimpsests.audit.machine_report import build_machine_report

    image, store = tmp_path / "dev.img", tmp_path / "store"
    results = []
    for boot in range(1, 5):
        transport = mp.ExecTransport(_served(tool, image, "i2,d150", boot))
        try:
            results.append(mp.pull(transport, store, "station-7", timeout=20))
        finally:
            transport.close()
    assert [r["joined"] for r in results] == [None, False, False, False]
    absent = sum(r["absent_before_piece"] for r in results)
    assert absent > 0
    rep = build_machine_report(sorted(store.glob("*.pala")))
    assert rep["verdict"] == "partial" and rep["advisories"] == []
    assert rep["absent"]["records"] == absent == rep["absent"]["device_retired_total"]
    assert all(hole["erasure_recorded"] for hole in rep["absent"]["ranges"])
    # the interventions among the erased records came over in copies
    assert len(rep["interventions"]) == 8
