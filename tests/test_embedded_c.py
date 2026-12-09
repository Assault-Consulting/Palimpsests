# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""The C core in ``embedded/c`` against the frozen vectors and the Python
reference.

The C code is a second implementation of the header codec and the writer.
It is held to the same bytes: every header in ``test-vectors.json`` must
come out of the C encoder identical, and a chain the C writer produced
must satisfy the Python verifier.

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
from palimpsests.audit.pala.codec import Header, iter_records, record_hash
from palimpsests.audit.pala.verify import verify_headers
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
C = ROOT / "embedded" / "c"
VECTORS = json.loads(
    (ROOT / "docs" / "specs" / "pala-1" / "test-vectors.json").read_text(encoding="utf-8")
)
STRICT = ["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic", "-Wconversion"]


def _compiler() -> str | None:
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
    # The core is compiled with the flags a firmware project would use; the
    # host-side driver needs POSIX for strtoull and is held to less.
    subprocess.run(
        [cc, *STRICT, "-Os", include, "-c", str(C / "src" / "pala_core.c"), "-o", str(core)],
        check=True,
    )
    subprocess.run(
        [cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-Wall", "-Wextra", "-Werror", include,
         str(C / "tools" / "pala_tool.c"), str(core), "-o", str(out)],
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


def test_the_core_asks_nothing_of_the_platform_but_memcpy_and_memset() -> None:
    source = (C / "src" / "pala_core.c").read_text(encoding="utf-8")
    header = (C / "include" / "pala_core.h").read_text(encoding="utf-8")
    assert set(re.findall(r"#include <([^>]+)>", source + header)) == {
        "stddef.h", "stdint.h", "string.h",
    }
    assert not re.search(r"\b(malloc|calloc|realloc|free|printf|fopen|time)\s*\(", source)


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
