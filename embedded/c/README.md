# PALA-1 core in C, for small machines

<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

The header codec, the record hash, a writer and a chain verifier of the
PALA-1 core, in C99: no heap, no operating system, nothing from the
platform but `memcpy`, `memset` and `memcmp`. A chain written with it is the same format the Python
package writes, and is read by the same `palimpsests pala verify`,
`pala export` and every other verifier of the format.

It exists so that one log format reaches from a server that records a
language model's tool calls down to a controller that records what a
machine decided, with one verifier for all of it.

| File | What |
|---|---|
| `include/pala_core.h` | the whole interface |
| `src/pala_core.c` | SHA-256, header encoding, the writer, the verifier |
| `examples/posix_file.c` | a new chain in a file, three records |
| `tools/pala_tool.c` | host-side driver the tests use; not for a device |

## What it does

- Encodes a header exactly as section 2.1 and 2.2 of the specification lay
  it out, with any header TLVs, and computes the record hash.
- Writes a chain: takes `seq`, `boot_id`, `prev_hash`, `body_len` and
  `body_digest` off the caller's hands, and hands each record to a storage
  function the integrator supplies.
- Continues a chain after a restart from two values, the last `seq` and
  the head, and requires the first record to be `BOOT`.
- Refuses what the format forbids: a first record that is not `GENESIS`,
  a second `GENESIS`, a record other than `BOOT` after a restart, a
  wall-clock time while the clock is declared unknown.

- Verifies a chain one header at a time (section 7.1): links, sequence,
  the rules a record must keep, records of an unknown version or type
  chained and reported but not judged. No key, no body, and memory that
  does not grow with the chain: the verifier's state is under 130 bytes.
- With a head kept outside the log, answers completeness (section 7.2)
  with the three distinct results: complete, an unanchored tail of N
  records, or a log that was replaced, rolled back or truncated.
- Verifies a later segment from the hash its first record must link to.
- Finds the next record in a container from the frozen fields alone, so
  a device walks a log without reading a body.

Every record type of the core is available; what a body or a header TLV
means is the business of a profile (`docs/specs/pala-1/profiles/`).

## What it does not do yet

- **No advisory notes.** The verifier gives the verdict of the reference
  implementation, not its advisory channel (clock regressions within a
  boot, spans left open, a chain with no `ANCHOR`).
- **No body checks.** Whether a stored body matches its `body_digest`,
  and decryption, are not here.
- **No Merkle proofs, no witness receipts.** Existence in time is not
  checked on the device.
- **No profile helpers.** Event bodies of the inference profile, keyed
  payload digests and `MERKLE` records are assembled by the caller.
- **No encryption.** A body is stored as given: encrypt it first and set
  `key_id`, with the nonce and associated data of section 4.4.
- **No storage port.** The integrator writes the function that makes
  bytes durable, and removes a partly written record after a failure.
- **No anchor.** Keeping the head somewhere the log's storage cannot
  reach is the integrator's, as section 7.2 describes.
- **Not run on a device.** Compiled for Cortex-M and RISC-V, run on a
  Linux host.

## Size

`src/pala_core.c` at `-Os`, text section, 9 December 2026:

| Target | Compiler | Bytes |
|---|---|---|
| Cortex-M0 (`thumb-freestanding-eabi`) | clang 22.1.8 | 3481 |
| Cortex-M4 | clang 22.1.8 | 3149 |
| RISC-V 32 | clang 22.1.8 | 4801 |
| x86-64 | gcc 13.3 | 4544 |

That is the writer and the verifier together; a linker that drops unused
functions leaves less in a device that only writes.

The writer's state is under 100 bytes. One write is estimated, not measured, at about 600 bytes of
stack, most of it SHA-256's message schedule, plus the caller's buffer
for one header. Measure again on your toolchain.

## How it is held to the format

`tests/test_embedded_c.py`, run by the `embedded-c` job on every change
with gcc and with clang:

- every header in `test-vectors.json` — all twelve record types — comes
  out of the C encoder byte for byte, with the same record hash;
- SHA-256 agrees with a reference on lengths around the block boundaries;
- a chain the C writer produced, with a restart in the middle, satisfies
  the Python verifier, complete to its anchor;
- the writer's refusals are each exercised;
- the C verifier reaches the reference's verdict on the frozen chain and
  on each demonstration the vectors describe (unknown record type, tail
  truncation, stale anchor, sequence gap, missing genesis, a time stated
  by an unknown clock);
- on six hundred chains damaged at random — flipped bits, cut and
  lengthened headers, records repeated, removed and swapped, wrong
  declared lengths — the C verifier and the reference report the same
  breaks, gaps, violations, uninterpretable records, head and anchor
  answer;
- with gcc the whole file runs a second time with everything built under
  the address and undefined-behaviour sanitizers.
