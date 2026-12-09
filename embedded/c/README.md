# PALA-1 core in C, for small machines

<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

The header codec, the record hash and a writer of the PALA-1 core, in
C99: no heap, no operating system, nothing from the platform but `memcpy`
and `memset`. A chain written with it is the same format the Python
package writes, and is read by the same `palimpsests pala verify`,
`pala export` and every other verifier of the format.

It exists so that one log format reaches from a server that records a
language model's tool calls down to a controller that records what a
machine decided, with one verifier for all of it.

| File | What |
|---|---|
| `include/pala_core.h` | the whole interface |
| `src/pala_core.c` | SHA-256, header encoding, the writer |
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

Every record type of the core is available; what a body or a header TLV
means is the business of a profile (`docs/specs/pala-1/profiles/`).

## What it does not do yet

- **No verifier.** It writes; checking a chain on the device is next.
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
| Cortex-M0 (`thumb-freestanding-eabi`) | clang 22.1.8 | 2159 |
| Cortex-M4 | clang 22.1.8 | 2089 |
| RISC-V 32 | clang 22.1.8 | 3139 |
| x86-64 | gcc 13.3 | 3124 |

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
- the refusals above are each exercised;
- the driver also runs under the address and undefined-behaviour
  sanitizers.
