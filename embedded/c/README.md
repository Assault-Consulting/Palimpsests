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
| `include/pala_profile.h`, `src/pala_profile.c` | what a profile adds: record bodies, tool events, keyed payload digests, the Merkle tree hash |
| `ports/pala_stdio.h`, `ports/pala_stdio.c` | a storage port: a log in one file, durable writes, recovery after a restart |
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

- Recovers after a restart (`pala_recover`): walks what storage holds,
  finds where the last complete record ends, and gives the two values a
  chain is continued from. A record the power cut short is cut away. A
  complete record whose body no longer matches its digest is kept and
  reported, and bytes that are not a record are never cut: a damaged
  header must not be an excuse to erase a log.

The storage port in `ports/`, for a file system reached through the C file
interface with `fsync` and `ftruncate`:

- Opens a log, begins it with `GENESIS` or continues it with `BOOT`, and
  returns from a write only when the record is on stable storage.
- Refuses a log whose records do not pass verification, or that holds
  something that is not a record, and leaves it exactly as found.

The profile layer, which a device links only if it uses it:

- Builds a record body of TLVs in the caller's buffer.
- Builds the body of a tool call and of its result as the inference
  profile lays them out: the name, the outcome, who says so, and the
  digest of the arguments or the result, unkeyed or keyed.
- Derives the key of one record from a segment key and computes the keyed
  digest (inference profile, section 12), so that a log read without the
  key gives no way to test a guessed value; and checks a disclosed record
  key against a record, refusing any key that is not exactly 32 bytes.
- Computes the Merkle tree hash of section 4.3 one leaf at a time, with
  one hash of state per level: thirty frame digests a second become one
  `MERKLE` record.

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
- **Only the tool events of the inference profile.** The other event
  kinds, and the bodies of the robotics profile (`AGGREGATE`, `SAFETY`,
  `SHED`), are assembled by the caller with the body builder.
- **No canonical JSON.** A digest is taken over 32 bytes the caller
  supplies. On a device that is the SHA-256 of the value's bytes; a value
  another party must reproduce as JSON has to be canonicalised elsewhere.
- **No key storage.** Where the segment key lives, and its destruction,
  are the integrator's. Nothing here writes a key anywhere.
- **No Merkle proofs.** The root is computed; inclusion and consistency
  proofs are not.
- **No encryption.** A body is stored as given: encrypt it first and set
  `key_id`, with the nonce and associated data of section 4.4.
- **One storage port, for a file.** No port for raw flash without a file
  system, and none that rotates or bounds a log: a log grows until the
  integrator starts another. The file port needs `fsync` and `ftruncate`;
  whether a given microcontroller SDK provides both behind its file
  interface is to be checked on that SDK.
- **Recovery reads the whole log.** Its cost at power-up grows with the
  log. A device with a long log and a short start-up budget keeps the
  last `seq` and head itself and calls `pala_writer_resume` directly.
- **No anchor.** Keeping the head somewhere the log's storage cannot
  reach is the integrator's, as section 7.2 describes.
- **Not run on a device.** Compiled for Cortex-M and RISC-V, run on a
  Linux host.

## Size

`src/pala_core.c` at `-Os`, text section, 9 December 2026:

| Target | Compiler | Core | Profile layer |
|---|---|---|---|
| Cortex-M0 (`thumb-freestanding-eabi`) | clang 22.1.8 | 3481 | 1628 |
| Cortex-M4 | clang 22.1.8 | 3149 | 1698 |
| RISC-V 32 | clang 22.1.8 | 4801 | 2658 |

The core is the writer and the verifier together; a linker that drops
unused functions leaves less in a device that only writes. A Merkle tree
in progress takes 512 bytes for up to 65535 leaves (`PALA_MERKLE_LEVELS`).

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
- every record key and all 54 keyed digests of
  `payload-keyed-digest-vectors.json` are reproduced, and its eight
  disclosures are decided as it says: one match, five mismatches, two
  keys of the wrong length refused;
- the body of every tool event in `inference-vectors.json` — ten records,
  both digest forms, all three sources — is reproduced byte for byte;
- the Merkle root equals the reference's for every tree of 0 to 33
  leaves and several larger, and for the thirty leaves of the core
  vectors;
- a chain written as a controller would write it, with keyed digests and
  a `MERKLE` record, is read by the Python reader, which finds the keyed
  form and confirms a disclosure of each record with the record's key;
- a log written through the file port is cut at every byte of its last
  record, as a loss of power would cut it: each time it reopens, the cut
  record is gone, nothing before it has changed, and the chain that
  continues satisfies the Python verifier;
- a damaged body is kept and reported; a broken chain, a file that is
  not a log and bytes that are not a record after good records are each
  refused and left byte for byte as found;
- with gcc the whole file runs a second time with everything built under
  the address and undefined-behaviour sanitizers.
