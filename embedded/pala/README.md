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
| `ports/pala_flash.h`, `ports/pala_flash.c` | a storage port for NOR flash with no file system |
| `log/pala_log.h`, `log/pala_log.c`, `include/pala_machine.h` | a machine's log for the one who writes the control program: one call each for a decision, a changed setting, an intervention, a note; two flash regions used as a ring. See [A machine's log](#a-machines-log) |
| `log/pala_link.h`, `log/pala_link.c` | the log given out over a line of text: status, export from a `seq`, a receiver's confirmation. Shares a serial port with a console |
| `examples/esp_idf_machine_log/` | an ESP-IDF project: the machine's log in two partitions, the link on the console port |
| `tools/nor_sim.h` | a flash region for the tests: it enforces the rules of flash and cuts the power |
| `CMakeLists.txt` | the portable parts as a plain CMake library, or the whole directory as an ESP-IDF component |
| `idf_component.yml`, `ports/esp_idf/` | the ESP-IDF component: its manifest, and the flash port bound to a partition |
| `ports/stm32/` | the flash port bound to the internal flash of an STM32 through ST's HAL; not run on a board |
| `examples/two_regions/` | a log in two regions that survives the power going: the part that is the same on every chip, and the host script that checks what a board printed |
| `examples/esp_idf_two_regions/` | that example as an ESP-IDF project |
| `examples/stm32_two_regions/` | that example for an STM32CubeMX project; not run on a board |
| `zephyr/`, `ports/zephyr/` | the directory as a Zephyr module, and the flash port bound to a flash area |
| `examples/zephyr_two_regions/` | that example as a Zephyr application |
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

The storage port in `ports/pala_flash.c`, for a region of NOR flash with
no file system — a microcontroller's own flash, or a serial flash chip:

- Asks two functions of the integrator, read and program, and the size
  of the region and of its program unit.
- Keeps the rules of the strictest flash, so it serves the milder kinds
  too: it programs whole units at aligned addresses, programs each unit
  once and never returns to it, and never erases.
- Puts each record in a frame with a seal written last. A frame a loss
  of power left unfinished cannot be cut away on flash, so it is stepped
  over; a unit that reads as an error, as flash with error correction
  reports after an interrupted program, is treated the same way.
- Gives the log out as an ordinary PALA-1 container, records only
  (`pala_flash_export`).
- Goes on in another region when one is full
  (`pala_flash_continue`): the next segment of the same chain, opened
  by the inference profile's `SEGMENT_CONTINUATION` record (section
  3.2), which names the head before it, its ordinal, the retention
  declared, and the root of the tree over every record of the chain so
  far. With two regions used in turn the log has no end; see
  [More than one region](#more-than-one-region).

The machine's log in `log/`, on top of the flash port:

- Takes two regions, an erase function, a counter and what the device
  is, and from then on one call for each thing worth recording.
- Records at every power-up what software and settings it finds, and
  that they differ from what the power-up before found.
- Never holds the machine up and never stops it. When both regions are
  full it makes room in the older one and says so on the record, or, if
  told to, stops recording and counts what it refused.
- Gives its records out from any `seq`, and takes a receiver's
  confirmation; what is confirmed makes room without a gap.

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

## Using it in a project

**Any build system.** Compile `src/pala_core.c`, and with it whichever
of `src/pala_profile.c`, `ports/pala_flash.c` and `ports/pala_stdio.c`
you use, with `include/` and `ports/` on the include path. Nothing
else is needed.

**CMake.** `add_subdirectory()` this directory and link `pala`. The file
port is off unless `PALA_STDIO_PORT` is set.

**ESP-IDF.** This directory is a component named `pala`. It adds
`ports/esp_idf/pala_esp_partition.h`, which describes a partition to the
flash port:

```c
const esp_partition_t *part = esp_partition_find_first(
    ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "pala_a");
pala_flash_dev dev;
pala_esp_partition_dev(&dev, part);
pala_esp_boot_id(boot_id);
rc = pala_flash_open(&log, &dev, boot_id, PALA_TIER_A, PALA_TIME_UNKNOWN, now_ns, 0);
```

Until the component is in the ESP Component Registry, take it from a
clone of this repository: in your project's `main/idf_component.yml`,

```yaml
dependencies:
  assault-consulting/pala:
    version: "*"
    override_path: "/path/to/Palimpsests/embedded/pala"
```

`examples/esp_idf_two_regions/` is a whole project built this way, with
the run that stands behind it.

**STM32, with ST's HAL.** Add `src/`, `ports/pala_flash.c` and
`ports/stm32/pala_stm32_flash.c` to a project made by STM32CubeMX.
The program unit follows from the family: 1 byte on F2, F4 and F7, 2 on
F0, F1 and F3, 8 on L4, G0, G4 and their kin, 16 on U5, 32 on H7 (16 on
H7A3 and H7B3). `ports/stm32/README.md` says what the binding does and
what it leaves to you; it compiles against ST's HAL for six families
and **has not been run on a board**. There is no package for
STM32CubeMX yet.

**Zephyr.** The directory is a module (`zephyr/module.yml`), and so is
the repository, for a west manifest that lists it as a project. Set
`CONFIG_PALA=y`; with `CONFIG_FLASH_MAP` the flash port is built and
bound to a flash area:

```c
const struct flash_area *area;
pala_flash_dev dev;
flash_area_open(PARTITION_ID(pala_a_partition), &area);
pala_zephyr_flash_dev(&dev, area); /* the unit is the area's write alignment */
```

`examples/zephyr_two_regions/` is an application built this way, and
was run on Zephyr's native simulator.

PlatformIO has no manifest here yet. The code needs nothing from a
framework beyond a function that reads the flash and one that programs
it.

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
  `key_id`, with the nonce and associated data of section 4.4. The
  machine's log writes cleartext only.
- **Three bindings to a real flash interface, and no run on a chip.**
  For ESP-IDF the read and program functions are written
  (`ports/esp_idf/`) and were run in Espressif's QEMU, an emulator of
  the ESP32. For Zephyr they go through the flash map
  (`ports/zephyr/`) and were run on the native simulator with its
  simulated flash. For STM32 they are written against ST's HAL
  (`ports/stm32/`) and only compiled: no emulator at hand models the
  flash controller. For every other part they are the integrator's.
  Nothing here was run on a board.
- **The flash port never erases, and keeps nothing by a clock.** It
  moves to the next region when told to; reading a full region out,
  deciding how long its records are to be kept, and erasing it are the
  integrator's, or the machine's log's, which does erase. The retention passed to `pala_flash_continue` is a
  declaration in the chain, not something the port enforces. The file
  port has no segments: it grows until told otherwise.
- **The file port needs `fsync` and `ftruncate`**; whether a given
  microcontroller SDK provides both behind its file interface is to be
  checked on that SDK.
- **Recovery reads the whole log.** Its cost at power-up grows with the
  log. A device with a long log and a short start-up budget keeps the
  last `seq` and head itself and calls `pala_writer_resume` directly.
- **No anchor.** Keeping the head somewhere the log's storage cannot
  reach is the integrator's, as section 7.2 describes.
- **Not run on a device.** Compiled for Cortex-M and RISC-V, run on a
  Linux host.

## A machine's log

`log/pala_log.h` is for the one who writes the control program and does
not want to know what a chain is.

```c
#include "pala_log.h"

static const pala_log_config cfg = {
    .region  = { region_a, region_b },   /* two pala_flash_dev, as for the flash port */
    .erase   = erase_region,             /* int (*)(void *ctx, int which) */
    .now_ns  = since_power_up_ns,
    .boot_id = random_16_bytes,
    .software = "arm-controller",
    .version  = "2.4.1",
    .image = image_start, .image_len = image_size,   /* digested at start */
    .config = &settings,  .config_len = sizeof settings,
};

pala_log_start(&cfg);

PALA_DECISION("protective_stop",
    PALA_I("distance_mm", distance),
    PALA_I("limit_mm", limit),
    PALA_S("outcome", "stop"));

PALA_CONFIG_CHANGED("speed_limit_mm_s", old_limit, new_limit);
PALA_INTERVENTION("service_port", 1, PALA_S("role", "technician"));
PALA_NOTE("battery", PALA_U("millivolts", mv));
```

Each call returns when its record is in flash, or says that it is not.
`pala_log_export(from, sink, ctx)` gives the records from a `seq` as an
ordinary PALA-1 container; `pala_log_ack(upto, head, receiver, time)`
takes a receiver's confirmation. The records follow
[the machine profile](../../docs/specs/pala-1/profiles/machine.md),
which is a draft: its numbers may still change before it is frozen.

What to know before using it:

- **The log is open.** Whoever is given it reads every value. Put no
  personal data in a field: an operator is a role, not a name.
- **A field carries its unit in its name**, and there is no
  floating-point type: `distance_mm`, not `distance`.
- **A full store makes room by default.** The older region is erased
  whether or not anyone took its records. Before that, a record states
  which records are going and how many this device has ever erased
  untaken, and the records of changed software, changed settings and
  interventions in it are copied over whole. Notes may fill a quarter of
  a region and no more. `when_full = PALA_LOG_STOP` erases nothing
  untaken instead and stops recording; the machine goes on either way.
- **Size the regions by the visits of a receiver.** A region confirmed
  by a receiver makes room with nothing lost. If the device writes less
  between two visits than one region holds, the ring never erases
  anything a receiver does not have. A decision with four fields takes
  about 300 bytes of flash; a quarter of each region is kept for the
  records carried over.
- **Five years is not kept on a small device by itself.** A ring of two
  regions keeps what fits. The period a rule asks for is kept by a
  receiver, or by regions sized for it.
- **A confirmation is as good as the channel it came through.** The
  device checks that the receiver names the device's own hash for the
  record it confirms; it cannot check who the receiver is.
- **Not for an interrupt handler or a fast control loop yet.** A call
  writes to flash and returns when the record is there. A queue that
  takes records from a loop and writes them from a slower task is not
  written.
- **Not run on a board.** It runs on the flash simulator of the tests:
  through power cut during a program operation and during an erase, on
  units of 1, 8 and 32 bytes.

### Taking the log off the device

`log/pala_link.h` answers a receiver over anything that carries bytes
both ways. Give it what arrives and a function that sends:

```c
static pala_link link;

pala_link_init(&link, write_to_port, NULL);
/* in the task that owns the log, whenever bytes arrive: */
pala_link_feed(&link, bytes, n);
```

Its lines begin with `PALA `, and it passes over every line that does
not, so the port can stay the console's. On a computer:

```bash
pip install palimpsests pyserial
palimpsests machine pull --port /dev/ttyUSB0 --store ./log
palimpsests machine report ./log
```

`machine pull` asks for the records after the last one its store holds,
checks them, writes them to the store, and only then confirms to the
device the last record kept. The record it already holds last is asked
for again and compared: a device that gives another one is not the
device the store was taken from, and nothing is kept or confirmed.
`machine report` says what the records say: software, changes,
interventions, decisions, what was erased and whether the device said
so.

- **Nobody is authenticated.** Whoever can write to the port can
  confirm, and the device then lets confirmed records go when it needs
  room. A port that others can reach is not the place for the link.
- **Records travel as hexadecimal,** 64 KiB of log as about 130 KiB of
  text: some eleven seconds at 115200 baud, by arithmetic. Not a way to
  move megabytes.
- **An export holds the task that owns the log for as long as it
  lasts.** `pala_link_feed` answers before it returns, and the log takes
  no record meanwhile. Visit a machine when it can spare the time, or
  run the port faster.
- **Start and export read the regions several times.** With two full
  regions of 64 KiB, a start makes about 10,000 reads of half a megabyte
  in all, counted on the simulator. How long that takes on a board was
  not measured; in the ESP32 emulator, whose flash is slow, a start took
  about 20 seconds.

## The flash port and the program unit

The one number the port needs from a part is its program unit: the
smallest piece that is programmed in one operation and cannot be
programmed again before an erase. As the manufacturers' manuals give it
— **check the reference manual of the part in hand; none of these was
run**:

| Flash | Unit |
|---|---|
| serial NOR (W25Q, MX25 and the like) | 1 byte |
| STM32F1 | 2 bytes |
| STM32F4, F7 | 1, 2, 4 or 8 bytes, by the supply voltage and the configured width |
| STM32L4, G0, G4, WB | 8 bytes; each programmed once, with error correction |
| STM32H7 | 32 bytes |

A frame costs the record, rounded up to the unit, plus 16 bytes at units
up to 8, 32 at a unit of 16, and 64 at a unit of 32
(`pala_flash_frame_size`). An event of 180 bytes is 200 bytes of flash
at a unit of 8 and 256 at a unit of 32.

Three things about a power-up, on any part:

- It walks the whole region, as recovery does, so its cost grows with
  the log.
- A record changed in the flash no longer matches its seal and reads as
  an unfinished frame; the record after it then links to nothing, and
  the port refuses the chain rather than continue it.
- A region that was not erased first is seen as full of unreadable
  frames: nothing is programmed into it.

## More than one region

A region fills. `pala_flash_write` then returns `PALA_E_SPACE`, and the
log goes on in another erased region:

```c
rc = pala_flash_write(&log_a, &r, NULL);
if (rc == PALA_E_SPACE) {
    /* region b was read out and erased earlier */
    rc = pala_flash_continue(&log_b, &dev_b, &log_a, retention_s, now_ns, 0);
    if (rc == PALA_OK)
        rc = pala_flash_write(&log_b, &r, NULL);
}
```

At a power-up, `pala_flash_probe` says what each region holds; the one
to open is the one with records and the greatest `last_seq`.

What holds, and was tested with the power cut during every program unit
of the move:

- The move is complete when the first record of the new region is
  sealed. Before that the old region is still the log, and the move is
  made again, in this power-up or a later one; the remains of the first
  attempt are stepped over.
- A region keeps room for two `BOOT` records that ordinary records may
  not use (`PALA_FLASH_BOOT_RESERVE`), so that a device that powers up
  with a full region writes its `BOOT` there and then moves on.
- A device that loses power again and again before it can move is not
  left without a log. When a region has no room even for `BOOT`,
  `pala_flash_open` returns `PALA_E_SPACE` and the move is made straight
  from it: the record that opens the new segment is then the first
  record of that power-up, and its `BOOT` is the second. This is the one
  case in which a power-up does not begin with `BOOT`, and the record
  says so in its detail: "opened at power-up: the region before had no
  room for BOOT".
- A region must be large enough for the first records of a segment:
  about 1.7 KiB at a unit of 1 byte and 2.2 KiB at 32, for a chain of
  any length. Use regions of 4 KiB or more.
- A region that holds records is never continued into
  (`PALA_E_RULE`): what is there must be read out and erased first.
- The tree over the whole chain is carried from region to region in a
  frame of its own that never leaves the device, up to 1 KiB of flash
  per segment, and is checked against the first record of the segment
  at every power-up. So the root a segment states covers records that
  were erased long before.
- The records of one region alone are a chain taken up mid-stream: a
  verifier given the head they start from accepts them, and without it
  reports, as section 4.2 has it, that the first record is no
  `GENESIS`. Read together with the regions before it, in order, they
  are one chain from `GENESIS`.

## Size

`src/pala_core.c` at `-Os`, text section, 9 December 2026:

| Target | Compiler | Core | Profile layer | Flash port | Machine's log | Link |
|---|---|---|---|---|---|---|
| Cortex-M0 (`thumb-freestanding-eabi`) | clang 22.1.8 | 4189 | 1628 | 5140 | 9061 | 2202 |
| Cortex-M4 | clang 22.1.8 | 3849 | 1698 | 4890 | 9051 | 2266 |
| Cortex-M7 | clang 22.1.8 | 3993 | — | 4898 | 9099 | 2318 |

The flash port, the machine's log and the link were measured on 12 December 2026.

The core is the writer, the verifier and recovery together; a linker
that drops unused functions leaves less in a device that only writes. A
Merkle tree in progress takes 512 bytes for up to 65535 leaves
(`PALA_MERKLE_LEVELS`). The flash port's state is about 1.9 KiB: 1 KiB
is the tree over the whole chain (`PALA_FLASH_TREE_LEVELS`, 32 levels
for four thousand million records) and 512 bytes the buffer for one
record header (`PALA_FLASH_SCRATCH`). Segments are more than half of
the port's code.

The machine's log keeps about 8.3 KiB of RAM, all of it static: three
states of the flash port (the two regions and one to look into a region
with) and the buffers for one record being read and one being written.
That is too much for a part with 8 KiB of RAM and nothing on one with
64 KiB or more; bringing it down is not done.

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
- the flash port runs on a simulator that aborts when a unit is
  programmed twice, when less than whole units are programmed, or when
  the region is overrun; with units of 1, 4, 8 and 32 bytes the power is
  cut during every program unit of a power-up, once leaving the unit
  half programmed and once leaving it unreadable, and each time the next
  power-up finds every complete record and continues a chain the Python
  verifier accepts;
- a full region, a region that was never erased and a record changed in
  the flash are each refused with not one unit programmed;
- with two regions used in turn, at units of 1, 8 and 32 bytes, the
  record that opens each new segment is read by the Python code: its
  predecessor head is the last record of the region before, and its
  root is the one Python's own tree gives over every record of the
  chain, including, after a power-up, records of a region erased before
  that power-up; at units of 4, 8 and 32 bytes the power is cut during
  every program unit of a move, and each time the next power-up finds the newest records, goes on,
  and the two regions together are one chain with no record missing;
- the fuzz harness drives the life of a device with two regions —
  records, power lost mid-program, power-ups, a region erased, bits
  changed by hand — and until a bit is changed holds every power-up to
  the same: a log that can be gone on from, and one chain across the
  regions;
- with gcc the whole file runs a second time with everything built under
  the address and undefined-behaviour sanitizers.
