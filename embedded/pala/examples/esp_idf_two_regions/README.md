# A log in two partitions that survives the power going

<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

An ESP-IDF project. At every power-up it says what each of its two
regions of flash holds, prints their records on the serial port, opens
the region with the newest records and writes ten records a second for
as long as it has power. When a region fills, it reads the other one
out, erases it and goes on there.

Pull the plug whenever you like, as often as you like. Then give what
the serial port printed to `check_dump.py`: it says whether everything
the board ever printed is one chain, with no record missing and none
changed.

## Run it

```bash
idf.py set-target esp32
idf.py build flash monitor
```

Save the monitor's output of each power-up to a file (`idf.py monitor`
has a logging key, or use any terminal program that logs), then on the
host:

```bash
pip install palimpsests
python check_dump.py monitor1.log monitor2.log monitor3.log
```

```text
29 printings of a region read, 0 cut short by a power loss
records 0..300 (301), 12 power-ups, 3 moves to the other region
head 73f6be6471d675ef958d975a3fedef6c7475929bb50bbcaf575ed6167b9c05dd
OK: one chain, nothing missing, nothing changed
```

That output is from the run described below.

## What it uses

- `partitions.csv`: two data partitions of 16 KiB, `pala_a` and
  `pala_b`. Any size that is a multiple of 4 KiB works; any data subtype
  of your own will do.
- No file system, no heap, no Wi-Fi. The log is written straight to the
  partitions through `esp_partition_read` and `esp_partition_write`.
- About 12 KiB of code for the whole component as this project builds
  it, and 6 KiB of static memory for the three log objects it keeps.

## What it erases

A region is erased in two cases only, both in `main.c`:

- it holds no log and is not blank: whatever was in that part of the
  flash before this program first ran;
- it is the older of the two, the newer one is full, and its records
  have just been printed.

A region whose records do not pass the checks is left as it is and the
program stops.

With 16 KiB regions and ten records a second, a region is erased about
every eighteen seconds. Flash sectors last on the order of 100 000
erases: this is a program to run for an hour, not for a year. A real
device writes less often, uses larger regions, or both.

## How it was checked

In Espressif's QEMU (`qemu-system-xtensa`, machine `esp32`, release
`esp_develop_9.2.2_20260417`), built with ESP-IDF `release/v5.5`
(5.5.6) and the `esp-14.4.0_20261030` toolchain:

- thirteen power-ups on one flash image, each ended by killing the
  emulator after a different time between 30 and 120 seconds;
- ten of the first twelve cuts fell in the middle of a record being
  written and left a torn frame, which the next power-up stepped over;
- the log moved to the other region three times, the third time into a
  region erased after its records had been printed;
- `check_dump.py` on the thirteen outputs: records 0 to 300, one chain,
  nothing missing, nothing changed between printings;
- the root each segment states (at records 87, 172 and 257) is the one
  the Python package computes over every record before it, including
  records of a region that had been erased by then.

**Not run on a board.** The emulator's flash keeps every byte it was
given before it was killed: it does not leave a byte half programmed,
as real flash can when the supply drops. That case is covered by the
simulator in `tools/nor_sim.h` and its tests, not by this run. Writes
are also slow in the emulator (about one record a second), so the run
says nothing about timing.

Not tried: flash encryption (the binding then uses a 32-byte program
unit), the ESP32-S and ESP32-C families, an erase interrupted by a power
loss.
