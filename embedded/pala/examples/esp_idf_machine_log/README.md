# A machine's log on an ESP32, and a receiver that takes it

<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

An ESP-IDF project with the machine's log of `../../log/`. The "machine"
is a stand-in: once a second a safety function looks at a distance and
decides to go on or to stop, and each decision is one call,

```c
PALA_DECISION("protective_stop",
    PALA_I("distance_mm", d),
    PALA_I("limit_mm", settings.limit_mm),
    PALA_S("outcome", d < settings.limit_mm ? "stop" : "go"));
```

At every power-up the log records which build is running (the project's
name and version and the SHA-256 of its ELF file, which ESP-IDF puts
into the image) and a digest of the settings. After 45 seconds one
setting is changed, which is one call more.

The log is two partitions of 64 KiB used as a ring. The serial port the
console prints on also answers a receiver.

## Run it

```bash
idf.py set-target esp32
idf.py build flash
```

Then, on the computer the board is plugged into, with the monitor
closed so that the port is free:

```bash
pip install palimpsests pyserial
palimpsests machine pull --port /dev/ttyUSB0 --store ./log
palimpsests machine report ./log
```

Pull the plug whenever you like, and visit again: each visit adds a
piece to `./log`, and the report reads them as one chain.

## What it uses

- `partitions.csv`: two data partitions, `pala_a` and `pala_b`. At one
  decision a second a region of 64 KiB lasts about three minutes: sizes
  for looking at, not for a product. Size yours by how much the machine
  writes between two visits of a receiver; what a receiver has confirmed
  makes room with nothing lost, the rest is erased when room is needed
  and the log says so.
- UART0 at the console's speed for the link. `uart_driver_install` is
  called so that the program can read the port; `printf` goes on as
  before.
- No file system, no heap, no Wi-Fi.

## What was run, and what was not

**Not run on a board.** It was built with ESP-IDF 5.5 for the ESP32 and
run in Espressif's QEMU, where the flash is a file and the serial port
is the emulator's standard input and output:

```bash
palimpsests machine pull --store ./log --exec ./qemu.sh
```

where `qemu.sh` starts `qemu-system-xtensa -nographic -machine esp32`
on a 4 MB flash image. One series on 12 December 2026: five visits of
`machine pull`, and between them six power-ups that were killed after
17 to 40 seconds. Every visit took what was new, joined it to what the
store held and was confirmed by the device.

```text
$ palimpsests machine report ./log
Verdict on the chain: PARTIAL
  - no anchor was given: records cut from the end would not be noticed

Held: 45 records, seq 0..44, from 5 piece(s), written in 10 power-up(s)
A receiver confirmed the chain up to seq 31
...
To look at: 0
```

Ten of the eleven power-ups left a record; one was killed before the
log had started. The fourth confirmation is not in the store: it was
written after the last visit took its piece.

An earlier build of this example read the port only after the log had
started. A receiver that asked every two seconds during the start
overflowed the 128 bytes of the UART's own buffer, and the port then
answered nothing. `main.c` now takes the port first, and `machine pull`
asks less often.

The emulator's flash is slow: a start takes about 20 seconds there and
a visit about a minute. How long they take on a board was not measured.
A power loss in the emulator is the emulator being killed: it stops
between two writes to the file, so it does not leave a half-programmed
word the way real flash can. The simulator of the tests does that; the
emulator does not.
