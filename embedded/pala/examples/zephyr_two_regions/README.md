# The two-regions example on Zephyr

<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

A Zephyr application around `../two_regions/`, the part of the example
that is the same on every chip: a log in two flash areas used in turn.
At every start it says what each region holds, prints their records on
the console, opens the region with the newest records and writes ten
records a second. When a region fills it prints the other one, erases
it and goes on there.

## Run it on the native simulator

No board and no cross compiler are needed.

```bash
export ZEPHYR_BASE=/path/to/zephyr
cmake -GNinja -B build -DBOARD=native_sim/native/64 \
    -DZEPHYR_MODULES=/path/to/Palimpsests \
    embedded/pala/examples/zephyr_two_regions
ninja -C build
./build/zephyr/zephyr.exe --flash=flash.bin --seed-random > start1.log
```

That is how it was built for the run below, without a west workspace.
In a workspace whose manifest lists this repository as a project,
`west build -b native_sim/native/64 embedded/pala/examples/zephyr_two_regions`
should do the same; that was not tried, and the line in `CMakeLists.txt`
that adds the module by path is then to be removed.

Stop it with Ctrl+C or kill it, start it again with the same
`--flash`, as often as you like. Then:

```bash
pip install palimpsests
python embedded/pala/examples/two_regions/check_dump.py start1.log start2.log
```

`--seed-random` matters: the simulator's entropy source is a test
source that gives the same numbers at every start, and a `boot_id` must
differ from every earlier one.

## On a board

Give the board two partitions with the node labels `pala_a_partition`
and `pala_b_partition`, as `boards/native_sim.overlay` does for the
simulator, and an entropy driver. The program unit is taken from the
flash driver's write block size; areas whose write block size is a
power of two up to 32 bytes can be used.

## How it was checked

Zephyr 4.5.0, board `native_sim/native/64`, host gcc, the flash
simulator backed by a file:

- 41 starts at twenty times real speed, each killed after 0.1 to 2.5
  seconds: records 0 to 9053, 103 moves to the other region, one chain,
  nothing missing;
- 41 starts at full speed, each killed after 15 to 250 milliseconds:
  records 0 to 75 547, 874 moves, one chain, nothing missing.

Every move erases a region through Zephyr's flash interface, and every
start reads both regions back and goes on from the newest record.

**What this run does not show.** None of the 82 kills left a record
half written: the program spends its time waiting or printing, and the
simulator's writes are instant. A power loss in the middle of a write
is covered by the flash simulator in `../../tools/nor_sim.h` and its
tests, and by the ESP-IDF example's run, not by this one. Nothing was
run on a board, and no board's flash driver was tried.

The overlay uses the partition compatible of Zephyr 4.4 and later. On
an earlier Zephyr the partitions are written the earlier way; that was
not tried.
