### Added

- **The flash port goes on in another region when one is full
  (`pala_flash_continue`, `pala_flash_probe`).** The next region opens
  with the inference profile's `SEGMENT_CONTINUATION` record (section
  3.2): the head before it, its ordinal, the retention declared, and the
  root of the tree over every record of the chain so far. The tree is
  carried from region to region on the device, so the root covers
  records erased long before. With two regions used in turn the log has
  no end. The port still never erases: reading a full region out and
  erasing it are the integrator's. Tested on the simulator with the
  power cut during every program unit of a move, and by a model of a
  device's life in the fuzz harness. On no chip yet.

### Changed

- **The flash port keeps room for two `BOOT` records in every region
  (`PALA_FLASH_BOOT_RESERVE`)** that ordinary records may not use, so a
  device that powers up with a full region can say so in the chain
  before it moves on. `pala_flash_write` reports a full region that much
  earlier, and `pala_flash_free` counts without it. The port's code is
  about 4.7 KiB on Cortex-M0 (was 2.1) and its state about 1.9 KiB (was
  0.8).
