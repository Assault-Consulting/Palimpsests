### Added

- **`embedded/pala/ports/stm32/`: the flash port on the internal flash
  of an STM32, through ST's HAL.** One source file for every family; the
  program unit follows from the programming modes the family's HAL
  defines (1 byte on F4, 2 on F1, 8 on L4 and G0, 16 on U5, 32 on H7).
  It compiles against ST's HAL for F1, F4, G0, H7, L4 and U5
  (`tools/check_stm32_hal.sh`) and **has not been run on a board**; its
  README says what is left to the integrator, above all reading a word
  that a power loss left half programmed on a family with ECC.
- `examples/two_regions/`: the part of the two-regions example that is
  the same on every chip, with the host script that checks what a board
  printed. The ESP-IDF example is now a thin project around it, and
  `examples/stm32_two_regions/` is its counterpart for an STM32CubeMX
  project (compiled, not run). The shared part runs on the flash
  simulator in the tests, through series of thirty power cuts.

### Fixed

- **A device that kept losing power on a full region could be left
  unable to open its log.** Each power-up wrote a `BOOT` into the room
  kept for it; after two, `pala_flash_open` returned `PALA_E_SPACE` and
  there was no way on. Found by running the example through a series of
  power cuts. Now the move to the other region is made straight from
  that state (`pala_flash_continue` accepts a log that
  `pala_flash_open` has just refused for lack of room): the record that
  opens the new segment is the first of that power-up, says so in its
  detail, and its `BOOT` is the second. The fuzz model no longer accepts a power-up that ends
  without an open log while the power is on.
