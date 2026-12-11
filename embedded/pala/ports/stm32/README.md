# The flash port on an STM32

<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

`pala_stm32_flash.{h,c}` bind the raw flash port (`../pala_flash.h`) to
the internal flash of an STM32 through ST's HAL. One source file for
every family: the differences are taken from what the HAL of the family
in use defines.

**It has not been run on a board.** It compiles, with the example in
`../../examples/stm32_two_regions/`, against ST's HAL and device headers
as published on GitHub in December 2026:

| Family | Device compiled for | HAL driver commit | Program unit |
|---|---|---|---|
| F4 | STM32F446xx | `f40728d` | 1 byte |
| H7 | STM32H743xx | `983e052` | 32 bytes |
| H7 | STM32H7A3xx | `983e052` | 16 bytes |
| L4 | STM32L476xx | `a369bff` | 8 bytes |
| G0 | STM32G071xx | `289ef6c` | 8 bytes |
| F1 | STM32F103xB | `a56ee24` | 2 bytes |
| U5 | STM32U575xx | `03fd3cd` | 16 bytes |

That is a check of names and types. It says nothing about what the flash
does.

## What it does

- **Reads** the region as memory.
- **Programs** unit by unit with `HAL_FLASH_Program`, between
  `HAL_FLASH_Unlock` and `HAL_FLASH_Lock`, in the mode the family has:
  a byte, a half-word, a double word, a quad word or a flash word.
- **Never erases.**

The flash port above it programs every unit once and never again, which
is what the families with an ECC on each word require.

## What it leaves to you

**Where the regions are.** Two runs of whole sectors or pages that the
program does not occupy: shorten the `FLASH` region in the linker script
by their size. On a part whose sectors differ in size, the large ones at
the end are the usual choice.

**Erasing.** `HAL_FLASHEx_Erase`, with the sector or page numbers of
your part. For the families whose flash is in sectors the example has
`pala_stm32_erase_sectors`.

**A `boot_id`.** 16 bytes that differ from every earlier one on the
device: from the RNG where the part has one, or a counter kept where it
survives a reset.

**Reading a word that a power loss left half programmed.** This is the
part to test first on a real board.

- On the families without ECC (F1, F2, F4, F7) such a word reads as some
  mixture of bits. The flash port tells it from a record by its seal and
  steps over it. Nothing more is needed.
- On the families with ECC (L4, G0, G4, H7, U5 and others) reading such
  a word can raise an error the processor cannot correct: an NMI on
  some, a bus fault on others. A program that does not expect it stops
  there, at every power-up, for good.

  The binding gives you one hook: set `pala_stm32_flash_read_error = 1`
  in the handler that runs for that error, clear the flash's error flag
  there, and return. The binding then reports the read as failed and
  the flash port steps over the unit, as its simulator tests do for a
  unit that cannot be read.

  Which handler, which flag, and whether execution goes on after the
  faulting read differ by family. **None of this was tried**; it is
  taken from the reference manuals as remembered, and must be checked
  against the manual of your part before anything depends on it.

**Interrupts.** Programming flash stalls the bus on some families and
is slow on all: a record of 200 bytes is 200 calls on an F4. Do not
write records from an interrupt handler.

## Not covered

L0 and L1 (word programming and a different erase state), H5 and the
TrustZone side of U5 and L5, external flash, dual-bank swaps, and write
protection or read-out protection set on the regions.
