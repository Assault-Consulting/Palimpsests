# The two-regions example on an STM32

<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

**Not run on a board.** It compiles against ST's HAL for the families
listed in `../../ports/stm32/README.md`. What it does is in
`../two_regions/`, and that part was run: in Espressif's emulator of
the ESP32, and on the flash simulator through series of power cuts.

It is not a project of its own, because an STM32 project belongs to one
board. It is three files to add to a project made by STM32CubeMX.

## Steps

1. In STM32CubeMX make a project for your board with one UART for text
   (115200 baud is enough) and, if the part has one, the RNG.

2. Add to the project's sources:

   ```text
   embedded/pala/src/pala_core.c
   embedded/pala/ports/pala_flash.c
   embedded/pala/ports/stm32/pala_stm32_flash.c
   embedded/pala/examples/two_regions/pala_two_regions.c
   embedded/pala/examples/stm32_two_regions/pala_stm32_demo.c
   ```

   and to its include paths: `embedded/pala/include`, `ports`,
   `ports/stm32`, `examples/two_regions`, `examples/stm32_two_regions`.

3. Take two regions out of the program's flash. On a NUCLEO-F446RE,
   whose last two sectors are 6 and 7, 128 KiB each: in the linker
   script make `FLASH` 256 KiB long, not 512.

4. In `main.c`, after the UART's init:

   ```c
   #include "pala_stm32_demo.h"

   static int erase(int which)
   {
       /* FLASH_BANK_1 is ignored on a part without banks */
       return pala_stm32_erase_sectors(FLASH_BANK_1, which ? 7 : 6, 1);
   }

   static void boot_id(uint8_t out[16])
   {
       /* with the RNG: four words from HAL_RNG_GenerateRandomNumber */
   }

   static const pala_stm32_demo demo = {
       .uart = &huart2,
       .region = {{0x08040000, 0x20000}, {0x08060000, 0x20000}},
       .erase = erase,
       .boot_id = boot_id,
   };

   /* in main(), after MX_USART2_UART_Init(): */
   pala_stm32_demo_run(&demo);
   ```

   The addresses and sector numbers above are those of the STM32F446 as
   remembered from its reference manual: check them against yours.

5. Build, flash, and save what the UART prints at each power-up. Pull
   the power whenever you like. On the host:

   ```bash
   pip install palimpsests
   python ../two_regions/check_dump.py power-up1.log power-up2.log
   ```

## What to look at first on an H7, L4 or G0

Whether the program comes back after a power loss in the middle of a
record. These families keep an ECC with every word of flash, and a word
left half programmed can stop the processor when it is read. See
"Reading a word that a power loss left half programmed" in
`../../ports/stm32/README.md`. On an F4 this does not arise.

## How long it runs

With 128 KiB regions and ten records a second a region fills in about a
minute, and printing it at 115200 baud takes about fifteen seconds. Each
move erases one sector; a sector lasts on the order of 10 000 erases on
an F4 (check the datasheet of your part). A program to run for an
afternoon.
