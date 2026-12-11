/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * The raw flash port on the internal flash of an STM32, through ST's
 * HAL.
 *
 * A region of the log is a run of whole sectors or pages that the
 * program itself does not occupy. This file says how to read and
 * program it; everything else is pala_flash.h. Erasing is left to the
 * integrator, who knows the sector numbers of the part.
 *
 * NOT RUN ON A BOARD. It compiles against ST's HAL for the F1, F4, G0,
 * H7, L4 and U5 families. See README.md in this directory before use,
 * above all on reading flash that has an ECC.
 */
#ifndef PALA_STM32_FLASH_H
#define PALA_STM32_FLASH_H

/* The header that brings in the HAL of the family in use. In a project
 * made by STM32CubeMX that is main.h. */
#ifndef PALA_STM32_HAL_HEADER
#define PALA_STM32_HAL_HEADER "main.h"
#endif
#include PALA_STM32_HAL_HEADER

#include "pala_flash.h"

#ifdef __cplusplus
extern "C" {
#endif

/* How many bytes the family programs at once: the port's program unit.
 * It follows from the programming modes the HAL of the family offers. */
#if defined(FLASH_TYPEPROGRAM_FLASHWORD)
/* H7: a flash word with its own ECC, 256 bits, or 128 on H7A3/H7B3 */
#define PALA_STM32_FLASH_UNIT (4u * FLASH_NB_32BITWORD_IN_FLASHWORD)
#elif defined(FLASH_TYPEPROGRAM_QUADWORD)
/* U5 and others: 128 bits */
#define PALA_STM32_FLASH_UNIT 16u
#elif defined(FLASH_TYPEPROGRAM_BYTE)
/* F2, F4, F7: byte by byte, which the part allows at any supply voltage */
#define PALA_STM32_FLASH_UNIT 1u
#elif defined(FLASH_TYPEPROGRAM_FAST)
/* L4, L4+, G0, G4, WB, WL and others: 64 bits with an ECC */
#define PALA_STM32_FLASH_UNIT 8u
#elif defined(FLASH_TYPEPROGRAM_HALFWORD)
/* F0, F1, F3: 16 bits */
#define PALA_STM32_FLASH_UNIT 2u
#else
#error "pala_stm32_flash: no known way to program the flash of this family"
#endif

typedef struct {
    uint32_t base; /* address of the first byte, e.g. 0x08060000 */
    uint32_t size; /* bytes: whole sectors or pages, a multiple of the unit */
} pala_stm32_region;

/* Describe a region to the flash port. `region` must outlive the log. */
void pala_stm32_flash_dev(pala_flash_dev *dev, const pala_stm32_region *region);

/* Set this to 1 from the handler that runs when the flash reports an
 * ECC error it could not correct (see README.md). The port clears it
 * before each read and reports the read as failed if it was set during
 * it, which is how a unit left half programmed by a power loss is told
 * from data. On a family without ECC it is never set. */
extern volatile uint8_t pala_stm32_flash_read_error;

#ifdef __cplusplus
}
#endif

#endif
