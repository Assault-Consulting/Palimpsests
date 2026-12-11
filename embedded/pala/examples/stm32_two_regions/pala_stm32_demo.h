/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * The two-regions example on an STM32, for a project made by
 * STM32CubeMX. NOT RUN ON A BOARD. See README.md beside this file.
 */
#ifndef PALA_STM32_DEMO_H
#define PALA_STM32_DEMO_H

#include "pala_stm32_flash.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    UART_HandleTypeDef *uart;    /* where the lines go, already set up */
    pala_stm32_region region[2]; /* two regions the program does not occupy */
    /* Erase region 0 or 1 whole; 0 on success. */
    int (*erase)(int which);
    /* 16 bytes that differ from every earlier boot_id on this device. */
    void (*boot_id)(uint8_t out[16]);
} pala_stm32_demo;

/* Call from main() after HAL_Init(), the clock setup and the UART's
 * init. Returns only if the log could not go on. */
int pala_stm32_demo_run(const pala_stm32_demo *demo);

#if defined(FLASH_TYPEERASE_SECTORS)
/* For the families whose flash is in sectors (F2, F4, F7, H7): erase
 * `count` sectors from `first`. `bank` is used where the part has banks
 * (FLASH_BANK_1 or FLASH_BANK_2) and ignored elsewhere. 0 on success. */
int pala_stm32_erase_sectors(uint32_t bank, uint32_t first, uint32_t count);
#endif

#ifdef __cplusplus
}
#endif

#endif
