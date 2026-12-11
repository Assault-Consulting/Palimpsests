/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_stm32_flash.h"

#include <string.h>

volatile uint8_t pala_stm32_flash_read_error;

static int stm_read(void *ctx, uint32_t addr, uint8_t *buf, size_t n)
{
    const pala_stm32_region *r = (const pala_stm32_region *)ctx;

    /* The internal flash is read as memory. */
    pala_stm32_flash_read_error = 0;
    memcpy(buf, (const void *)(uintptr_t)(r->base + addr), n);
    return pala_stm32_flash_read_error ? -1 : 0;
}

static int stm_program(void *ctx, uint32_t addr, const uint8_t *buf, size_t n)
{
    const pala_stm32_region *r = (const pala_stm32_region *)ctx;
    uint32_t at = r->base + addr;
    size_t i;
    int rc = 0;

    if (HAL_FLASH_Unlock() != HAL_OK)
        return -1;
    for (i = 0; i < n && rc == 0; i += PALA_STM32_FLASH_UNIT) {
#if defined(FLASH_TYPEPROGRAM_FLASHWORD) || defined(FLASH_TYPEPROGRAM_QUADWORD)
        /* These take the address of the data, which must be aligned. */
        uint32_t word[PALA_STM32_FLASH_UNIT / 4u];

        memcpy(word, buf + i, sizeof word);
#if defined(FLASH_TYPEPROGRAM_FLASHWORD)
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_FLASHWORD, at + (uint32_t)i,
                              (uint32_t)(uintptr_t)word) != HAL_OK)
#else
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_QUADWORD, at + (uint32_t)i,
                              (uint32_t)(uintptr_t)word) != HAL_OK)
#endif
            rc = -1;
#elif defined(FLASH_TYPEPROGRAM_BYTE)
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_BYTE, at + (uint32_t)i, buf[i]) != HAL_OK)
            rc = -1;
#elif defined(FLASH_TYPEPROGRAM_FAST)
        uint64_t value;

        memcpy(&value, buf + i, sizeof value);
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_DOUBLEWORD, at + (uint32_t)i, value) != HAL_OK)
            rc = -1;
#else
        uint16_t value;

        memcpy(&value, buf + i, sizeof value);
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_HALFWORD, at + (uint32_t)i, value) != HAL_OK)
            rc = -1;
#endif
    }
    HAL_FLASH_Lock();
    return rc;
}

void pala_stm32_flash_dev(pala_flash_dev *dev, const pala_stm32_region *region)
{
    dev->read = stm_read;
    dev->program = stm_program;
    dev->ctx = (void *)(uintptr_t)region;
    dev->size = region->size;
    dev->unit = PALA_STM32_FLASH_UNIT;
}
