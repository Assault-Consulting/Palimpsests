/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_stm32_demo.h"

#include <string.h>

#include "pala_two_regions.h"

static int erase(void *ctx, int which)
{
    return ((const pala_stm32_demo *)ctx)->erase(which);
}

static void line(void *ctx, const char *text)
{
    UART_HandleTypeDef *uart = ((const pala_stm32_demo *)ctx)->uart;
    static const uint8_t end[2] = {'\r', '\n'};

    HAL_UART_Transmit(uart, (const uint8_t *)text, (uint16_t)strlen(text), HAL_MAX_DELAY);
    HAL_UART_Transmit(uart, end, sizeof end, HAL_MAX_DELAY);
}

static uint64_t now_ns(void *ctx)
{
    (void)ctx;
    return (uint64_t)HAL_GetTick() * 1000000u; /* the tick is a millisecond */
}

static void wait_ms(void *ctx, uint32_t ms)
{
    (void)ctx;
    HAL_Delay(ms);
}

static void boot_id(void *ctx, uint8_t out[16])
{
    ((const pala_stm32_demo *)ctx)->boot_id(out);
}

int pala_stm32_demo_run(const pala_stm32_demo *demo)
{
    pala_two_regions t;

    memset(&t, 0, sizeof t);
    pala_stm32_flash_dev(&t.dev[0], &demo->region[0]);
    pala_stm32_flash_dev(&t.dev[1], &demo->region[1]);
    t.erase = erase;
    t.line = line;
    t.now_ns = now_ns;
    t.wait_ms = wait_ms;
    t.boot_id = boot_id;
    t.ctx = (void *)(uintptr_t)demo;
    t.period_ms = 100;
    return pala_two_regions_run(&t);
}

#if defined(FLASH_TYPEERASE_SECTORS)
int pala_stm32_erase_sectors(uint32_t bank, uint32_t first, uint32_t count)
{
    FLASH_EraseInitTypeDef what;
    uint32_t failed_at = 0;
    HAL_StatusTypeDef st;

    memset(&what, 0, sizeof what);
    what.TypeErase = FLASH_TYPEERASE_SECTORS;
    what.Sector = first;
    what.NbSectors = count;
#if defined(FLASH_VOLTAGE_RANGE_3)
    what.VoltageRange = FLASH_VOLTAGE_RANGE_3; /* 2.7 V to 3.6 V */
#endif
#if defined(FLASH_BANK_1)
    what.Banks = bank;
#else
    (void)bank;
#endif
    if (HAL_FLASH_Unlock() != HAL_OK)
        return -1;
    st = HAL_FLASHEx_Erase(&what, &failed_at);
    HAL_FLASH_Lock();
    return st == HAL_OK ? 0 : -1;
}
#endif
