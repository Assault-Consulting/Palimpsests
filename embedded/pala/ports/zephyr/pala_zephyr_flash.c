/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_zephyr_flash.h"

#include <errno.h>

static int area_read(void *ctx, uint32_t addr, uint8_t *buf, size_t n)
{
    return flash_area_read((const struct flash_area *)ctx, (off_t)addr, buf, n) == 0 ? 0 : -1;
}

static int area_program(void *ctx, uint32_t addr, const uint8_t *buf, size_t n)
{
    return flash_area_write((const struct flash_area *)ctx, (off_t)addr, buf, n) == 0 ? 0 : -1;
}

int pala_zephyr_flash_dev(pala_flash_dev *dev, const struct flash_area *area)
{
    uint32_t unit = flash_area_align(area);

    if (unit == 0 || unit > PALA_FLASH_MAX_UNIT || (unit & (unit - 1)) != 0 ||
        area->fa_size % unit != 0) {
        return -ENOTSUP;
    }
    dev->read = area_read;
    dev->program = area_program;
    dev->ctx = (void *)area;
    dev->size = (uint32_t)area->fa_size;
    dev->unit = unit;
    return 0;
}

int pala_zephyr_flash_erase(const struct flash_area *area)
{
    return flash_area_erase(area, 0, area->fa_size);
}
