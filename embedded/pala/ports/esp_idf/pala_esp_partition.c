/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_esp_partition.h"

#include "esp_random.h"

static int part_read(void *ctx, uint32_t addr, uint8_t *buf, size_t n)
{
    return esp_partition_read((const esp_partition_t *)ctx, addr, buf, n) == ESP_OK ? 0 : -1;
}

static int part_program(void *ctx, uint32_t addr, const uint8_t *buf, size_t n)
{
    return esp_partition_write((const esp_partition_t *)ctx, addr, buf, n) == ESP_OK ? 0 : -1;
}

void pala_esp_partition_dev(pala_flash_dev *dev, const esp_partition_t *part)
{
    dev->read = part_read;
    dev->program = part_program;
    dev->ctx = (void *)part;
    dev->size = part->size;
    dev->unit = part->encrypted ? 32 : 1;
}

esp_err_t pala_esp_partition_erase(const esp_partition_t *part)
{
    return esp_partition_erase_range(part, 0, part->size);
}

void pala_esp_boot_id(uint8_t boot_id[16])
{
    esp_fill_random(boot_id, 16);
}
