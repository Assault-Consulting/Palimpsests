/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * The raw flash port on an ESP-IDF partition.
 *
 * A region of the log is one data partition. This file only says how to
 * read and program it; everything else is pala_flash.h.
 */
#ifndef PALA_ESP_PARTITION_H
#define PALA_ESP_PARTITION_H

#include "esp_err.h"
#include "esp_partition.h"
#include "pala_flash.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Describe a partition to the flash port. The partition must outlive the
 * log. Its size is a multiple of the flash sector, so of every unit.
 *
 * The program unit is 1 byte on a partition that is not encrypted. On an
 * encrypted one ESP-IDF writes whole 16-byte blocks, and 32 is used so
 * that the same holds on the ESP32; that case was not run. */
void pala_esp_partition_dev(pala_flash_dev *dev, const esp_partition_t *part);

/* Erase the whole partition: before its first use as a region, and again
 * only after what it held has left the device. The port never calls
 * this. */
esp_err_t pala_esp_partition_erase(const esp_partition_t *part);

/* 16 bytes for a boot_id from the hardware random number generator.
 * ESP-IDF's generator gives true random numbers while Wi-Fi or Bluetooth
 * is on, or after bootloader_random_enable(); otherwise its output is
 * pseudo-random. A boot_id must differ from every earlier one on the
 * device; see the ESP-IDF page "Random Number Generation". */
void pala_esp_boot_id(uint8_t boot_id[16]);

#ifdef __cplusplus
}
#endif

#endif
