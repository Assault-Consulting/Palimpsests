/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A log that survives the power going at any moment, in two partitions
 * used in turn. What the program does is in ../../two_regions; this
 * file gives it the ESP-IDF side: two partitions, a way to erase one,
 * the serial port, a clock, a delay and a boot_id.
 *
 * It writes ten records a second. With partitions of 16 KiB it moves to
 * the other one about every nine seconds, and each move erases four
 * sectors: a program to run for an hour, not for a year.
 *
 * Pull the plug whenever you like. Then run ../two_regions/check_dump.py
 * on what the serial port printed.
 */
#include <stdio.h>

#include "esp_partition.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "pala_esp_partition.h"
#include "pala_two_regions.h"

static const esp_partition_t *part[2];

static int erase(void *ctx, int which)
{
    (void)ctx;
    return pala_esp_partition_erase(part[which]) == ESP_OK ? 0 : -1;
}

static void line(void *ctx, const char *text)
{
    (void)ctx;
    puts(text);
}

static uint64_t now_ns(void *ctx)
{
    (void)ctx;
    return (uint64_t)esp_timer_get_time() * 1000u;
}

static void wait_ms(void *ctx, uint32_t ms)
{
    (void)ctx;
    vTaskDelay(pdMS_TO_TICKS(ms));
}

static void boot_id(void *ctx, uint8_t out[16])
{
    (void)ctx;
    pala_esp_boot_id(out);
}

void app_main(void)
{
    static const char *const names[2] = {"pala_a", "pala_b"};
    pala_two_regions t = {.erase = erase, .line = line, .now_ns = now_ns, .wait_ms = wait_ms,
                          .boot_id = boot_id, .period_ms = 100};
    int k;

    for (k = 0; k < 2; k++) {
        part[k] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY,
                                           names[k]);
        if (!part[k]) {
            printf("PALA no partition %s: is partitions.csv in use?\n", names[k]);
            return;
        }
        pala_esp_partition_dev(&t.dev[k], part[k]);
    }
    printf("PALA stopped rc %d\n", pala_two_regions_run(&t));
}
