/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A log that survives the power going at any moment, in two flash areas
 * used in turn. What the program does is in ../../two_regions; this
 * file gives it the Zephyr side: two partitions, a way to erase one,
 * the console, a clock, a delay and a boot_id.
 *
 * Stop it whenever you like. Then run ../../two_regions/check_dump.py
 * on what the console printed.
 */
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/printk.h>

#include "pala_two_regions.h"
#include "pala_zephyr_flash.h"

/* PARTITION_ID came with Zephyr 4.4; before it, FIXED_PARTITION_ID. */
#ifndef PARTITION_ID
#define PARTITION_ID(label) FIXED_PARTITION_ID(label)
#endif

static const struct flash_area *area[2];

static int erase(void *ctx, int which)
{
    ARG_UNUSED(ctx);
    return pala_zephyr_flash_erase(area[which]) == 0 ? 0 : -1;
}

static void line(void *ctx, const char *text)
{
    ARG_UNUSED(ctx);
    printk("%s\n", text);
}

static uint64_t now_ns(void *ctx)
{
    ARG_UNUSED(ctx);
    return k_ticks_to_ns_floor64(k_uptime_ticks());
}

static void wait_ms(void *ctx, uint32_t ms)
{
    ARG_UNUSED(ctx);
    k_msleep((int32_t)ms);
}

static void boot_id(void *ctx, uint8_t out[16])
{
    ARG_UNUSED(ctx);
    /* What this returns is as good as the board's entropy source. */
    sys_rand_get(out, 16);
}

int main(void)
{
    static const uint8_t ids[2] = {PARTITION_ID(pala_a_partition),
                                   PARTITION_ID(pala_b_partition)};
    pala_two_regions t = {.erase = erase, .line = line, .now_ns = now_ns, .wait_ms = wait_ms,
                          .boot_id = boot_id, .period_ms = 100};

    for (int k = 0; k < 2; k++) {
        if (flash_area_open(ids[k], &area[k]) != 0 ||
            pala_zephyr_flash_dev(&t.dev[k], area[k]) != 0) {
            printk("PALA region %c cannot be used\n", 'a' + k);
            return 0;
        }
    }
    printk("PALA stopped rc %d\n", pala_two_regions_run(&t));
    return 0;
}
