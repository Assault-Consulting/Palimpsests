/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A log that survives the power going at any moment, in two partitions
 * used in turn.
 *
 * At every power-up this program says what each region holds, prints
 * the records of both (so that the host can check them), opens the
 * region with the newest records and writes ten records a second for as
 * long as it has power. When the region fills it reads the other one
 * out, erases it and goes on there: with regions of 16 KiB, about every
 * nine seconds. Each move erases four sectors, so this is a program to
 * run for an hour, not for a year.
 *
 * Pull the plug whenever you like. Then run check_dump.py on what the
 * serial port printed.
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "esp_partition.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "pala_esp_partition.h"

static pala_flash logs[2], work;
static pala_flash_dev dev[2];
static const esp_partition_t *part[2];

/* ---- records out over the serial port, as base64 ---------------------- */

static struct {
    uint8_t held[48]; /* 48 bytes are one line of 64 characters */
    size_t n;
    size_t total;
} out;

static void out_line(void)
{
    static const char abc[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char line[65];
    size_t i, o = 0;

    for (i = 0; i < out.n; i += 3) {
        uint32_t v = (uint32_t)out.held[i] << 16;
        if (i + 1 < out.n)
            v |= (uint32_t)out.held[i + 1] << 8;
        if (i + 2 < out.n)
            v |= out.held[i + 2];
        line[o++] = abc[v >> 18];
        line[o++] = abc[(v >> 12) & 63];
        line[o++] = i + 1 < out.n ? abc[(v >> 6) & 63] : '=';
        line[o++] = i + 2 < out.n ? abc[v & 63] : '=';
    }
    line[o] = 0;
    if (o)
        puts(line);
    out.n = 0;
}

static int out_bytes(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    out.total += n;
    while (n) {
        size_t take = sizeof out.held - out.n;
        if (take > n)
            take = n;
        memcpy(out.held + out.n, p, take);
        out.n += take;
        p += take;
        n -= take;
        if (out.n == sizeof out.held)
            out_line();
    }
    return 0;
}

/* The records of one region, between two marker lines. */
static void dump(int k)
{
    int rc;

    out.n = 0;
    out.total = 0;
    printf("PALA-BEGIN %c\n", 'a' + k);
    rc = pala_flash_export(&dev[k], out_bytes, NULL);
    out_line();
    printf("PALA-END %c rc %d bytes %u\n", 'a' + k, rc, (unsigned)out.total);
}

/* ---- the program ------------------------------------------------------- */

static uint64_t now_ns(void)
{
    return (uint64_t)esp_timer_get_time() * 1000u;
}

void app_main(void)
{
    static const char *const names[2] = {"pala_a", "pala_b"};
    pala_flash_info info[2];
    uint8_t boot_id[16];
    pala_record r;
    uint32_t written = 0;
    int k, use, rc;

    for (k = 0; k < 2; k++) {
        part[k] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY,
                                           names[k]);
        if (!part[k]) {
            printf("PALA no partition %s: is partitions.csv in use?\n", names[k]);
            return;
        }
        pala_esp_partition_dev(&dev[k], part[k]);
        rc = pala_flash_probe(&work, &dev[k], &info[k]);
        if (rc == PALA_OK && info[k].records == 0 && !info[k].blank && !info[k].continuing) {
            /* Never used for a log, and not erased: whatever a factory or
             * an earlier program left there. A region that holds records
             * is not erased here. */
            printf("PALA region %c holds no log and is not blank: erasing\n", 'a' + k);
            pala_esp_partition_erase(part[k]);
            rc = pala_flash_probe(&work, &dev[k], &info[k]);
        }
        printf("PALA region %c rc %d records %" PRIu64 " first %" PRIu64 " last %" PRIu64
               " segment %" PRIu32 " torn %" PRIu32 " bad %" PRIu32 " blank %d continuing %d\n",
               'a' + k, rc, info[k].records, info[k].first_seq, info[k].last_seq,
               info[k].segment, info[k].torn_frames, info[k].bad_slots, info[k].blank,
               info[k].continuing);
        if (rc != PALA_OK) {
            /* Records that do not pass the checks are left as they are,
             * for someone to look at. */
            printf("PALA region %c is refused: stopping\n", 'a' + k);
            return;
        }
        dump(k);
    }

    /* The region with the newest records. */
    use = info[1].records && (!info[0].records || info[1].last_seq > info[0].last_seq);
    pala_esp_boot_id(boot_id);
    rc = pala_flash_open(&logs[use], &dev[use], boot_id, PALA_TIER_A, PALA_TIME_UNKNOWN, now_ns(),
                         0);
    printf("PALA open %c rc %d resumed %d found %" PRIu64 "\n", 'a' + use, rc,
           logs[use].resumed, logs[use].records);
    if (rc != PALA_OK)
        return;

    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_EVENT;
    for (;;) {
        char body[32];

        r.body_len = (uint32_t)snprintf(body, sizeof body, "tick %" PRIu32, written);
        r.body = (const uint8_t *)body;
        r.monotonic_ns = now_ns();
        rc = pala_flash_write(&logs[use], &r, NULL);
        if (rc == PALA_E_SPACE) {
            /* The other region's records leave the device, here by the
             * serial port, and only then is it erased. */
            dump(!use);
            pala_esp_partition_erase(part[!use]);
            rc = pala_flash_continue(&logs[!use], &dev[!use], &logs[use], 0, now_ns(), 0);
            printf("PALA continue in %c rc %d\n", 'a' + !use, rc);
            if (rc != PALA_OK)
                return;
            use = !use;
            continue;
        }
        if (rc != PALA_OK) {
            printf("PALA write rc %d: stopping\n", rc);
            return;
        }
        if (++written % 20 == 0)
            printf("PALA wrote %" PRIu32 " in %c free %" PRIu32 "\n", written, 'a' + use,
                   pala_flash_free(&logs[use]));
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}
