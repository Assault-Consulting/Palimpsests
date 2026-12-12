/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A machine's log on an ESP32: what a control program writes, and how a
 * receiver takes it.
 *
 * The "machine" here is a stand-in: once a second a safety function
 * looks at a distance and decides to go on or to stop. Each decision is
 * one call. At power-up the log records which build is running; a
 * setting changed while running is one call more.
 *
 * The log is two partitions used as a ring. The serial port the console
 * prints on also carries the receiver's requests: on a computer,
 *
 *     palimpsests machine pull --port /dev/ttyUSB0 --store ./log
 *     palimpsests machine report ./log
 *
 * Pull the plug whenever you like.
 */
#include <stdio.h>

#include "driver/uart.h"
#include "esp_app_desc.h"
#include "esp_partition.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "pala_esp_partition.h"
#include "pala_link.h"
#include "pala_log.h"

static const esp_partition_t *part[2];

/* What the machine is set to. The whole of it is digested at power-up,
 * so that a change between two power-ups shows in the log. */
static struct {
    int32_t limit_mm;
    int32_t speed_limit_mm_s;
} settings = {.limit_mm = 500, .speed_limit_mm_s = 250};

static int erase(void *ctx, int which)
{
    (void)ctx;
    return pala_esp_partition_erase(part[which]) == ESP_OK ? 0 : -1;
}

static uint64_t now_ns(void *ctx)
{
    (void)ctx;
    return (uint64_t)esp_timer_get_time() * 1000u;
}

static void boot_id(void *ctx, uint8_t out[16])
{
    (void)ctx;
    pala_esp_boot_id(out);
}

static int to_port(void *ctx, const uint8_t *bytes, size_t n)
{
    (void)ctx;
    return uart_write_bytes(UART_NUM_0, bytes, n) < 0 ? -1 : 0;
}

/* The stand-in for a sensor: a distance that comes closer and recedes. */
static int32_t distance_mm(uint32_t tick)
{
    uint32_t phase = tick % 40u;

    return (int32_t)(300u + 20u * (phase < 20u ? phase : 40u - phase));
}

void app_main(void)
{
    static const char *const names[2] = {"pala_a", "pala_b"};
    static pala_log_config cfg;
    static pala_link link;
    const esp_app_desc_t *app = esp_app_get_description();
    uint64_t next_s = 1;
    uint32_t tick = 0;
    int k, rc;

    for (k = 0; k < 2; k++) {
        part[k] = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY,
                                           names[k]);
        if (!part[k]) {
            printf("no partition %s: is partitions.csv in use?\n", names[k]);
            return;
        }
        pala_esp_partition_dev(&cfg.region[k], part[k]);
    }
    cfg.erase = erase;
    cfg.now_ns = now_ns;
    cfg.boot_id = boot_id;
    cfg.software = app->project_name;
    cfg.version = app->version;
    /* the SHA-256 of the ELF file, which the build puts into the image */
    cfg.image_digest = app->app_elf_sha256;
    cfg.config = (const uint8_t *)&settings;
    cfg.config_len = sizeof settings;

    /* The port is taken before the log is started: a receiver that asks
     * while the log is still being read is kept waiting in the driver's
     * buffer, not lost in the 128 bytes of the hardware's. */
    uart_driver_install(UART_NUM_0, 2048, 0, 0, NULL, 0);
    uart_flush_input(UART_NUM_0);
    pala_link_init(&link, to_port, NULL);

    rc = pala_log_start(&cfg);
    printf("machine log: start rc %d, %s %s\n", rc, app->project_name, app->version);
    if (rc != PALA_OK)
        return;

    for (;;) {
        uint8_t in[128];
        int n = uart_read_bytes(UART_NUM_0, in, sizeof in, pdMS_TO_TICKS(50));

        /* the receiver's requests, answered from the task that owns the log */
        if (n > 0)
            pala_link_feed(&link, in, (size_t)n);

        if ((uint64_t)esp_timer_get_time() / 1000000u < next_s)
            continue;
        next_s++;
        tick++;
        {
            int32_t d = distance_mm(tick);

            PALA_DECISION("protective_stop",
                PALA_I("distance_mm", d),
                PALA_I("limit_mm", settings.limit_mm),
                PALA_S("outcome", d < settings.limit_mm ? "stop" : "go"));
        }
        if (tick % 30u == 0)
            PALA_NOTE("uptime", PALA_U("seconds", tick));
        if (tick == 45u) {
            /* an operator slows the machine down while it runs */
            PALA_CONFIG_CHANGED("speed_limit_mm_s", settings.speed_limit_mm_s, 200);
            settings.speed_limit_mm_s = 200;
        }
    }
}
