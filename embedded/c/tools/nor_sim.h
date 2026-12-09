/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A NOR flash region for the tests, on a host. It holds the port to the
 * rules of the strictest flash and can cut the power in the middle of
 * any program operation. Breaking a rule aborts: the test that drove it
 * then fails, loudly.
 */
#ifndef NOR_SIM_H
#define NOR_SIM_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NOR_SIM_MAX (1u << 20)

typedef struct {
    uint8_t data[NOR_SIM_MAX];
    uint8_t programmed[NOR_SIM_MAX]; /* per unit: it has been programmed */
    uint8_t unreadable[NOR_SIM_MAX]; /* per unit: reading it is an error */
    uint32_t size, unit;
    long units_done;  /* units programmed in this power-up */
    long cut_at;      /* the power goes during this unit (1-based); 0: never */
    int cut_mode;     /* 0: some of its bits are programmed; 1: it becomes unreadable */
    int power;        /* 0 after the cut: every later operation fails */
} nor_sim;

static void nor_sim_rule(const char *what)
{
    fprintf(stderr, "nor_sim: the port broke a rule of the flash: %s\n", what);
    abort();
}

static int nor_sim_read(void *ctx, uint32_t addr, uint8_t *buf, size_t n)
{
    nor_sim *s = (nor_sim *)ctx;
    uint32_t i;

    if (addr > s->size || n > s->size - addr)
        nor_sim_rule("a read outside the region");
    for (i = addr / s->unit; i <= (addr + (uint32_t)n - 1u) / s->unit && n; i++)
        if (s->unreadable[i])
            return -1;
    memcpy(buf, s->data + addr, n);
    return 0;
}

static int nor_sim_program(void *ctx, uint32_t addr, const uint8_t *buf, size_t n)
{
    nor_sim *s = (nor_sim *)ctx;
    uint32_t u, b;

    if (!s->power)
        return -1;
    if (addr % s->unit || n % s->unit || n == 0)
        nor_sim_rule("a program operation that is not whole units");
    if (addr > s->size || n > s->size - addr)
        nor_sim_rule("a program operation outside the region");
    for (u = 0; u < n / s->unit; u++) {
        uint32_t at = addr + u * s->unit, idx = at / s->unit;
        if (s->programmed[idx])
            nor_sim_rule("a unit programmed a second time");
        s->programmed[idx] = 1;
        s->units_done++;
        if (s->cut_at && s->units_done == s->cut_at) {
            /* The power goes while this unit is being programmed. */
            s->power = 0;
            if (s->cut_mode == 1) {
                s->unreadable[idx] = 1;
            } else {
                /* A different part of its bits each time, by position. */
                for (b = 0; b < s->unit; b++) {
                    uint8_t keep = (uint8_t)(0x5Au + 37u * (uint32_t)s->cut_at + 11u * b);
                    s->data[at + b] &= (uint8_t)(buf[u * s->unit + b] | keep);
                }
            }
            return -1;
        }
        for (b = 0; b < s->unit; b++)
            s->data[at + b] &= buf[u * s->unit + b];
    }
    return 0;
}

static void nor_sim_path(char *out, size_t cap, const char *image, const char *suffix)
{
    snprintf(out, cap, "%s%s", image, suffix);
}

/* An image that is not there is an erased region. */
static void nor_sim_load(nor_sim *s, const char *image, uint32_t size, uint32_t unit)
{
    char path[1024];
    FILE *f;

    memset(s, 0, sizeof *s);
    memset(s->data, 0xFF, sizeof s->data);
    s->size = size;
    s->unit = unit;
    s->power = 1;
    if ((f = fopen(image, "rb")) != NULL) {
        if (fread(s->data, 1, size, f) != size)
            nor_sim_rule("an image of another size");
        fclose(f);
        nor_sim_path(path, sizeof path, image, ".programmed");
        if ((f = fopen(path, "rb")) != NULL) {
            (void)!fread(s->programmed, 1, size / unit, f);
            fclose(f);
        }
        nor_sim_path(path, sizeof path, image, ".unreadable");
        if ((f = fopen(path, "rb")) != NULL) {
            (void)!fread(s->unreadable, 1, size / unit, f);
            fclose(f);
        }
    }
}

static void nor_sim_save(const nor_sim *s, const char *image)
{
    char path[1024];
    FILE *f = fopen(image, "wb");

    fwrite(s->data, 1, s->size, f);
    fclose(f);
    nor_sim_path(path, sizeof path, image, ".programmed");
    f = fopen(path, "wb");
    fwrite(s->programmed, 1, s->size / s->unit, f);
    fclose(f);
    nor_sim_path(path, sizeof path, image, ".unreadable");
    f = fopen(path, "wb");
    fwrite(s->unreadable, 1, s->size / s->unit, f);
    fclose(f);
}

#endif
