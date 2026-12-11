/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A log in two regions of flash, used in turn, that survives the power
 * going at any moment. The part of the example that is the same on
 * every chip; what differs is given to it as six functions.
 *
 * At every power-up it says what each region holds, prints the records
 * of both as base64 between marker lines, opens the region with the
 * newest records and writes one record every period_ms. When the region
 * fills it prints the other one, erases it and goes on there.
 *
 * check_dump.py, beside this file, reads what was printed over any
 * number of power-ups and says whether it is one chain.
 */
#ifndef PALA_TWO_REGIONS_H
#define PALA_TWO_REGIONS_H

#include "pala_flash.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    pala_flash_dev dev[2]; /* the two regions */
    /* Erase region 0 or 1 whole. 0 on success. */
    int (*erase)(void *ctx, int which);
    /* One line of text to the host; the line has no newline in it. */
    void (*line)(void *ctx, const char *text);
    /* Nanoseconds since power-up, never going back. */
    uint64_t (*now_ns)(void *ctx);
    void (*wait_ms)(void *ctx, uint32_t ms);
    /* 16 bytes that differ from every earlier boot_id on this device. */
    void (*boot_id)(void *ctx, uint8_t out[16]);
    void *ctx;
    uint32_t period_ms; /* between records */
    uint32_t records;   /* stop after this many; 0: go on while there is power */
} pala_two_regions;

/* Returns when `records` were written (PALA_OK), or with the reason it
 * could not go on. What a region holds is never erased because it was
 * refused: the function stops and says so. */
int pala_two_regions_run(const pala_two_regions *t);

#ifdef __cplusplus
}
#endif

#endif
