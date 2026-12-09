/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A storage port for NOR flash with no file system: a region of a
 * microcontroller's own flash, or of a serial flash chip beside it.
 *
 * It is written for the strictest flash there is and so serves the
 * milder kinds too. It asks of the device only what every NOR flash
 * gives, and never more than this:
 *   - it programs whole units, at addresses that are multiples of the
 *     unit, where the unit is whatever the device requires (1 byte for
 *     serial flash, 4 or 8 for most microcontrollers, 32 for some);
 *   - it programs each unit once and never returns to it;
 *   - it never erases. The region is erased by the integrator before
 *     its first use, and again only when a log is retired.
 *
 * A log on flash cannot be cut back: what a loss of power left half
 * written stays there. So each record sits in a frame the port can step
 * over, and what leaves the device through pala_flash_export is the
 * records alone, an ordinary PALA-1 container.
 */
#ifndef PALA_FLASH_H
#define PALA_FLASH_H

#include "pala_core.h"

#define PALA_FLASH_MAX_UNIT 32
#define PALA_FLASH_SCRATCH 512 /* the largest record header this port handles */

typedef struct {
    /* Read n bytes at addr (relative to the region). Non-zero when the
     * bytes cannot be read, as flash with error correction reports for a
     * unit whose programming was interrupted. */
    int (*read)(void *ctx, uint32_t addr, uint8_t *buf, size_t n);
    /* Program n bytes at addr; both are multiples of unit. Returns 0 when
     * the bytes are in the flash. */
    int (*program)(void *ctx, uint32_t addr, const uint8_t *buf, size_t n);
    void *ctx;
    uint32_t size; /* bytes in the region; a multiple of unit */
    uint32_t unit; /* 1, 2, 4, 8, 16 or 32 */
} pala_flash_dev;

typedef struct {
    pala_flash_dev dev;
    pala_writer writer;
    uint32_t write_at;    /* where the next frame goes */
    uint64_t records;     /* complete records found when the log was opened */
    uint32_t torn_frames; /* frames a loss of power left unfinished: stepped over */
    uint32_t bad_slots;   /* places where a frame should begin and nothing readable does */
    uint8_t resumed;      /* 1: an existing chain was continued with BOOT */
    uint8_t opened;
    /* one frame in progress */
    pala_sha256 hash;
    uint32_t at;
    uint32_t fill;
    int failed;
    uint8_t pending[PALA_FLASH_MAX_UNIT];
    uint8_t scratch[PALA_FLASH_SCRATCH];
} pala_flash;

/* Bytes the frame of a record of record_len bytes takes in a region with
 * this unit: what to budget per record. */
uint32_t pala_flash_frame_size(uint32_t unit, uint32_t record_len);

/* Open the log in the region. An erased region gets GENESIS; a region
 * that holds a chain has it continued with BOOT.
 *
 * PALA_E_RULE: the records in the region do not pass section 7.1; nothing
 * is programmed. PALA_E_SPACE: no room for the first record. */
int pala_flash_open(pala_flash *pf, const pala_flash_dev *dev, const uint8_t boot_id[16],
                    uint8_t assurance_tier, uint8_t time_trust, uint64_t monotonic_ns,
                    int64_t wall_clock_ns);

/* One record, in the flash when this returns PALA_OK. PALA_E_SPACE: the
 * region is full; nothing was programmed and the log is as it was.
 * PALA_E_SINK: programming failed; the unfinished frame is stepped over
 * and the chain continues from the last record that is complete. */
int pala_flash_write(pala_flash *pf, const pala_record *r, uint8_t record_hash_out[32]);

/* Bytes still free for frames. */
uint32_t pala_flash_free(const pala_flash *pf);

/* The log as a PALA-1 container: every complete record, in order, with
 * no framing. May be called on a region that was never opened for
 * writing; only dev needs to be set. */
int pala_flash_export(const pala_flash_dev *dev, pala_sink out, void *out_ctx);

#endif
