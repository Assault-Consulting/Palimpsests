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
 *   - it never erases. A region is erased by the integrator before its
 *     first use, and again only after what it held has left the device.
 *
 * A log on flash cannot be cut back: what a loss of power left half
 * written stays there. So each record sits in a frame the port can step
 * over, and what leaves the device through pala_flash_export is the
 * records alone, an ordinary PALA-1 container.
 *
 * A region fills. The log then goes on in another erased region as the
 * next segment of the same chain (pala_flash_continue), and the full one
 * is erased once it has been exported and is no longer to be kept. With
 * two regions used in turn the log has no end.
 */
#ifndef PALA_FLASH_H
#define PALA_FLASH_H

#include "pala_core.h"

#define PALA_FLASH_MAX_UNIT 32
#define PALA_FLASH_SCRATCH 512 /* the largest record header this port handles */
/* One hash per level of the tree over every record of the chain, kept so
 * that a segment can state what came before it after those records are
 * gone: 32 levels serve four thousand million records in 1 KiB. */
#define PALA_FLASH_TREE_LEVELS 32
/* Room kept in every region for this many BOOT records, which ordinary
 * records may not use: a device that powers up with a full region
 * writes its BOOT there and then moves on to the next region. When even
 * that room is gone, pala_flash_open returns PALA_E_SPACE and the move
 * is made straight from it (pala_flash_continue). */
#ifndef PALA_FLASH_BOOT_RESERVE
#define PALA_FLASH_BOOT_RESERVE 2
#endif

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
    uint32_t segment;     /* 0 for the region that holds GENESIS, then 1, 2, ... */
    /* the tree over the record hashes of the whole chain, from record 0 */
    uint64_t tree_count;
    uint8_t tree[PALA_FLASH_TREE_LEVELS][32];
    uint8_t unreserved;   /* the record in progress may use the reserve */
    uint8_t full;         /* open found no room for BOOT; see pala_flash_continue */
    /* Bytes, beyond the reserve, that records leave free. A layer above
     * sets it to keep room for records of its own and clears it to write
     * them. 0 unless set. */
    uint32_t keep;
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
 * region is full but for the reserve; nothing was programmed and the log
 * is as it was. Continue in another region.
 * PALA_E_SINK: programming failed; the unfinished frame is stepped over
 * and the chain continues from the last record that is complete. */
int pala_flash_write(pala_flash *pf, const pala_record *r, uint8_t record_hash_out[32]);

/* Bytes still free for the frames of ordinary records. */
uint32_t pala_flash_free(const pala_flash *pf);

/* The log as a PALA-1 container: every complete record, in order, with
 * no framing. May be called on a region that was never opened for
 * writing; only dev needs to be set. */
int pala_flash_export(const pala_flash_dev *dev, pala_sink out, void *out_ctx);

/* ---- more than one region -------------------------------------------- */

/* Go on in another region: the next segment of the same chain. The new
 * region holds no record yet (erased, or with only the remains of an
 * earlier attempt). Its first record is the inference profile's
 * SEGMENT_CONTINUATION (section 3.2): the head of the segment before it,
 * its ordinal, retention_s as the retention in force (0: none declared),
 * and the root of the tree over every record of the chain so far.
 *
 * `from` is the open log, or one that pala_flash_open has just refused
 * with PALA_E_SPACE because its region has no room for BOOT. In that
 * case the record that opens the new segment is the first record of the
 * power-up, says so in its detail, and BOOT is written directly behind
 * it.
 *
 * On PALA_OK `next` is the open log and `from` is closed; its region may
 * be exported and then erased. On any other result `from` is still the
 * open log and the attempt may be repeated, in this power-up or a later
 * one. PALA_E_RULE: the region holds records, or is not erased behind
 * what it holds, as after an erase that a power loss cut short
 * (pala_flash_probe tells which): erase it and call again.
 * PALA_E_SPACE: it is too small for the first record of a segment. */
int pala_flash_continue(pala_flash *next, const pala_flash_dev *dev, pala_flash *from,
                        uint64_t retention_s, uint64_t monotonic_ns, int64_t wall_clock_ns);

/* What a region holds, for choosing the one to open after a power-up:
 * the one with records and the greatest last_seq. */
typedef struct {
    uint64_t records;   /* complete records */
    uint64_t first_seq; /* meaningful when records is not 0 */
    uint64_t last_seq;
    uint32_t segment;
    uint32_t torn_frames;
    uint32_t bad_slots;
    uint8_t blank;      /* nothing was ever programmed in it */
    uint8_t continuing; /* a continuation was begun here and has no record yet */
    /* Everything behind what the region holds reads as erased. 0 after
     * an erase that was cut short, or when something else was written
     * there: such a region is erased before it is written to. */
    uint8_t clean;
} pala_flash_info;

/* `work` is used as working memory and is left closed. PALA_E_RULE: the
 * records in the region do not pass section 7.1. */
int pala_flash_probe(pala_flash *work, const pala_flash_dev *dev, pala_flash_info *info);

#endif
