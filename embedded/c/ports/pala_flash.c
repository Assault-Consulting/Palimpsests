/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_flash.h"

#include <string.h>

/* A frame, every part rounded up to the unit:
 *
 *   start   8 bytes   'P' 'F', the record's length (u32 LE), and a
 *                     16-bit check of that length
 *   record  the record's bytes, padded with zeros
 *   seal    8 bytes   the first 8 bytes of SHA-256 over the record
 *
 * The start is programmed first and the seal last. A frame whose seal
 * does not match its record was interrupted: it is stepped over by the
 * length its start gives. A start that cannot be parsed was itself
 * interrupted, and nothing was programmed after it: the next frame begins
 * in the next start-sized slot. Free space begins at the first slot that
 * reads as erased. */

#define START_LEN 8u
#define SEAL_LEN 8u

static uint32_t up(uint32_t n, uint32_t unit)
{
    return (n + unit - 1u) / unit * unit;
}

static int unit_ok(uint32_t u)
{
    return u == 1 || u == 2 || u == 4 || u == 8 || u == 16 || u == 32;
}

static uint16_t len_check(uint32_t len)
{
    return (uint16_t)~(len ^ (len >> 16));
}

uint32_t pala_flash_frame_size(uint32_t unit, uint32_t record_len)
{
    if (!unit_ok(unit))
        return 0;
    return up(START_LEN, unit) + up(record_len, unit) + up(SEAL_LEN, unit);
}

/* ---- walking the region ---------------------------------------------- */

typedef struct {
    uint32_t at;          /* where the walk stands */
    uint64_t records;
    uint32_t torn_frames;
    uint32_t bad_slots;
    uint8_t free_found;   /* at is the first erased slot */
} walk;

typedef int (*on_record)(void *ctx, const pala_flash_dev *dev, uint32_t addr, uint32_t len);

static int all_ff(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (p[i] != 0xFF)
            return 0;
    return 1;
}

/* SHA-256 of len bytes at addr; non-zero if they cannot be read. */
static int hash_range(const pala_flash_dev *dev, uint32_t addr, uint32_t len, uint8_t out[32])
{
    pala_sha256 s;
    uint8_t window[64];
    uint32_t done;

    pala_sha256_init(&s);
    for (done = 0; done < len;) {
        size_t n = len - done > sizeof window ? sizeof window : (size_t)(len - done);
        if (dev->read(dev->ctx, addr + done, window, n) != 0)
            return -1;
        pala_sha256_update(&s, window, n);
        done += (uint32_t)n;
    }
    pala_sha256_final(&s, out);
    return 0;
}

static int walk_region(const pala_flash_dev *dev, walk *w, on_record each, void *ctx)
{
    const uint32_t start_len = up(START_LEN, dev->unit), seal_len = up(SEAL_LEN, dev->unit);
    uint8_t buf[PALA_FLASH_MAX_UNIT], digest[32];

    memset(w, 0, sizeof *w);
    while (dev->size - w->at >= start_len) {
        uint32_t len, frame;

        if (dev->read(dev->ctx, w->at, buf, start_len) != 0) {
            /* A start that cannot be read was being programmed when the
             * power went. */
            w->bad_slots++;
            w->at += start_len;
            continue;
        }
        if (all_ff(buf, start_len)) {
            w->free_found = 1;
            return PALA_OK;
        }
        len = (uint32_t)buf[2] | (uint32_t)buf[3] << 8 | (uint32_t)buf[4] << 16 |
              (uint32_t)buf[5] << 24;
        if (buf[0] != 'P' || buf[1] != 'F' || len < PALA_FIXED_HEADER_LEN ||
            (uint16_t)(buf[6] | (uint16_t)(buf[7] << 8)) != len_check(len) ||
            len > dev->size) {
            w->bad_slots++;
            w->at += start_len;
            continue;
        }
        frame = start_len + up(len, dev->unit) + seal_len;
        if (frame > dev->size - w->at) {
            /* It says it runs past the region: it was never finished. */
            w->torn_frames++;
            w->at = dev->size;
            break;
        }
        if (hash_range(dev, w->at + start_len, len, digest) != 0 ||
            dev->read(dev->ctx, w->at + start_len + up(len, dev->unit), buf, seal_len) != 0 ||
            memcmp(buf, digest, SEAL_LEN) != 0) {
            w->torn_frames++;
            w->at += frame;
            continue;
        }
        if (each) {
            int rc = each(ctx, dev, w->at + start_len, len);
            if (rc != PALA_OK)
                return rc;
        }
        w->records++;
        w->at += frame;
    }
    return PALA_OK;
}

/* ---- opening ---------------------------------------------------------- */

typedef struct {
    pala_verifier v;
    uint8_t *scratch;
    size_t cap;
    uint64_t last_seq;
    uint8_t head[32];
} opening;

static int verify_one(void *ctx, const pala_flash_dev *dev, uint32_t addr, uint32_t len)
{
    opening *o = (opening *)ctx;
    size_t hlen = 0;
    uint32_t blen = 0;

    if (dev->read(dev->ctx, addr, o->scratch, PALA_FIXED_HEADER_LEN) != 0)
        return PALA_E_SINK;
    if (pala_record_extent(o->scratch, &hlen, &blen) != PALA_OK || (uint64_t)hlen + blen != len)
        return PALA_E_RULE; /* a sealed frame that does not hold one record */
    if (hlen > o->cap)
        return PALA_E_SPACE;
    if (hlen > PALA_FIXED_HEADER_LEN &&
        dev->read(dev->ctx, addr + PALA_FIXED_HEADER_LEN, o->scratch + PALA_FIXED_HEADER_LEN,
                  hlen - PALA_FIXED_HEADER_LEN) != 0)
        return PALA_E_SINK;
    pala_verifier_step(&o->v, o->scratch, hlen);
    o->last_seq = (uint64_t)o->scratch[12] | (uint64_t)o->scratch[13] << 8 |
                  (uint64_t)o->scratch[14] << 16 | (uint64_t)o->scratch[15] << 24 |
                  (uint64_t)o->scratch[16] << 32 | (uint64_t)o->scratch[17] << 40 |
                  (uint64_t)o->scratch[18] << 48 | (uint64_t)o->scratch[19] << 56;
    pala_record_hash(o->scratch, hlen, o->head);
    return PALA_OK;
}

/* The writer's storage function: bytes gathered into whole units. */
static int frame_bytes(void *ctx, const uint8_t *p, size_t n)
{
    pala_flash *pf = (pala_flash *)ctx;
    const uint32_t unit = pf->dev.unit;

    pala_sha256_update(&pf->hash, p, n);
    while (n) {
        size_t take = unit - pf->fill;
        if (take > n)
            take = n;
        memcpy(pf->pending + pf->fill, p, take);
        pf->fill += (uint32_t)take;
        p += take;
        n -= take;
        if (pf->fill == unit) {
            if (pf->dev.program(pf->dev.ctx, pf->at, pf->pending, unit) != 0) {
                pf->failed = 1;
                return -1;
            }
            pf->at += unit;
            pf->fill = 0;
        }
    }
    return 0;
}

static uint32_t record_len(const pala_record *r)
{
    uint64_t n = PALA_FIXED_HEADER_LEN;
    size_t i;

    for (i = 0; i < r->tlv_count; i++)
        n += 4u + r->tlvs[i].len;
    n += r->body_len;
    return n > 0x7FFFFFFFu ? 0 : (uint32_t)n;
}

int pala_flash_write(pala_flash *pf, const pala_record *r, uint8_t record_hash_out[32])
{
    const uint32_t unit = pf ? pf->dev.unit : 1;
    uint8_t block[PALA_FLASH_MAX_UNIT], digest[32];
    pala_writer saved;
    uint32_t len, start_len, seal_len, frame, begin;
    int rc;

    if (!pf || !pf->opened || !r)
        return PALA_E_ARG;
    len = record_len(r);
    if (len == 0)
        return PALA_E_ARG;
    start_len = up(START_LEN, unit);
    seal_len = up(SEAL_LEN, unit);
    frame = start_len + up(len, unit) + seal_len;
    if (frame > pf->dev.size - pf->write_at)
        return PALA_E_SPACE;

    saved = pf->writer;
    begin = pf->write_at;

    memset(block, 0xFF, sizeof block); /* what is not written stays erased */
    block[0] = 'P';
    block[1] = 'F';
    block[2] = (uint8_t)len;
    block[3] = (uint8_t)(len >> 8);
    block[4] = (uint8_t)(len >> 16);
    block[5] = (uint8_t)(len >> 24);
    block[6] = (uint8_t)len_check(len);
    block[7] = (uint8_t)(len_check(len) >> 8);
    if (pf->dev.program(pf->dev.ctx, begin, block, start_len) != 0) {
        /* Whatever reached the flash is one start-sized slot of it. */
        pf->write_at = begin + start_len;
        pf->bad_slots++;
        return PALA_E_SINK;
    }

    pala_sha256_init(&pf->hash);
    pf->at = begin + start_len;
    pf->fill = 0;
    pf->failed = 0;
    rc = pala_write(&pf->writer, r, record_hash_out);
    if (rc == PALA_OK && pf->fill) {
        memset(pf->pending + pf->fill, 0, unit - pf->fill);
        if (pf->dev.program(pf->dev.ctx, pf->at, pf->pending, unit) != 0)
            rc = PALA_E_SINK;
        pf->fill = 0;
    }
    if (rc == PALA_OK) {
        pala_sha256_final(&pf->hash, digest);
        memset(block, 0, sizeof block);
        memcpy(block, digest, SEAL_LEN);
        if (pf->dev.program(pf->dev.ctx, begin + start_len + up(len, unit), block, seal_len) != 0)
            rc = PALA_E_SINK;
    }
    /* The frame's place is used whether or not it was finished: flash
     * that has been programmed is not programmed again. */
    pf->write_at = begin + frame;
    if (rc != PALA_OK) {
        pf->writer = saved; /* the record is not in the log: not in the chain */
        pf->torn_frames++;
        return rc == PALA_E_SINK || pf->failed ? PALA_E_SINK : rc;
    }
    return PALA_OK;
}

int pala_flash_open(pala_flash *pf, const pala_flash_dev *dev, const uint8_t boot_id[16],
                    uint8_t tier, uint8_t time_trust, uint64_t monotonic_ns,
                    int64_t wall_clock_ns)
{
    opening o;
    walk w;
    pala_record first;
    int rc;

    if (!pf || !dev || !dev->read || !dev->program || !boot_id || !unit_ok(dev->unit) ||
        dev->size == 0 || dev->size % dev->unit != 0)
        return PALA_E_ARG;
    memset(pf, 0, sizeof *pf);
    pf->dev = *dev;

    pala_verifier_init(&o.v, NULL, NULL, NULL, NULL);
    o.scratch = pf->scratch;
    o.cap = sizeof pf->scratch;
    o.last_seq = 0;
    memset(o.head, 0, sizeof o.head);
    rc = walk_region(dev, &w, verify_one, &o);
    if (rc != PALA_OK)
        return rc;
    if (!pala_verifier_chain_ok(&o.v))
        return PALA_E_RULE;
    pf->write_at = w.at;
    pf->records = w.records;
    pf->torn_frames = w.torn_frames;
    pf->bad_slots = w.bad_slots;

    memset(&first, 0, sizeof first);
    first.monotonic_ns = monotonic_ns;
    first.wall_clock_ns = wall_clock_ns;
    if (w.records == 0) {
        rc = pala_writer_begin(&pf->writer, frame_bytes, pf, pf->scratch, sizeof pf->scratch,
                               boot_id, tier, time_trust);
        first.record_type = PALA_RT_GENESIS;
    } else {
        rc = pala_writer_resume(&pf->writer, frame_bytes, pf, pf->scratch, sizeof pf->scratch,
                                o.last_seq, o.head, boot_id, tier, time_trust);
        first.record_type = PALA_RT_BOOT;
        pf->resumed = 1;
    }
    if (rc != PALA_OK)
        return rc;
    pf->opened = 1;
    rc = pala_flash_write(pf, &first, NULL);
    if (rc != PALA_OK)
        pf->opened = 0;
    return rc;
}

uint32_t pala_flash_free(const pala_flash *pf)
{
    return pf && pf->opened ? pf->dev.size - pf->write_at : 0;
}

/* ---- export ----------------------------------------------------------- */

typedef struct {
    pala_sink out;
    void *ctx;
} exporting;

static int export_one(void *ctx, const pala_flash_dev *dev, uint32_t addr, uint32_t len)
{
    exporting *e = (exporting *)ctx;
    uint8_t window[64];
    uint32_t done;

    for (done = 0; done < len;) {
        size_t n = len - done > sizeof window ? sizeof window : (size_t)(len - done);
        if (dev->read(dev->ctx, addr + done, window, n) != 0 || e->out(e->ctx, window, n) != 0)
            return PALA_E_SINK;
        done += (uint32_t)n;
    }
    return PALA_OK;
}

int pala_flash_export(const pala_flash_dev *dev, pala_sink out, void *out_ctx)
{
    exporting e;
    walk w;

    if (!dev || !dev->read || !out || !unit_ok(dev->unit) || dev->size % dev->unit != 0)
        return PALA_E_ARG;
    e.out = out;
    e.ctx = out_ctx;
    return walk_region(dev, &w, export_one, &e);
}
