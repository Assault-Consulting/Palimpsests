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
 * reads as erased.
 *
 * A second kind of frame, 'P' 'S', holds no record. It stands before the
 * first record of a segment that continues a chain and carries the tree
 * over the records before it: their count (u64 LE), then one 32-byte
 * hash for each set bit of the count, lowest bit first. It never leaves
 * the device; what it says is checked against the record that follows. */

#define START_LEN 8u
#define SEAL_LEN 8u
#define KIND_RECORD 'F'
#define KIND_STATE 'S'
#define STATE_MAX (8u + 32u * PALA_FLASH_TREE_LEVELS)

/* SEGMENT_CONTINUATION, inference profile section 3.2 */
#define EVT_KIND 0x0001u
#define EVT_DETAIL 0x0004u
#define KIND_SEGMENT_CONTINUATION 11u
#define SEG_PREDECESSOR_HEAD 0x0012u
#define SEG_INDEX 0x0013u
#define SEG_RETENTION_S 0x0014u
#define SEG_PRIOR_ROOT 0x0015u
#define CONT_BODY_LEN (6u + 36u + 8u + 12u + 36u)
static const uint8_t ORIGIN_NATIVE[6] = {'n', 'a', 't', 'i', 'v', 'e'};
#define CONT_RECORD_LEN (PALA_FIXED_HEADER_LEN + 4u + sizeof ORIGIN_NATIVE + CONT_BODY_LEN)
/* Said in the record that opens a segment from a region too full for
 * BOOT, for whoever reads the chain and finds a power-up that does not
 * begin with one. */
static const char AT_POWER_UP[] = "opened at power-up: the region before had no room for BOOT";
#define AT_POWER_UP_LEN (sizeof AT_POWER_UP - 1u)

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

static uint32_t reserve_bytes(uint32_t unit)
{
    return PALA_FLASH_BOOT_RESERVE * pala_flash_frame_size(unit, PALA_FIXED_HEADER_LEN);
}

/* ---- the tree over the chain's record hashes (core section 4.3) ------- */

static void tree_node(const uint8_t left[32], const uint8_t right[32], uint8_t out[32])
{
    static const uint8_t one = 0x01;
    pala_sha256 s;

    pala_sha256_init(&s);
    pala_sha256_update(&s, &one, 1);
    pala_sha256_update(&s, left, 32);
    pala_sha256_update(&s, right, 32);
    pala_sha256_final(&s, out);
}

static int tree_add(pala_flash *pf, const uint8_t record_hash[32])
{
    static const uint8_t zero = 0x00;
    pala_sha256 s;
    uint8_t h[32];
    uint64_t n = pf->tree_count;
    int level = 0;

    if (pf->tree_count >= (((uint64_t)1 << PALA_FLASH_TREE_LEVELS) - 1))
        return PALA_E_SPACE;
    pala_sha256_init(&s);
    pala_sha256_update(&s, &zero, 1);
    pala_sha256_update(&s, record_hash, 32);
    pala_sha256_final(&s, h);
    while (n & 1) {
        tree_node(pf->tree[level], h, h);
        n >>= 1;
        level++;
    }
    memcpy(pf->tree[level], h, 32);
    pf->tree_count++;
    return PALA_OK;
}

static void tree_root(const pala_flash *pf, uint8_t out[32])
{
    uint64_t n = pf->tree_count;
    int level, have = 0;

    if (n == 0) {
        pala_sha256_once((const uint8_t *)"", 0, out);
        return;
    }
    for (level = 0; n; level++, n >>= 1) {
        if (!(n & 1))
            continue;
        if (!have) {
            memcpy(out, pf->tree[level], 32);
            have = 1;
        } else {
            tree_node(pf->tree[level], out, out);
        }
    }
}

static uint32_t state_len(uint64_t count)
{
    uint32_t n = 8;
    for (; count; count >>= 1)
        n += (count & 1) ? 32u : 0u;
    return n;
}

/* ---- walking the region ---------------------------------------------- */

typedef struct {
    uint32_t at;          /* where the walk stands */
    uint64_t records;
    uint32_t torn_frames;
    uint32_t bad_slots;
    uint8_t free_found;   /* at is the first erased slot */
    uint8_t touched;      /* something was programmed before that slot */
} walk;

typedef int (*on_frame)(void *ctx, const pala_flash_dev *dev, uint8_t kind, uint32_t addr,
                        uint32_t len);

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

static int walk_region(const pala_flash_dev *dev, walk *w, on_frame each, void *ctx)
{
    const uint32_t start_len = up(START_LEN, dev->unit), seal_len = up(SEAL_LEN, dev->unit);
    uint8_t buf[PALA_FLASH_MAX_UNIT], digest[32];

    memset(w, 0, sizeof *w);
    while (dev->size - w->at >= start_len) {
        uint32_t len, frame;
        uint8_t kind;

        if (dev->read(dev->ctx, w->at, buf, start_len) != 0) {
            /* A start that cannot be read was being programmed when the
             * power went. */
            w->touched = 1;
            w->bad_slots++;
            w->at += start_len;
            continue;
        }
        if (all_ff(buf, start_len)) {
            w->free_found = 1;
            return PALA_OK;
        }
        w->touched = 1;
        len = (uint32_t)buf[2] | (uint32_t)buf[3] << 8 | (uint32_t)buf[4] << 16 |
              (uint32_t)buf[5] << 24;
        kind = buf[1];
        if (buf[0] != 'P' || (kind != KIND_RECORD && kind != KIND_STATE) ||
            (kind == KIND_RECORD && len < PALA_FIXED_HEADER_LEN) ||
            (kind == KIND_STATE && (len < 8u + 32u || len > STATE_MAX)) ||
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
            int rc = each(ctx, dev, kind, w->at + start_len, len);
            if (rc != PALA_OK)
                return rc;
        }
        w->records += kind == KIND_RECORD;
        w->at += frame;
    }
    return PALA_OK;
}

/* ---- reading a region ------------------------------------------------- */

typedef struct {
    pala_flash *pf; /* its scratch and its tree are used */
    pala_verifier v;
    uint64_t records;
    uint64_t first_seq;
    uint64_t last_seq;
    uint8_t head[32];
    uint32_t segment;
    uint8_t have_state; /* a state frame stands before the first record */
} reading;

static uint64_t rd64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; i--)
        v = v << 8 | p[i];
    return v;
}

/* The tree a continuation was begun with. Read into pf: a later attempt
 * in the same region replaces an earlier one. */
static int read_state(reading *o, const pala_flash_dev *dev, uint32_t addr, uint32_t len)
{
    pala_flash *pf = o->pf;
    uint8_t c[8];
    uint64_t count, n;
    int level;

    if (o->records)
        return PALA_E_RULE; /* a segment begins once */
    if (dev->read(dev->ctx, addr, c, 8) != 0)
        return PALA_E_SINK;
    count = rd64(c);
    if (count == 0 || count >> PALA_FLASH_TREE_LEVELS || state_len(count) != len)
        return PALA_E_RULE;
    memset(pf->tree, 0, sizeof pf->tree);
    addr += 8;
    for (level = 0, n = count; n; level++, n >>= 1) {
        if (!(n & 1))
            continue;
        if (dev->read(dev->ctx, addr, pf->tree[level], 32) != 0)
            return PALA_E_SINK;
        addr += 32;
    }
    pf->tree_count = count;
    o->have_state = 1;
    return PALA_OK;
}

/* The first record of a segment that continues a chain: it must say what
 * the state frame before it says. The header is in pf->scratch. */
static int check_continuation(reading *o, const pala_flash_dev *dev, uint32_t body_at,
                              uint32_t body_len)
{
    const uint8_t *hb = o->pf->scratch;
    uint8_t body[CONT_BODY_LEN + 4u + 200u], root[32]; /* with room for a detail */
    uint32_t at = 0;
    int kind = 0, pred = 0, index = 0, prior = 0;

    if ((uint16_t)(hb[8] | hb[9] << 8) != PALA_RT_EVENT || body_len > sizeof body ||
        (hb[116] | hb[117] | hb[118] | hb[119]) != 0 /* key_id: cleartext */ ||
        rd64(hb + 12) != o->pf->tree_count)
        return PALA_E_RULE;
    if (dev->read(dev->ctx, body_at, body, body_len) != 0)
        return PALA_E_SINK;
    tree_root(o->pf, root);
    while (body_len - at >= 4u) {
        uint16_t type = (uint16_t)(body[at] | body[at + 1] << 8);
        uint16_t len = (uint16_t)(body[at + 2] | body[at + 3] << 8);
        const uint8_t *v = body + at + 4;

        if (len > body_len - at - 4u)
            return PALA_E_RULE;
        if (type == EVT_KIND && len == 2)
            kind = (uint16_t)(v[0] | v[1] << 8) == KIND_SEGMENT_CONTINUATION;
        else if (type == SEG_PREDECESSOR_HEAD && len == 32)
            pred = memcmp(v, hb + 36, 32) == 0;
        else if (type == SEG_INDEX && len == 4) {
            o->segment = (uint32_t)v[0] | (uint32_t)v[1] << 8 | (uint32_t)v[2] << 16 |
                         (uint32_t)v[3] << 24;
            index = 1;
        } else if (type == SEG_PRIOR_ROOT && len == 32)
            prior = memcmp(v, root, 32) == 0;
        at += 4u + len;
    }
    return kind && pred && index && prior && at == body_len ? PALA_OK : PALA_E_RULE;
}

static int read_one(void *ctx, const pala_flash_dev *dev, uint8_t kind, uint32_t addr,
                    uint32_t len)
{
    reading *o = (reading *)ctx;
    pala_flash *pf = o->pf;
    size_t hlen = 0;
    uint32_t blen = 0;
    uint64_t seq;

    if (kind == KIND_STATE)
        return read_state(o, dev, addr, len);
    if (dev->read(dev->ctx, addr, pf->scratch, PALA_FIXED_HEADER_LEN) != 0)
        return PALA_E_SINK;
    if (pala_record_extent(pf->scratch, &hlen, &blen) != PALA_OK || (uint64_t)hlen + blen != len)
        return PALA_E_RULE; /* a sealed frame that does not hold one record */
    if (hlen > sizeof pf->scratch)
        return PALA_E_SPACE;
    if (hlen > PALA_FIXED_HEADER_LEN &&
        dev->read(dev->ctx, addr + PALA_FIXED_HEADER_LEN, pf->scratch + PALA_FIXED_HEADER_LEN,
                  hlen - PALA_FIXED_HEADER_LEN) != 0)
        return PALA_E_SINK;
    seq = rd64(pf->scratch + 12);
    if (o->records == 0) {
        o->first_seq = seq;
        if (o->have_state) {
            int rc = check_continuation(o, dev, addr + (uint32_t)hlen, blen);
            if (rc != PALA_OK)
                return rc;
            /* What came before is elsewhere or gone: the chain is taken
             * up at the head this record names. */
            pala_verifier_init(&o->v, pf->scratch + 36, NULL, NULL, NULL);
        }
    }
    pala_verifier_step(&o->v, pf->scratch, hlen);
    o->last_seq = seq;
    pala_record_hash(pf->scratch, hlen, o->head);
    o->records++;
    return tree_add(pf, o->head);
}

static int dev_ok(const pala_flash_dev *dev)
{
    return dev && dev->read && dev->program && unit_ok(dev->unit) && dev->size != 0 &&
           dev->size % dev->unit == 0;
}

/* Does everything from `from` to the end of the region read as erased? A
 * unit that cannot be read is not erased. */
static int tail_erased(const pala_flash_dev *dev, uint32_t from)
{
    uint8_t buf[256]; /* a read is a call into a driver: few of them */

    while (from < dev->size) {
        uint32_t n = dev->size - from < sizeof buf ? dev->size - from : (uint32_t)sizeof buf;

        if (dev->read(dev->ctx, from, buf, n) != 0 || !all_ff(buf, n))
            return 0;
        from += n;
    }
    return 1;
}

/* Read the region into a cleared pf: where writing goes on, and the tree
 * as it stands after the last record. */
static int read_region(pala_flash *pf, const pala_flash_dev *dev, reading *o, walk *w)
{
    int rc;

    memset(pf, 0, sizeof *pf);
    pf->dev = *dev;
    memset(o, 0, sizeof *o);
    o->pf = pf;
    pala_verifier_init(&o->v, NULL, NULL, NULL, NULL);
    rc = walk_region(dev, w, read_one, o);
    if (rc != PALA_OK)
        return rc;
    if (!pala_verifier_chain_ok(&o->v))
        return PALA_E_RULE;
    pf->write_at = w->at;
    pf->records = o->records;
    pf->torn_frames = w->torn_frames;
    pf->bad_slots = w->bad_slots;
    pf->segment = o->segment;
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

/* Program the start of a frame for len bytes and make ready for them.
 * PALA_E_SPACE: nothing was programmed. */
static int frame_begin(pala_flash *pf, uint8_t kind, uint32_t len, uint32_t *begin)
{
    const uint32_t unit = pf->dev.unit, start_len = up(START_LEN, unit);
    const uint32_t frame = start_len + up(len, unit) + up(SEAL_LEN, unit);
    uint32_t room = pf->dev.size - pf->write_at;
    uint8_t block[PALA_FLASH_MAX_UNIT];

    if (!pf->unreserved) {
        uint32_t kept = reserve_bytes(unit) + pf->keep;
        room = room > kept ? room - kept : 0;
    }
    if (frame > room)
        return PALA_E_SPACE;
    *begin = pf->write_at;
    memset(block, 0xFF, sizeof block); /* what is not written stays erased */
    block[0] = 'P';
    block[1] = kind;
    block[2] = (uint8_t)len;
    block[3] = (uint8_t)(len >> 8);
    block[4] = (uint8_t)(len >> 16);
    block[5] = (uint8_t)(len >> 24);
    block[6] = (uint8_t)len_check(len);
    block[7] = (uint8_t)(len_check(len) >> 8);
    if (pf->dev.program(pf->dev.ctx, *begin, block, start_len) != 0) {
        /* Whatever reached the flash is one start-sized slot of it. */
        pf->write_at = *begin + start_len;
        pf->bad_slots++;
        return PALA_E_SINK;
    }
    pala_sha256_init(&pf->hash);
    pf->at = *begin + start_len;
    pf->fill = 0;
    pf->failed = 0;
    return PALA_OK;
}

/* Pad and seal the frame whose bytes were given with result rc. Its place
 * is used whether or not it was finished: flash that has been programmed
 * is not programmed again. */
static int frame_end(pala_flash *pf, uint32_t begin, uint32_t len, int rc)
{
    const uint32_t unit = pf->dev.unit, start_len = up(START_LEN, unit);
    const uint32_t seal_len = up(SEAL_LEN, unit);
    uint8_t block[PALA_FLASH_MAX_UNIT], digest[32];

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
    pf->write_at = begin + start_len + up(len, unit) + seal_len;
    if (rc != PALA_OK) {
        pf->torn_frames++;
        return rc == PALA_E_SINK || pf->failed ? PALA_E_SINK : rc;
    }
    return PALA_OK;
}

int pala_flash_write(pala_flash *pf, const pala_record *r, uint8_t record_hash_out[32])
{
    pala_writer saved;
    uint8_t rh[32];
    uint32_t len, begin = 0;
    int rc;

    if (!pf || !pf->opened || !r)
        return PALA_E_ARG;
    len = record_len(r);
    if (len == 0)
        return PALA_E_ARG;
    if (pf->tree_count >= (((uint64_t)1 << PALA_FLASH_TREE_LEVELS) - 1))
        return PALA_E_SPACE;
    rc = frame_begin(pf, KIND_RECORD, len, &begin);
    if (rc != PALA_OK)
        return rc;
    saved = pf->writer;
    rc = frame_end(pf, begin, len, pala_write(&pf->writer, r, rh));
    if (rc != PALA_OK) {
        pf->writer = saved; /* the record is not in the log: not in the chain */
        return rc;
    }
    (void)tree_add(pf, rh);
    if (record_hash_out)
        memcpy(record_hash_out, rh, 32);
    return PALA_OK;
}

int pala_flash_open(pala_flash *pf, const pala_flash_dev *dev, const uint8_t boot_id[16],
                    uint8_t tier, uint8_t time_trust, uint64_t monotonic_ns,
                    int64_t wall_clock_ns)
{
    reading o;
    walk w;
    pala_record first;
    int rc;

    if (!pf || !dev_ok(dev) || !boot_id)
        return PALA_E_ARG;
    rc = read_region(pf, dev, &o, &w);
    if (rc != PALA_OK)
        return rc;
    if (o.records == 0 && o.have_state)
        return PALA_E_RULE; /* a segment was begun here: a new chain is not started over it */

    memset(&first, 0, sizeof first);
    first.monotonic_ns = monotonic_ns;
    first.wall_clock_ns = wall_clock_ns;
    if (o.records == 0) {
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
    pf->unreserved = 1; /* the record that says the device is up */
    rc = pala_flash_write(pf, &first, NULL);
    pf->unreserved = 0;
    if (rc != PALA_OK)
        pf->opened = 0;
    /* No room even for BOOT: nothing was programmed, and the chain is
     * known. It can be gone on from in another region. */
    pf->full = rc == PALA_E_SPACE && pf->resumed;
    return rc;
}

/* ---- the next segment -------------------------------------------------- */

static void put_tlv(uint8_t *out, uint32_t *at, uint16_t type, const uint8_t *v, uint16_t len)
{
    out[*at] = (uint8_t)type;
    out[*at + 1] = (uint8_t)(type >> 8);
    out[*at + 2] = (uint8_t)len;
    out[*at + 3] = (uint8_t)(len >> 8);
    memcpy(out + *at + 4, v, len);
    *at += 4u + len;
}

static void le(uint8_t *out, uint64_t v, int n)
{
    int i;
    for (i = 0; i < n; i++)
        out[i] = (uint8_t)(v >> (8 * i));
}

int pala_flash_continue(pala_flash *next, const pala_flash_dev *dev, pala_flash *from,
                        uint64_t retention_s, uint64_t monotonic_ns, int64_t wall_clock_ns)
{
    reading o;
    walk w;
    pala_record r;
    pala_tlv origin;
    uint8_t body[CONT_BODY_LEN + 4u + AT_POWER_UP_LEN], num[8], root[32];
    uint32_t at = 0, begin = 0, slen;
    uint64_t n;
    int rc, level;

    if (!next || !from || next == from || !(from->opened || from->full) || !dev_ok(dev))
        return PALA_E_ARG;
    rc = read_region(next, dev, &o, &w);
    if (rc != PALA_OK)
        return rc;
    if (o.records)
        return PALA_E_RULE;
    /* An erase that a power loss cut short leaves a region that begins
     * erased and does not go on so. Records written there would be
     * programmed over what was not erased. */
    if (!tail_erased(dev, next->write_at))
        return PALA_E_RULE;
    slen = state_len(from->tree_count);
    if ((uint64_t)pala_flash_frame_size(dev->unit, slen) +
            pala_flash_frame_size(dev->unit, (uint32_t)CONT_RECORD_LEN) +
            /* from a full region: room for BOOT as well, and the reserve
             * is not asked for, so that this way out is never closed */
            (from->full ? pala_flash_frame_size(dev->unit, PALA_FIXED_HEADER_LEN) +
                              up(4u + (uint32_t)AT_POWER_UP_LEN, dev->unit)
                        : reserve_bytes(dev->unit)) >
        dev->size - next->write_at)
        return PALA_E_SPACE;

    next->tree_count = from->tree_count;
    memcpy(next->tree, from->tree, sizeof next->tree);
    next->segment = from->segment + 1;
    next->writer = from->writer;
    next->writer.ctx = next;
    next->writer.scratch = next->scratch;
    /* From a region too full for its BOOT, the record that opens the
     * segment is the first of this power-up, and BOOT follows it: the
     * profile wants the segment's first record to be this one. */
    next->writer.boot_pending = 0;

    /* The tree first: a record is not written before what the next
     * power-up needs in order to go on from it. */
    rc = frame_begin(next, KIND_STATE, slen, &begin);
    if (rc != PALA_OK)
        return rc;
    le(num, next->tree_count, 8);
    rc = frame_bytes(next, num, 8) ? PALA_E_SINK : PALA_OK;
    for (level = 0, n = next->tree_count; n && rc == PALA_OK; level++, n >>= 1)
        if ((n & 1) && frame_bytes(next, next->tree[level], 32) != 0)
            rc = PALA_E_SINK;
    rc = frame_end(next, begin, slen, rc);
    if (rc != PALA_OK)
        return rc;

    le(num, KIND_SEGMENT_CONTINUATION, 2);
    put_tlv(body, &at, EVT_KIND, num, 2);
    if (from->full)
        put_tlv(body, &at, EVT_DETAIL, (const uint8_t *)AT_POWER_UP, (uint16_t)AT_POWER_UP_LEN);
    put_tlv(body, &at, SEG_PREDECESSOR_HEAD, from->writer.head, 32);
    le(num, next->segment, 4);
    put_tlv(body, &at, SEG_INDEX, num, 4);
    le(num, retention_s, 8);
    put_tlv(body, &at, SEG_RETENTION_S, num, 8);
    tree_root(next, root);
    put_tlv(body, &at, SEG_PRIOR_ROOT, root, 32);
    origin.type = 0x0001; /* ORIGIN_ROLE */
    origin.len = (uint16_t)sizeof ORIGIN_NATIVE;
    origin.value = ORIGIN_NATIVE;
    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_EVENT;
    r.monotonic_ns = monotonic_ns;
    r.wall_clock_ns = wall_clock_ns;
    r.tlvs = &origin;
    r.tlv_count = 1;
    r.body = body;
    r.body_len = at;
    next->opened = 1;
    rc = pala_flash_write(next, &r, NULL);
    if (rc != PALA_OK) {
        next->opened = 0;
        return rc;
    }
    if (from->full) {
        /* If the power goes here, the next power-up finds a segment
         * with its first record and writes its own BOOT behind it. */
        memset(&r, 0, sizeof r);
        r.record_type = PALA_RT_BOOT;
        r.monotonic_ns = monotonic_ns;
        r.wall_clock_ns = wall_clock_ns;
        next->resumed = 1;
        rc = pala_flash_write(next, &r, NULL);
        if (rc != PALA_OK) {
            next->opened = 0;
            return rc;
        }
    }
    from->opened = 0;
    from->full = 0;
    return PALA_OK;
}

int pala_flash_probe(pala_flash *work, const pala_flash_dev *dev, pala_flash_info *info)
{
    reading o;
    walk w;
    int rc;

    if (!work || !info || !dev_ok(dev))
        return PALA_E_ARG;
    memset(info, 0, sizeof *info);
    rc = read_region(work, dev, &o, &w);
    info->torn_frames = w.torn_frames;
    info->bad_slots = w.bad_slots;
    if (rc != PALA_OK)
        return rc;
    info->records = o.records;
    info->first_seq = o.first_seq;
    info->last_seq = o.last_seq;
    info->segment = o.segment;
    info->blank = !w.touched;
    info->continuing = o.records == 0 && o.have_state;
    info->clean = (uint8_t)tail_erased(dev, work->write_at);
    return PALA_OK;
}

uint32_t pala_flash_free(const pala_flash *pf)
{
    uint32_t room;

    if (!pf || !pf->opened)
        return 0;
    room = pf->dev.size - pf->write_at;
    return room > reserve_bytes(pf->dev.unit) ? room - reserve_bytes(pf->dev.unit) : 0;
}

/* ---- export ----------------------------------------------------------- */

typedef struct {
    pala_sink out;
    void *ctx;
} exporting;

static int export_one(void *ctx, const pala_flash_dev *dev, uint8_t kind, uint32_t addr,
                      uint32_t len)
{
    exporting *e = (exporting *)ctx;
    uint8_t window[64];
    uint32_t done;

    if (kind != KIND_RECORD)
        return PALA_OK;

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
