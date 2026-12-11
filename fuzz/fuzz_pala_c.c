/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * libFuzzer harness for the C core in embedded/pala.
 *
 * Five things are driven with the same input; the profile layer,
 * recovery and the flash port are described where they are.
 *
 * The verifier takes headers from anywhere, so it is fed arbitrary bytes
 * cut into headers of arbitrary lengths, with and without an anchor and a
 * starting hash. Nothing is asserted about its verdict here: the tests
 * compare that with the reference. What this looks for is a read outside
 * the bytes it was given, which the sanitizers report.
 *
 * The encoder is then given a header built from the input, and what it
 * wrote is held to four properties: the length it reported is the length
 * pala_header_size promised; pala_record_extent finds the same length;
 * the verifier does not call that header malformed; and a buffer one byte
 * too small is refused and left untouched.
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -Iembedded/pala/include \
 *       -Iembedded/pala/ports fuzz/fuzz_pala_c.c embedded/pala/src/pala_core.c \
 *       embedded/pala/src/pala_profile.c embedded/pala/ports/pala_flash.c \
 *       -o fuzz_pala_c
 *
 * With -DPALA_FUZZ_STANDALONE it builds without libFuzzer and runs a fixed
 * number of generated inputs, for a machine that has sanitizers but no
 * fuzzer runtime.
 */
#include "pala_core.h"
#include "pala_flash.h"
#include "pala_profile.h"

#include <stdlib.h>
#include <string.h>

static int malformed;

static void note(void *ctx, uint64_t at, pala_finding what)
{
    (void)ctx;
    (void)at;
    if (what == PALA_FIND_MALFORMED_TLV || what == PALA_FIND_HEADER_LEN_MISMATCH)
        malformed = 1;
}

static void drive_verifier(const uint8_t *data, size_t size)
{
    pala_verifier v;
    const uint8_t *anchor = NULL, *start = NULL;
    uint64_t lag = 0;
    size_t off;
    uint8_t flags;

    if (size < 1)
        return;
    flags = data[0];
    off = 1;
    if ((flags & 1) && size - off >= 32) {
        anchor = data + off;
        off += 32;
    }
    if ((flags & 2) && size - off >= 32) {
        start = data + off;
        off += 32;
    }
    pala_verifier_init(&v, start, anchor, (flags & 4) ? note : NULL, NULL);
    while (size - off >= 2) {
        size_t n = (size_t)data[off] | (size_t)data[off + 1] << 8;
        uint8_t *copy;
        off += 2;
        if (n > size - off)
            n = size - off;
        /* An exact-size copy on the heap: a read one byte past a header
         * is then a read past an allocation, which is reported. */
        copy = (uint8_t *)malloc(n ? n : 1);
        if (!copy)
            return;
        memcpy(copy, data + off, n);
        pala_verifier_step(&v, copy, n);
        if (n >= PALA_FIXED_HEADER_LEN) {
            size_t hlen = 0;
            uint32_t blen = 0;
            (void)pala_record_extent(copy, &hlen, &blen);
        }
        free(copy);
        off += n;
    }
    (void)pala_verifier_chain_ok(&v);
    (void)pala_verifier_anchor(&v, &lag);
}

static void drive_encoder(const uint8_t *data, size_t size)
{
    pala_header h;
    pala_tlv tlvs[8];
    pala_verifier v;
    uint8_t *out, sentinel[4];
    size_t off = 0, want, got = 0, ntlv = 0, hlen = 0;
    uint32_t blen = 0;

    if (size < 140)
        return;
    memset(&h, 0, sizeof h);
    h.record_type = (uint16_t)(data[0] | data[1] << 8);
    h.assurance_tier = data[2];
    h.time_trust = data[3];
    memcpy(&h.seq, data + 4, 8);
    memcpy(h.boot_id, data + 12, 16);
    memcpy(h.prev_hash, data + 28, 32);
    memcpy(h.span_id, data + 60, 16);
    memcpy(h.parent_span_id, data + 76, 16);
    memcpy(&h.monotonic_ns, data + 92, 8);
    memcpy(&h.wall_clock_ns, data + 100, 8);
    memcpy(&h.key_id, data + 108, 4);
    memcpy(&h.body_len, data + 112, 4);
    memcpy(h.body_digest, data + 116, 24); /* the rest stays zero */
    off = 140;
    while (ntlv < 8 && size - off >= 4) {
        size_t n = (size_t)data[off + 2] | (size_t)data[off + 3] << 8;
        tlvs[ntlv].type = (uint16_t)(data[off] | data[off + 1] << 8);
        off += 4;
        if (n > size - off)
            n = size - off;
        tlvs[ntlv].len = (uint16_t)n;
        tlvs[ntlv].value = data + off;
        off += n;
        ntlv++;
    }
    h.tlvs = tlvs;
    h.tlv_count = ntlv;

    want = pala_header_size(&h);
    if (want == 0) {
        uint8_t small[PALA_FIXED_HEADER_LEN];
        if (pala_header_encode(&h, small, sizeof small, &got) == PALA_OK)
            abort(); /* a header that cannot be encoded was encoded */
        return;
    }
    out = (uint8_t *)malloc(want);
    if (!out)
        return;
    if (pala_header_encode(&h, out, want, &got) != PALA_OK || got != want)
        abort();
    if (pala_record_extent(out, &hlen, &blen) != PALA_OK || hlen != want ||
        blen != h.body_len)
        abort();
    malformed = 0;
    pala_verifier_init(&v, h.prev_hash, NULL, note, NULL);
    pala_verifier_step(&v, out, want);
    if (malformed || v.halted || v.count != 1)
        abort(); /* the encoder wrote what the verifier cannot parse */

    memset(sentinel, 0xA5, sizeof sentinel);
    memset(out, 0xA5, want);
    if (pala_header_encode(&h, out, want - 1, &got) != PALA_E_SPACE)
        abort();
    if (out[0] != 0xA5 || out[want - 1] != 0xA5)
        abort(); /* a refused encode wrote into the buffer */
    free(out);
    (void)sentinel;
}

/* The profile layer: a tool event body into a buffer of a size the input
 * chooses, and a Merkle tree over pieces of the input. A body that was
 * accepted fits its buffer and parses as TLVs to its last byte. */
static void drive_profile(const uint8_t *data, size_t size)
{
    pala_body body;
    pala_payload p;
    pala_merkle m;
    uint8_t root[32], key[32];
    uint8_t *buf;
    size_t cap, name_len, detail_len, off;
    int rc;

    if (size < 72)
        return;
    cap = (size_t)data[0] | (size_t)(data[1] & 1) << 8;
    name_len = data[2] % 80;
    detail_len = data[3];
    memset(&p, 0, sizeof p);
    p.form = (pala_payload_form)(data[4] % 3);
    p.key_id = data[5];
    memcpy(p.digest, data + 8, 32);
    memcpy(key, data + 40, 32);
    off = 72;
    if (name_len > size - off)
        name_len = size - off;
    if (detail_len > size - off - name_len)
        detail_len = size - off - name_len;

    buf = (uint8_t *)malloc(cap ? cap : 1);
    if (!buf)
        return;
    pala_body_init(&body, buf, cap);
    if (data[6] & 1)
        rc = pala_inference_tool_call(&body, (const char *)data + off, name_len, &p,
                                      detail_len ? (const char *)data + off + name_len : NULL,
                                      detail_len, (uint16_t)(data[7] % 4));
    else
        rc = pala_inference_tool_result(&body, 7, key, (uint16_t)(data[7] % 6), &p,
                                        (uint16_t)(data[6] >> 1 & 3));
    if (rc == PALA_OK) {
        size_t at = 0;
        if (body.len > cap)
            abort();
        while (at < body.len) {
            size_t n;
            if (body.len - at < 4)
                abort();
            n = (size_t)buf[at + 2] | (size_t)buf[at + 3] << 8;
            at += 4;
            if (n > body.len - at)
                abort();
            at += n;
        }
    }
    free(buf);

    pala_payload_record_key(key, 9, data + 8, PALA_RT_EVENT, root);
    if (pala_payload_check(p.digest, root, 32, data + 40) < 0)
        abort(); /* a 32-byte key is never refused */
    if (pala_payload_check(p.digest, root, (size_t)data[5], data + 40) != PALA_E_ARG &&
        data[5] != 32)
        abort(); /* any other length always is */

    /* At most forty leaves: enough for every shape of a small tree, and
     * a run stays a matter of seconds. */
    pala_merkle_init(&m);
    for (off = 72; off < size && m.count < 40; off += 1 + (size_t)(data[off] % 9)) {
        size_t n = (size_t)(data[off] % 9);
        if (n > size - off - 1)
            n = size - off - 1;
        if (pala_merkle_add(&m, data + off + 1, n) != PALA_OK)
            abort();
        pala_merkle_root(&m, root);
    }
}

/* Recovery walks whatever storage holds. Here storage is the input, and
 * a read outside it is refused, as a device's would be. Whatever is
 * found, the length to keep is inside the log and on a record boundary
 * the walk itself reached. */
typedef struct {
    const uint8_t *data;
    size_t size;
} mem_log;

static int mem_read(void *ctx, uint64_t off, uint8_t *buf, size_t n)
{
    const mem_log *m = (const mem_log *)ctx;
    if (off > m->size || n > m->size - (size_t)off)
        abort(); /* recovery asked for bytes past the end of the log */
    memcpy(buf, m->data + off, n);
    return 0;
}

static void drive_recover(const uint8_t *data, size_t size)
{
    mem_log m;
    pala_recovery r;
    uint8_t *scratch;
    size_t cap;
    int rc;

    if (size < 2)
        return;
    cap = PALA_FIXED_HEADER_LEN + ((size_t)data[0] | (size_t)(data[1] & 3) << 8);
    m.data = data + 2;
    m.size = size - 2;
    scratch = (uint8_t *)malloc(cap);
    if (!scratch)
        return;
    rc = pala_recover(mem_read, &m, m.size, scratch, cap, NULL, &r);
    if (rc == PALA_OK) {
        if (r.valid_bytes > m.size)
            abort();
        if (r.torn && r.unparseable)
            abort();
        if (!r.torn && !r.unparseable && r.chain_ok && r.valid_bytes != m.size)
            abort(); /* a sound walk that stopped early gave no reason */
        if (r.count == 0 && r.valid_bytes != 0)
            abort();
    } else if (rc != PALA_E_SPACE) {
        abort();
    }
    free(scratch);
}

/* ---- the flash port ---------------------------------------------------
 *
 * The input is the life of a device with two regions of flash: records
 * written, power lost in the middle of a program step, power-ups, a
 * region erased once another holds the newer records, and bits changed
 * behind the port's back. The port chooses the region to open and moves
 * to the other when one fills, as an integrator would have it do.
 *
 * Until a bit has been changed by hand, every power-up that keeps its
 * power must end with an open log, however full the regions and however
 * often the power was lost before, and what the two regions hold must
 * be one chain with no record missing between them. After such a change nothing is
 * asserted but that the port stays inside its buffers. */

/* Large enough for the first records of a segment at the largest unit
 * and the deepest tree the run can reach. */
#define FZ_REGION 2048u

typedef struct {
    uint8_t data[FZ_REGION];
    uint8_t unreadable[FZ_REGION];
} fz_region;

static struct {
    fz_region r[2];
    uint32_t unit;
    long cut_in;  /* program units until the power goes; 0: it stays */
    int cut_mode;
    int power;
} fz;

static int fz_read(void *ctx, uint32_t addr, uint8_t *buf, size_t n)
{
    fz_region *r = (fz_region *)ctx;
    size_t i;

    if (addr > FZ_REGION || n > FZ_REGION - addr)
        abort(); /* a read outside the region */
    for (i = 0; i < n; i++)
        if (r->unreadable[addr + i])
            return -1;
    memcpy(buf, r->data + addr, n);
    return 0;
}

static int fz_program(void *ctx, uint32_t addr, const uint8_t *buf, size_t n)
{
    fz_region *r = (fz_region *)ctx;
    size_t i;

    if (addr % fz.unit || n % fz.unit || n == 0 || addr > FZ_REGION || n > FZ_REGION - addr)
        abort(); /* not whole units, or outside the region */
    if (!fz.power)
        return -1;
    for (i = 0; i < n; i += fz.unit) {
        size_t b;
        if (fz.cut_in && --fz.cut_in == 0) {
            fz.power = 0;
            for (b = 0; b < fz.unit; b++) {
                if (fz.cut_mode)
                    r->unreadable[addr + i + b] = 1;
                else
                    r->data[addr + i + b] &= (uint8_t)(buf[i + b] | (0x5Au + 29u * b));
            }
            return -1;
        }
        for (b = 0; b < fz.unit; b++)
            r->data[addr + i + b] &= buf[i + b];
    }
    return 0;
}

static void fz_erase(int which)
{
    memset(&fz.r[which], 0, sizeof fz.r[which]);
    memset(fz.r[which].data, 0xFF, FZ_REGION);
}

static void fz_dev(pala_flash_dev *dev, int which)
{
    dev->read = fz_read;
    dev->program = fz_program;
    dev->ctx = &fz.r[which];
    dev->size = FZ_REGION;
    dev->unit = fz.unit;
}

static struct {
    uint8_t bytes[2 * FZ_REGION];
    size_t len;
} fz_out;

static int fz_sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (n > sizeof fz_out.bytes - fz_out.len)
        abort(); /* more records than the regions can hold */
    memcpy(fz_out.bytes + fz_out.len, p, n);
    fz_out.len += n;
    return 0;
}

/* The records of both regions, older first, are one chain. */
static void fz_check_whole(const pala_flash_info info[2])
{
    pala_flash_dev dev;
    pala_verifier v;
    int first = info[1].records && (!info[0].records || info[1].first_seq < info[0].first_seq);
    int k, started = 0;
    size_t at = 0;

    if (info[0].records && info[1].records &&
        info[first].last_seq + 1 != info[!first].first_seq)
        abort(); /* records are missing between the regions */
    fz_out.len = 0;
    for (k = 0; k < 2; k++) {
        fz_dev(&dev, k ? !first : first);
        if (pala_flash_export(&dev, fz_sink, NULL) != PALA_OK)
            abort();
    }
    while (at < fz_out.len) {
        size_t hlen = 0;
        uint32_t blen = 0;

        if (fz_out.len - at < PALA_FIXED_HEADER_LEN ||
            pala_record_extent(fz_out.bytes + at, &hlen, &blen) != PALA_OK ||
            hlen + blen > fz_out.len - at)
            abort(); /* the port exported something that is not a record */
        if (!started) {
            int genesis = (uint16_t)(fz_out.bytes[at + 8] | fz_out.bytes[at + 9] << 8) ==
                          PALA_RT_GENESIS;
            pala_verifier_init(&v, genesis ? NULL : fz_out.bytes + at + 36, NULL, NULL, NULL);
            started = 1;
        }
        pala_verifier_step(&v, fz_out.bytes + at, hlen);
        at += hlen + blen;
    }
    if (started && !pala_verifier_chain_ok(&v))
        abort(); /* the port left a chain the verifier refuses */
}

static void drive_flash(const uint8_t *data, size_t size)
{
    static const uint8_t units[6] = {1, 2, 4, 8, 16, 32};
    static pala_flash pf[2], work;
    pala_flash_dev dev[2];
    pala_flash_info info[2];
    pala_record r;
    uint8_t boot_id[16], body[72];
    int use = 0, up = 0, damaged = 0, boots = 0;
    int power_ups = 0;
    size_t i;

    if (size < 2)
        return;
    memset(&fz, 0, sizeof fz);
    memset(fz.r[0].data, 0xFF, FZ_REGION);
    memset(fz.r[1].data, 0xFF, FZ_REGION);
    fz.unit = units[data[0] % 6];
    fz.cut_mode = data[0] >> 7;
    fz_dev(&dev[0], 0);
    fz_dev(&dev[1], 1);
    memset(body, 0x42, sizeof body);
    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_EVENT;

    /* A power-up reads both regions several times over: a few of them
     * per input keep an input to about a millisecond under sanitizers. */
    for (i = 1; i < size && i < 48 && power_ups < 5; i++) {
        uint8_t op = data[i] & 7, arg = data[i] >> 3;
        int rc, prc0, prc1;

        if (i == 1 || op == 4 || op == 5) {
            /* a power-up */
            power_ups++;
            fz.power = 1;
            fz.cut_in = 0;
            up = 0;
            prc0 = pala_flash_probe(&work, &dev[0], &info[0]);
            prc1 = pala_flash_probe(&work, &dev[1], &info[1]);
            if (!damaged && (prc0 != PALA_OK || prc1 != PALA_OK))
                abort(); /* a region the port wrote is refused by the port */
            if (prc0 != PALA_OK || prc1 != PALA_OK)
                return;
            if (!damaged)
                fz_check_whole(info);
            use = info[1].records && (!info[0].records || info[1].last_seq > info[0].last_seq);
            memset(boot_id, ++boots, sizeof boot_id);
            if (op == 4)
                fz.cut_in = 1 + arg;
            rc = pala_flash_open(&pf[use], &dev[use], boot_id, PALA_TIER_A, PALA_TIME_UNKNOWN,
                                 1, 0);
            if (rc == PALA_E_SPACE && info[use].records) {
                /* No room even for BOOT: the log goes on in the other
                 * region. If that one holds records they have been read
                 * out (the check above) and it is erased; if it holds
                 * only the remains of earlier attempts it is used as it
                 * is, and erased only when those have filled it. */
                if (info[!use].records)
                    fz_erase(!use);
                rc = pala_flash_continue(&pf[!use], &dev[!use], &pf[use], 0, 1, 0);
                if (rc == PALA_E_SPACE && fz.power) {
                    fz_erase(!use);
                    rc = pala_flash_continue(&pf[!use], &dev[!use], &pf[use], 0, 1, 0);
                }
                if (rc == PALA_OK)
                    use = !use;
            }
            if (rc == PALA_OK)
                up = 1;
            else if (!damaged && fz.power)
                abort(); /* with power, a log the port wrote can always be gone on from */
            continue;
        }
        if (!up)
            continue; /* the power is off, or the log could not be opened */
        if (op <= 3) {
            r.monotonic_ns = 2 + i;
            r.body = body;
            r.body_len = (uint32_t)arg * 2u + op;
            rc = pala_flash_write(&pf[use], &r, NULL);
            if (rc == PALA_E_SPACE) {
                rc = pala_flash_continue(&pf[!use], &dev[!use], &pf[use], arg, 2 + i, 0);
                if (rc == PALA_OK)
                    use = !use;
            }
            if (!fz.power)
                up = 0;
        } else if (op == 6) {
            /* The other region has been read out and is erased. */
            fz_erase(!use);
        } else if (op == 7) {
            fz.r[arg & 1].data[(i * 131u + arg * 17u) % FZ_REGION] ^= (uint8_t)(1u << (arg % 8));
            damaged = 1;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    drive_verifier(data, size);
    drive_encoder(data, size);
    drive_profile(data, size);
    drive_recover(data, size);
    drive_flash(data, size);
    return 0;
}

#ifdef PALA_FUZZ_STANDALONE
#include <stdio.h>

/* Generated inputs: random bytes, and random damage to seeds read from
 * files named on the command line. Deterministic for a given count. */
static uint64_t rng_state = 0x9E3779B97F4A7C15ull;

static uint32_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 16);
}

int main(int argc, char **argv)
{
    static uint8_t seeds[16][8192], buf[8192];
    size_t seed_len[16], nseeds = 0;
    long runs = argc > 1 ? strtol(argv[1], NULL, 10) : 100000;
    long i;
    int a;

    for (a = 2; a < argc && nseeds < 16; a++) {
        FILE *f = fopen(argv[a], "rb");
        if (!f)
            return 2;
        seed_len[nseeds] = fread(seeds[nseeds], 1, sizeof seeds[nseeds], f);
        fclose(f);
        nseeds++;
    }
    for (i = 0; i < runs; i++) {
        size_t n, k, m;
        if (nseeds && (rnd() & 3)) {
            size_t s = rnd() % nseeds;
            n = seed_len[s];
            memcpy(buf, seeds[s], n);
            for (m = rnd() % 4; m > 0 && n > 0; m--) {
                switch (rnd() % 4) {
                case 0: buf[rnd() % n] ^= (uint8_t)(1u << (rnd() % 8)); break;
                case 1: buf[rnd() % n] = (uint8_t)rnd(); break;
                case 2: n = rnd() % (n + 1); break;
                default:
                    k = rnd() % n;
                    memmove(buf + k, buf + k + 1, n - k - 1);
                    n--;
                }
            }
        } else {
            n = rnd() % 700;
            for (k = 0; k < n; k++)
                buf[k] = (uint8_t)rnd();
        }
        LLVMFuzzerTestOneInput(buf, n);
    }
    printf("%ld inputs, no finding\n", runs);
    return 0;
}
#endif
