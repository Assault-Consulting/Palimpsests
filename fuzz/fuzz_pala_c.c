/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * libFuzzer harness for the C core in embedded/c.
 *
 * Four things are driven with the same input; the profile layer and
 * recovery are described where they are.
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
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -Iembedded/c/include \
 *       fuzz/fuzz_pala_c.c embedded/c/src/pala_core.c \
 *       embedded/c/src/pala_profile.c -o fuzz_pala_c
 *
 * With -DPALA_FUZZ_STANDALONE it builds without libFuzzer and runs a fixed
 * number of generated inputs, for a machine that has sanitizers but no
 * fuzzer runtime.
 */
#include "pala_core.h"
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    drive_verifier(data, size);
    drive_encoder(data, size);
    drive_profile(data, size);
    drive_recover(data, size);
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
