/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_core.h"

#include <string.h>

/* ---- SHA-256 -------------------------------------------------------- */

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(pala_sha256 *s, const uint8_t *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 |
               (uint32_t)p[4 * i + 2] << 8 | (uint32_t)p[4 * i + 3];
    for (; i < 64; i++)
        w[i] = w[i - 16] + (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3)) +
               w[i - 7] + (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10));
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

void pala_sha256_init(pala_sha256 *s)
{
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->h, iv, sizeof iv);
    s->len = 0;
    s->n = 0;
}

void pala_sha256_update(pala_sha256 *s, const uint8_t *p, size_t n)
{
    s->len += n;
    while (n) {
        size_t k = 64 - s->n;
        if (k > n)
            k = n;
        memcpy(s->buf + s->n, p, k);
        s->n += k;
        p += k;
        n -= k;
        if (s->n == 64) {
            sha256_block(s, s->buf);
            s->n = 0;
        }
    }
}

void pala_sha256_final(pala_sha256 *s, uint8_t out[32])
{
    uint64_t bits = s->len * 8;
    uint8_t tail[72];
    size_t pad = (s->n < 56) ? 56 - s->n : 120 - s->n;
    int i;

    memset(tail, 0, sizeof tail);
    tail[0] = 0x80;
    for (i = 0; i < 8; i++)
        tail[pad + (size_t)i] = (uint8_t)(bits >> (56 - 8 * i));
    pala_sha256_update(s, tail, pad + 8);
    for (i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(s->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(s->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)s->h[i];
    }
}

void pala_sha256_once(const uint8_t *p, size_t n, uint8_t out[32])
{
    pala_sha256 s;
    pala_sha256_init(&s);
    pala_sha256_update(&s, p, n);
    pala_sha256_final(&s, out);
}

/* ---- header --------------------------------------------------------- */

static void le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void le32(uint8_t *p, uint32_t v)
{
    int i;
    for (i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static void le64(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

size_t pala_header_size(const pala_header *h)
{
    size_t n = PALA_FIXED_HEADER_LEN, i;

    if (h->tlv_count && !h->tlvs)
        return 0;
    for (i = 0; i < h->tlv_count; i++) {
        if (h->tlvs[i].len && !h->tlvs[i].value)
            return 0;
        n += 4u + h->tlvs[i].len;
        if (n > 0xFFFFu)
            return 0;
    }
    return n;
}

int pala_header_encode(const pala_header *h, uint8_t *out, size_t cap, size_t *len)
{
    size_t n = pala_header_size(h), off, i;

    if (n == 0)
        return PALA_E_ARG;
    if (cap < n)
        return PALA_E_SPACE;
    /* Offsets are those of section 2.1: little-endian, packed. */
    memcpy(out, "PALA", 4);
    le16(out + 4, PALA_FORMAT_VERSION);
    le16(out + 6, (uint16_t)n);
    le16(out + 8, h->record_type);
    out[10] = h->assurance_tier;
    out[11] = h->time_trust;
    le64(out + 12, h->seq);
    memcpy(out + 20, h->boot_id, 16);
    memcpy(out + 36, h->prev_hash, 32);
    memcpy(out + 68, h->span_id, 16);
    memcpy(out + 84, h->parent_span_id, 16);
    le64(out + 100, h->monotonic_ns);
    le64(out + 108, (uint64_t)h->wall_clock_ns);
    le32(out + 116, h->key_id);
    le32(out + 120, h->body_len);
    memcpy(out + 124, h->body_digest, 32);
    off = PALA_FIXED_HEADER_LEN;
    for (i = 0; i < h->tlv_count; i++) {
        le16(out + off, h->tlvs[i].type);
        le16(out + off + 2, h->tlvs[i].len);
        if (h->tlvs[i].len)
            memcpy(out + off + 4, h->tlvs[i].value, h->tlvs[i].len);
        off += 4u + h->tlvs[i].len;
    }
    if (len)
        *len = n;
    return PALA_OK;
}

void pala_record_hash(const uint8_t *header, size_t len, uint8_t out[32])
{
    pala_sha256_once(header, len, out);
}

/* ---- writer --------------------------------------------------------- */

static int writer_init(pala_writer *w, pala_sink sink, void *ctx, uint8_t *scratch,
                       size_t scratch_cap, const uint8_t boot_id[16], uint8_t tier,
                       uint8_t time_trust)
{
    if (!w || !sink || !scratch || !boot_id || scratch_cap < PALA_FIXED_HEADER_LEN)
        return PALA_E_ARG;
    if (tier > PALA_TIER_BPLUS || time_trust > PALA_TIME_NTP_SYNCED)
        return PALA_E_ARG;
    memset(w, 0, sizeof *w);
    w->sink = sink;
    w->ctx = ctx;
    w->scratch = scratch;
    w->scratch_cap = scratch_cap;
    w->assurance_tier = tier;
    w->time_trust = time_trust;
    memcpy(w->boot_id, boot_id, 16);
    return PALA_OK;
}

int pala_writer_begin(pala_writer *w, pala_sink sink, void *ctx, uint8_t *scratch,
                      size_t scratch_cap, const uint8_t boot_id[16], uint8_t tier,
                      uint8_t time_trust)
{
    return writer_init(w, sink, ctx, scratch, scratch_cap, boot_id, tier, time_trust);
}

int pala_writer_resume(pala_writer *w, pala_sink sink, void *ctx, uint8_t *scratch,
                       size_t scratch_cap, uint64_t last_seq, const uint8_t head[32],
                       const uint8_t boot_id[16], uint8_t tier, uint8_t time_trust)
{
    int rc = writer_init(w, sink, ctx, scratch, scratch_cap, boot_id, tier, time_trust);
    if (rc != PALA_OK)
        return rc;
    if (!head || last_seq == UINT64_MAX)
        return PALA_E_ARG;
    w->seq = last_seq + 1;
    memcpy(w->head, head, 32);
    w->started = 1;
    w->boot_pending = 1;
    return PALA_OK;
}

int pala_write(pala_writer *w, const pala_record *r, uint8_t record_hash_out[32])
{
    pala_header h;
    uint8_t rh[32];
    size_t n = 0;
    int rc;

    if (!w || !r || (r->body_len && !r->body))
        return PALA_E_ARG;
    /* Section 4.1 and 4.2: GENESIS is the first record and only the
     * first; the first record after a restart is BOOT. */
    if (!w->started && r->record_type != PALA_RT_GENESIS)
        return PALA_E_RULE;
    if (w->started && r->record_type == PALA_RT_GENESIS)
        return PALA_E_RULE;
    if (w->boot_pending && r->record_type != PALA_RT_BOOT)
        return PALA_E_RULE;
    /* Section 5: a clock that is not trusted states no time. */
    if (w->time_trust == PALA_TIME_UNKNOWN && r->wall_clock_ns != 0)
        return PALA_E_RULE;

    memset(&h, 0, sizeof h);
    h.record_type = r->record_type;
    h.assurance_tier = w->assurance_tier;
    h.time_trust = w->time_trust;
    h.seq = w->seq;
    memcpy(h.boot_id, w->boot_id, 16);
    memcpy(h.prev_hash, w->head, 32);
    if (r->span_id)
        memcpy(h.span_id, r->span_id, 16);
    if (r->parent_span_id)
        memcpy(h.parent_span_id, r->parent_span_id, 16);
    h.monotonic_ns = r->monotonic_ns;
    h.wall_clock_ns = r->wall_clock_ns;
    h.key_id = r->key_id;
    h.body_len = r->body_len;
    if (r->body_len)
        pala_sha256_once(r->body, r->body_len, h.body_digest);
    h.tlvs = r->tlvs;
    h.tlv_count = r->tlv_count;

    rc = pala_header_encode(&h, w->scratch, w->scratch_cap, &n);
    if (rc != PALA_OK)
        return rc;
    pala_record_hash(w->scratch, n, rh);
    if (w->sink(w->ctx, w->scratch, n) != 0)
        return PALA_E_SINK;
    if (r->body_len && w->sink(w->ctx, r->body, r->body_len) != 0)
        return PALA_E_SINK;

    memcpy(w->head, rh, 32);
    w->seq++;
    w->started = 1;
    w->boot_pending = 0;
    if (record_hash_out)
        memcpy(record_hash_out, rh, 32);
    return PALA_OK;
}

/* ---- verifier ------------------------------------------------------- */

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (uint16_t)(p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32;
}

static int all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < n; i++)
        acc |= p[i];
    return acc == 0;
}

static int known_type(uint16_t t)
{
    switch (t) {
    case PALA_RT_GENESIS: case PALA_RT_BOOT: case PALA_RT_SPAN_START:
    case PALA_RT_SPAN_END: case PALA_RT_EVENT: case PALA_RT_MERKLE:
    case PALA_RT_AGGREGATE: case PALA_RT_SHED: case PALA_RT_SAFETY:
    case PALA_RT_ANCHOR: case PALA_RT_WITNESS: case PALA_RT_KEY_SHRED:
        return 1;
    default:
        return 0;
    }
}

/* Section 2.2: every item is complete and the last ends with the region. */
static int tlvs_well_formed(const uint8_t *p, size_t n)
{
    size_t off = 0;
    while (off < n) {
        size_t len;
        if (off + 4 > n)
            return 0;
        len = rd16(p + off + 2);
        off += 4;
        if (off + len > n)
            return 0;
        off += len;
    }
    return 1;
}

static void found(pala_verifier *v, uint64_t at, pala_finding what)
{
    if (what == PALA_FIND_BREAK)
        v->breaks++;
    else if (what == PALA_FIND_GAP)
        v->gaps++;
    else if (what == PALA_FIND_UNINTERPRETABLE)
        v->uninterpretable++;
    else
        v->violations++;
    if (v->on_finding)
        v->on_finding(v->ctx, at, what);
}

void pala_verifier_init(pala_verifier *v, const uint8_t *start_prev,
                        const uint8_t *expected_head, pala_on_finding on_finding,
                        void *ctx)
{
    memset(v, 0, sizeof *v);
    v->on_finding = on_finding;
    v->ctx = ctx;
    if (start_prev) {
        memcpy(v->prev, start_prev, 32);
        v->mid_chain = 1;
    }
    if (expected_head) {
        memcpy(v->expected_head, expected_head, 32);
        v->has_anchor = 1;
    }
}

void pala_verifier_step(pala_verifier *v, const uint8_t *hb, size_t len)
{
    uint16_t ver, hlen, rtype;
    uint64_t seq, index = v->count;
    size_t tlv_end;

    if (v->halted)
        return;
    /* A boundary that cannot be found: nothing after it has a seq. */
    if (len < PALA_FIXED_HEADER_LEN || memcmp(hb, "PALA", 4) != 0) {
        found(v, v->count, PALA_FIND_BREAK);
        v->halted = 1;
        return;
    }
    ver = rd16(hb + 4);
    hlen = rd16(hb + 6);
    rtype = rd16(hb + 8);
    if (hlen != len)
        found(v, v->count, PALA_FIND_HEADER_LEN_MISMATCH);
    seq = rd64(hb + 12);

    if (index == 0 && v->mid_chain) {
        if (memcmp(hb + 36, v->prev, 32) != 0)
            found(v, seq, PALA_FIND_BREAK);
    } else if (index == 0) {
        if (rtype != PALA_RT_GENESIS)
            found(v, 0, PALA_FIND_PREFIX_ABSENT);
        else if (!all_zero(hb + 36, 32))
            found(v, seq, PALA_FIND_GENESIS_PREV_HASH_NONZERO);
    } else if (memcmp(hb + 36, v->prev, 32) != 0) {
        found(v, seq, PALA_FIND_BREAK);
    }

    /* A gap is a break whether or not the hashes link (section 4.1). */
    if (v->have_seq && seq != v->expected_seq)
        found(v, seq, PALA_FIND_GAP);
    v->expected_seq = seq + 1;
    v->have_seq = 1;

    if (ver != PALA_FORMAT_VERSION || !known_type(rtype)) {
        /* Section 7.6: chained and reported, never judged. */
        found(v, seq, PALA_FIND_UNINTERPRETABLE);
    } else {
        uint8_t time_trust = hb[11];
        uint64_t wall = rd64(hb + 108);
        uint32_t key_id = rd32(hb + 116);
        uint32_t body_len = rd32(hb + 120);
        int digest_zero = all_zero(hb + 124, 32);

        if (time_trust == PALA_TIME_UNKNOWN && wall != 0)
            found(v, seq, PALA_FIND_TIME_UNKNOWN_WITH_WALL_CLOCK);
        if (time_trust > PALA_TIME_NTP_SYNCED)
            found(v, seq, PALA_FIND_TIME_TRUST_UNDEFINED);
        if (body_len == 0 && !digest_zero)
            found(v, seq, PALA_FIND_EMPTY_BODY_DIGEST_NONZERO);
        if (body_len != 0 && digest_zero)
            found(v, seq, PALA_FIND_NONEMPTY_BODY_DIGEST_ZERO);
        /* An encrypted body holds at least a 12-byte nonce and a 16-byte tag. */
        if (key_id != 0 && body_len > 0 && body_len < 28)
            found(v, seq, PALA_FIND_ENCRYPTED_BODY_TOO_SHORT);
        if (rtype == PALA_RT_GENESIS && index != 0)
            found(v, seq, PALA_FIND_GENESIS_NOT_FIRST);
        /* The TLV region is what header_len says, within what was given. */
        tlv_end = hlen < len ? hlen : len;
        if (tlv_end > PALA_FIXED_HEADER_LEN &&
            !tlvs_well_formed(hb + PALA_FIXED_HEADER_LEN, tlv_end - PALA_FIXED_HEADER_LEN))
            found(v, seq, PALA_FIND_MALFORMED_TLV);
    }

    pala_record_hash(hb, len, v->prev);
    if (v->has_anchor && !v->anchor_seen && memcmp(v->prev, v->expected_head, 32) == 0) {
        v->anchor_seen = 1;
        v->anchor_at = v->count;
    }
    v->count++;
}

int pala_verifier_chain_ok(const pala_verifier *v)
{
    return v->breaks == 0 && v->gaps == 0 && v->violations == 0;
}

pala_anchor_state pala_verifier_anchor(const pala_verifier *v, uint64_t *lag)
{
    if (!v->has_anchor)
        return PALA_ANCHOR_NOT_CHECKED;
    /* Complete means the head is the anchored head; for a log with no
     * records the head is what verification started from. */
    if (memcmp(v->prev, v->expected_head, 32) == 0)
        return PALA_ANCHOR_COMPLETE;
    if (!v->anchor_seen)
        return PALA_ANCHOR_ABSENT;
    if (lag)
        *lag = v->count - v->anchor_at - 1;
    return PALA_ANCHOR_TAIL;
}

int pala_record_extent(const uint8_t *fixed, size_t *header_len, uint32_t *body_len)
{
    uint16_t hlen;

    if (!fixed || memcmp(fixed, "PALA", 4) != 0)
        return PALA_E_ARG;
    hlen = rd16(fixed + 6);
    if (hlen < PALA_FIXED_HEADER_LEN)
        return PALA_E_ARG;
    if (header_len)
        *header_len = hlen;
    if (body_len)
        *body_len = rd32(fixed + 120);
    return PALA_OK;
}

/* ---- recovery ------------------------------------------------------- */

int pala_recover(pala_read_at read, void *ctx, uint64_t size, uint8_t *scratch,
                 size_t cap, pala_verifier *v, pala_recovery *out)
{
    pala_verifier own;
    uint64_t off = 0;

    if (!read || !scratch || !out || cap < PALA_FIXED_HEADER_LEN)
        return PALA_E_ARG;
    memset(out, 0, sizeof *out);
    out->body_ok = 1;
    if (!v) {
        pala_verifier_init(&own, NULL, NULL, NULL, NULL);
        v = &own;
    }
    while (off < size) {
        size_t hlen = 0;
        uint32_t blen = 0;
        uint64_t left = size - off, done;
        uint8_t digest[32], rh[32];
        pala_sha256 s;

        if (left < PALA_FIXED_HEADER_LEN) {
            /* Too short for a header. It is the start of a record that
             * was being written only if it begins as one does. */
            size_t have = left < 4 ? (size_t)left : 4;
            if (read(ctx, off, scratch, have) != 0)
                return PALA_E_SINK;
            if (memcmp(scratch, "PALA", have) == 0)
                out->torn = 1;
            else
                out->unparseable = 1;
            break;
        }
        if (read(ctx, off, scratch, PALA_FIXED_HEADER_LEN) != 0)
            return PALA_E_SINK;
        if (pala_record_extent(scratch, &hlen, &blen) != PALA_OK) {
            /* A whole header's worth of bytes that is not a header: this
             * is not a record cut short, and nothing after it can be
             * walked. */
            out->unparseable = 1;
            break;
        }
        if (hlen > cap)
            return PALA_E_SPACE;
        if (left < (uint64_t)hlen + blen) {
            out->torn = 1;
            break;
        }
        if (hlen > PALA_FIXED_HEADER_LEN &&
            read(ctx, off + PALA_FIXED_HEADER_LEN, scratch + PALA_FIXED_HEADER_LEN,
                 hlen - PALA_FIXED_HEADER_LEN) != 0)
            return PALA_E_SINK;
        pala_record_hash(scratch, hlen, rh);
        memcpy(digest, scratch + 124, 32);

        /* The body is hashed through a small window of its own, so the
         * header stays in scratch for the verifier. */
        if (blen) {
            uint8_t window[64], got[32];
            pala_sha256_init(&s);
            for (done = 0; done < blen;) {
                size_t n = blen - done > sizeof window ? sizeof window : (size_t)(blen - done);
                if (read(ctx, off + hlen + done, window, n) != 0)
                    return PALA_E_SINK;
                pala_sha256_update(&s, window, n);
                done += n;
            }
            pala_sha256_final(&s, got);
            if (memcmp(got, digest, 32) != 0 && out->body_ok) {
                out->body_ok = 0;
                out->bad_body_seq = rd64(scratch + 12);
            }
        }
        pala_verifier_step(v, scratch, hlen);
        out->last_seq = rd64(scratch + 12);
        memcpy(out->head, rh, 32);
        out->count++;
        off += (uint64_t)hlen + blen;
        out->valid_bytes = off;
        if (v->halted)
            break;
    }
    out->chain_ok = (uint8_t)pala_verifier_chain_ok(v);
    return PALA_OK;
}
