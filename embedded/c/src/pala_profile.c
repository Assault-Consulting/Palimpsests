/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0 */
#include "pala_profile.h"

#include <string.h>

/* ---- HMAC-SHA-256 ---------------------------------------------------- */

typedef struct {
    pala_sha256 inner;
    uint8_t opad[64];
} hmac_ctx;

static void hmac_begin(hmac_ctx *c, const uint8_t *key, size_t key_len)
{
    uint8_t k[64], ipad[64];
    size_t i;

    memset(k, 0, sizeof k);
    if (key_len > 64)
        pala_sha256_once(key, key_len, k);
    else if (key_len)
        memcpy(k, key, key_len);
    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        c->opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    pala_sha256_init(&c->inner);
    pala_sha256_update(&c->inner, ipad, 64);
    memset(k, 0, sizeof k);
    memset(ipad, 0, sizeof ipad);
}

static void hmac_end(hmac_ctx *c, uint8_t out[32])
{
    pala_sha256 outer;
    uint8_t ih[32];

    pala_sha256_final(&c->inner, ih);
    pala_sha256_init(&outer);
    pala_sha256_update(&outer, c->opad, 64);
    pala_sha256_update(&outer, ih, 32);
    pala_sha256_final(&outer, out);
    memset(c, 0, sizeof *c);
}

void pala_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                      size_t msg_len, uint8_t out[32])
{
    hmac_ctx c;
    hmac_begin(&c, key, key_len);
    if (msg_len)
        pala_sha256_update(&c.inner, msg, msg_len);
    hmac_end(&c, out);
}

/* ---- keyed payload digest -------------------------------------------- */

void pala_payload_record_key(const uint8_t segment_key[32], uint64_t seq,
                             const uint8_t boot_id[16], uint16_t record_type,
                             uint8_t out[32])
{
    static const char label[] = "PALA-1/inference/payload-key";
    uint8_t info[28 + 8 + 16 + 2 + 1];
    int i;

    memcpy(info, label, 28);
    for (i = 0; i < 8; i++)
        info[28 + i] = (uint8_t)(seq >> (8 * i));
    memcpy(info + 36, boot_id, 16);
    info[52] = (uint8_t)record_type;
    info[53] = (uint8_t)(record_type >> 8);
    info[54] = 0x01;
    pala_hmac_sha256(segment_key, 32, info, sizeof info, out);
}

void pala_payload_keyed_digest(const uint8_t record_key[32], const uint8_t digest[32],
                               uint8_t out[32])
{
    pala_hmac_sha256(record_key, 32, digest, 32, out);
}

int pala_payload_check(const uint8_t record_digest[32], const uint8_t *record_key,
                       size_t record_key_len, const uint8_t digest[32])
{
    uint8_t got[32], diff = 0;
    int i;

    if (!record_digest || !record_key || !digest || record_key_len != 32)
        return PALA_E_ARG;
    pala_payload_keyed_digest(record_key, digest, got);
    /* Every byte is compared: the time taken says nothing about where
     * two digests part. */
    for (i = 0; i < 32; i++)
        diff |= (uint8_t)(got[i] ^ record_digest[i]);
    return diff == 0;
}

/* ---- record bodies --------------------------------------------------- */

void pala_body_init(pala_body *b, uint8_t *buf, size_t cap)
{
    b->buf = buf;
    b->cap = cap;
    b->len = 0;
    b->err = PALA_OK;
}

void pala_body_put(pala_body *b, uint16_t type, const uint8_t *value, size_t len)
{
    if (b->err != PALA_OK)
        return;
    if (len > 0xFFFFu || (len && !value)) {
        b->err = PALA_E_ARG;
        return;
    }
    if (b->cap - b->len < 4 + len) {
        b->err = PALA_E_SPACE;
        return;
    }
    b->buf[b->len] = (uint8_t)type;
    b->buf[b->len + 1] = (uint8_t)(type >> 8);
    b->buf[b->len + 2] = (uint8_t)len;
    b->buf[b->len + 3] = (uint8_t)(len >> 8);
    if (len)
        memcpy(b->buf + b->len + 4, value, len);
    b->len += 4 + len;
}

void pala_body_put_u16(pala_body *b, uint16_t type, uint16_t v)
{
    uint8_t x[2];
    x[0] = (uint8_t)v;
    x[1] = (uint8_t)(v >> 8);
    pala_body_put(b, type, x, 2);
}

void pala_body_put_u32(pala_body *b, uint16_t type, uint32_t v)
{
    uint8_t x[4];
    int i;
    for (i = 0; i < 4; i++)
        x[i] = (uint8_t)(v >> (8 * i));
    pala_body_put(b, type, x, 4);
}

void pala_body_put_u64(pala_body *b, uint16_t type, uint64_t v)
{
    uint8_t x[8];
    int i;
    for (i = 0; i < 8; i++)
        x[i] = (uint8_t)(v >> (8 * i));
    pala_body_put(b, type, x, 8);
}

/* ---- inference profile: tool events ---------------------------------- */

static int payload_ok(const pala_payload *p)
{
    if (!p || p->form == PALA_PAYLOAD_NONE || p->form == PALA_PAYLOAD_PLAIN)
        return 1;
    /* Section 12.2: a keyed digest names its key, and the name is not 0. */
    return p->form == PALA_PAYLOAD_KEYED && p->key_id != 0;
}

static void put_payload(pala_body *b, const pala_payload *p)
{
    if (!p || p->form == PALA_PAYLOAD_NONE)
        return;
    if (p->form == PALA_PAYLOAD_PLAIN) {
        pala_body_put(b, PALA_EVT_PAYLOAD_DIGEST, p->digest, 32);
        return;
    }
    /* One form or the other, never both. */
    pala_body_put(b, PALA_EVT_PAYLOAD_KEYED, p->digest, 32);
    pala_body_put_u32(b, PALA_EVT_PAYLOAD_KEY_ID, p->key_id);
}

static void put_source(pala_body *b, uint16_t source)
{
    if (source != PALA_SOURCE_PARSED_FROM_WIRE)
        pala_body_put_u16(b, PALA_EVT_SOURCE, source);
}

int pala_inference_tool_call(pala_body *b, const char *name, size_t name_len,
                             const pala_payload *payload, const char *detail,
                             size_t detail_len, uint16_t source)
{
    if (!b || !name || name_len == 0 || name_len > PALA_TOOL_NAME_MAX)
        return PALA_E_ARG;
    if ((detail_len && !detail) || detail_len > PALA_DETAIL_MAX)
        return PALA_E_ARG;
    if (source > PALA_SOURCE_DERIVED_FROM_TELEMETRY || !payload_ok(payload))
        return PALA_E_ARG;
    pala_body_put_u16(b, PALA_EVT_KIND, PALA_KIND_TOOL_CALL);
    pala_body_put(b, PALA_EVT_TOOL_NAME, (const uint8_t *)name, name_len);
    put_payload(b, payload);
    if (detail)
        pala_body_put(b, PALA_EVT_DETAIL, (const uint8_t *)detail, detail_len);
    put_source(b, source);
    return b->err;
}

int pala_inference_tool_result(pala_body *b, uint64_t call_seq,
                               const uint8_t call_hash[32], uint16_t outcome,
                               const pala_payload *payload, uint16_t source)
{
    if (!b || !call_hash || outcome > PALA_OUTCOME_UNOBSERVED)
        return PALA_E_ARG;
    if (source > PALA_SOURCE_DERIVED_FROM_TELEMETRY || !payload_ok(payload))
        return PALA_E_ARG;
    pala_body_put_u16(b, PALA_EVT_KIND, PALA_KIND_TOOL_RESULT);
    pala_body_put_u64(b, PALA_EVT_REF_SEQ, call_seq);
    pala_body_put(b, PALA_EVT_REF_HASH, call_hash, 32);
    pala_body_put_u16(b, PALA_EVT_OUTCOME, outcome);
    put_payload(b, payload);
    put_source(b, source);
    return b->err;
}

/* ---- Merkle tree hash ------------------------------------------------ */

static void node_hash(const uint8_t left[32], const uint8_t right[32], uint8_t out[32])
{
    static const uint8_t one = 0x01;
    pala_sha256 s;
    pala_sha256_init(&s);
    pala_sha256_update(&s, &one, 1);
    pala_sha256_update(&s, left, 32);
    pala_sha256_update(&s, right, 32);
    pala_sha256_final(&s, out);
}

void pala_merkle_init(pala_merkle *m)
{
    memset(m, 0, sizeof *m);
}

int pala_merkle_add(pala_merkle *m, const uint8_t *leaf, size_t len)
{
    static const uint8_t zero = 0x00;
    pala_sha256 s;
    uint8_t h[32];
    uint64_t n = m->count;
    int level = 0;

    if (len && !leaf)
        return PALA_E_ARG;
    if (m->count >= (((uint64_t)1 << PALA_MERKLE_LEVELS) - 1))
        return PALA_E_SPACE;
    pala_sha256_init(&s);
    pala_sha256_update(&s, &zero, 1);
    if (len)
        pala_sha256_update(&s, leaf, len);
    pala_sha256_final(&s, h);
    /* The count in binary says which levels hold a finished subtree. A
     * new leaf joins the one at level 0, the pair joins the one at level
     * 1, and so on until a level is free. */
    while (n & 1) {
        node_hash(m->node[level], h, h);
        n >>= 1;
        level++;
    }
    memcpy(m->node[level], h, 32);
    m->count++;
    return PALA_OK;
}

void pala_merkle_root(const pala_merkle *m, uint8_t out[32])
{
    uint64_t n = m->count;
    int level, have = 0;

    if (n == 0) {
        pala_sha256_once((const uint8_t *)"", 0, out);
        return;
    }
    /* Smaller subtrees are to the right: fold them in from the bottom,
     * each larger one joining from the left. A subtree with no partner
     * is carried up unchanged. */
    for (level = 0; n; level++, n >>= 1) {
        if (!(n & 1))
            continue;
        if (!have) {
            memcpy(out, m->node[level], 32);
            have = 1;
        } else {
            node_hash(m->node[level], out, out);
        }
    }
}
