/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * What a profile adds to the core, for a writer on a small machine:
 * record bodies made of TLVs, the tool events of the inference profile,
 * keyed payload digests (inference profile section 12) and the Merkle
 * tree hash of the core's section 4.3. C99, no heap.
 *
 * The normative sources are docs/specs/pala-1/PALA-1.md and
 * docs/specs/pala-1/profiles/inference.md. Where this code and those
 * texts disagree, the texts win and this code is wrong.
 */
#ifndef PALA_PROFILE_H
#define PALA_PROFILE_H

#include "pala_core.h"

/* ---- HMAC-SHA-256 (RFC 2104) ---------------------------------------- */

void pala_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                      size_t msg_len, uint8_t out[32]);

/* ---- keyed payload digest, inference profile section 12 -------------- */

/* The key of one record, from the segment key K (32 bytes):
 *   info = "PALA-1/inference/payload-key" || seq (u64 LE) || boot_id (16)
 *          || record_type (u16 LE)
 *   k    = HMAC-SHA-256(K, info || 0x01)
 * seq, boot_id and record_type are those of the record that will carry
 * the digest. */
void pala_payload_record_key(const uint8_t segment_key[32], uint64_t seq,
                             const uint8_t boot_id[16], uint16_t record_type,
                             uint8_t out[32]);

/* keyed = HMAC-SHA-256(k, digest), where digest is the 32-byte digest of
 * the value (section 11: SHA-256 of its canonical form, or of its bytes
 * when it was recorded as bytes). */
void pala_payload_keyed_digest(const uint8_t record_key[32], const uint8_t digest[32],
                               uint8_t out[32]);

/* Does a record's keyed digest commit to this value? 1 yes, 0 no,
 * PALA_E_ARG when the record key is not exactly 32 bytes: HMAC pads a
 * short key with zeros, so a longer key ending in zeros would open the
 * same record, and any other length is refused before computing. */
int pala_payload_check(const uint8_t record_digest[32], const uint8_t *record_key,
                       size_t record_key_len, const uint8_t digest[32]);

/* ---- record bodies --------------------------------------------------- */

/* A body under construction in the caller's buffer. After any call that
 * did not fit, err is PALA_E_SPACE and stays so: check it once, at the
 * end, before writing the record. */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    int err;
} pala_body;

void pala_body_init(pala_body *b, uint8_t *buf, size_t cap);
void pala_body_put(pala_body *b, uint16_t type, const uint8_t *value, size_t len);
void pala_body_put_u16(pala_body *b, uint16_t type, uint16_t v);
void pala_body_put_u32(pala_body *b, uint16_t type, uint32_t v);
void pala_body_put_u64(pala_body *b, uint16_t type, uint64_t v);

/* ---- inference profile: tool events ---------------------------------- */

#define PALA_EVT_KIND           0x0001
#define PALA_EVT_DETAIL         0x0004
#define PALA_EVT_REF_SEQ        0x0008
#define PALA_EVT_REF_HASH       0x0009
#define PALA_EVT_TOOL_NAME      0x000C
#define PALA_EVT_PAYLOAD_DIGEST 0x000D
#define PALA_EVT_OUTCOME        0x000E
#define PALA_EVT_SOURCE         0x0011
#define PALA_EVT_PAYLOAD_KEYED  0x001B
#define PALA_EVT_PAYLOAD_KEY_ID 0x001C

#define PALA_KIND_TOOL_CALL   8
#define PALA_KIND_TOOL_RESULT 9

#define PALA_OUTCOME_OK         0
#define PALA_OUTCOME_ERROR      1
#define PALA_OUTCOME_TIMEOUT    2
#define PALA_OUTCOME_CANCELLED  3
#define PALA_OUTCOME_UNOBSERVED 4 /* it returned; whether it failed was not seen */

/* Who says so. The default is expressed by absence. */
#define PALA_SOURCE_PARSED_FROM_WIRE       0
#define PALA_SOURCE_REPORTED_BY_CLIENT     1
#define PALA_SOURCE_DERIVED_FROM_TELEMETRY 2

#define PALA_TOOL_NAME_MAX 64
#define PALA_DETAIL_MAX    200

typedef enum {
    PALA_PAYLOAD_NONE = 0, /* the record commits to no value */
    PALA_PAYLOAD_PLAIN,    /* digest is the section 11 digest itself */
    PALA_PAYLOAD_KEYED     /* digest is the keyed digest; key_id is not 0 */
} pala_payload_form;

typedef struct {
    pala_payload_form form;
    uint8_t digest[32];
    uint32_t key_id;
} pala_payload;

/* Body of a TOOL_CALL event (kind 8). name: 1..64 bytes of UTF-8. detail
 * may be NULL; at most 200 bytes, and never a secret: a record cannot be
 * rewritten. Returns PALA_E_ARG for a value the profile does not allow,
 * PALA_E_SPACE when the buffer is too small, otherwise PALA_OK. */
int pala_inference_tool_call(pala_body *b, const char *name, size_t name_len,
                             const pala_payload *payload, const char *detail,
                             size_t detail_len, uint16_t source);

/* Body of a TOOL_RESULT event (kind 9), answering the call recorded at
 * call_seq with record hash call_hash. */
int pala_inference_tool_result(pala_body *b, uint64_t call_seq,
                               const uint8_t call_hash[32], uint16_t outcome,
                               const pala_payload *payload, uint16_t source);

/* ---- Merkle tree hash, core section 4.3 ------------------------------ */

/* RFC 6962: leaves and interior nodes are hashed apart, and a node with
 * no partner is carried up as it is, never paired with itself. Leaves
 * are added one at a time; the state is one hash per level. */
#ifndef PALA_MERKLE_LEVELS
#define PALA_MERKLE_LEVELS 16 /* up to 65535 leaves in 512 bytes of state */
#endif

typedef struct {
    uint8_t node[PALA_MERKLE_LEVELS][32];
    uint64_t count;
} pala_merkle;

void pala_merkle_init(pala_merkle *m);
/* PALA_E_SPACE when the tree is full for PALA_MERKLE_LEVELS. */
int pala_merkle_add(pala_merkle *m, const uint8_t *leaf, size_t len);
/* The tree hash of what was added; SHA-256 of nothing for no leaves. Does
 * not change m: more leaves may follow. */
void pala_merkle_root(const pala_merkle *m, uint8_t out[32]);

#endif
