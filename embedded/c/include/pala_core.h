/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * PALA-1 core for small machines: the header codec, the record hash and
 * a writer. C99, no heap, no dependency beyond memcpy and memset.
 *
 * The normative source is docs/specs/pala-1/PALA-1.md. Where this code
 * and that text disagree, the text wins and this code is wrong.
 */
#ifndef PALA_CORE_H
#define PALA_CORE_H

#include <stddef.h>
#include <stdint.h>

#define PALA_FORMAT_VERSION 1
#define PALA_FIXED_HEADER_LEN 156 /* section 2.1 */

/* Record types, section 3. */
#define PALA_RT_GENESIS    0x0001
#define PALA_RT_BOOT       0x0002
#define PALA_RT_SPAN_START 0x0010
#define PALA_RT_SPAN_END   0x0011
#define PALA_RT_EVENT      0x0012
#define PALA_RT_MERKLE     0x0020
#define PALA_RT_AGGREGATE  0x0021
#define PALA_RT_SHED       0x0030
#define PALA_RT_SAFETY     0x0040
#define PALA_RT_ANCHOR     0x0050
#define PALA_RT_WITNESS    0x0051
#define PALA_RT_KEY_SHRED  0x0060

/* Assurance tier, section 6: what the platform could do at write time. */
#define PALA_TIER_A     0
#define PALA_TIER_B     1
#define PALA_TIER_BPLUS 2

/* Wall-clock trust, section 5. */
#define PALA_TIME_UNKNOWN    0
#define PALA_TIME_UNSYNCED   1
#define PALA_TIME_HW_RTC     2
#define PALA_TIME_NTP_SYNCED 3

#define PALA_OK       0
#define PALA_E_SPACE -1 /* the caller's buffer is too small */
#define PALA_E_RULE  -2 /* the record would break a rule of the format */
#define PALA_E_SINK  -3 /* storage refused the bytes */
#define PALA_E_ARG   -4

/* ---- SHA-256 (FIPS 180-4) ------------------------------------------- */

typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t n;
} pala_sha256;

void pala_sha256_init(pala_sha256 *s);
void pala_sha256_update(pala_sha256 *s, const uint8_t *p, size_t n);
void pala_sha256_final(pala_sha256 *s, uint8_t out[32]);
void pala_sha256_once(const uint8_t *p, size_t n, uint8_t out[32]);

/* ---- header --------------------------------------------------------- */

typedef struct {
    uint16_t type;
    uint16_t len;
    const uint8_t *value;
} pala_tlv;

typedef struct {
    uint16_t record_type;
    uint8_t assurance_tier;
    uint8_t time_trust;
    uint64_t seq;
    uint8_t boot_id[16];
    uint8_t prev_hash[32];
    uint8_t span_id[16];
    uint8_t parent_span_id[16];
    uint64_t monotonic_ns;
    int64_t wall_clock_ns;
    uint32_t key_id;
    uint32_t body_len;
    uint8_t body_digest[32];
    const pala_tlv *tlvs; /* section 2.2; may be NULL when tlv_count is 0 */
    size_t tlv_count;
} pala_header;

/* Bytes the encoded header takes, or 0 if it cannot be encoded (its
 * length does not fit header_len, a u16). */
size_t pala_header_size(const pala_header *h);

/* The one serialization of a header (section 2.1 and 2.2). */
int pala_header_encode(const pala_header *h, uint8_t *out, size_t cap, size_t *len);

/* record_hash: SHA-256 over the header bytes and nothing else (1.2). */
void pala_record_hash(const uint8_t *header, size_t len, uint8_t out[32]);

/* ---- writer --------------------------------------------------------- */

/* Storage is the integrator's: append n bytes, return 0 when they are
 * where a power loss will not take them. */
typedef int (*pala_sink)(void *ctx, const uint8_t *p, size_t n);

typedef struct {
    pala_sink sink;
    void *ctx;
    uint8_t *scratch;   /* room for one encoded header */
    size_t scratch_cap;
    uint8_t assurance_tier;
    uint8_t time_trust;
    uint64_t seq;       /* the next record's seq */
    uint8_t head[32];   /* record_hash of the last record written */
    uint8_t boot_id[16];
    uint8_t started;
    uint8_t boot_pending;
} pala_writer;

/* What the caller says about one record; the writer fills in seq,
 * boot_id, prev_hash, body_len and body_digest. The body is stored as
 * given: encrypt it first if key_id is not 0. */
typedef struct {
    uint16_t record_type;
    uint64_t monotonic_ns;
    int64_t wall_clock_ns;       /* must be 0 while time_trust is unknown */
    const uint8_t *span_id;      /* 16 bytes, or NULL for none */
    const uint8_t *parent_span_id;
    uint32_t key_id;
    const pala_tlv *tlvs;
    size_t tlv_count;
    const uint8_t *body;
    uint32_t body_len;
} pala_record;

/* A new chain. boot_id is 16 bytes chosen at random for this power-up.
 * Nothing is written until the first pala_write, which must be GENESIS. */
int pala_writer_begin(pala_writer *w, pala_sink sink, void *ctx,
                      uint8_t *scratch, size_t scratch_cap,
                      const uint8_t boot_id[16],
                      uint8_t assurance_tier, uint8_t time_trust);

/* An existing chain after a restart. last_seq and head describe the last
 * record that is on storage; boot_id is new. The first pala_write must
 * be BOOT: the link across the restart (section 4.2). */
int pala_writer_resume(pala_writer *w, pala_sink sink, void *ctx,
                       uint8_t *scratch, size_t scratch_cap,
                       uint64_t last_seq, const uint8_t head[32],
                       const uint8_t boot_id[16],
                       uint8_t assurance_tier, uint8_t time_trust);

/* One record. On any error the writer's state is unchanged; after
 * PALA_E_SINK the storage may hold part of a record, which the port must
 * remove before the next write. record_hash_out may be NULL. */
int pala_write(pala_writer *w, const pala_record *r, uint8_t record_hash_out[32]);

#endif
