/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * PALA-1 core for small machines: the header codec, the record hash, a
 * writer and a chain verifier. C99, no heap, no dependency beyond memcpy, memset
 * and memcmp.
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

/* ---- verifier ------------------------------------------------------- */

/* Chain verification of section 7.1, one header at a time: no key, no
 * body, no memory that grows with the chain. With an anchor it also
 * answers section 7.2, completeness. It does not produce the advisory
 * notes of the Python reader. */

/* What can be found at one record. The names are those of the reference
 * implementation's violation codes. */
typedef enum {
    PALA_FIND_BREAK = 1,           /* prev_hash does not name the record before */
    PALA_FIND_GAP,                 /* seq did not follow */
    PALA_FIND_UNINTERPRETABLE,     /* unknown version or type: chained, not judged */
    PALA_FIND_PREFIX_ABSENT,
    PALA_FIND_GENESIS_NOT_FIRST,
    PALA_FIND_GENESIS_PREV_HASH_NONZERO,
    PALA_FIND_HEADER_LEN_MISMATCH,
    PALA_FIND_MALFORMED_TLV,
    PALA_FIND_TIME_TRUST_UNDEFINED,
    PALA_FIND_TIME_UNKNOWN_WITH_WALL_CLOCK,
    PALA_FIND_EMPTY_BODY_DIGEST_NONZERO,
    PALA_FIND_NONEMPTY_BODY_DIGEST_ZERO,
    PALA_FIND_ENCRYPTED_BODY_TOO_SHORT
} pala_finding;

/* Called once per finding, in the order found. `at` is the record's seq,
 * except for a header that cannot be parsed or whose length is wrong,
 * where it is the record's position in what was fed. */
typedef void (*pala_on_finding)(void *ctx, uint64_t at, pala_finding what);

typedef enum {
    PALA_ANCHOR_NOT_CHECKED = 0, /* no anchor was given: completeness unknown */
    PALA_ANCHOR_COMPLETE,        /* the head is the anchored head */
    PALA_ANCHOR_TAIL,            /* records follow the anchored head */
    PALA_ANCHOR_ABSENT           /* replaced, rolled back or truncated */
} pala_anchor_state;

typedef struct {
    pala_on_finding on_finding;
    void *ctx;
    uint8_t prev[32];
    uint8_t expected_head[32];
    uint8_t has_anchor;
    uint8_t mid_chain;       /* started from a given hash, not from GENESIS */
    uint8_t have_seq;
    uint8_t halted;          /* a record boundary could not be found */
    uint8_t anchor_seen;
    uint64_t expected_seq;
    uint64_t count;
    uint64_t anchor_at;      /* position of the record the anchor names */
    uint32_t breaks, gaps, violations, uninterpretable;
} pala_verifier;

/* start_prev: NULL to require GENESIS first, or the hash the first record
 * must link to (a later segment). expected_head: NULL, or the head kept
 * outside the log. on_finding may be NULL. */
void pala_verifier_init(pala_verifier *v, const uint8_t *start_prev,
                        const uint8_t *expected_head, pala_on_finding on_finding,
                        void *ctx);

/* One header, exactly as stored (fixed part and TLVs). */
void pala_verifier_step(pala_verifier *v, const uint8_t *header, size_t len);

/* 1 when no break, gap or violation was found. Says nothing about
 * completeness: read pala_verifier_anchor for that. */
int pala_verifier_chain_ok(const pala_verifier *v);

/* The anchor's answer; *lag receives the number of records past the
 * anchored head when the answer is PALA_ANCHOR_TAIL. lag may be NULL. */
pala_anchor_state pala_verifier_anchor(const pala_verifier *v, uint64_t *lag);

/* Where the next record starts, from the 156 bytes of a fixed header,
 * using only the fields section 7.6 freezes (magic, header_len,
 * body_len). Returns PALA_E_ARG when the magic is wrong or header_len is
 * shorter than the fixed header. */
int pala_record_extent(const uint8_t *fixed_header, size_t *header_len,
                       uint32_t *body_len);

/* ---- recovery ------------------------------------------------------- */

/* After a restart a device knows nothing but what its storage holds. This
 * walks the log from the start, finds where the last complete record
 * ends, and gives what pala_writer_resume needs. A record cut short by a
 * loss of power is a torn tail: it is reported, with the length to cut
 * the log back to, and it is not a defect of the chain. */

/* Read n bytes at offset off; return 0 when all n were read. */
typedef int (*pala_read_at)(void *ctx, uint64_t off, uint8_t *buf, size_t n);

typedef struct {
    uint64_t valid_bytes; /* the log is sound up to here: cut it to this length */
    uint64_t count;       /* complete records */
    uint64_t last_seq;    /* seq of the last complete record; unset when count is 0 */
    uint8_t head[32];     /* its record hash */
    uint8_t torn;         /* an incomplete record follows valid_bytes: cut it */
    uint8_t unparseable;  /* what follows valid_bytes is not a record: do not cut */
    uint8_t chain_ok;     /* the complete records pass section 7.1 */
    uint8_t body_ok;      /* every stored body matches its body_digest */
    uint64_t bad_body_seq; /* the first record whose body does not, when body_ok is 0 */
} pala_recovery;

/* size is the length of the log in bytes. scratch must hold the largest
 * header in the log and is also the buffer bodies are read through; at
 * least PALA_FIXED_HEADER_LEN bytes. v may be NULL; if given it has been
 * initialised by the caller, receives every complete header, and can
 * then answer the anchor question.
 *
 * Bytes after the last complete record that do not begin as a record
 * does are not a torn tail either: they are reported as unparseable and
 * are not to be cut away, or a damaged first header would be an excuse
 * to erase a whole log.
 *
 * Only a record that is not all there is a torn tail. A record of the
 * right length whose body does not match its digest is kept and counted,
 * wherever it is: it may be a write the power cut, and it may be a
 * change made later, and cutting it away would destroy the evidence of
 * either. Its header still links, so the chain goes on past it; body_ok
 * and bad_body_seq say that it is there.
 *
 * Returns PALA_E_SPACE when a header does not fit scratch, PALA_E_SINK
 * when storage could not be read, otherwise PALA_OK. */
int pala_recover(pala_read_at read, void *ctx, uint64_t size, uint8_t *scratch,
                 size_t scratch_cap, pala_verifier *v, pala_recovery *out);

#endif
