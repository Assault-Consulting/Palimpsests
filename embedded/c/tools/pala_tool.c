/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A host-side driver for the tests: it lets a script feed field values
 * to the C encoder and writer and read back bytes. Not for a device. */
#include "pala_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int unhex(const char *s, uint8_t *out, size_t cap, size_t *n)
{
    size_t len = strlen(s), i;
    if (len % 2 || len / 2 > cap)
        return -1;
    for (i = 0; i < len / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    if (n)
        *n = len / 2;
    return 0;
}

static void puthex(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static int file_sink(void *ctx, const uint8_t *p, size_t n)
{
    return fwrite(p, 1, n, (FILE *)ctx) == n ? 0 : -1;
}

static int null_sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx; (void)p; (void)n;
    return 0;
}

static int failing_sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx; (void)p; (void)n;
    return -1;
}

/* encode key=value ... : every header field from the command line. */
static int cmd_encode(int argc, char **argv)
{
    static uint8_t tlvbuf[16][4096];
    pala_tlv tlvs[16];
    pala_header h;
    uint8_t out[65535], rh[32];
    size_t n = 0, ntlv = 0, k;
    int i;

    memset(&h, 0, sizeof h);
    for (i = 0; i < argc; i++) {
        char *eq = strchr(argv[i], '=');
        const char *v;
        if (!eq)
            return 2;
        *eq = 0;
        v = eq + 1;
        if (!strcmp(argv[i], "type")) h.record_type = (uint16_t)strtoul(v, NULL, 0);
        else if (!strcmp(argv[i], "tier")) h.assurance_tier = (uint8_t)strtoul(v, NULL, 0);
        else if (!strcmp(argv[i], "trust")) h.time_trust = (uint8_t)strtoul(v, NULL, 0);
        else if (!strcmp(argv[i], "seq")) h.seq = strtoull(v, NULL, 0);
        else if (!strcmp(argv[i], "mono")) h.monotonic_ns = strtoull(v, NULL, 0);
        else if (!strcmp(argv[i], "wall")) h.wall_clock_ns = strtoll(v, NULL, 0);
        else if (!strcmp(argv[i], "key")) h.key_id = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(argv[i], "blen")) h.body_len = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(argv[i], "boot")) { if (unhex(v, h.boot_id, 16, &k) || k != 16) return 2; }
        else if (!strcmp(argv[i], "prev")) { if (unhex(v, h.prev_hash, 32, &k) || k != 32) return 2; }
        else if (!strcmp(argv[i], "span")) { if (unhex(v, h.span_id, 16, &k) || k != 16) return 2; }
        else if (!strcmp(argv[i], "parent")) { if (unhex(v, h.parent_span_id, 16, &k) || k != 16) return 2; }
        else if (!strcmp(argv[i], "bdig")) { if (unhex(v, h.body_digest, 32, &k) || k != 32) return 2; }
        else if (!strcmp(argv[i], "tlv")) {
            char *colon = strchr(eq + 1, ':');
            if (!colon || ntlv == 16)
                return 2;
            *colon = 0;
            if (unhex(colon + 1, tlvbuf[ntlv], sizeof tlvbuf[ntlv], &k))
                return 2;
            tlvs[ntlv].type = (uint16_t)strtoul(v, NULL, 0);
            tlvs[ntlv].len = (uint16_t)k;
            tlvs[ntlv].value = tlvbuf[ntlv];
            ntlv++;
        } else
            return 2;
    }
    h.tlvs = tlvs;
    h.tlv_count = ntlv;
    if (pala_header_encode(&h, out, sizeof out, &n) != PALA_OK)
        return 1;
    pala_record_hash(out, n, rh);
    puthex(out, n);
    puthex(rh, 32);
    return 0;
}

/* chain PATH: a small chain with a restart in the middle. */
static int cmd_chain(const char *path)
{
    FILE *f = fopen(path, "wb");
    pala_writer w;
    pala_record r;
    uint8_t scratch[256], boot1[16], boot2[16], head[32], span[16];
    static const uint8_t role[] = "brain";
    pala_tlv tlv;
    uint64_t last;
    int i;

    if (!f)
        return 1;
    memset(boot1, 0xA1, 16);
    memset(boot2, 0xB2, 16);
    memset(span, 0x5A, 16);
    tlv.type = 0x0001; /* ORIGIN_ROLE */
    tlv.len = 5;
    tlv.value = role;

    if (pala_writer_begin(&w, file_sink, f, scratch, sizeof scratch, boot1,
                          PALA_TIER_A, PALA_TIME_UNKNOWN))
        return 1;
    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_GENESIS;
    r.monotonic_ns = 1000;
    if (pala_write(&w, &r, NULL))
        return 1;
    r.record_type = PALA_RT_SPAN_START;
    r.span_id = span;
    r.tlvs = &tlv;
    r.tlv_count = 1;
    r.monotonic_ns = 2000;
    if (pala_write(&w, &r, NULL))
        return 1;
    for (i = 0; i < 5; i++) {
        char body[32];
        int n = snprintf(body, sizeof body, "goal %d", i);
        r.record_type = PALA_RT_EVENT;
        r.monotonic_ns += 1000;
        r.body = (const uint8_t *)body;
        r.body_len = (uint32_t)n;
        if (pala_write(&w, &r, NULL))
            return 1;
    }
    /* Power is lost here: what survives is the last seq and the head. */
    last = w.seq - 1;
    memcpy(head, w.head, 32);

    if (pala_writer_resume(&w, file_sink, f, scratch, sizeof scratch, last, head,
                           boot2, PALA_TIER_A, PALA_TIME_UNSYNCED))
        return 1;
    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_BOOT;
    r.monotonic_ns = 500; /* the monotonic clock starts again */
    r.wall_clock_ns = 1796800000000000000LL;
    if (pala_write(&w, &r, NULL))
        return 1;
    for (i = 0; i < 3; i++) {
        r.record_type = PALA_RT_EVENT;
        r.monotonic_ns += 1000;
        r.wall_clock_ns += 1000;
        if (pala_write(&w, &r, head))
            return 1;
    }
    fclose(f);
    printf("%llu\n", (unsigned long long)w.seq);
    puthex(head, 32);
    return 0;
}

/* rules: what the writer refuses, one line each. */
static int cmd_rules(void)
{
    pala_writer w;
    pala_record r;
    uint8_t scratch[160], tiny[100], boot[16], head[32], big[8];
    pala_tlv tlv;
    uint64_t seq_before;
    int rc; /* a call and a read of what it changed never share one printf */

    memset(boot, 1, 16);
    memset(head, 2, 32);
    memset(&r, 0, sizeof r);

    pala_writer_begin(&w, null_sink, NULL, scratch, sizeof scratch, boot, 0, 0);
    r.record_type = PALA_RT_EVENT;
    printf("first_not_genesis %d\n", pala_write(&w, &r, NULL));
    r.record_type = PALA_RT_GENESIS;
    printf("genesis %d\n", pala_write(&w, &r, NULL));
    printf("second_genesis %d\n", pala_write(&w, &r, NULL));
    r.record_type = PALA_RT_EVENT;
    r.wall_clock_ns = 5;
    printf("clock_without_trust %d\n", pala_write(&w, &r, NULL));
    r.wall_clock_ns = 0;
    tlv.type = 1; tlv.len = 8; tlv.value = big;
    memset(big, 0, sizeof big);
    r.tlvs = &tlv; r.tlv_count = 1;
    seq_before = w.seq;
    rc = pala_write(&w, &r, NULL);
    printf("header_over_scratch %d seq_unchanged %d\n", rc, w.seq == seq_before);
    r.tlvs = NULL; r.tlv_count = 0;

    pala_writer_resume(&w, null_sink, NULL, scratch, sizeof scratch, 41, head, boot, 0, 0);
    printf("resume_not_boot %d\n", pala_write(&w, &r, NULL));
    r.record_type = PALA_RT_BOOT;
    rc = pala_write(&w, &r, NULL);
    printf("resume_boot %d next_seq %llu\n", rc, (unsigned long long)w.seq);

    pala_writer_begin(&w, failing_sink, NULL, scratch, sizeof scratch, boot, 0, 0);
    r.record_type = PALA_RT_GENESIS;
    rc = pala_write(&w, &r, NULL);
    printf("sink_fails %d started %d seq %llu\n", rc, w.started, (unsigned long long)w.seq);
    printf("scratch_too_small %d\n",
           pala_writer_begin(&w, null_sink, NULL, tiny, sizeof tiny, boot, 0, 0));
    printf("bad_tier %d\n",
           pala_writer_begin(&w, null_sink, NULL, scratch, sizeof scratch, boot, 3, 0));
    return 0;
}

static const char *finding_name(pala_finding f)
{
    switch (f) {
    case PALA_FIND_BREAK: return "break";
    case PALA_FIND_GAP: return "gap";
    case PALA_FIND_UNINTERPRETABLE: return "uninterpretable";
    case PALA_FIND_PREFIX_ABSENT: return "prefix_absent";
    case PALA_FIND_GENESIS_NOT_FIRST: return "genesis_not_first";
    case PALA_FIND_GENESIS_PREV_HASH_NONZERO: return "genesis_prev_hash_nonzero";
    case PALA_FIND_HEADER_LEN_MISMATCH: return "header_len_mismatch";
    case PALA_FIND_MALFORMED_TLV: return "malformed_tlv";
    case PALA_FIND_TIME_TRUST_UNDEFINED: return "time_trust_undefined";
    case PALA_FIND_TIME_UNKNOWN_WITH_WALL_CLOCK: return "time_unknown_with_wall_clock";
    case PALA_FIND_EMPTY_BODY_DIGEST_NONZERO: return "empty_body_digest_nonzero";
    case PALA_FIND_NONEMPTY_BODY_DIGEST_ZERO: return "nonempty_body_digest_zero";
    case PALA_FIND_ENCRYPTED_BODY_TOO_SHORT: return "encrypted_body_too_short";
    }
    return "?";
}

static void print_finding(void *ctx, uint64_t at, pala_finding what)
{
    (void)ctx;
    printf("%s %llu\n", finding_name(what), (unsigned long long)at);
}

static void print_verdict(const pala_verifier *v)
{
    uint64_t lag = 0;
    pala_anchor_state a = pala_verifier_anchor(v, &lag);

    printf("count %llu\n", (unsigned long long)v->count);
    printf("chain_ok %d\n", pala_verifier_chain_ok(v));
    printf("halted %d\n", v->halted);
    if (a == PALA_ANCHOR_NOT_CHECKED) printf("anchor not_checked\n");
    else if (a == PALA_ANCHOR_COMPLETE) printf("anchor complete\n");
    else if (a == PALA_ANCHOR_ABSENT) printf("anchor absent\n");
    else printf("anchor tail %llu\n", (unsigned long long)lag);
    printf("head ");
    puthex(v->prev, 32);
}

/* verify FILE ANCHOR|- START_PREV|- : FILE holds headers, each after a
 * four-byte little-endian length, so a script can feed any bytes as one
 * header, including ones no container could hold. */
static int cmd_verify(const char *path, const char *anchor, const char *start)
{
    static uint8_t hb[70000];
    uint8_t a[32], sp[32], lenb[4];
    size_t k;
    pala_verifier v;
    FILE *f = fopen(path, "rb");

    if (!f)
        return 1;
    if (strcmp(anchor, "-") && (unhex(anchor, a, 32, &k) || k != 32))
        return 2;
    if (strcmp(start, "-") && (unhex(start, sp, 32, &k) || k != 32))
        return 2;
    pala_verifier_init(&v, strcmp(start, "-") ? sp : NULL, strcmp(anchor, "-") ? a : NULL,
                       print_finding, NULL);
    while (fread(lenb, 1, 4, f) == 4) {
        size_t n = (size_t)lenb[0] | (size_t)lenb[1] << 8 | (size_t)lenb[2] << 16 |
                   (size_t)lenb[3] << 24;
        if (n > sizeof hb || fread(hb, 1, n, f) != n)
            return 1;
        pala_verifier_step(&v, hb, n);
    }
    fclose(f);
    print_verdict(&v);
    return 0;
}

/* scan FILE: walk a container as a device would, a fixed header at a
 * time, and verify it. Bodies are skipped, never read. */
static int cmd_scan(const char *path)
{
    static uint8_t hb[65535];
    pala_verifier v;
    FILE *f = fopen(path, "rb");

    if (!f)
        return 1;
    pala_verifier_init(&v, NULL, NULL, print_finding, NULL);
    for (;;) {
        size_t hlen = 0, got = fread(hb, 1, PALA_FIXED_HEADER_LEN, f);
        uint32_t blen = 0;
        if (got == 0)
            break;
        if (got != PALA_FIXED_HEADER_LEN || pala_record_extent(hb, &hlen, &blen) != PALA_OK) {
            printf("truncated_or_unparseable\n");
            break;
        }
        if (fread(hb + PALA_FIXED_HEADER_LEN, 1, hlen - PALA_FIXED_HEADER_LEN, f) !=
            hlen - PALA_FIXED_HEADER_LEN) {
            printf("truncated_or_unparseable\n");
            break;
        }
        pala_verifier_step(&v, hb, hlen);
        if (fseek(f, (long)blen, SEEK_CUR) != 0)
            break;
    }
    fclose(f);
    print_verdict(&v);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "sha256")) {
        static uint8_t in[1 << 20];
        uint8_t out[32];
        size_t n;
        if (unhex(argv[2], in, sizeof in, &n))
            return 2;
        pala_sha256_once(in, n, out);
        puthex(out, 32);
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "encode"))
        return cmd_encode(argc - 2, argv + 2);
    if (argc == 3 && !strcmp(argv[1], "chain"))
        return cmd_chain(argv[2]);
    if (argc == 2 && !strcmp(argv[1], "rules"))
        return cmd_rules();
    if (argc == 5 && !strcmp(argv[1], "verify"))
        return cmd_verify(argv[2], argv[3], argv[4]);
    if (argc == 3 && !strcmp(argv[1], "scan"))
        return cmd_scan(argv[2]);
    fprintf(stderr, "usage: pala_tool sha256 HEX | encode k=v ... | chain PATH | rules |\n       verify FILE ANCHOR|- START|- | scan FILE\n");
    return 2;
}
