/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * A host-side driver for the tests: it lets a script feed field values
 * to the C encoder and writer and read back bytes. Not for a device. */
#include "pala_core.h"
#include "pala_profile.h"
#include "pala_stdio.h"
#include "pala_flash.h"
#include "nor_sim.h"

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

/* A hex argument, with "-" for no bytes. */
static int arg_hex(const char *s, uint8_t *out, size_t cap, size_t *n)
{
    if (!strcmp(s, "-")) {
        *n = 0;
        return 0;
    }
    return unhex(s, out, cap, n);
}

/* payload argument: none | plain:HEX | keyed:KEY_ID:HEX */
static int arg_payload(const char *s, pala_payload *p)
{
    size_t k;
    memset(p, 0, sizeof *p);
    if (!strcmp(s, "none"))
        return 0;
    if (!strncmp(s, "plain:", 6)) {
        p->form = PALA_PAYLOAD_PLAIN;
        return unhex(s + 6, p->digest, 32, &k) || k != 32;
    }
    if (!strncmp(s, "keyed:", 6)) {
        char *end;
        p->form = PALA_PAYLOAD_KEYED;
        p->key_id = (uint32_t)strtoul(s + 6, &end, 0);
        return *end != ':' || unhex(end + 1, p->digest, 32, &k) || k != 32;
    }
    return 1;
}

static int cmd_profile(int argc, char **argv)
{
    static uint8_t a[1 << 16], b[1 << 16];
    uint8_t out[32], c[64];
    size_t na, nb, nc;

    if (argc == 4 && !strcmp(argv[1], "hmac")) {
        if (arg_hex(argv[2], a, sizeof a, &na) || arg_hex(argv[3], b, sizeof b, &nb))
            return 2;
        pala_hmac_sha256(a, na, b, nb, out);
        puthex(out, 32);
        return 0;
    }
    if (argc == 6 && !strcmp(argv[1], "reckey")) {
        if (unhex(argv[2], a, 32, &na) || na != 32 || unhex(argv[4], b, 16, &nb) || nb != 16)
            return 2;
        pala_payload_record_key(a, strtoull(argv[3], NULL, 0), b,
                                (uint16_t)strtoul(argv[5], NULL, 0), out);
        puthex(out, 32);
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "keyed")) {
        if (unhex(argv[2], a, 32, &na) || na != 32 || unhex(argv[3], b, 32, &nb) || nb != 32)
            return 2;
        pala_payload_keyed_digest(a, b, out);
        puthex(out, 32);
        return 0;
    }
    if (argc == 5 && !strcmp(argv[1], "check")) {
        if (unhex(argv[2], a, 32, &na) || na != 32 || arg_hex(argv[3], c, sizeof c, &nc) ||
            unhex(argv[4], b, 32, &nb) || nb != 32)
            return 2;
        printf("%d\n", pala_payload_check(a, c, nc, b));
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "merkle")) {
        pala_merkle m;
        int i;
        pala_merkle_init(&m);
        for (i = 2; i < argc; i++) {
            if (arg_hex(argv[i], a, sizeof a, &na) || pala_merkle_add(&m, a, na) != PALA_OK)
                return 2;
            if (i % 3 == 0) /* a root taken in the middle must not disturb the rest */
                pala_merkle_root(&m, out);
        }
        pala_merkle_root(&m, out);
        puthex(out, 32);
        return 0;
    }
    if (argc == 7 && !strcmp(argv[1], "toolcall")) {
        pala_body body;
        pala_payload p;
        int rc;
        /* toolcall NAME PAYLOAD DETAIL|- SOURCE CAP */
        if (arg_payload(argv[3], &p))
            return 2;
        pala_body_init(&body, a, (size_t)strtoul(argv[6], NULL, 0));
        rc = pala_inference_tool_call(&body, argv[2], strlen(argv[2]), &p,
                                      strcmp(argv[4], "-") ? argv[4] : NULL,
                                      strcmp(argv[4], "-") ? strlen(argv[4]) : 0,
                                      (uint16_t)strtoul(argv[5], NULL, 0));
        printf("%d\n", rc);
        if (rc == PALA_OK)
            puthex(a, body.len);
        return 0;
    }
    if (argc == 8 && !strcmp(argv[1], "toolresult")) {
        pala_body body;
        pala_payload p;
        int rc;
        /* toolresult CALL_SEQ CALL_HASH OUTCOME PAYLOAD SOURCE CAP */
        if (unhex(argv[3], b, 32, &nb) || nb != 32 || arg_payload(argv[5], &p))
            return 2;
        pala_body_init(&body, a, (size_t)strtoul(argv[7], NULL, 0));
        rc = pala_inference_tool_result(&body, strtoull(argv[2], NULL, 0), b,
                                        (uint16_t)strtoul(argv[4], NULL, 0), &p,
                                        (uint16_t)strtoul(argv[6], NULL, 0));
        printf("%d\n", rc);
        if (rc == PALA_OK)
            puthex(a, body.len);
        return 0;
    }
    return -1;
}

/* machine PATH SEGMENT_KEY ARGS_DIGEST RESULT_DIGEST: what a controller
 * would write for one command and its outcome, with keyed digests, then
 * one MERKLE record over three sensor frames. */
static int cmd_machine(const char *path, const char *khex, const char *ahex, const char *rhex)
{
    static const uint8_t role[] = "brain";
    static const uint8_t frames[3][4] = {{1, 2, 3, 4}, {5, 6, 7, 8}, {9, 10, 11, 12}};
    uint8_t K[32], args[32], result[32], rk[32], boot[16], scratch[256], buf[256];
    uint8_t call_hash[32], root[32], count_le[4] = {3, 0, 0, 0};
    pala_writer w;
    pala_record r;
    pala_body body;
    pala_payload p;
    pala_merkle m;
    pala_tlv tlvs[2];
    uint64_t call_seq;
    size_t k;
    int i;
    FILE *f = fopen(path, "wb");

    if (!f || unhex(khex, K, 32, &k) || k != 32 || unhex(ahex, args, 32, &k) || k != 32 ||
        unhex(rhex, result, 32, &k) || k != 32)
        return 2;
    memset(boot, 0xC3, 16);
    tlvs[0].type = 0x0001; /* ORIGIN_ROLE */
    tlvs[0].len = 5;
    tlvs[0].value = role;
    if (pala_writer_begin(&w, file_sink, f, scratch, sizeof scratch, boot, PALA_TIER_A,
                          PALA_TIME_UNKNOWN))
        return 1;
    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_GENESIS;
    r.monotonic_ns = 10;
    if (pala_write(&w, &r, NULL))
        return 1;

    /* The record key is of the record about to be written: its seq is
     * the writer's next seq. */
    memset(&p, 0, sizeof p);
    p.form = PALA_PAYLOAD_KEYED;
    p.key_id = 7;
    pala_payload_record_key(K, w.seq, boot, PALA_RT_EVENT, rk);
    pala_payload_keyed_digest(rk, args, p.digest);
    pala_body_init(&body, buf, sizeof buf);
    if (pala_inference_tool_call(&body, "gripper.close", 13, &p, NULL, 0,
                                 PALA_SOURCE_PARSED_FROM_WIRE))
        return 1;
    r.record_type = PALA_RT_EVENT;
    r.monotonic_ns = 20;
    r.tlvs = tlvs;
    r.tlv_count = 1;
    r.body = buf;
    r.body_len = (uint32_t)body.len;
    call_seq = w.seq;
    if (pala_write(&w, &r, call_hash))
        return 1;

    pala_payload_record_key(K, w.seq, boot, PALA_RT_EVENT, rk);
    pala_payload_keyed_digest(rk, result, p.digest);
    pala_body_init(&body, buf, sizeof buf);
    if (pala_inference_tool_result(&body, call_seq, call_hash, PALA_OUTCOME_OK, &p,
                                   PALA_SOURCE_PARSED_FROM_WIRE))
        return 1;
    r.monotonic_ns = 30;
    r.body_len = (uint32_t)body.len;
    if (pala_write(&w, &r, NULL))
        return 1;

    pala_merkle_init(&m);
    for (i = 0; i < 3; i++)
        pala_merkle_add(&m, frames[i], 4);
    pala_merkle_root(&m, root);
    tlvs[0].type = 0x0011; /* MERKLE_TREE_HASH */
    tlvs[0].len = 32;
    tlvs[0].value = root;
    tlvs[1].type = 0x0012; /* MERKLE_LEAF_COUNT */
    tlvs[1].len = 4;
    tlvs[1].value = count_le;
    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_MERKLE;
    r.monotonic_ns = 40;
    r.tlvs = tlvs;
    r.tlv_count = 2;
    if (pala_write(&w, &r, NULL))
        return 1;
    fclose(f);
    printf("%llu\n", (unsigned long long)call_seq);
    return 0;
}

/* log PATH BOOT_BYTE MONO N: open a log through the file port, write N
 * events, close. Prints what the port found on storage. */
static int cmd_log(const char *path, const char *boot, const char *mono, const char *count)
{
    static pala_file pf;
    uint8_t boot_id[16];
    pala_record r;
    uint64_t t = strtoull(mono, NULL, 0);
    long n = strtol(count, NULL, 0), i;
    int rc;

    memset(boot_id, (int)strtoul(boot, NULL, 0), 16);
    rc = pala_file_open(&pf, path, boot_id, PALA_TIER_A, PALA_TIME_UNKNOWN, t, 0);
    if (rc != PALA_OK) {
        printf("refused %d\n", rc);
        return 0;
    }
    printf("%s found %llu cut_tail %d body_ok %d bad_body_seq %llu\n",
           pf.resumed ? "resumed" : "new", (unsigned long long)pf.found.count, pf.cut_tail,
           pf.found.body_ok, (unsigned long long)pf.found.bad_body_seq);
    memset(&r, 0, sizeof r);
    r.record_type = PALA_RT_EVENT;
    for (i = 0; i < n; i++) {
        char body[32];
        int len = snprintf(body, sizeof body, "event %ld of boot %s", i, boot);
        r.monotonic_ns = ++t;
        r.body = (const uint8_t *)body;
        r.body_len = (uint32_t)len;
        if (pala_file_write(&pf, &r, NULL) != PALA_OK)
            return 1;
    }
    printf("next_seq %llu\n", (unsigned long long)pf.writer.seq);
    return pala_file_close(&pf) == PALA_OK ? 0 : 1;
}

static nor_sim flash_sim;

/* flash IMAGE SIZE UNIT BOOT_BYTE N CUT_AT CUT_MODE: one power-up of a
 * device whose log is in raw flash. Opens the log, writes N events, and
 * if CUT_AT is not 0 loses power during that program unit. */
static int cmd_flash(char **a)
{
    static pala_flash pf;
    pala_flash_dev dev;
    uint8_t boot_id[16];
    pala_record r;
    uint32_t size = (uint32_t)strtoul(a[1], NULL, 0), unit = (uint32_t)strtoul(a[2], NULL, 0);
    long n = strtol(a[4], NULL, 0), i, written = 0;
    int rc;

    nor_sim_load(&flash_sim, a[0], size, unit);
    flash_sim.cut_at = strtol(a[5], NULL, 0);
    flash_sim.cut_mode = (int)strtol(a[6], NULL, 0);
    dev.read = nor_sim_read;
    dev.program = nor_sim_program;
    dev.ctx = &flash_sim;
    dev.size = size;
    dev.unit = unit;
    memset(boot_id, (int)strtoul(a[3], NULL, 0), 16);

    rc = pala_flash_open(&pf, &dev, boot_id, PALA_TIER_A, PALA_TIME_UNKNOWN, 100, 0);
    if (rc == PALA_OK) {
        printf("%s found %llu torn %lu bad_slots %lu\n", pf.resumed ? "resumed" : "new",
               (unsigned long long)pf.records, (unsigned long)pf.torn_frames,
               (unsigned long)pf.bad_slots);
        memset(&r, 0, sizeof r);
        r.record_type = PALA_RT_EVENT;
        for (i = 0; i < n && rc == PALA_OK; i++) {
            char body[40];
            int len = snprintf(body, sizeof body, "event %ld of boot %s", i, a[3]);
            r.monotonic_ns = 101u + (uint64_t)i;
            r.body = (const uint8_t *)body;
            r.body_len = (uint32_t)len;
            rc = pala_flash_write(&pf, &r, NULL);
            written += rc == PALA_OK;
        }
    }
    printf("rc %d written %ld units %ld free %lu\n", rc, written, flash_sim.units_done,
           (unsigned long)pala_flash_free(&pf));
    nor_sim_save(&flash_sim, a[0]);
    return 0;
}

/* flashexport IMAGE SIZE UNIT OUT: the log as a container. */
static int cmd_flashexport(char **a)
{
    pala_flash_dev dev;
    FILE *out = fopen(a[3], "wb");
    int rc;

    if (!out)
        return 1;
    nor_sim_load(&flash_sim, a[0], (uint32_t)strtoul(a[1], NULL, 0),
                 (uint32_t)strtoul(a[2], NULL, 0));
    dev.read = nor_sim_read;
    dev.program = nor_sim_program;
    dev.ctx = &flash_sim;
    dev.size = flash_sim.size;
    dev.unit = flash_sim.unit;
    rc = pala_flash_export(&dev, file_sink, out);
    fclose(out);
    printf("export %d\n", rc);
    return 0;
}

/* ---- two regions used in turn ----------------------------------------- */

typedef struct {
    nor_sim *sim;
    uint32_t base;
} sim_part;

static int part_read(void *ctx, uint32_t addr, uint8_t *buf, size_t n)
{
    sim_part *p = (sim_part *)ctx;
    return nor_sim_read(p->sim, p->base + addr, buf, n);
}

static int part_program(void *ctx, uint32_t addr, const uint8_t *buf, size_t n)
{
    sim_part *p = (sim_part *)ctx;
    return nor_sim_program(p->sim, p->base + addr, buf, n);
}

static sim_part parts[2];

static void two_regions(pala_flash_dev dev[2], const char *image, uint32_t size, uint32_t unit)
{
    int i;

    nor_sim_load(&flash_sim, image, 2 * size, unit);
    for (i = 0; i < 2; i++) {
        parts[i].sim = &flash_sim;
        parts[i].base = (uint32_t)i * size;
        dev[i].read = part_read;
        dev[i].program = part_program;
        dev[i].ctx = &parts[i];
        dev[i].size = size;
        dev[i].unit = unit;
    }
}

/* flashturn IMAGE SIZE UNIT BOOT_BYTE N CUT_AT CUT_MODE RETENTION_S: one
 * power-up of a device with two regions of SIZE bytes in one image. It
 * opens the region that holds the newest records, writes N events, and
 * goes on in the other region when the one in use is full. */
static int cmd_flashturn(char **a)
{
    static pala_flash pf[2], work;
    pala_flash_dev dev[2];
    pala_flash_info info[2];
    uint8_t boot_id[16];
    pala_record r;
    uint32_t size = (uint32_t)strtoul(a[1], NULL, 0), unit = (uint32_t)strtoul(a[2], NULL, 0);
    long n = strtol(a[4], NULL, 0), i, written = 0, turns = 0;
    uint64_t retention = strtoull(a[7], NULL, 0);
    int rc, prc[2], use, k;

    two_regions(dev, a[0], size, unit);
    for (k = 0; k < 2; k++) {
        prc[k] = pala_flash_probe(&work, &dev[k], &info[k]);
        printf("region %c rc %d records %llu first %llu last %llu segment %lu blank %d "
               "continuing %d\n", 'a' + k, prc[k], (unsigned long long)info[k].records,
               (unsigned long long)info[k].first_seq, (unsigned long long)info[k].last_seq,
               (unsigned long)info[k].segment, info[k].blank, info[k].continuing);
    }
    flash_sim.cut_at = strtol(a[5], NULL, 0);
    flash_sim.cut_mode = (int)strtol(a[6], NULL, 0);
    memset(boot_id, (int)strtoul(a[3], NULL, 0), 16);

    use = info[1].records && (!info[0].records || info[1].last_seq > info[0].last_seq);
    rc = prc[0] != PALA_OK ? prc[0] : prc[1];
    if (rc == PALA_OK)
        rc = pala_flash_open(&pf[use], &dev[use], boot_id, PALA_TIER_A, PALA_TIME_UNKNOWN, 100, 0);
    if (rc == PALA_OK) {
        printf("%s %c found %llu\n", pf[use].resumed ? "resumed" : "new", 'a' + use,
               (unsigned long long)pf[use].records);
        memset(&r, 0, sizeof r);
        r.record_type = PALA_RT_EVENT;
        for (i = 0; i < n && rc == PALA_OK;) {
            char body[40];
            int len = snprintf(body, sizeof body, "event %ld of boot %s", i, a[3]);
            r.monotonic_ns = 101u + (uint64_t)i;
            r.body = (const uint8_t *)body;
            r.body_len = (uint32_t)len;
            rc = pala_flash_write(&pf[use], &r, NULL);
            if (rc == PALA_OK) {
                written++;
                i++;
            } else if (rc == PALA_E_SPACE) {
                rc = pala_flash_continue(&pf[!use], &dev[!use], &pf[use], retention,
                                         101u + (uint64_t)i, 0);
                printf("continue in %c rc %d\n", 'a' + !use, rc);
                if (rc == PALA_OK) {
                    use = !use;
                    turns++;
                }
            }
        }
    }
    printf("rc %d written %ld units %ld turns %ld in %c\n", rc, written, flash_sim.units_done,
           turns, 'a' + use);
    nor_sim_save(&flash_sim, a[0]);
    return 0;
}

/* flashturnexport IMAGE SIZE UNIT a|b OUT: one region's records. */
static int cmd_flashturnexport(char **a)
{
    pala_flash_dev dev[2];
    FILE *out = fopen(a[4], "wb");
    int rc;

    if (!out)
        return 1;
    two_regions(dev, a[0], (uint32_t)strtoul(a[1], NULL, 0), (uint32_t)strtoul(a[2], NULL, 0));
    rc = pala_flash_export(&dev[a[3][0] == 'b'], file_sink, out);
    fclose(out);
    printf("export %d\n", rc);
    return 0;
}

/* ---- the example's shared part, on the simulator ---------------------- */

#include "pala_two_regions.h"

static struct {
    uint32_t size;
    uint64_t now;
    uint8_t boot;
} host;

static int host_erase(void *ctx, int which)
{
    uint32_t lo = (uint32_t)which * host.size, unit = flash_sim.unit;

    (void)ctx;
    if (!flash_sim.power)
        return -1;
    memset(flash_sim.data + lo, 0xFF, host.size);
    memset(flash_sim.programmed + lo / unit, 0, host.size / unit);
    memset(flash_sim.unreadable + lo / unit, 0, host.size / unit);
    return 0;
}

static void host_line(void *ctx, const char *text)
{
    (void)ctx;
    puts(text);
}

static uint64_t host_now(void *ctx)
{
    (void)ctx;
    return host.now += 1000000;
}

static void host_wait(void *ctx, uint32_t ms)
{
    (void)ctx;
    host.now += (uint64_t)ms * 1000000u;
}

static void host_boot_id(void *ctx, uint8_t out[16])
{
    (void)ctx;
    memset(out, host.boot, 16);
}

/* tworegions IMAGE SIZE UNIT BOOT_BYTE RECORDS CUT_AT CUT_MODE: one
 * power-up of examples/two_regions on two simulated regions. What it
 * prints is what a board prints on its serial port. */
static int cmd_tworegions(char **a)
{
    pala_two_regions t;
    pala_flash_dev dev[2];
    int rc;

    memset(&t, 0, sizeof t);
    host.size = (uint32_t)strtoul(a[1], NULL, 0);
    host.boot = (uint8_t)strtoul(a[3], NULL, 0);
    two_regions(dev, a[0], host.size, (uint32_t)strtoul(a[2], NULL, 0));
    flash_sim.cut_at = strtol(a[5], NULL, 0);
    flash_sim.cut_mode = (int)strtol(a[6], NULL, 0);
    t.dev[0] = dev[0];
    t.dev[1] = dev[1];
    t.erase = host_erase;
    t.line = host_line;
    t.now_ns = host_now;
    t.wait_ms = host_wait;
    t.boot_id = host_boot_id;
    t.period_ms = 100;
    t.records = (uint32_t)strtoul(a[4], NULL, 0);
    rc = pala_two_regions_run(&t);
    printf("PALA stopped rc %d units %ld\n", rc, flash_sim.units_done);
    nor_sim_save(&flash_sim, a[0]);
    return 0;
}

/* ---- the machine's log, on the simulator ------------------------------ */

#include "pala_link.h"
#include "pala_log.h"

/* What the device says goes to stdout line by line. One DATA line can be
 * left out on the way, to stand for a line a serial port lost. */
static struct {
    char line[160];
    size_t n;
    long data_lines, drop;
} mlink;

static int mlink_write(void *ctx, const uint8_t *bytes, size_t n)
{
    size_t i;

    (void)ctx;
    for (i = 0; i < n; i++) {
        if (mlink.n < sizeof mlink.line - 1)
            mlink.line[mlink.n++] = (char)bytes[i];
        if (bytes[i] != '\n')
            continue;
        mlink.line[mlink.n] = 0;
        mlink.n = 0;
        if (!strncmp(mlink.line, "PALA DATA", 9) && ++mlink.data_lines == mlink.drop)
            continue;
        fputs(mlink.line, stdout);
        fflush(stdout);
    }
    return 0;
}

static struct {
    long erase_cut; /* the erase with this number stops half way; 0: none */
    long erases;
} mlog;

static int mlog_erase(void *ctx, int which)
{
    uint32_t lo = (uint32_t)which * host.size, unit = flash_sim.unit;
    uint32_t n = host.size;

    (void)ctx;
    if (!flash_sim.power)
        return -1;
    if (mlog.erase_cut && ++mlog.erases == mlog.erase_cut) {
        n = host.size / 2 / unit * unit; /* the power goes: the rest stays as it was */
        flash_sim.power = 0;
    }
    memset(flash_sim.data + lo, 0xFF, n);
    memset(flash_sim.programmed + lo / unit, 0, n / unit);
    memset(flash_sim.unreadable + lo / unit, 0, n / unit);
    return flash_sim.power ? 0 : -1;
}

static uint8_t mlog_buf[1 << 21];
static size_t mlog_len;

static int mlog_sink(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (n > sizeof mlog_buf - mlog_len)
        return -1;
    memcpy(mlog_buf + mlog_len, p, n);
    mlog_len += n;
    return 0;
}

/* The seq and the hash of the last record the device gives: what a
 * receiver that took everything confirms. */
static int mlog_last(uint64_t *seq, uint8_t hash[32])
{
    size_t at = 0, hlen;
    uint32_t blen;
    int found = 0, i;

    mlog_len = 0;
    if (pala_log_export(0, mlog_sink, NULL) != PALA_OK)
        return 0;
    while (mlog_len - at >= PALA_FIXED_HEADER_LEN &&
           pala_record_extent(mlog_buf + at, &hlen, &blen) == PALA_OK) {
        *seq = 0;
        for (i = 7; i >= 0; i--)
            *seq = *seq << 8 | mlog_buf[at + 12 + (size_t)i];
        pala_record_hash(mlog_buf + at, hlen, hash);
        found = 1;
        at += hlen + blen;
    }
    return found;
}

/* mlog IMAGE SIZE UNIT BOOT_BYTE VERSION CONFIG ring|stop CUT_AT CUT_MODE
 * ERASE_CUT SCRIPT OUT: one power-up of a program that keeps a machine's
 * log on two simulated regions. SCRIPT is steps divided by commas:
 * dN decisions, nN notes, iN interventions, cN changes of one setting,
 * r the settings replaced, bN notes with a field name that is not one,
 * a a receiver confirms all there is, A it
 * confirms with a hash that is not the device's, eN export from seq N
 * into OUT, e+ export all there is to the end of OUT. */
static int cmd_mlog(char **a, int serve)
{
    static pala_log_config cfg;
    static const uint8_t image[] = "the program as it lies in memory";
    pala_flash_dev dev[2];
    pala_log_status st;
    char *step, *script = a[10];
    long done = 0, refused = 0, k, n;
    int rc;

    host.size = (uint32_t)strtoul(a[1], NULL, 0);
    host.boot = (uint8_t)strtoul(a[3], NULL, 0);
    host.now = (uint64_t)host.boot * 1000000000u;
    two_regions(dev, a[0], host.size, (uint32_t)strtoul(a[2], NULL, 0));
    flash_sim.cut_at = strtol(a[7], NULL, 0);
    flash_sim.cut_mode = (int)strtol(a[8], NULL, 0);
    mlog.erase_cut = strtol(a[9], NULL, 0);
    cfg.region[0] = dev[0];
    cfg.region[1] = dev[1];
    cfg.erase = mlog_erase;
    cfg.now_ns = host_now;
    cfg.boot_id = host_boot_id;
    cfg.software = "arm-controller";
    cfg.version = a[4];
    cfg.image = image;
    cfg.image_len = sizeof image - 1;
    cfg.config = (const uint8_t *)a[5];
    cfg.config_len = strlen(a[5]);
    cfg.when_full = !strcmp(a[6], "stop") ? PALA_LOG_STOP : PALA_LOG_RING;

    rc = pala_log_start(&cfg);
    printf("start %d\n", rc);
    for (step = strtok(script, ","); step && rc == PALA_OK && flash_sim.power;
         step = strtok(NULL, ",")) {
        n = step[1] ? strtol(step + 1, NULL, 0) : 1;
        if (step[0] == 'e') {
            FILE *out = fopen(a[11], step[1] == '+' ? "ab" : "wb");
            int erc = out ? pala_log_export(step[1] && step[1] != '+' ? (uint64_t)n : 0,
                                            file_sink, out) : -9;
            if (out)
                fclose(out);
            printf("export %d\n", erc);
            continue;
        }
        if (step[0] == 'a' || step[0] == 'A') {
            uint64_t seq = 0;
            uint8_t hash[32];
            int arc = -9;
            if (mlog_last(&seq, hash)) {
                hash[0] ^= (uint8_t)(step[0] == 'A');
                arc = pala_log_ack(seq, hash, "station-7", 1765400000000000000LL);
            }
            printf("ack %llu %d\n", (unsigned long long)seq, arc);
            continue;
        }
        for (k = 0; k < n && flash_sim.power; k++) {
            int r1;
            if (step[0] == 'd')
                r1 = PALA_DECISION("protective_stop", PALA_I("distance_mm", 400 - k),
                                   PALA_I("limit_mm", 500), PALA_B("zone_clear", k % 2),
                                   PALA_S("outcome", "stop"));
            else if (step[0] == 'n')
                r1 = PALA_NOTE("battery", PALA_U("millivolts", 24000 - k));
            else if (step[0] == 'i')
                r1 = PALA_INTERVENTION("service_port", (int)(k % 3), PALA_S("role", "technician"),
                                       PALA_U("session", k));
            else if (step[0] == 'c')
                r1 = PALA_CONFIG_CHANGED("speed_limit_mm_s", 250 + k, 300 + k);
            else if (step[0] == 'b') /* a name that is not one */
                r1 = PALA_NOTE("battery", PALA_I(k % 2 ? "Millivolts" : "9volts", 1));
            else if (step[0] == 'r')
                r1 = pala_log_config_replaced((const uint8_t *)"settings, replaced", 18);
            else
                return 2;
            done += r1 == PALA_OK;
            refused += r1 != PALA_OK;
        }
    }
    if (serve && rc == PALA_OK) {
        /* a receiver is on stdin; a console talks on the same line */
        pala_link link;
        int c;

        mlink.drop = getenv("PALA_LINK_DROP") ? strtol(getenv("PALA_LINK_DROP"), NULL, 0) : 0;
        pala_link_init(&link, mlink_write, NULL);
        puts("I (312) main_task: Calling app_main()");
        fflush(stdout);
        while ((c = getchar()) != EOF && flash_sim.power) {
            uint8_t byte = (uint8_t)c;

            pala_link_feed(&link, &byte, 1);
            if (c == '\n') {
                puts("W (4021) wifi: a line of the console, between two of ours");
                fflush(stdout);
            }
        }
    }
    pala_log_get_status(&st);
    printf("done %ld refused %ld units %ld power %d\n", done, refused, flash_sim.units_done,
           flash_sim.power);
    printf("status next %llu first %llu acked %d upto %llu retired %llu not_carried %lu "
           "lost %lu %lu %lu stopped %d\n", (unsigned long long)st.next_seq,
           (unsigned long long)st.first_seq, st.acked, (unsigned long long)st.acked_upto,
           (unsigned long long)st.retired_total, (unsigned long)st.not_carried_total,
           (unsigned long)st.lost_notes, (unsigned long)st.lost_decisions,
           (unsigned long)st.lost_other, st.stopped);
    nor_sim_save(&flash_sim, a[0]);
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
    if (argc == 9 && !strcmp(argv[1], "flash"))
        return cmd_flash(argv + 2);
    if (argc == 6 && !strcmp(argv[1], "flashexport"))
        return cmd_flashexport(argv + 2);
    if (argc == 10 && !strcmp(argv[1], "flashturn"))
        return cmd_flashturn(argv + 2);
    if (argc == 7 && !strcmp(argv[1], "flashturnexport"))
        return cmd_flashturnexport(argv + 2);
    if (argc == 9 && !strcmp(argv[1], "tworegions"))
        return cmd_tworegions(argv + 2);
    if (argc == 14 && !strcmp(argv[1], "mlog"))
        return cmd_mlog(argv + 2, 0);
    /* mlink: the same, and then the log is served to a receiver on stdin
     * and stdout until stdin ends */
    if (argc == 14 && !strcmp(argv[1], "mlink"))
        return cmd_mlog(argv + 2, 1);
    if (argc == 6 && !strcmp(argv[1], "log"))
        return cmd_log(argv[2], argv[3], argv[4], argv[5]);
    if (argc == 6 && !strcmp(argv[1], "machine"))
        return cmd_machine(argv[2], argv[3], argv[4], argv[5]);
    if (argc >= 2) {
        int rc = cmd_profile(argc, argv);
        if (rc >= 0)
            return rc;
    }
    fprintf(stderr, "usage: pala_tool sha256 HEX | encode k=v ... | chain PATH | rules |\n       verify FILE ANCHOR|- START|- | scan FILE\n");
    return 2;
}
