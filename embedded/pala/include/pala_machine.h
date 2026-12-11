/* SPDX-FileCopyrightText: Assault Consulting
 * SPDX-License-Identifier: Apache-2.0
 *
 * The machine profile of PALA-1: the numbers of its kinds and tags, and
 * a named value.
 *
 * docs/specs/pala-1/profiles/machine.md is the text; this header is its
 * numbers. Nothing here needs storage.
 */
#ifndef PALA_MACHINE_H
#define PALA_MACHINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* EVT_KIND values. 11 is shared with the inference profile. */
#define PALA_MCH_SEGMENT_CONTINUATION 11u
#define PALA_MCH_SOFTWARE_STATE       200u
#define PALA_MCH_SOFTWARE_CHANGED     201u
#define PALA_MCH_CONFIG_CHANGED       202u
#define PALA_MCH_INTERVENTION         203u
#define PALA_MCH_EXPORT_ACK           204u
#define PALA_MCH_NOTE                 205u
#define PALA_MCH_RETIRED              206u
#define PALA_MCH_CARRIED              207u
#define PALA_MCH_DECISION             300u /* in a SAFETY record */

/* Body tags. 0x0001 and 0x0004 are shared with the inference profile. */
#define PALA_MCH_T_KIND               0x0001u
#define PALA_MCH_T_DETAIL             0x0004u
#define PALA_MCH_T_NAME               0x0100u
#define PALA_MCH_T_VERSION            0x0101u
#define PALA_MCH_T_IMAGE_DIGEST       0x0102u
#define PALA_MCH_T_CONFIG_DIGEST      0x0103u
#define PALA_MCH_T_PREV_VERSION       0x0104u
#define PALA_MCH_T_PREV_IMAGE_DIGEST  0x0105u
#define PALA_MCH_T_PREV_CONFIG_DIGEST 0x0106u
#define PALA_MCH_T_AUTHORISED         0x0107u
#define PALA_MCH_T_FIELD              0x0108u
#define PALA_MCH_T_EXPORT_UPTO        0x0110u
#define PALA_MCH_T_EXPORT_HEAD        0x0111u
#define PALA_MCH_T_RECEIVER           0x0112u
#define PALA_MCH_T_RECEIVER_TIME_NS   0x0113u
#define PALA_MCH_T_RETIRED_FROM       0x0118u
#define PALA_MCH_T_RETIRED_TO         0x0119u
#define PALA_MCH_T_RETIRED_TOTAL      0x011Au
#define PALA_MCH_T_NOT_CARRIED_TOTAL  0x011Bu
#define PALA_MCH_T_ORIG_HEADER        0x0120u
#define PALA_MCH_T_ORIG_BODY          0x0121u

/* SHED_CLASS values of this profile. */
#define PALA_MCH_SHED_NOTE     1u
#define PALA_MCH_SHED_DECISION 2u
#define PALA_MCH_SHED_OTHER    3u

/* The types of a named value. There is no floating-point type: a
 * fraction is recorded in a smaller unit, named in the field's name. */
#define PALA_F_INT   1u /* i64 */
#define PALA_F_UINT  2u /* u64 */
#define PALA_F_BOOL  3u
#define PALA_F_TEXT  4u /* UTF-8, at most 120 bytes */
#define PALA_F_BYTES 5u /* at most 64 */

typedef struct {
    uint8_t type;
    const char *name; /* a-z, 0-9 and _, 1 to 31 bytes, e.g. "distance_mm" */
    int64_t i;        /* PALA_F_INT, PALA_F_BOOL */
    uint64_t u;       /* PALA_F_UINT */
    const void *p;    /* PALA_F_TEXT: a string; PALA_F_BYTES: n bytes */
    size_t n;
} pala_field;

#define PALA_I(name_, v) {PALA_F_INT, (name_), (int64_t)(v), 0, NULL, 0}
#define PALA_U(name_, v) {PALA_F_UINT, (name_), 0, (uint64_t)(v), NULL, 0}
#define PALA_B(name_, v) {PALA_F_BOOL, (name_), (v) ? 1 : 0, 0, NULL, 0}
#define PALA_S(name_, s) {PALA_F_TEXT, (name_), 0, 0, (s), 0}
#define PALA_X(name_, bytes, len) {PALA_F_BYTES, (name_), 0, 0, (bytes), (len)}

#ifdef __cplusplus
}
#endif

#endif
