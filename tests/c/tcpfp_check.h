/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * Invariants of a clientfp_tcpfp_t result, shared by tests/c/tcpfp_driver.c and tests/fuzz/fuzz_tcpfp.c: aborts if
 * one is broken.
 */

#ifndef TCPFP_CHECK_H
#define TCPFP_CHECK_H

#include <stdlib.h>

#include "clientfp_tcpfp.h"


static void
tcpfp_check(int rc, const clientfp_tcpfp_t *fp)
{
    static const char  hex[] = "0123456789abcdef";

    size_t    i, us = 0;
    uint32_t  h;

    if (rc < CLIENTFP_TCPFP_OK || rc > CLIENTFP_TCPFP_ENOSYN || fp->len > CLIENTFP_TCPFP_MAX_LEN
        || fp->raw_len > CLIENTFP_TCPFP_MAX_RAW || fp->fastopen > 2 || fp->mss > 0xffff
        || (rc == CLIENTFP_TCPFP_OK) != (fp->len > 0))
    {
        abort();
    }

    if (rc != CLIENTFP_TCPFP_OK) {
        if (fp->raw_len || fp->mss || fp->fastopen) {
            abort();
        }
        return;
    }

    for (i = 0; i < fp->len; i++) {     /* safe for a header or a log line: [0-9a-f_] only */
        uint8_t ch = fp->fingerprint[i];
        us += ch == '_';
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || ch == '_')) {
            abort();
        }
    }

    for (i = 0; i < fp->raw_len; i++) { /* [0-9,:] only */
        uint8_t ch = fp->raw[i];
        if (!((ch >= '0' && ch <= '9') || ch == ',' || ch == ':')) {
            abort();
        }
    }

    if (us != 3 || fp->len < 15 || fp->fingerprint[fp->len - 9] != '_') {
        abort();
    }

    h = clientfp_tcpfp_murmur3_32(fp->raw, fp->raw_len, 0);

    for (i = 0; i < 8; i++) {           /* the last field is the hash of R */
        if (fp->fingerprint[fp->len - 8 + i] != (uint8_t) hex[(h >> (28 - 4 * i)) & 0xf]) {
            abort();
        }
    }
}

#endif /* TCPFP_CHECK_H */
