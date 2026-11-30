/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * libFuzzer target: arbitrary bytes for the TCPFP core. The first byte picks the entry point: even, the rest is a
 * saved SYN for clientfp_tcpfp_from_syn(); odd, the next byte is the TTL and the rest is a TCP header for
 * clientfp_tcpfp_from_tcp(). tests/c/tcpfp_check.h checks the result.
 */

#include <stdlib.h>
#include <string.h>

#include "clientfp_tcpfp.h"
#include "../c/tcpfp_check.h"


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t           *buf;
    size_t             n;
    int                rc;
    clientfp_tcpfp_t   fp;

    if (size < 1 || ((data[0] & 1) && size < 2)) {
        return 0;
    }

    /* copied so that ASan sees the exact bounds */
    n = (data[0] & 1) ? size - 2 : size - 1;
    buf = malloc(n ? n : 1);
    memcpy(buf, data + size - n, n);

    if (data[0] & 1) {
        rc = clientfp_tcpfp_from_tcp(data[1], buf, n, &fp);
    } else {
        rc = clientfp_tcpfp_from_syn(buf, n, &fp);
    }

    tcpfp_check(rc, &fp);

    free(buf);
    return 0;
}
