/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * libFuzzer target: arbitrary bytes for the JA4T core. The first byte picks the entry point: even, the rest is a
 * saved SYN for clientfp_ja4t_from_syn(); odd, the next two bytes are the window and the rest are option bytes
 * for clientfp_ja4t_from_tcp().
 */

#include <stdlib.h>
#include <string.h>

#include "clientfp_ja4t.h"


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t  out[CLIENTFP_JA4T_MAX_LEN], *buf;
    size_t   len, n, i;
    int      rc;

    if (size < 1 || ((data[0] & 1) && size < 3)) {
        return 0;
    }

    /* copied so that ASan sees the exact bounds */
    n = (data[0] & 1) ? size - 3 : size - 1;
    buf = malloc(n ? n : 1);
    memcpy(buf, data + size - n, n);

    if (data[0] & 1) {
        rc = clientfp_ja4t_from_tcp((uint16_t) (data[1] << 8 | data[2]), buf, n, out, &len);

        if ((n > CLIENTFP_JA4T_MAX_OPTIONS) != (rc == CLIENTFP_JA4T_EINVAL)) {
            abort();
        }

    } else {
        rc = clientfp_ja4t_from_syn(buf, n, out, &len);
    }

    if (len > CLIENTFP_JA4T_MAX_LEN || (rc != CLIENTFP_JA4T_OK) != (len == 0)) {
        abort();
    }

    for (i = 0; i < len; i++) {         /* safe for a header or a log line: [0-9_-] only */
        if (!((out[i] >= '0' && out[i] <= '9') || out[i] == '_' || out[i] == '-')) {
            abort();
        }
    }

    free(buf);
    return 0;
}
