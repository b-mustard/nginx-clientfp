/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * Test driver for nginx_module/src/clientfp_ja4t.c.
 *
 * stdin: one case per line:
 *   "s <hex>"            a saved SYN (network header, TCP header): clientfp_ja4t_from_syn()
 *   "t <window> <hex>"   a Window field and option bytes (hex may be empty): clientfp_ja4t_from_tcp()
 * stdout: one line per case: "<status>\t<ja4t>" (empty unless status is 0).
 * Each input is copied to a buffer of its exact size, so that ASan and valgrind see any read past its end.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "clientfp_ja4t.h"


static int
unhex(const char *s, size_t n, uint8_t *out)
{
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t) v;
    }
    return 0;
}


int
main(void)
{
    static char  line[1 << 16];

    while (fgets(line, sizeof(line), stdin)) {
        char      *hex;
        unsigned   window = 0;
        size_t     n, len, i;
        uint8_t   *buf, out[CLIENTFP_JA4T_MAX_LEN];
        int        rc;

        line[strcspn(line, "\r\n")] = '\0';

        if (line[0] == 's' && line[1] == ' ') {
            hex = line + 2;

        } else if (line[0] == 't' && sscanf(line, "t %u", &window) == 1 && window <= 0xffff) {
            hex = strchr(line + 2, ' ');
            hex = hex ? hex + 1 : line + strlen(line);

        } else {
            fprintf(stderr, "bad input line\n");
            return 2;
        }

        n = strlen(hex);
        buf = malloc(n / 2 ? n / 2 : 1);

        if (buf == NULL || n % 2 || unhex(hex, n, buf) != 0) {
            fprintf(stderr, "bad input line\n");
            return 2;
        }

        if (line[0] == 's') {
            rc = clientfp_ja4t_from_syn(buf, n / 2, out, &len);
        } else {
            rc = clientfp_ja4t_from_tcp((uint16_t) window, buf, n / 2, out, &len);
        }

        if (len > CLIENTFP_JA4T_MAX_LEN || (rc != CLIENTFP_JA4T_OK) != (len == 0)) {
            fprintf(stderr, "invariant broken: len=%zu rc=%d\n", len, rc);
            abort();
        }

        for (i = 0; i < len; i++) {     /* safe for a header or a log line: [0-9_-] only */
            if (!((out[i] >= '0' && out[i] <= '9') || out[i] == '_' || out[i] == '-')) {
                abort();
            }
        }

        printf("%d\t%.*s\n", rc, (int) len, (const char *) out);
        free(buf);
    }

    return 0;
}
