/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * Test driver for nginx_module/src/clientfp_tcpfp.c.
 *
 * stdin: one case per line:
 *   "s <hex>"          a saved SYN (network header, TCP header): clientfp_tcpfp_from_syn()
 *   "t <ttl> <hex>"    a TTL and a TCP header with its options: clientfp_tcpfp_from_tcp()
 *   "m <seed> <hex>"   clientfp_tcpfp_murmur3_32() of the bytes (hex may be empty)
 * stdout: one line per case: "<status>\t<fingerprint>\t<raw>\t<mss>\t<fastopen>", or the hash as 8 hex digits.
 * Each input is copied to a buffer of its exact size, so that ASan and valgrind see any read past its end.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "clientfp_tcpfp.h"
#include "tcpfp_check.h"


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
        char              *hex;
        unsigned long      arg = 0;
        size_t             n;
        uint8_t           *buf;
        int                rc;
        clientfp_tcpfp_t   fp;

        line[strcspn(line, "\r\n")] = '\0';

        if (line[0] == 's' && line[1] == ' ') {
            hex = line + 2;

        } else if ((line[0] == 't' || line[0] == 'm') && line[1] == ' ' && sscanf(line + 2, "%lu", &arg) == 1
                   && arg <= (line[0] == 't' ? 255UL : 0xffffffffUL))
        {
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

        if (line[0] == 'm') {
            printf("%08x\n", (unsigned) clientfp_tcpfp_murmur3_32(buf, n / 2, (uint32_t) arg));
            free(buf);
            continue;
        }

        if (line[0] == 's') {
            rc = clientfp_tcpfp_from_syn(buf, n / 2, &fp);
        } else {
            rc = clientfp_tcpfp_from_tcp((unsigned) arg, buf, n / 2, &fp);
        }

        tcpfp_check(rc, &fp);

        printf("%d\t%.*s\t%.*s\t%u\t%u\n", rc, (int) fp.len, (const char *) fp.fingerprint, (int) fp.raw_len,
               (const char *) fp.raw, fp.mss, fp.fastopen);
        free(buf);
    }

    return 0;
}
