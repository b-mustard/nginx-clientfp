/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * JA4T, the TCP client fingerprint (doc/ja4t.md, decision 051):
 *
 *   window _ kinds _ mss _ shift        for example 64240_2-1-3-1-1-4_1460_8
 *
 * - window: the Window field of the SYN's TCP header.
 * - kinds: the kind of each option in packet order, joined with '-'; "00" without options. EOL (0) and NOP (1)
 *   are one byte and the parsing continues after them. Any other option needs a length byte; a missing length
 *   byte, a length below 2 or an option past the end of the options ends the list, with that kind listed last.
 * - mss: from the last option of kind 2 with length 4, at least two digits; "00" without one.
 * - shift: from the last option of kind 3 with length 3, as sent ("0" for 0); "00" without one.
 */

#include "clientfp_ja4t.h"


#define TCPOPT_EOL      0
#define TCPOPT_NOP      1
#define TCPOPT_MSS      2
#define TCPOPT_WSCALE   3

#define IPPROTO_TCP_    6


static uint8_t *
put_uint(uint8_t *p, unsigned v, unsigned min_digits)
{
    uint8_t   tmp[10];
    unsigned  n = 0;

    do {
        tmp[n++] = (uint8_t) ('0' + v % 10);
        v /= 10;
    } while (v);

    while (n < min_digits) {
        tmp[n++] = '0';
    }

    while (n) {
        *p++ = tmp[--n];
    }

    return p;
}


int
clientfp_ja4t_from_tcp(uint16_t window, const uint8_t *opts, size_t len, uint8_t *out, size_t *out_len)
{
    uint8_t   *p = out;
    size_t     i = 0, olen;
    unsigned   kind, nkinds = 0;
    long       mss = -1, shift = -1;

    *out_len = 0;

    if (len > CLIENTFP_JA4T_MAX_OPTIONS) {
        return CLIENTFP_JA4T_EINVAL;
    }

    p = put_uint(p, window, 1);
    *p++ = '_';

    while (i < len) {
        kind = opts[i];

        if (nkinds++) {
            *p++ = '-';
        }

        p = put_uint(p, kind, 1);

        if (kind == TCPOPT_EOL || kind == TCPOPT_NOP) {
            i++;
            continue;
        }

        if (len - i < 2) {
            break;                                  /* no length byte */
        }

        olen = opts[i + 1];

        if (olen < 2 || olen > len - i) {
            break;                                  /* malformed: the list ends with this kind */
        }

        if (kind == TCPOPT_MSS && olen == 4) {
            mss = (long) opts[i + 2] << 8 | opts[i + 3];

        } else if (kind == TCPOPT_WSCALE && olen == 3) {
            shift = opts[i + 2];
        }

        i += olen;
    }

    if (nkinds == 0) {
        *p++ = '0';
        *p++ = '0';
    }

    *p++ = '_';

    if (mss >= 0) {
        p = put_uint(p, (unsigned) mss, 2);

    } else {
        *p++ = '0';
        *p++ = '0';
    }

    *p++ = '_';

    if (shift >= 0) {
        p = put_uint(p, (unsigned) shift, 1);

    } else {
        *p++ = '0';
        *p++ = '0';
    }

    *out_len = (size_t) (p - out);

    return CLIENTFP_JA4T_OK;
}


int
clientfp_ja4t_from_syn(const uint8_t *syn, size_t len, uint8_t *out, size_t *out_len)
{
    size_t    off, size, doff;
    unsigned  next;

    *out_len = 0;

    if (len < 1) {
        return CLIENTFP_JA4T_ENOTCP;
    }

    switch (syn[0] >> 4) {

    case 4:
        off = (size_t) (syn[0] & 0x0f) * 4;

        if (off < 20 || len < off || syn[9] != IPPROTO_TCP_) {
            return CLIENTFP_JA4T_ENOTCP;
        }

        break;

    case 6:
        if (len < 40) {
            return CLIENTFP_JA4T_ENOTCP;
        }

        next = syn[6];
        off = 40;

        while (next != IPPROTO_TCP_) {

            if (len - off < 2) {
                return CLIENTFP_JA4T_ENOTCP;
            }

            switch (next) {

            case 0:      /* hop-by-hop options */
            case 43:     /* routing */
            case 60:     /* destination options */
            case 135:    /* mobility */
            case 139:    /* HIP */
            case 140:    /* shim6 */
            case 253:    /* experiments */
            case 254:
                size = ((size_t) syn[off + 1] + 1) * 8;
                break;

            case 44:     /* fragment */
                size = 8;
                break;

            case 51:     /* authentication header */
                size = ((size_t) syn[off + 1] + 2) * 4;
                break;

            default:
                return CLIENTFP_JA4T_ENOTCP;
            }

            if (size > len - off) {
                return CLIENTFP_JA4T_ENOTCP;
            }

            next = syn[off];
            off += size;
        }

        break;

    default:
        return CLIENTFP_JA4T_ENOTCP;
    }

    if (len - off < 20) {
        return CLIENTFP_JA4T_ENOTCP;
    }

    doff = (size_t) (syn[off + 12] >> 4) * 4;

    if (doff < 20 || doff > len - off) {
        return CLIENTFP_JA4T_ENOTCP;
    }

    return clientfp_ja4t_from_tcp((uint16_t) (syn[off + 14] << 8 | syn[off + 15]), syn + off + 20, doff - 20,
                                  out, out_len);
}
