/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * TCPFP, ntop's nDPI TCP fingerprint (doc/nDPI_TCP_fingerprint.md, draft 0.5; decision 053):
 *
 *   flags _ ttl _ window _ hash        for example 2_64_64240_789c1d1f
 *
 * - flags: the 12 bits after the data offset, decimal. Only a SYN without ACK has a TCPFP.
 * - ttl: the IPv4 TTL or IPv6 hop limit rounded up to 32, 64, 128, 192 or 255.
 * - window: the Window field, decimal.
 * - hash: MurmurHash3_x86_32, seed 0, of the text of R, 8 lowercase hex digits.
 *
 * R has one token per option in packet order, joined with ',': the decimal kind, then ':' and the decimal value of
 * each value octet that the value policy keeps (draft section 7). EOL ends the list; a missing length octet or a
 * length of 0 ends it after the kind. TCP Fast Open (kind 34, or 253/254 with experiment ID F989) leaves no token,
 * and the NOPs on each side of it go too. The pass also gives the MSS of the last well-formed MSS option and the
 * TCP Fast Open state.
 *
 * Length of R: a NOP or EOL octet gives 2 characters with its comma. An option of L octets gives at most its kind
 * (3) and 4 characters per value octet after the kind and length, 4L - 5, and a comma: less than 4 per octet. A kind
 * without its length octet, at the end, gives 4 for 1 octet. From 40 octets, R is therefore at most 4 * 40 - 4 - 1
 * = 155 characters: one option of an unknown kind of 3 digits with 38 value octets of 3 digits. The writer checks
 * the bound anyway.
 */

#include "clientfp_tcpfp.h"


#define TCPOPT_EOL          0
#define TCPOPT_NOP          1
#define TCPOPT_MSS          2
#define TCPOPT_TIMESTAMPS   8
#define TCPOPT_MD5          19
#define TCPOPT_AO           29
#define TCPOPT_MPTCP        30
#define TCPOPT_TFO          34

#define TCP_FLAG_SYN        0x002
#define TCP_FLAG_ACK        0x010

#define IPPROTO_TCP_        6

#define VALUE_DROP          (-1)     /* value policy: the option leaves no token */
#define VALUE_ALL           255      /* value policy: keep every value octet */

#define NO_NOP_RUN          ((size_t) -1)


typedef struct {
    clientfp_tcpfp_t  *fp;
    int                overflow;
} raw_writer_t;


static void
raw_put(raw_writer_t *w, uint8_t ch)
{
    if (w->fp->raw_len >= CLIENTFP_TCPFP_MAX_RAW) {
        w->overflow = 1;
        return;
    }

    w->fp->raw[w->fp->raw_len++] = ch;
}


static void
raw_put_uint(raw_writer_t *w, unsigned v)        /* v <= 255 */
{
    if (v >= 100) {
        raw_put(w, (uint8_t) ('0' + v / 100));
    }

    if (v >= 10) {
        raw_put(w, (uint8_t) ('0' + v / 10 % 10));
    }

    raw_put(w, (uint8_t) ('0' + v % 10));
}


static void
raw_token(raw_writer_t *w, unsigned kind)
{
    if (w->fp->raw_len > 0) {
        raw_put(w, ',');
    }

    raw_put_uint(w, kind);
}


/* The number of value octets to keep for the option of this kind at o[i], or VALUE_DROP (draft section 7). */
static int
value_len(unsigned kind, const uint8_t *o, size_t n, size_t i)
{
    switch (kind) {

    case TCPOPT_MSS:
    case TCPOPT_TIMESTAMPS:
    case TCPOPT_MD5:
    case TCPOPT_AO:
        return 0;

    case TCPOPT_MPTCP:
        if (i + 2 >= n) {
            return 0;
        }

        return (o[i + 2] >> 4) == 0 ? 2 : 1;        /* MP_CAPABLE: subtype/version and flags; else subtype */

    case TCPOPT_TFO:
        return VALUE_DROP;

    case 253:
    case 254:                                       /* RFC 6994: keep the experiment ID */
        if (i + 3 >= n) {
            return 0;
        }

        return (o[i + 2] == 0xf9 && o[i + 3] == 0x89) ? VALUE_DROP : 2;

    default:
        return VALUE_ALL;
    }
}


static void
parse_options(const uint8_t *o, size_t n, raw_writer_t *w)
{
    int        keep, after_drop = 0;
    size_t     i = 0, j, end, olen, nop_run = NO_NOP_RUN;
    unsigned   kind, empty, state;

    while (i < n) {
        kind = o[i];

        if (kind == TCPOPT_NOP) {
            if (!after_drop) {
                if (nop_run == NO_NOP_RUN) {
                    nop_run = w->fp->raw_len;       /* R as it was before the run */
                }

                raw_token(w, TCPOPT_NOP);
            }

            i++;
            continue;
        }

        keep = (kind == TCPOPT_EOL) ? 0 : value_len(kind, o, n, i);

        if (keep == VALUE_DROP && nop_run != NO_NOP_RUN) {
            w->fp->raw_len = nop_run;               /* the NOPs right before a dropped option */
        }

        after_drop = (keep == VALUE_DROP);
        nop_run = NO_NOP_RUN;

        if (kind == TCPOPT_EOL) {
            raw_token(w, TCPOPT_EOL);
            break;
        }

        if (keep != VALUE_DROP) {
            raw_token(w, kind);
        }

        if (n - i < 2) {
            break;                                  /* no length octet */
        }

        olen = o[i + 1];

        if (olen == 0) {
            break;
        }

        if (kind == TCPOPT_MSS && olen == 4 && n - i >= 4) {
            w->fp->mss = (unsigned) o[i + 2] << 8 | o[i + 3];
        }

        if (keep == VALUE_DROP) {
            empty = (kind == TCPOPT_TFO) ? 2 : 4;   /* kind and length, plus the experiment ID for 253/254 */
            state = (olen > empty) ? 2 : 1;

            if (state > w->fp->fastopen) {
                w->fp->fastopen = state;
            }
        }

        if (olen > 2 && keep > 0) {
            end = i + olen;

            if (end > n) {
                end = n;
            }

            if (end > i + 2 + (size_t) keep) {
                end = i + 2 + (size_t) keep;
            }

            for (j = i + 2; j < end; j++) {
                raw_put(w, ':');
                raw_put_uint(w, o[j]);
            }
        }

        i += olen;                                  /* i < 40 and olen < 256: no overflow, no wrap */
    }
}


static uint32_t
rotl32(uint32_t x, unsigned r)
{
    return (x << r) | (x >> (32 - r));
}


uint32_t
clientfp_tcpfp_murmur3_32(const uint8_t *data, size_t len, uint32_t seed)
{
    const uint32_t  c1 = 0xcc9e2d51, c2 = 0x1b873593;
    uint32_t        h = seed, k;
    size_t          i, full = len - len % 4;

    for (i = 0; i < full; i += 4) {
        k = (uint32_t) data[i] | (uint32_t) data[i + 1] << 8 | (uint32_t) data[i + 2] << 16
            | (uint32_t) data[i + 3] << 24;
        k *= c1;
        k = rotl32(k, 15);
        k *= c2;
        h ^= k;
        h = rotl32(h, 13);
        h = h * 5 + 0xe6546b64;
    }

    if (len % 4) {
        k = 0;

        if (len % 4 == 3) {
            k ^= (uint32_t) data[full + 2] << 16;
        }

        if (len % 4 >= 2) {
            k ^= (uint32_t) data[full + 1] << 8;
        }

        k ^= data[full];
        k *= c1;
        k = rotl32(k, 15);
        k *= c2;
        h ^= k;
    }

    h ^= (uint32_t) len;
    h ^= h >> 16;
    h *= 0x85ebca6b;
    h ^= h >> 13;
    h *= 0xc2b2ae35;
    h ^= h >> 16;

    return h;
}


static uint8_t *
put_uint(uint8_t *p, unsigned v)
{
    uint8_t   tmp[10];
    unsigned  n = 0;

    do {
        tmp[n++] = (uint8_t) ('0' + v % 10);
        v /= 10;
    } while (v);

    while (n) {
        *p++ = tmp[--n];
    }

    return p;
}


static void
clear(clientfp_tcpfp_t *fp)
{
    fp->len = 0;
    fp->raw_len = 0;
    fp->mss = 0;
    fp->fastopen = 0;
}


int
clientfp_tcpfp_from_tcp(unsigned ttl, const uint8_t *tcp, size_t len, clientfp_tcpfp_t *fp)
{
    static const uint8_t  hex[] = "0123456789abcdef";

    int           shift;
    size_t        doff;
    uint8_t      *p;
    uint32_t      h;
    unsigned      flags, window, bucket;
    raw_writer_t  w;

    clear(fp);

    if (len < 20) {
        return CLIENTFP_TCPFP_ENOTCP;
    }

    doff = (size_t) (tcp[12] >> 4) * 4;

    if (doff < 20 || doff > len) {
        return CLIENTFP_TCPFP_ENOTCP;
    }

    flags = ((unsigned) tcp[12] << 8 | tcp[13]) & 0x0fff;

    if (!(flags & TCP_FLAG_SYN) || (flags & TCP_FLAG_ACK)) {
        return CLIENTFP_TCPFP_ENOSYN;
    }

    window = (unsigned) tcp[14] << 8 | tcp[15];

    w.fp = fp;
    w.overflow = 0;
    parse_options(tcp + 20, doff - 20, &w);

    if (w.overflow) {
        clear(fp);
        return CLIENTFP_TCPFP_EOVERFLOW;
    }

    bucket = ttl <= 32 ? 32 : ttl <= 64 ? 64 : ttl <= 128 ? 128 : ttl <= 192 ? 192 : 255;
    h = clientfp_tcpfp_murmur3_32(fp->raw, fp->raw_len, 0);

    p = fp->fingerprint;
    p = put_uint(p, flags);
    *p++ = '_';
    p = put_uint(p, bucket);
    *p++ = '_';
    p = put_uint(p, window);
    *p++ = '_';

    for (shift = 28; shift >= 0; shift -= 4) {
        *p++ = hex[(h >> shift) & 0xf];
    }

    fp->len = (size_t) (p - fp->fingerprint);

    return CLIENTFP_TCPFP_OK;
}


int
clientfp_tcpfp_from_syn(const uint8_t *syn, size_t len, clientfp_tcpfp_t *fp)
{
    size_t    off, size;
    unsigned  next, ttl;

    clear(fp);

    if (len < 1) {
        return CLIENTFP_TCPFP_ENOTCP;
    }

    switch (syn[0] >> 4) {

    case 4:
        off = (size_t) (syn[0] & 0x0f) * 4;

        if (off < 20 || len < off || syn[9] != IPPROTO_TCP_) {
            return CLIENTFP_TCPFP_ENOTCP;
        }

        ttl = syn[8];
        break;

    case 6:
        if (len < 40) {
            return CLIENTFP_TCPFP_ENOTCP;
        }

        ttl = syn[7];
        next = syn[6];
        off = 40;

        while (next != IPPROTO_TCP_) {

            if (len - off < 2) {
                return CLIENTFP_TCPFP_ENOTCP;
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
                return CLIENTFP_TCPFP_ENOTCP;
            }

            if (size > len - off) {
                return CLIENTFP_TCPFP_ENOTCP;
            }

            next = syn[off];
            off += size;
        }

        break;

    default:
        return CLIENTFP_TCPFP_ENOTCP;
    }

    return clientfp_tcpfp_from_tcp(ttl, syn + off, len - off, fp);
}
