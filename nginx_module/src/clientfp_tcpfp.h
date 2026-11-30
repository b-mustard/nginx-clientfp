/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * TCPFP, ntop's nDPI TCP fingerprint: the client's SYN -> fingerprint, raw options string, MSS and TCP Fast Open
 * state.
 *
 * Pure C, no nginx or TLS-library dependency. Specification: doc/nDPI_TCP_fingerprint.md (draft 0.5, ntop,
 * CC BY 4.0), notes: doc/tcpfp_sig.md, decision 053, reference implementation: tools/clientfp/fp/tcpfp.py. Written
 * from the text of the draft; no nDPI code is used.
 */

#ifndef CLIENTFP_TCPFP_H
#define CLIENTFP_TCPFP_H

#include <stddef.h>
#include <stdint.h>


/* The longest fingerprint: 4079_255_65535_ and 8 hex digits (flags 4079: every bit but ACK). */
#define CLIENTFP_TCPFP_MAX_LEN     23

/* The longest raw options string R, from 40 option bytes (draft section 6.4, note 8; clientfp_tcpfp.c). */
#define CLIENTFP_TCPFP_MAX_RAW     155

#define CLIENTFP_TCPFP_OK          0
#define CLIENTFP_TCPFP_ENOTCP      1   /* no IPv4 or IPv6 header followed by a whole TCP header */
#define CLIENTFP_TCPFP_ENOSYN      2   /* the segment is not a SYN without ACK */
#define CLIENTFP_TCPFP_EOVERFLOW   3   /* R longer than CLIENTFP_TCPFP_MAX_RAW: cannot happen, tests check it */


typedef struct {
    size_t     len;                             /* 0 unless the status is CLIENTFP_TCPFP_OK */
    uint8_t    fingerprint[CLIENTFP_TCPFP_MAX_LEN];
    size_t     raw_len;                         /* R may be empty */
    uint8_t    raw[CLIENTFP_TCPFP_MAX_RAW];
    unsigned   mss;                             /* tcp_mss: 0 without a well-formed MSS option */
    unsigned   fastopen;                        /* tcp_fastopen: 0 none, 1 cookie request, 2 cookie */
} clientfp_tcpfp_t;


/*
 * The TCPFP of a SYN as getsockopt(TCP_SAVED_SYN) returns it: the network header (IPv4, or IPv6 with its extension
 * headers), then the TCP header with its options. Bytes after the TCP header are ignored. The TTL comes from the
 * network header. On error, every field of *fp is 0. Nothing is allocated.
 */
int clientfp_tcpfp_from_syn(const uint8_t *syn, size_t len, clientfp_tcpfp_t *fp);

/* The TCPFP of a TCP header (options included) that arrived with this TTL or hop limit (0 to 255). */
int clientfp_tcpfp_from_tcp(unsigned ttl, const uint8_t *tcp, size_t len, clientfp_tcpfp_t *fp);

/* MurmurHash3_x86_32; blocks are read little-endian on every host. */
uint32_t clientfp_tcpfp_murmur3_32(const uint8_t *data, size_t len, uint32_t seed);

#endif /* CLIENTFP_TCPFP_H */
