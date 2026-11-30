/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 nginx-clientfp contributors
 *
 * JA4T, the TCP client fingerprint: the client's SYN -> fingerprint string.
 *
 * Pure C, no nginx or TLS-library dependency. Specification: doc/ja4t.md, conventions: decision 051, reference
 * implementation: tools/clientfp/fp/ja4t.py. Written from the specification; no code of FoxIO is used
 * (decision 049).
 */

#ifndef CLIENTFP_JA4T_H
#define CLIENTFP_JA4T_H

#include <stddef.h>
#include <stdint.h>


/* A TCP header has at most 40 bytes of options. */
#define CLIENTFP_JA4T_MAX_OPTIONS  40

/*
 * The longest fingerprint: window (5) _ kinds _ MSS (5) _ shift (3). Each kind takes at least one option byte, so
 * there are at most 40 kinds of at most 3 digits, with 39 dashes: 159. 5 + 1 + 159 + 1 + 5 + 1 + 3 = 175.
 */
#define CLIENTFP_JA4T_MAX_LEN      176

#define CLIENTFP_JA4T_OK           0
#define CLIENTFP_JA4T_ENOTCP       1   /* no IPv4 or IPv6 header followed by a whole TCP header */
#define CLIENTFP_JA4T_EINVAL       2   /* more than CLIENTFP_JA4T_MAX_OPTIONS option bytes */


/*
 * The fingerprint of a SYN as getsockopt(TCP_SAVED_SYN) returns it: the network header (IPv4, or IPv6 with its
 * extension headers), then the TCP header with its options. Bytes after the TCP header are ignored.
 *
 * out must hold CLIENTFP_JA4T_MAX_LEN bytes; on success *out_len is the length written (not NUL-terminated),
 * otherwise 0. Nothing is allocated.
 */
int clientfp_ja4t_from_syn(const uint8_t *syn, size_t len, uint8_t *out, size_t *out_len);

/* The fingerprint of a TCP header's Window field and option bytes (at most CLIENTFP_JA4T_MAX_OPTIONS). */
int clientfp_ja4t_from_tcp(uint16_t window, const uint8_t *opts, size_t len, uint8_t *out, size_t *out_len);

#endif /* CLIENTFP_JA4T_H */
