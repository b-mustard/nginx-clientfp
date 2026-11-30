# JA4T (TCP client) fingerprint: technical specification

Sources, read on 2026-11-30:
- FoxIO blog post "JA4T: TCP Fingerprinting", John Althouse, 2024-04-23:
  <https://foxio.io/blog/ja4t-tcp-fingerprinting>. It defines JA4T with a diagram and examples.
- FoxIO's JA4+ repository, commit `aaf2113` of 2026-11-25: <https://github.com/FoxIO-LLC/ja4>. We used:
  - `technical_details/JA4T.png`, the same diagram as in the blog post;
  - `ja4plus-mapping.csv`, FoxIO's table of known fingerprints;
  - two implementations: the Zeek script `zeek/scripts/fingerprints/ja4t/main.zeek` and the Wireshark plugin
    `wireshark/source/packet-ja4.c`.

FoxIO publishes no written JA4T specification. This document describes the method in our own words. It copies no
text, picture or code from FoxIO (decision 049). The fingerprint values in section 5 are published values, quoted as
test data.

JA4T is a passive fingerprint of the TCP stack of a client. It uses four values from the first packet of the
connection, the SYN: the window size, the list of TCP options, the maximum segment size and the window scale. The
operating system sets these values, and the network path can change some of them. Thus JA4T identifies the
operating system or device, and it can show a tunnel, a VPN or a proxy between the client and the server.

---

## License and patent status: read this before implementing

- FoxIO says that JA4T, JA4TS and JA4TScan are part of JA4+, are "patent-pending" and are licensed under the
  FoxIO License 1.1 (`LICENSE` and `License FAQ.md` in the repository). This is different from JA4, the TLS client
  fingerprint: JA4 is BSD-3-Clause, and FoxIO says it has no patent claims on JA4 (see `ja4_sig.md`).
- The FoxIO License 1.1 gives a copyright license and a patent license only for non-commercial purposes. Internal
  business use counts as non-commercial if the user does not monetize the software directly. A hosted or managed
  service for others does not count, and a use that gets fees, directly or indirectly, does not count. Commercial
  use needs an OEM license from FoxIO.
- FoxIO's License FAQ permits the combination of FoxIO-licensed JA4+ code with software under a permissive license
  such as BSD. The JA4+ part keeps the FoxIO License, and the `LICENSE` file or a `NOTICE` file must include and
  identify it. nginx-clientfp does not use this possibility: see the next point.
- nginx-clientfp is BSD-2-Clause (decision 043), and it copies no code under the FoxIO License 1.1 (decision 049):
  not the Zeek script, not the Wireshark plugin and no other JA4+ implementation. It does not translate or adapt
  their code either. Write a JA4T implementation from this document, so that the code of the project stays free of
  FoxIO's copyright.
- FoxIO's patent claim does not stop the project from implementing JA4T (decision 050). Software patents are not
  permitted where the maintainer lives, and it is doubtful that a way to list TCP option numbers in their order can
  be patented at all. This decision is based on the maintainer's jurisdiction: users and redistributors in other
  countries must check the situation there.
- This section gives FoxIO's statements and the decisions of the project. It is not legal advice.

This document itself is our own text, under the license of the project. It describes the behavior of FoxIO's
implementations in our own words and contains none of their code.

## 1. Format

```
JA4T = a_b_c_d
```

Example: `64240_2-1-3-1-1-4_1460_8` (Windows 10).

| Part | Value | Source in the SYN | Value if not present |
|---|---|---|---|
| `a` | TCP window size | the 16-bit Window field of the TCP header | (always present) |
| `b` | TCP option kinds | the kind byte of each option, in packet order, joined with `-` | `00` (no options) |
| `c` | Maximum segment size (MSS) | the value of option kind 2 | `00` |
| `d` | Window scale | the shift count of option kind 3 | `00` |

The parts are decimal numbers, joined with `_`. JA4T has no hash: all four parts can be read directly. Section 3
gives the cases that FoxIO's sources handle in different ways.

## 2. The parts

### 2.1 `a`: window size

The raw Window field of the TCP header of the SYN, 0 to 65535. The window scale does not apply to it: a SYN window
is never scaled (RFC 7323), and part `d` gives the scale. In the blog's example, a window of 64240 with a scale of 8
gives a real window of 64240 × 2⁸ = 16445440 bytes after the handshake.

### 2.2 `b`: option kinds

The kind of each TCP option, in the order of the packet. NOP and EOL entries stay in the list, and a kind that
occurs two times is listed two times. The common kinds in a SYN:

| Kind | Length (bytes) | Option |
|---|---|---|
| 0 | 1 | End of Option List (EOL) |
| 1 | 1 | No-Operation (NOP) |
| 2 | 4 | Maximum Segment Size |
| 3 | 3 | Window Scale |
| 4 | 2 | SACK Permitted |
| 8 | 10 | Timestamps |

Other kinds go up to 254 (IANA registry: <https://www.iana.org/assignments/tcp-parameters/tcp-parameters.xhtml>),
for example 30 (Multipath TCP) and 34 (TCP Fast Open). They go into `b` with their kind number, the same as the
common kinds.

The length of the options area must be a multiple of 4 bytes. Each TCP stack uses NOP and EOL bytes in its own way
to get this length, so the padding helps to identify the stack. Examples from the blog post:
- Linux and Android: `2-4-8-1-3`.
- Windows: `2-1-3-1-1-4`. Windows sends no timestamps (kind 8).
- macOS and iOS: `2-1-3-1-1-8-4-0-0`. The list ends with two EOL bytes. Other systems use NOP bytes for padding.

### 2.3 `c`: maximum segment size

The largest TCP payload that the client accepts in one segment. A client calculates it from the MTU of its
interface: Ethernet (1500) − IPv4 header (20) − TCP header (20) = 1460, the most common value. A lower value shows
overhead on the path: a tunnel, a VPN, PPPoE or the network of a mobile carrier. The client can set the lower value,
or a router on the path can change the value in the SYN (MSS clamping). Values from the blog post: WireGuard 1380,
OpenVPN 1326, mobile carriers 1348 to 1420 (section 5.2). Jumbo frames give higher values, for example 8961 inside
AWS.

### 2.4 `d`: window scale

The shift count of the Window Scale option (kind 3), 0 to 14. The real window after the handshake is the window
size × 2^shift.

## 3. Cases that the sources handle in different ways

The blog post defines JA4T only with the diagram and examples. For the cases that it does not show, the table gives
the behavior of FoxIO's two implementations.

| Case | Blog post and `ja4plus-mapping.csv` | Wireshark plugin | Zeek script |
|---|---|---|---|
| No TCP options | not shown | `00` | `00` |
| No MSS option | not shown | `00` | `00` |
| No Window Scale option | `00`: Nmap `1024_2_1460_00`, `5744_2_1436_00` | `00` | `00` |
| Window Scale option with shift 0 | `0` (1) | `00` | `00` |
| EOL (kind 0) and the bytes after it | each EOL byte is listed | listed (2) | stops at the first EOL, not listed |
| MSS from 1 to 9 | not shown | two digits, for example `05` | two digits |
| Window size 0 | not shown | `0` | no JA4T |

(1) In the blog's JA4TS and JA4TScan values, which have the same parts `a` to `d`: for example the JA4TS
`14600_2-1-3-4-0-0_1460_0` and the JA4TScan `7168_2-3-0_1460_0_...`. FoxIO's JA4T column has no SYN with shift 0.

(2) The plugin lists the kind of each option that the Wireshark TCP dissector shows, EOL included.

Thus the iOS SYN gives `65535_2-1-3-1-1-8-4-0-0_1460_6` in the blog post, in FoxIO's table and in Wireshark, but
`65535_2-1-3-1-1-8-4_1460_6` in Zeek.

No source defines malformed options: an option length of 0 or 1, or an option that goes past the end of the TCP
header. The Linux kernel accepts SYNs with such options and saves them as sent (decision 051).

nginx-clientfp follows the blog post and FoxIO's table (decision 051):
- A Window Scale option with shift 0 gives `0`; a missing one gives `00`.
- EOL is a one-byte option, the same as NOP: each EOL byte is listed, and the parsing continues after it.
- A malformed option ends the list: its kind is the last one listed. The MSS and the window scale come only from an
  option of the correct length (4 and 3 bytes). If an option occurs more than once, the last one counts.
- The MSS has at least two digits, as in both implementations. A window size of 0 gives `0`.

## 4. Which packet, and from which peer

- JA4T comes from the client's SYN: the first packet of the connection, with SYN set and ACK not set. Zeek uses only
  the first SYN of a connection. A retransmitted SYN normally has the same values.
- A server sees the SYN of the nearest TCP peer. If a proxy, a load balancer, a CDN or a relay is between the client
  and the server, JA4T describes that peer and not the client. In the blog post, an iPhone behind iCloud Private
  Relay gives a fully different JA4T (section 5.2).
- JA4T does not depend on TLS or HTTP. A client stack on one network path gives the same JA4T on each connection,
  so JA4T is most useful together with JA4, TLSFP and the HTTP/2 fingerprint. In the blog post, a scanner has an
  unusual JA4T, and FoxIO combines it with the JA4 and JA4H of the scanner to make blocking rules.

## 5. Published values (test data, not checked again)

### 5.1 Systems (blog post)

| System | JA4T |
|---|---|
| Windows 10 | `64240_2-1-3-1-1-4_1460_8` |
| Ubuntu 22.04 on Windows 10 WSL | `64240_2-4-8-1-3_1460_7` |
| AWS Windows Server 2022 | `62727_2-1-3-1-1-4_1460_8` |
| AWS Unix | `62727_2-4-8-1-3_1460_7` |
| AWS Unix, internal network | `62727_2-4-8-1-3_8961_7` |
| Android 12 | `42600_2-4-8-1-3_1460_12` |
| Android 13 | `65535_2-4-8-1-3_1460_9` |
| macOS and iOS, all versions | `65535_2-1-3-1-1-8-4-0-0_1460_6` |

### 5.2 VPNs, proxies and mobile carriers (blog post)

| Client | Path | JA4T |
|---|---|---|
| Windows 10 | direct | `64240_2-1-3-1-1-4_1460_8` |
| Windows 10 | OpenVPN | `64240_2-1-3-1-1-4_1326_8` |
| Windows 10 | WireGuard | `64860_2-1-3-1-1-4_1380_8` |
| iPhone | direct (Wi-Fi) | `65535_2-1-3-1-1-8-4-0-0_1460_6` |
| iPhone | OpenVPN | `65535_2-1-3-1-1-8-4-0-0_1326_6` |
| iPhone | iCloud Private Relay | `64240_2-4-8-1-3_1380_13` |
| iPhone | Verizon | `65535_2-1-3-1-1-8-4-0-0_1388_6` |
| iPhone | T-Mobile | `65535_2-1-3-1-1-8-4-0-0_1360_6` |
| Android 12 | Bell Canada | `42600_2-4-8-1-3_1420_12` |
| Android 12 | Google Fi | `42600_2-4-8-1-3_1348_12` |
| Android 13 | Videotron | `65535_2-4-8-1-3_1400_9` |

### 5.3 Measured on the development host

A Linux 6.8 client on the loopback interface, read on the server side with `TCP_SAVED_SYN` (section 7), on
2026-11-30:

| Address | JA4T |
|---|---|
| `127.0.0.1` | `65495_2-4-8-1-3_65495_7` |
| `::1` | `65476_2-4-8-1-3_65476_7` |

## 6. Related fingerprints: JA4TS and JA4TScan

- JA4TS uses the same format for the server's SYN-ACK. A server answers each client SYN in a different way: for
  example, a server usually sends SACK Permitted only if the client sent it. Thus one server gives different JA4TS
  values to different clients. In the blog post, one F5 BIG-IP gives `14600_2-1-3-4-0-0_1460_0` to Windows 10 and
  `14600_2-1-3-4-8_1460_0` to Linux.
- JA4TScan is an active scanner, a separate tool (<https://github.com/FoxIO-LLC/ja4tscan>). It sends one SYN with
  all common options and does not answer the SYN-ACK. It adds part `e`: the delays in seconds between the
  retransmissions of the SYN-ACK, joined with `-`, and `R` with the delay if the server sends a reset. Example:
  `64240_2-1-3-1-1-4_1460_8_1-2-4-8-R6`.
- For nginx-clientfp, only JA4T is useful. nginx is the server, so a JA4TS would describe the nginx host itself.

## 7. Capture in nginx

The kernel completes the TCP handshake before `accept()` returns, so nginx never sees the SYN. On Linux, the kernel
can keep a copy of the SYN. The module uses this (decision 051):

- `setsockopt(fd, IPPROTO_TCP, TCP_SAVE_SYN, &one, sizeof(one))` on the listening socket (Linux 4.2 and later).
- After `accept()`, `getsockopt(fd, IPPROTO_TCP, TCP_SAVED_SYN, buf, &len)` on the new socket gives the IP header
  and the TCP header of the client's SYN, with the options. The kernel frees the copy at the first read: a second
  read gives 0 bytes. On the development host (Linux 6.8, 2026-11-30) the copy was 60 bytes for IPv4 and 80 bytes
  for IPv6 on loopback.
- The copy starts at the network header. For IPv6, the parser must follow the extension headers to the TCP header.
- With SYN cookies (`net.ipv4.tcp_syncookies`, used when the listen queue is full), the kernel keeps no state for
  the SYN and saves no copy. JA4T is then not available for the connection. This occurs during a SYN flood.
- nginx opens its listening sockets in `ngx_open_listening_sockets()` and sets their options in
  `ngx_configure_listening_sockets()`, both in `src/core/ngx_connection.c`. Then it calls the `init_module`
  handlers. The module's handler sets `TCP_SAVE_SYN` on the TCP listening sockets of the `http` block, at start and
  at each reload, also on the sockets that a reload or a binary upgrade inherits. With `clientfp off` it clears the
  option. Thus nginx needs no patch for JA4T.
- The first use of `$clientfp_ja4t` on a connection reads the copy, and the fingerprint is kept with the
  connection. For HTTP/2, the module reads it from the TCP connection, not from the stream. The same read gives
  the TCPFP of the SYN (decision 053, `doc/tcpfp_sig.md`).
- The packages are for Linux only, so `TCP_SAVED_SYN` is sufficient. FreeBSD and macOS do not have it.
- Behind a load balancer or a proxy (for example with the PROXY protocol), the saved SYN comes from the proxy
  (section 4).
