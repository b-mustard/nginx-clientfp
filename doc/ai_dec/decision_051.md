# 051 — JA4T in the module

- Date: 2026-11-30
- Type: human

## Context
The maintainer asked to add JA4T (`doc/ja4t.md`) to the module, with the SYN that the kernel keeps for
`TCP_SAVE_SYN`. Decisions 049 and 050 settled copyright and the patent claim. FoxIO's sources disagree on two cases,
and none defines malformed options (`doc/ja4t.md` section 3).

The maintainer asked for a test of malformed options first. On the development host (Linux 6.8, 2026-11-30), a
listener with `TCP_SAVE_SYN` in a container got 17 hand-made SYNs from a raw socket. The kernel answered each one
with a SYN-ACK, and `accept()` returned each connection. The test included option lengths of 0 and 1, an option
past the end of the header, MSS and Window Scale options of the wrong length, bytes after EOL, a window of 0 and
40 NOP bytes. `TCP_SAVED_SYN` gave the window and the options exactly as sent. Thus a client can send any option
bytes to nginx.

## Decision
- The convention of the blog post and FoxIO's table (maintainer's choice). A Window Scale option with shift 0 gives
  `0`, and a missing one gives `00`. EOL is a one-byte option, the same as NOP: each EOL byte is listed, and the
  parsing continues after it.
- Malformed options (maintainer's choice): the list has the kinds up to and including the first malformed option,
  then it stops. An option is malformed if its length byte is missing, if its length is below 2, or if it goes past
  the end of the TCP header. The MSS and the window scale come only from an option of the correct length, 4 and 3
  bytes, as in the Linux kernel. An option of another length is listed but gives no value.
- The variable is `$clientfp_ja4t`. The packaged `nginx.conf` and the echo example send it as `X-Client-JA4T`
  (maintainer's choice).
- No nginx patch and no new directive (maintainer's choice). At start and at each reload, the module sets
  `TCP_SAVE_SYN` on the TCP listening sockets of the `http` block in its `init_module` handler when `clientfp` is
  on, and clears it when `clientfp` is off. The module reads the SYN at the first use of `$clientfp_ja4t` on a
  connection, and keeps the result for the connection.
- Automatic:
  - If an option occurs more than once, the last one of the correct length counts. Both FoxIO implementations and
    the kernel do this.
  - The MSS has at least two digits, for example `05`, as in both FoxIO implementations. A shift above 14 is written
    as sent.
  - `$clientfp_ja4t` is empty for HTTP/3, with `clientfp off`, and when the kernel saved no SYN: with SYN cookies,
    for a connection accepted before the option was set, and on a UNIX-domain socket.
  - The core `clientfp_ja4t.c` takes the saved SYN (an IPv4 or IPv6 header, IPv6 extension headers, then the TCP
    header) and does not depend on nginx. A Python reference implementation checks it, as for the other
    fingerprints.
