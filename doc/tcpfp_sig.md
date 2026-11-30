# nDPI TCP fingerprint (TCPFP): notes

TCPFP is ntop's passive fingerprint of a client's TCP/IP stack, from the first SYN of a connection. Source:
[nDPI_TCP_fingerprint.md](nDPI_TCP_fingerprint.md), draft version 0.5, imported unchanged from `ntop/nDPI` branch
`dev`, `fingerprint/nDPI_TCP_fingerprint.md` at commit `5915c399c069` (2026-10-11), CC BY 4.0, © ntop (decision
052). These notes are our own: a summary, what was checked, how TCPFP compares with the module's JA4T, and how the
module computes it (decision 053).

---

## 1. Summary

```
TCPFP = flags _ ttl _ window _ options_hash        for example 2_64_64240_789c1d1f (Linux)
```

| Field | Value |
|---|---|
| `flags` | The 12 bits after the data offset of the TCP header, decimal |
| `ttl` | The IPv4 TTL or IPv6 hop limit as received, rounded up to 32, 64, 128, 192 or 255: the likely initial value |
| `window` | The Window field, decimal, not scaled |
| `options_hash` | MurmurHash3_x86_32 with seed 0 of the raw options string `R`, 8 lowercase hex digits |

The flag bits are 3 reserved bits, AE, CWR, ECE, URG, ACK, PSH, RST, SYN and FIN: `2` is a plain SYN, `194` a SYN
with ECE and CWR (ECN setup). The options hash of an empty `R` is `00000000`.

`R` is the option list in packet order, joined with `,`. Each option is its decimal kind, followed by `:` and the
decimal value of each value octet that TCPFP keeps, for example `2,4,8,1,3:7` for Linux (the `7` is the window
scale). What `R` keeps:

- The kind of each option, NOP included, in packet order.
- Values that are constant for a stack: the window scale, the MPTCP subtype, version and flags, the experiment ID of
  an RFC 6994 option, and every value octet of an unknown kind.
- Not the values that change per connection, per segment or per path: MSS, timestamps, TCP-MD5 and TCP-AO MACs,
  MPTCP keys. Their kinds stay.
- Not TCP Fast Open (kind 34, and kind 253 or 254 with experiment ID `0xF989`) at all, with the NOPs next to it.
- The first EOL, as `0`. The parsing stops there.

Two values come next to the fingerprint but are not part of it: `tcp_mss` (the MSS, `0` without one) and
`tcp_fastopen` (`0` none, `1` cookie request, `2` cookie).

Malformed options: a missing length octet or a length of 0 stops the parsing after the kind; a length past the end
of the options gives the value octets up to the end, then the parsing stops. A length of 1 does not stop it: the
cursor moves one octet, so the length octet is read as the next kind, a NOP (draft section 6.4, steps e, f and j).

## 2. What was checked (2026-11-30)

- JA4T. Section 12.1 of the draft gives the JA4T of 12 of its test SYNs. Our JA4T reference
  (`tools/clientfp/fp/ja4t.py`) gives the same 12 values for the option bytes of Appendix A, including the trailing
  EOL bytes of the Apple SYNs (`…-8-4-0-0`). The draft and `doc/ja4t.md` describe JA4T in the same way.
- TCPFP. Our reference (`tools/clientfp/fp/tcpfp.py`), written from the text of sections 4 to 8 and not from the
  draft's Appendix B, reproduces every test vector of Appendix A (R1 to R12, 1 to 13): fingerprint, `R`, `tcp_mss`
  and `tcp_fastopen`. It also gives the hash of the worked example (section 6.7) and the tokens of section 6.4.1.
  Its MurmurHash3_x86_32 gives the draft's known answers and SMHasher's verification value (`B0F57EE3`), which does
  not come from the draft. The draft has no errata so far; decision 053 says what to do if one turns up: the text
  wins.
- The module's C core (`clientfp_tcpfp.c`) is checked against the reference by `tests/test_c_core.py` and fuzzed
  by `tests/test_fuzz.py`; `tests/integration/test_tcpfp.py` compares what nginx reports with the reference's
  values for SYNs from the kernel, TCP Fast Open included.

## 3. TCPFP and JA4T

Both start from the client's SYN. They differ in what they keep:

| | JA4T (in the module, decision 051) | TCPFP |
|---|---|---|
| Form | Readable text, variable length | Three decimal fields and a 32-bit hash, at most 23 characters |
| TCP flags (ECN setup) | No | Yes |
| TTL | No | Yes, rounded up to the likely initial value |
| Window | Yes | Yes |
| Option kinds | All, in packet order, each EOL byte | In packet order, no TCP Fast Open, up to the first EOL |
| Option values | MSS and window scale | Stack constants (section 1), in the hash |
| MSS | In the fingerprint | Next to it, as `tcp_mss` |
| TCP Fast Open | Listed as kind 34 | Removed; its state next to it, as `tcp_fastopen` |
| Option length below 2 | The list ends with that kind | 0 ends the list; 1 moves one octet |
| License | FoxIO License 1.1, patent pending (decisions 049, 050) | Draft CC BY 4.0; nDPI's code LGPLv3 |

Thus one stack gives one TCPFP on every network path, while its JA4T changes with the MSS: TCPFP is a key for the
operating system, JA4T also shows tunnels, VPNs and proxies. With `tcp_mss` next to it, TCPFP keeps the MSS too.
TCPFP also separates stacks that JA4T does not: ECN setup and the initial TTL. JA4T can be read and compared by
eye; for TCPFP only `R` can.

## 4. TCPFP in nginx (decision 053)

| Variable | Value |
|---|---|
| `$clientfp_tcpfp` | The fingerprint, for example `2_64_64240_789c1d1f` |
| `$clientfp_tcpfp_raw` | `R`, for example `2,4,8,1,3:7`; empty when `R` is empty, as the draft exports `R` only then |
| `$clientfp_tcpfp_mss` | `tcp_mss`, decimal; `0` without a well-formed MSS option |
| `$clientfp_tcpfp_fastopen` | `tcp_fastopen`: `0`, `1` or `2` |

The packaged `nginx.conf` sends `X-Client-TCPFP`. How the module applies the draft:

- Input: the SYN that the module already reads for JA4T (`TCP_SAVED_SYN`, decision 051). The first use of a JA4T
  or TCPFP variable on a connection reads it once and computes both fingerprints, which the connection keeps. No
  new capture and no nginx patch. All four variables are empty when `$clientfp_ja4t` is: HTTP/3, `clientfp off`,
  no saved SYN.
- Section 6.1: the kernel saves the SYN that opened the connection, after it has reassembled any fragments, so the
  TCP header is whole and there is one TCPFP per connection. The core still checks the header and the data offset.
- Section 6.2: the kernel saves only a client's SYN, with SYN set and ACK clear. The core still checks the flags.
- Section 6.3: the TTL or hop limit is the one in the saved IP header, as it arrives at nginx. Behind a proxy or a
  load balancer, TCPFP describes the proxy, as JA4T does (`doc/ja4t.md` section 4).
- Section 7 decides on the octets after the length octet, whatever the length octet says: kind 253 with length 2
  followed by `F9 89` counts as experimental TCP Fast Open. The text says so, and the module follows it.
- Not in the module: the OS database (section 9) and the scanner flow risks (section 10).
- Code: `clientfp_tcpfp.c`, pure C, written from the draft; no nDPI code (LGPLv3) is used. MurmurHash3_x86_32 is the
  module's own, from Austin Appleby's public-domain algorithm. `R` is at most 155 characters (draft section 6.4,
  note 8); the core checks the bound as it writes.
