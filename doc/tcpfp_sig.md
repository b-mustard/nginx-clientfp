# nDPI TCP fingerprint (TCPFP): notes

TCPFP is ntop's passive fingerprint of a client's TCP/IP stack, from the first SYN of a connection. Source:
[nDPI_TCP_fingerprint.md](nDPI_TCP_fingerprint.md), draft version 0.5, imported unchanged from `ntop/nDPI` branch
`dev`, `fingerprint/nDPI_TCP_fingerprint.md` at commit `5915c399c069` (2026-10-11), CC BY 4.0, © ntop (decision
052). These notes are our own: a summary, what was checked, how TCPFP compares with the module's JA4T, and what an
implementation in nginx would need. The module does not compute TCPFP.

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
- TCPFP itself was not checked. Running the draft's reference code (Appendix B) from the downloaded file was not
  permitted, so its test vectors (Appendix A) and its MurmurHash3 known answers are unverified (decision 052). Before
  an implementation is trusted, an independent reference implementation must reproduce them, as
  `tools/clientfp/fp/tlsfp.py` does for TLSFP. That check found errors in the vectors of the TLS draft
  (`doc/tlsfp_sig.md` section 3).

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

## 4. TCPFP in nginx, if it is implemented

- The input is the SYN that the module already reads for JA4T (`TCP_SAVED_SYN`, decision 051): the IP header gives
  the TTL or hop limit, and the TCP header gives the flags. One read could give both fingerprints. No new capture
  and no nginx patch.
- The saved SYN is always the client's SYN (SYN set, ACK clear), the segment that the draft selects.
- The TTL is the one that arrives at nginx. Behind a proxy or a load balancer, both fingerprints describe the proxy
  (`doc/ja4t.md` section 4).
- A pure-C core, like `clientfp_ja4t.c`, with MurmurHash3_x86_32. Austin Appleby put MurmurHash3 in the public
  domain. As for TLSFP (decision 022), the code would be written from the draft, with an independent Python
  reference that reproduces the draft's vectors; nDPI's own code is under LGPLv3.
- To decide with the maintainer: the variable names, whether `R`, `tcp_mss` and `tcp_fastopen` get variables of
  their own, and whether the packaged `nginx.conf` sends a header.
