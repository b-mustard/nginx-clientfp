# 053 — TCPFP in the module

- Date: 2026-11-30
- Type: human

## Context
The maintainer asked to add TCPFP, ntop's nDPI TCP fingerprint (`doc/nDPI_TCP_fingerprint.md`, draft version 0.5;
our notes in `doc/tcpfp_sig.md`, decision 052), to the module. Its input is the client's SYN, which the module
already reads for JA4T (decision 051). Besides the fingerprint, the draft asks producers to export the MSS and the
TCP Fast Open state, and recommends the raw options string `R` for building fingerprint databases.

## Decision
- Four variables (maintainer's choice): `$clientfp_tcpfp` (the fingerprint), `$clientfp_tcpfp_raw` (`R`),
  `$clientfp_tcpfp_mss` (`0` without an MSS option) and `$clientfp_tcpfp_fastopen` (`0`, `1` or `2`).
- The packaged `nginx.conf` sends `X-Client-TCPFP`. The echo example sends all four values (maintainer's choice).
- Where the draft's normative text (sections 6 to 8) and one of its test vectors disagree, the text wins, and
  `doc/tcpfp_sig.md` records the vector as an erratum (maintainer's choice, as for TLSFP in decision 022).
- Automatic:
  - The first use of a JA4T or TCPFP variable on a connection reads the saved SYN, once, and computes both
    fingerprints. The results are kept for the connection. The TTL comes from the IP header of the saved SYN, as
    it arrives at nginx.
  - The code is written from the draft, as for TLSFP; no nDPI code (LGPLv3) is used. MurmurHash3_x86_32 is the
    module's own code, written from the public-domain algorithm.
  - An independent Python reference (`tools/clientfp/fp/tcpfp.py`) must reproduce the draft's test vectors. The C
    core (`clientfp_tcpfp.c`) is checked against it with differential tests and a fuzz target, as the other cores.
  - The variables are empty when `$clientfp_ja4t` is: for HTTP/3, with `clientfp off`, and when the kernel saved
    no SYN. `$clientfp_tcpfp_raw` is also empty when `R` is empty, as the draft exports `R` only when it is not.
  - The scanner flow risks (draft section 10) and the operating-system database (section 9) are not part of the
    module.
