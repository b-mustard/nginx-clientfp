# 052 — The nDPI TCP fingerprint draft is imported, with notes

- Date: 2026-11-30
- Type: automatic

## Context
The maintainer asked for a description of ntop's nDPI TCP fingerprint (TCPFP), with its specification
`fingerprint/nDPI_TCP_fingerprint.md` in the nDPI repository as the source. The specification is a draft, version
0.5, under CC BY 4.0, the license of ntop's TLS fingerprint draft that the project imported as
`doc/nDPI_TLS_Fingerprint.md`, with our notes in `doc/tlsfp_sig.md`.

## Decision
- The draft is imported unchanged as `doc/nDPI_TCP_fingerprint.md`, from nDPI commit `5915c399c069` (2026-10-11),
  the same as the TLS draft. CC BY 4.0 permits this with attribution. The file keeps its license, and the License
  section of `README.md` names it, as it names the TLS draft. Its long lines stay as in the source.
- Our own notes go into `doc/tcpfp_sig.md`: where the draft comes from, a summary, what was checked, how TCPFP
  relates to the JA4T of the module (decision 051), and what an implementation in nginx would need.
- The draft's test vectors were not checked yet: running the draft's reference code from the download was not
  permitted. An independent reference implementation, as for TLSFP, can check them when TCPFP is implemented.
- This decision does not add TCPFP to the module.

Note: decision 053 adds TCPFP to the module; its reference implementation reproduces the draft's test vectors.
