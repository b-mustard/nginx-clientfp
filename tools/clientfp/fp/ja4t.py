# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""JA4T, the TCP client fingerprint: reference calculator.

Specification: doc/ja4t.md, with the conventions of decision 051. Written from that document; no code of FoxIO is
used (decision 049).

    from_syn(saved_syn)              # -> "64240_2-1-3-1-1-4_1460_8", or None without a usable TCP header
    from_tcp(window, options)        # -> the fingerprint of a TCP header's window and option bytes
    python -m clientfp.fp.ja4t <hex>  # a saved SYN (IP header, TCP header) -> its fingerprint

Rules:

* a: the Window field of the TCP header, decimal.
* b: the kind of each option in packet order, decimal, joined with `-`; `00` without options. EOL (0) and NOP (1)
  are one byte, and the parsing continues after them, so each EOL byte is listed. Any other kind needs a length
  byte. A missing length byte, a length below 2 or an option that goes past the end of the options ends the list:
  that kind is the last one listed.
* c: the MSS from the last option of kind 2 with length 4, at least two digits (`05`); `00` without one.
* d: the shift count from the last option of kind 3 with length 3, as sent (`0` for 0); `00` without one.
* The saved SYN starts at the network header: IPv4 (IHL), or IPv6 and its extension headers up to the TCP header.
  Anything else, or a header that does not fit in the buffer, gives no fingerprint.
"""

from __future__ import annotations

import sys

EOL, NOP, MSS, WSCALE = 0, 1, 2, 3
TCP = 6
MAX_OPTIONS = 40                     # a TCP header has at most 40 bytes of options
MAX_LEN = 176                        # longest fingerprint: see clientfp_ja4t.h

# IPv6 extension headers whose length field counts 8-octet units after the first 8 (RFC 8200 section 4)
IPV6_EXT_8 = frozenset({0, 43, 60, 135, 139, 140, 253, 254})
IPV6_FRAGMENT = 44                   # always 8 octets
IPV6_AH = 51                         # length field counts 4-octet units, minus 2 (RFC 4302)


def from_tcp(window: int, options: bytes) -> str:
    """The fingerprint of a TCP header with this Window field and these option bytes."""
    if not 0 <= window <= 0xFFFF or len(options) > MAX_OPTIONS:
        raise ValueError("window or options out of range for a TCP header")
    kinds: list[int] = []
    mss: int | None = None
    scale: int | None = None
    i = 0
    while i < len(options):
        kind = options[i]
        kinds.append(kind)
        if kind in (EOL, NOP):
            i += 1
            continue
        if i + 1 >= len(options):
            break                                    # no length byte
        length = options[i + 1]
        if length < 2 or length > len(options) - i:
            break                                    # malformed: the list ends with this kind
        if kind == MSS and length == 4:
            mss = int.from_bytes(options[i + 2:i + 4], "big")
        elif kind == WSCALE and length == 3:
            scale = options[i + 2]
        i += length
    b = "-".join(str(k) for k in kinds) if kinds else "00"
    c = f"{mss:02d}" if mss is not None else "00"
    d = str(scale) if scale is not None else "00"
    return f"{window}_{b}_{c}_{d}"


def tcp_header(syn: bytes) -> bytes | None:
    """The TCP header of a saved SYN (network header first), or None if it cannot be found."""
    if not syn:
        return None
    version = syn[0] >> 4
    if version == 4:
        off = (syn[0] & 0x0F) * 4
        if off < 20 or len(syn) < off or syn[9] != TCP:
            return None
    elif version == 6:
        if len(syn) < 40:
            return None
        nxt, off = syn[6], 40
        while nxt != TCP:
            if len(syn) - off < 2:
                return None
            if nxt in IPV6_EXT_8:
                size = (syn[off + 1] + 1) * 8
            elif nxt == IPV6_FRAGMENT:
                size = 8
            elif nxt == IPV6_AH:
                size = (syn[off + 1] + 2) * 4
            else:
                return None
            if size > len(syn) - off:
                return None
            nxt, off = syn[off], off + size
    else:
        return None
    tcp = syn[off:]
    if len(tcp) < 20:
        return None
    doff = (tcp[12] >> 4) * 4
    if doff < 20 or doff > len(tcp):
        return None
    return tcp[:doff]


def from_syn(syn: bytes) -> str | None:
    """The fingerprint of a SYN as TCP_SAVED_SYN returns it, or None."""
    tcp = tcp_header(syn)
    if tcp is None:
        return None
    return from_tcp(int.from_bytes(tcp[14:16], "big"), tcp[20:])


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m clientfp.fp.ja4t <saved SYN as hex>", file=sys.stderr)
        return 2
    fp = from_syn(bytes.fromhex(argv[1]))
    print(fp if fp is not None else "no TCP header")
    return 0 if fp is not None else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
