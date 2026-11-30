# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""TCPFP, ntop's nDPI TCP fingerprint: reference calculator.

Specification: doc/nDPI_TCP_fingerprint.md (draft version 0.5, CC BY 4.0, ntop), sections 4 to 8; our notes:
doc/tcpfp_sig.md; decision 053. Written from the text of the draft; no nDPI code is used.

    from_syn(saved_syn)              # -> Tcpfp(fingerprint="2_64_64240_789c1d1f", raw="2,4,8,1,3:7", mss=1460,
                                     #          fastopen=0), or None
    from_tcp(ttl, tcp_header)        # -> the same, from the TTL (or hop limit) and the TCP header with its options
    options(option_bytes)            # -> (R, MSS, TCP Fast Open state)
    murmur3_32(data, seed)           # -> MurmurHash3_x86_32
    python -m clientfp.fp.tcpfp <hex>  # a saved SYN (IP header, TCP header) -> its TCPFP, R, MSS and TFO state

TCPFP = flags _ ttl _ window _ hash:

* flags: the 12 bits after the data offset, decimal. Only a segment with SYN set and ACK clear has a TCPFP.
* ttl: the IPv4 TTL or IPv6 hop limit rounded up to 32, 64, 128, 192 or 255.
* window: the Window field, decimal.
* hash: MurmurHash3_x86_32, seed 0, of the text of R, as 8 lowercase hex digits.

R is one token per option, in packet order, joined with ",": the decimal kind, then ":" and the decimal value of each
value octet that the value policy keeps (section 7). EOL ends the list. A missing length octet or a length of 0 ends
it after the kind. TCP Fast Open (kind 34, or 253/254 with experiment ID F989) leaves no token, and the NOPs on each
side of it go too. Next to the fingerprint: the MSS of the last well-formed MSS option (0 without one), and the TCP
Fast Open state (0 none, 1 cookie request, 2 cookie).
"""

from __future__ import annotations

import sys
from dataclasses import dataclass

from .syn import parse

EOL, NOP, MSS, TIMESTAMPS, MD5, AO, MPTCP, TFO = 0, 1, 2, 8, 19, 29, 30, 34
EXPERIMENTAL = (253, 254)
TFO_EXID = (0xF9, 0x89)
SYN, ACK = 0x002, 0x010
DROP = -1                            # value policy: the option leaves no token
ALL = 255                            # value policy: keep every value octet
MAX_LEN = 23                         # 4095_255_65535_ + 8 hex digits (draft section 5.2)
MAX_RAW = 155                        # longest R from 40 option octets (draft section 6.4, note 8)

_M32 = 0xFFFFFFFF


@dataclass(frozen=True)
class Tcpfp:
    fingerprint: str
    raw: str            # R, the text that is hashed
    mss: int            # tcp_mss: 0 without a well-formed MSS option
    fastopen: int       # tcp_fastopen: 0 none, 1 cookie request, 2 cookie


def _rotl32(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & _M32


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3_x86_32 (Austin Appleby, public domain); blocks are read little-endian on every host."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & _M32
    n = len(data)
    full = n - n % 4
    for i in range(0, full, 4):
        k = int.from_bytes(data[i:i + 4], "little")
        k = (_rotl32((k * c1) & _M32, 15) * c2) & _M32
        h = _rotl32(h ^ k, 13)
        h = (h * 5 + 0xE6546B64) & _M32
    if n % 4:
        k = int.from_bytes(data[full:], "little")
        h ^= (_rotl32((k * c1) & _M32, 15) * c2) & _M32
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _M32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _M32
    return h ^ (h >> 16)


def ttl_bucket(ttl: int) -> int:
    for bucket in (32, 64, 128, 192):
        if ttl <= bucket:
            return bucket
    return 255


def value_len(kind: int, opts: bytes, i: int) -> int:
    """The number of value octets to keep for the option of this kind at opts[i], or DROP (draft section 7). The
    policy reads the octets after the length octet whatever the length says, as the draft's table does."""
    n = len(opts)
    if kind in (MSS, TIMESTAMPS, MD5, AO):
        return 0
    if kind == MPTCP:
        if i + 2 >= n:
            return 0
        return 2 if opts[i + 2] >> 4 == 0 else 1     # MP_CAPABLE: subtype/version and flags; else subtype only
    if kind == TFO:
        return DROP
    if kind in EXPERIMENTAL:
        if i + 3 >= n:
            return 0
        return DROP if (opts[i + 2], opts[i + 3]) == TFO_EXID else 2
    return ALL


def options(opts: bytes) -> tuple[str, int, int]:
    """R, the MSS and the TCP Fast Open state of a TCP header's option bytes (draft section 6.4)."""
    tokens: list[str] = []
    mss = fastopen = 0
    nop_run: int | None = None      # index in tokens where the current run of NOPs starts
    after_drop = False              # NOPs right after a dropped option are skipped
    n, i = len(opts), 0
    while i < n:
        kind = opts[i]
        if kind == NOP:
            if not after_drop:
                if nop_run is None:
                    nop_run = len(tokens)
                tokens.append("1")
            i += 1
            continue
        keep = value_len(kind, opts, i) if kind != EOL else 0
        if keep == DROP and nop_run is not None:
            del tokens[nop_run:]                     # the NOPs right before a dropped option
        after_drop = keep == DROP
        nop_run = None
        if kind == EOL:
            tokens.append("0")
            break
        if keep != DROP:
            tokens.append(str(kind))
        if i + 1 >= n:
            break                                    # no length octet
        length = opts[i + 1]
        if length == 0:
            break
        if kind == MSS and length == 4 and i + 4 <= n:
            mss = int.from_bytes(opts[i + 2:i + 4], "big")
        if keep == DROP:
            empty = 2 if kind == TFO else 4          # kind and length, plus the experiment ID for 253/254
            fastopen = max(fastopen, 2 if length > empty else 1)
        if length > 2 and keep > 0:
            values = opts[i + 2:min(i + length, n, i + 2 + keep)]
            tokens[-1] += "".join(f":{v}" for v in values)
        i += length
    return ",".join(tokens), mss, fastopen


def from_tcp(ttl: int, tcp: bytes) -> Tcpfp | None:
    """The TCPFP of a TCP header (options included; bytes after data offset * 4 are ignored) that arrived with this
    TTL or hop limit, or None if the header is incomplete or the segment is not a SYN without ACK."""
    if not 0 <= ttl <= 255:
        raise ValueError("ttl out of range")
    if len(tcp) < 20:
        return None
    doff = (tcp[12] >> 4) * 4
    if doff < 20 or doff > len(tcp):
        return None
    flags = int.from_bytes(tcp[12:14], "big") & 0x0FFF
    if not flags & SYN or flags & ACK:
        return None
    window = int.from_bytes(tcp[14:16], "big")
    raw, mss, fastopen = options(tcp[20:doff])
    fingerprint = f"{flags}_{ttl_bucket(ttl)}_{window}_{murmur3_32(raw.encode('ascii')):08x}"
    return Tcpfp(fingerprint, raw, mss, fastopen)


def from_syn(syn: bytes) -> Tcpfp | None:
    """The TCPFP of a SYN as TCP_SAVED_SYN returns it, or None."""
    parsed = parse(syn)
    if parsed is None:
        return None
    return from_tcp(parsed.ttl, parsed.tcp)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m clientfp.fp.tcpfp <saved SYN as hex>", file=sys.stderr)
        return 2
    fp = from_syn(bytes.fromhex(argv[1]))
    if fp is None:
        print("no TCP SYN")
        return 1
    print(f"{fp.fingerprint}\traw={fp.raw}\tmss={fp.mss}\tfastopen={fp.fastopen}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
