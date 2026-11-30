# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""The client's SYN as getsockopt(TCP_SAVED_SYN) returns it: the network header (IPv4, or IPv6 and its extension
headers), then the TCP header with its options. Shared by the JA4T (ja4t.py) and TCPFP (tcpfp.py) references, as
tls.py is shared by JA4 and TLSFP.

    parse(saved_syn)   # -> Syn(ttl=64, tcp=<TCP header>), or None if no TCP header can be found

Bytes after the TCP header are ignored. Anything that is not IPv4 or IPv6 followed by a whole TCP header gives None.
"""

from __future__ import annotations

from dataclasses import dataclass

TCP = 6

# IPv6 extension headers whose length field counts 8-octet units after the first 8 (RFC 8200 section 4)
IPV6_EXT_8 = frozenset({0, 43, 60, 135, 139, 140, 253, 254})
IPV6_FRAGMENT = 44                   # always 8 octets
IPV6_AH = 51                         # length field counts 4-octet units, minus 2 (RFC 4302)


@dataclass(frozen=True)
class Syn:
    ttl: int        # IPv4 TTL or IPv6 hop limit, as received
    tcp: bytes      # the TCP header: data offset * 4 bytes, options included

    @property
    def flags(self) -> int:
        """The 12 bits after the data offset: reserved, AE, CWR, ECE, URG, ACK, PSH, RST, SYN, FIN."""
        return int.from_bytes(self.tcp[12:14], "big") & 0x0FFF

    @property
    def window(self) -> int:
        return int.from_bytes(self.tcp[14:16], "big")

    @property
    def options(self) -> bytes:
        return self.tcp[20:]


def parse(syn: bytes) -> Syn | None:
    if not syn:
        return None
    version = syn[0] >> 4
    if version == 4:
        off = (syn[0] & 0x0F) * 4
        if off < 20 or len(syn) < off or syn[9] != TCP:
            return None
        ttl = syn[8]
    elif version == 6:
        if len(syn) < 40:
            return None
        ttl = syn[7]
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
    return Syn(ttl, tcp[:doff])
