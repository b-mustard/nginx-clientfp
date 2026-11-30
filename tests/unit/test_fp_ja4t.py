# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""JA4T reference calculator (tools/clientfp/fp/ja4t.py) against doc/ja4t.md and decision 051.

- option lists laid out as the published values need: the blog post's systems give their published JA4T;
- the 17 SYNs that the kernel accepted in the test of decision 051, and more malformed lists, give the values that
  the rules of decision 051 define;
- real saved SYNs of this development host (IPv4 and IPv6 loopback, Linux 6.8);
- the network header: IPv4 with options, IPv6 with extension headers, and every way to be unusable.
"""

from __future__ import annotations

import struct

import pytest

from clientfp.fp.ja4t import MAX_LEN, MAX_OPTIONS, from_syn, from_tcp, tcp_header

TS = bytes.fromhex("080a") + bytes(range(1, 9))         # Timestamps, 10 bytes
LINUX = bytes.fromhex("020405b40402") + TS + bytes.fromhex("01030307")
WINDOWS = bytes.fromhex("020405b4010303080101" "0402")
APPLE = bytes.fromhex("020405b4010303060101") + TS + bytes.fromhex("04020000")


@pytest.mark.parametrize("window, options, want", [
    # doc/ja4t.md section 5.1 (blog post)
    (64240, WINDOWS, "64240_2-1-3-1-1-4_1460_8"),                      # Windows 10
    (64240, LINUX, "64240_2-4-8-1-3_1460_7"),                          # Ubuntu on WSL
    (62727, LINUX.replace(b"\x05\xb4", b"\x23\x01"), "62727_2-4-8-1-3_8961_7"),          # AWS internal
    (42600, LINUX.replace(b"\x03\x03\x07", b"\x03\x03\x0c"), "42600_2-4-8-1-3_1460_12"),  # Android 12
    (65535, APPLE, "65535_2-1-3-1-1-8-4-0-0_1460_6"),                  # macOS and iOS
    # doc/ja4t.md section 3: a missing Window Scale option
    (1024, bytes.fromhex("020405b4"), "1024_2_1460_00"),               # Nmap
    (5744, bytes.fromhex("0204059c"), "5744_2_1436_00"),               # FoxIO's table
])
def test_published_values(window: int, options: bytes, want: str) -> None:
    assert from_tcp(window, options) == want


@pytest.mark.parametrize("window, options, want", [
    # the SYNs of the kernel test (decision 051)
    (64240, LINUX, "64240_2-4-8-1-3_1460_7"),
    (64240, b"", "64240_00_00_00"),
    (0, bytes.fromhex("020405b4"), "0_2_1460_00"),
    (65535, APPLE, "65535_2-1-3-1-1-8-4-0-0_1460_6"),
    (64240, bytes.fromhex("020405b4" "08000000"), "64240_2-8_1460_00"),         # length 0: the list ends
    (64240, bytes.fromhex("020405b4" "08010000"), "64240_2-8_1460_00"),         # length 1: the list ends
    (64240, bytes.fromhex("020405b4" "0101080a"), "64240_2-1-1-8_1460_00"),     # past the header: the list ends
    (64240, bytes.fromhex("020305" "01"), "64240_2-1_00_00"),                   # MSS length 3: listed, no MSS
    (64240, bytes.fromhex("020505b400" "010101"), "64240_2-1-1-1_00_00"),       # MSS length 5: listed, no MSS
    (64240, bytes.fromhex("03040700"), "64240_3_00_00"),                        # scale length 4: no scale
    (64240, bytes.fromhex("03030001"), "64240_3-1_00_0"),                       # shift 0 is `0`
    (64240, bytes.fromhex("03030f01"), "64240_3-1_00_15"),                      # shift above 14, as sent
    (64240, bytes.fromhex("020405b4" "00030307"), "64240_2-0-3_1460_7"),        # parsing goes on after EOL
    (64240, bytes.fromhex("020405b4" "fe041234"), "64240_2-254_1460_00"),       # unknown kind
    (64240, bytes.fromhex("020405b4" "02040578"), "64240_2-2_1400_00"),         # the last MSS counts
    (64240, bytes.fromhex("02040005"), "64240_2_05_00"),                        # MSS with two digits
    (64240, bytes([1] * 40), "64240_" + "-".join(["1"] * 40) + "_00_00"),
    # more malformed lists
    (64240, bytes.fromhex("010101fe"), "64240_1-1-1-254_00_00"),                # no length byte
    (64240, bytes.fromhex("0303070204"), "64240_3-2_00_7"),                     # values before the break count
    (64240, bytes.fromhex("02040578" "020405"), "64240_2-2_1400_00"),           # a cut MSS gives no value
    (64240, bytes.fromhex("02040000"), "64240_2_00_00"),                        # MSS 0
    (65535, bytes.fromhex("03030e"), "65535_3_00_14"),
])
def test_rules_of_decision_051(window: int, options: bytes, want: str) -> None:
    assert from_tcp(window, options) == want


def test_longest_fingerprint_fits() -> None:
    worst = [bytes.fromhex("fe02") * 20, bytes([1] * 39) + b"\xfe", bytes.fromhex("fe02") * 19 + b"\x01\xfe"]
    for options in worst:
        assert len(options) <= MAX_OPTIONS
        assert len(from_tcp(65535, options)) <= MAX_LEN


def test_out_of_range() -> None:
    with pytest.raises(ValueError):
        from_tcp(65536, b"")
    with pytest.raises(ValueError):
        from_tcp(0, bytes(41))


# saved SYNs of this host, read with TCP_SAVED_SYN on 2026-11-30 (doc/ja4t.md section 5.3)
LOOPBACK_V4 = bytes.fromhex(
    "4500003c409a40004006fc1f7f0000017f000001c904d45ba89d6d3800000000a002ffd7fe3000000204ffd70402080ad8299b28"
    "0000000001030307")
LOOPBACK_V6 = bytes.fromhex(
    "6002ea5c0028064000000000000000000000000000000001000000000000000000000000000000018198945b40ef0e3700000000"
    "a002ffc4003000000204ffc40402080afe0f8ccd0000000001030307")


def test_real_saved_syns() -> None:
    assert from_syn(LOOPBACK_V4) == "65495_2-4-8-1-3_65495_7"
    assert from_syn(LOOPBACK_V6) == "65476_2-4-8-1-3_65476_7"


def _tcp(window: int = 64240, options: bytes = bytes.fromhex("020405b4"), doff: int | None = None) -> bytes:
    words = doff if doff is not None else 5 + len(options) // 4
    return struct.pack("!HHIIBBHHH", 40000, 443, 1, 0, words << 4, 0x02, window, 0, 0) + options


def _v4(tcp: bytes, ihl: int = 5, proto: int = 6) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, 20 + len(tcp), 0, 0, 64, proto, 0, bytes(4), bytes(4))
    return hdr + bytes(4 * max(ihl - 5, 0)) + tcp


def _v6(tcp: bytes, exts: list[tuple[int, bytes]] = []) -> bytes:   # noqa: B006 (read only)
    """exts: (header type, header bytes without the next-header byte) in order; the last points to TCP."""
    first = exts[0][0] if exts else 6
    hdr = struct.pack("!IHBB16s16s", 0x60000000, 0, first, 64, bytes(16), bytes(16))
    body = b""
    for i, (_, data) in enumerate(exts):
        nxt = exts[i + 1][0] if i + 1 < len(exts) else 6
        body += bytes([nxt]) + data
    return hdr + body + tcp


HOP = (0, bytes([0]) + bytes(6))                        # hop-by-hop options, 8 octets
DEST16 = (60, bytes([1]) + bytes(14))                   # destination options, 16 octets
FRAG = (44, bytes(7))                                   # fragment header, 8 octets
AH = (51, bytes([1]) + bytes(10))                       # authentication header, (1 + 2) * 4 = 12 octets


@pytest.mark.parametrize("syn", [
    _v4(_tcp()),
    _v4(_tcp(), ihl=6),                                 # IPv4 options
    _v4(_tcp(), ihl=15),
    _v6(_tcp()),
    _v6(_tcp(), [HOP]),
    _v6(_tcp(), [HOP, DEST16, FRAG, AH]),
    _v4(_tcp()) + b"trailing bytes are ignored",
])
def test_network_headers(syn: bytes) -> None:
    assert from_syn(syn) == "64240_2_1460_00"


@pytest.mark.parametrize("syn", [
    b"",
    b"\x45",
    _v4(_tcp())[:19],
    _v4(_tcp(), ihl=4),                                 # IHL below 5
    _v4(_tcp(), proto=17),                              # not TCP
    _v4(_tcp())[:39],                                   # TCP header cut
    _v4(_tcp(doff=4)),                                  # data offset below 5
    _v4(_tcp(doff=7)),                                  # data offset past the buffer
    bytes([0x55]) + _v4(_tcp())[1:],                    # IP version 5
    _v6(_tcp())[:39],
    _v6(_tcp(), [(17, bytes(7))]),                      # UDP is not an extension header
    _v6(_tcp(), [(50, bytes(7))]),                      # ESP: the TCP header is encrypted
    _v6(_tcp(), [(60, bytes([200]) + bytes(6))]),       # extension header longer than the buffer
    _v6(_tcp(), [HOP])[:46],                            # cut inside the extension header
])
def test_unusable_network_headers(syn: bytes) -> None:
    assert from_syn(syn) is None


def test_tcp_header_is_exactly_data_offset() -> None:
    tcp = tcp_header(_v4(_tcp(options=LINUX)) + b"payload")
    assert tcp is not None and len(tcp) == 20 + len(LINUX)
