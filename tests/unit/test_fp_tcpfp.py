# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""TCPFP reference calculator (tools/clientfp/fp/tcpfp.py) against doc/nDPI_TCP_fingerprint.md (draft 0.5).

- MurmurHash3_x86_32: the draft's known answers, and answers that do not come from the draft (SMHasher's
  verification value, and published vectors with other seeds);
- every test vector of the draft's Appendix A, and the examples of sections 6.4.1 and 6.7;
- the rules of sections 6 to 8 one by one: segment selection, TTL buckets, NOPs next to a dropped option, EOL,
  broken lengths, the MSS and TCP Fast Open values, the longest R;
- real saved SYNs of this development host, and the network headers that syn.py accepts or refuses.
"""

from __future__ import annotations

import struct

import pytest

from clientfp.fp.tcpfp import MAX_LEN, MAX_RAW, from_syn, from_tcp, murmur3_32, options, ttl_bucket

from .test_fp_ja4t import AH, DEST16, FRAG, HOP, LOOPBACK_V4, LOOPBACK_V6, TS, _v4, _v6


def h(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def tcp(options: bytes = h("020405b4"), window: int = 64240, flags: int = 0x002, doff: int | None = None) -> bytes:
    words = doff if doff is not None else 5 + (len(options) + 3) // 4
    padded = options + bytes(-len(options) % 4) if doff is None else options
    return struct.pack("!HHIIHHHH", 40000, 443, 1, 0, (words << 12) | flags, window, 0, 0) + padded


# ------------------------------------------------------------------------------------------------- MurmurHash3

@pytest.mark.parametrize("data, seed, want", [
    (b"", 0, 0x00000000),                                       # draft section 6.5
    (b"hello", 0, 0x248BFA47),                                  # draft section 6.5
    (b"", 1, 0x514E28B7),
    (b"", 0xFFFFFFFF, 0x81F16F39),
    (bytes(4), 0, 0x2362F9DE),
    (b"a", 0x9747B28C, 0x7FA09EA6),
    (b"aa", 0x9747B28C, 0x5D211726),
    (b"aaa", 0x9747B28C, 0x283E0130),
    (b"aaaa", 0x9747B28C, 0x5A97808A),
    (b"abcd", 0x9747B28C, 0xF0478627),
    (b"Hello, world!", 0x9747B28C, 0x24884CBA),
    (b"The quick brown fox jumps over the lazy dog", 0x9747B28C, 0x2FA826CD),
])
def test_murmur3_known_answers(data: bytes, seed: int, want: int) -> None:
    assert murmur3_32(data, seed) == want


def test_murmur3_smhasher_verification() -> None:
    # SMHasher's VerificationTest: hash keys {}, {0}, {0, 1}, ... with seed 256 - length, then hash the 256 results
    key = bytes(range(256))
    results = b"".join(murmur3_32(key[:i], 256 - i).to_bytes(4, "little") for i in range(256))
    assert murmur3_32(results, 0) == 0xB0F57EE3


# ------------------------------------------------------------------------------------------------- Appendix A

LINUX = h("020405b4 0402") + TS + h("01 030307")


def apple(shift: int) -> bytes:
    return h(f"020405b4 01 0303{shift:02x} 01 01") + TS + h("0402 00 00")


WINDOWS = h("020405b4 01 030308 01 01 0402")

# name: flags, TTL as received, window, options, R, TCPFP, tcp_mss, tcp_fastopen
VECTORS: dict[str, tuple[int, int, int, bytes, str, str, int, int]] = {
    # A.1, real-world captures
    "R1": (2, 64, 64240, LINUX, "2,4,8,1,3:7", "2_64_64240_789c1d1f", 1460, 0),
    "R2": (2, 64, 65535, h("020404bc 0402") + TS + h("01 03030a 2202 01 01"), "2,4,8,1,3:10",
           "2_64_65535_58b6a464", 1212, 1),
    "R3": (2, 64, 65535, h("020405b4 0402") + TS + h("01 03030a"), "2,4,8,1,3:10", "2_64_65535_58b6a464", 1460, 0),
    "R4": (2, 64, 65535, h("020405b4 01 030306 0402") + TS, "2,1,3:6,4,8", "2_64_65535_2b9b4c52", 1460, 0),
    "R5": (194, 64, 65535, apple(6), "2,1,3:6,1,1,8,4,0", "194_64_65535_e76f0f14", 1460, 0),
    "R6": (194, 64, 65535, apple(6), "2,1,3:6,1,1,8,4,0", "194_64_65535_e76f0f14", 1460, 0),
    "R7": (2, 64, 65535, apple(6), "2,1,3:6,1,1,8,4,0", "2_64_65535_e76f0f14", 1460, 0),
    "R8": (2, 64, 65535, apple(6), "2,1,3:6,1,1,8,4,0", "2_64_65535_e76f0f14", 1460, 0),
    "R9": (194, 64, 65535, apple(5), "2,1,3:5,1,1,8,4,0", "194_64_65535_2b6d3038", 1460, 0),
    "R10": (2, 128, 64240, WINDOWS, "2,1,3:8,1,1,4", "2_128_64240_47466ece", 1460, 0),
    "R11": (2, 128, 65535, h("0204ffc3") + WINDOWS[4:], "2,1,3:8,1,1,4", "2_128_65535_47466ece", 65475, 0),
    "R12": (2, 128, 65535, WINDOWS, "2,1,3:8,1,1,4", "2_128_65535_47466ece", 1460, 0),
    # A.2, synthetic SYNs
    "1": (2, 64, 64240, LINUX, "2,4,8,1,3:7", "2_64_64240_789c1d1f", 1460, 0),
    "2": (2, 64, 64800, h("020405a0 0402") + TS + h("01 030307"), "2,4,8,1,3:7", "2_64_64800_789c1d1f", 1440, 0),
    "3": (2, 64, 64240, LINUX + h("2202 01 01"), "2,4,8,1,3:7", "2_64_64240_789c1d1f", 1460, 1),
    "4": (2, 64, 64240, LINUX + h("220a") + bytes(range(8)) + h("01 01"), "2,4,8,1,3:7", "2_64_64240_789c1d1f",
          1460, 2),
    "5": (2, 64, 64240, LINUX + h("1e0c 00 81") + bytes(range(8)), "2,4,8,1,3:7,30:0:129", "2_64_64240_1d00dd35",
          1460, 0),
    "6": (2, 64, 65535, apple(5), "2,1,3:5,1,1,8,4,0", "2_64_65535_2b6d3038", 1460, 0),
    "7": (194, 57, 65535, apple(5), "2,1,3:5,1,1,8,4,0", "194_64_65535_2b6d3038", 1460, 0),
    "8": (2, 255, 16384, h("020405b4 1312") + bytes(range(16)) + h("01 01"), "2,19,1,1", "2_255_16384_85adcf01",
          1460, 0),
    "9": (2, 64, 64240, h("020405b4 fe06 f989 aabb 01 01"), "2", "2_64_64240_0129e217", 1460, 2),
    "10": (2, 250, 1024, b"", "", "2_255_1024_00000000", 0, 0),
    # A.3, malformed SYNs
    "11": (2, 64, 64240, h("22 03 01 22 fd") + bytes(35), "", "2_64_64240_00000000", 0, 2),
    "12": (2, 64, 64240, h("020405b4 03 00 00 00"), "2,3", "2_64_64240_c636218e", 1460, 0),
    "13": (2, 64, 64240, h("020405b4 00 de ad be"), "2,0", "2_64_64240_44bcccc7", 1460, 0),
}


@pytest.mark.parametrize("name", list(VECTORS))
def test_appendix_a(name: str) -> None:
    flags, ttl, window, opts, raw, fingerprint, mss, fastopen = VECTORS[name]
    assert len(opts) % 4 == 0 and len(opts) <= 40
    got = from_tcp(ttl, tcp(opts, window, flags))
    assert got is not None
    assert (got.fingerprint, got.raw, got.mss, got.fastopen) == (fingerprint, raw, mss, fastopen)


def test_worked_example() -> None:
    # draft section 6.7, with the TCP header's timestamp of the example
    opts = h("020405b4 0402 080a2d79a05000000000 01 030307")
    assert murmur3_32(b"2,4,8,1,3:7") == 0x789C1D1F
    got = from_tcp(64, tcp(opts))
    assert got is not None and (got.fingerprint, got.mss, got.fastopen) == ("2_64_64240_789c1d1f", 1460, 0)


@pytest.mark.parametrize("opts, raw", [
    # draft section 6.4.1
    (h("1c04812c"), "28:129:44"),                               # User Timeout: both value octets
    (h("1e0c10") + bytes(9), "30:16"),                          # MPTCP MP_JOIN: subtype only
    (h("1e040081"), "30:0:129"),                                # MPTCP MP_CAPABLE v1: subtype/version and flags
    (h("1e0c0081") + bytes(8), "30:0:129"),                     # MPTCP MP_CAPABLE v0: the key is dropped
    (h("fe061234abcd"), "254:18:52"),                           # RFC 6994: the experiment ID only
    (h("fd0412340101"), "253:18:52,1,1"),
    (h("0303000000"), "3:0,0"),                                 # window scale 0, then EOL: not ambiguous
    (h("050a") + bytes(range(8)), "5:0:1:2:3:4:5:6:7"),         # SACK: every value octet
])
def test_raw_option_tokens(opts: bytes, raw: str) -> None:
    assert options(opts)[0] == raw


# ------------------------------------------------------------------------------------------------- sections 6 to 8

@pytest.mark.parametrize("flags, want", [
    (0x002, "2"), (0x0C2, "194"), (0x1C2, "450"),               # section 5.3
    (0x003, "3"), (0x00A, "10"), (0x022, "34"),                 # FIN, PSH, URG with SYN: still a SYN without ACK
    (0xE02, "3586"),                                            # reserved bits are kept
    (0xFEF, "4079"),                                            # every bit but ACK
])
def test_flags(flags: int, want: str) -> None:
    got = from_tcp(64, tcp(flags=flags))
    assert got is not None and got.fingerprint.split("_")[0] == want


@pytest.mark.parametrize("flags", [0x000, 0x010, 0x012, 0x004, 0xFFF])
def test_only_syn_without_ack(flags: int) -> None:
    assert from_tcp(64, tcp(flags=flags)) is None


@pytest.mark.parametrize("ttl, bucket", [
    (0, 32), (1, 32), (32, 32), (33, 64), (64, 64), (65, 128), (128, 128), (129, 192), (192, 192), (193, 255),
    (255, 255),
])
def test_ttl_buckets(ttl: int, bucket: int) -> None:
    assert ttl_bucket(ttl) == bucket
    got = from_tcp(ttl, tcp())
    assert got is not None and got.fingerprint.split("_")[1] == str(bucket)


@pytest.mark.parametrize("opts, raw, mss, fastopen", [
    # NOPs next to a dropped option go (note 4); other NOPs stay
    (h("01 01 2202 01 01 0402"), "4", 0, 1),
    (h("0402 01 2202 01 0402"), "4,4", 0, 1),
    (h("01 0402 01 01 2202"), "1,4", 0, 1),
    (h("0402 01 01 0402"), "4,1,1,4", 0, 0),
    (h("2202 2204aabb 01"), "", 0, 2),                          # the higher state wins
    (h("2204aabb 2202"), "", 0, 2),
    (h("fe04f989 01 0402"), "4", 0, 1),                         # experimental TFO, cookie request
    (h("fe05f98901 01"), "", 0, 2),                             # experimental TFO with a cookie
    (h("2202 01 03030701"), "3:7,1", 0, 1),                     # the skipping ends at the next option
    # EOL ends the list (note 5)
    (h("00 020405b4"), "0", 0, 0),
    (h("01 00 0402"), "1,0", 0, 0),
    # broken lengths (section 8)
    (h("020405b4 08"), "2,8", 1460, 0),                         # 8.1: no length octet
    (h("22"), "", 0, 0),                                        # 8.1: a TFO kind without length is not counted
    (h("0400 0402"), "4", 0, 0),                                # 8.2: length 0
    (h("2200"), "", 0, 0),                                      # 8.2: a TFO with length 0 is not counted
    (h("c80a0102"), "200:1:2", 0, 0),                           # 8.3: values up to the end of the options
    (h("0301 0402"), "3,1,4", 0, 0),                            # length 1: the length octet is read as a NOP
    (h("0302 0402"), "3,4", 0, 0),                              # length 2: no value octets
    (h("0204 05"), "2", 0, 0),                                  # 8.3: an MSS cut short gives no MSS
    # the MSS (note 9)
    (h("020305 020405b4"), "2,2", 1460, 0),                     # a malformed MSS still gives its token
    (h("020405b4 02040578"), "2,2", 1400, 0),                   # the last one wins
    (h("02040578 020505b400"), "2,2", 1400, 0),                 # only length 4 counts
    (h("020405b4 00 02040578"), "2,0", 1460, 0),                # an MSS after EOL is not seen
    (h("1e"), "30", 0, 0),                                      # value policy past the end: no value
    (h("fe03f9"), "254", 0, 0),
])
def test_rules(opts: bytes, raw: str, mss: int, fastopen: int) -> None:
    assert options(opts) == (raw, mss, fastopen)


def test_value_policy_reads_past_a_short_length() -> None:
    # Section 7 decides on the octets after the length octet, whatever the length: an RFC 6994 option of length 2
    # that is followed by F9 89 counts as experimental TCP Fast Open (a cookie request), as the text says.
    assert options(h("fe02 f989")) == ("249", 0, 1)        # then kind 249 with length 137: past the end


@pytest.mark.parametrize("length", range(256))
def test_cursor_does_not_wrap(length: int) -> None:
    # Section 8.5: vector 11 with every second length. The first TCP Fast Open option carries a cookie, so the state
    # is 2. Length 0 stops; up to 36, the cursor lands on an EOL octet (length 1: on the length octet, a NOP that is
    # skipped, then the EOL); from 37, i + L reaches the end of the options and the loop ends, at 256 and above too.
    assert options(h("220301 22") + bytes([length]) + bytes(35)) == ("0" if 1 <= length <= 36 else "", 0, 2)


def test_longest_raw_string() -> None:
    raw = options(bytes([200, 40]) + bytes([200] * 38))[0]
    assert raw == "200" + ":200" * 38 and len(raw) == MAX_RAW


def test_longest_fingerprint() -> None:
    got = from_tcp(255, tcp(flags=0xFEF, window=65535))
    assert got is not None and len(got.fingerprint) == MAX_LEN


# ------------------------------------------------------------------------------------------------- saved SYNs

def test_real_saved_syns() -> None:
    v4, v6 = from_syn(LOOPBACK_V4), from_syn(LOOPBACK_V6)
    assert v4 is not None and v6 is not None
    assert (v4.fingerprint, v4.raw, v4.mss, v4.fastopen) == ("2_64_65495_789c1d1f", "2,4,8,1,3:7", 65495, 0)
    assert (v6.fingerprint, v6.raw, v6.mss, v6.fastopen) == ("2_64_65476_789c1d1f", "2,4,8,1,3:7", 65476, 0)


@pytest.mark.parametrize("syn", [
    _v4(tcp()),
    _v4(tcp(), ihl=15),
    _v6(tcp()),
    _v6(tcp(), [HOP, DEST16, FRAG, AH]),
    _v4(tcp()) + b"trailing bytes are ignored",
])
def test_network_headers(syn: bytes) -> None:
    got = from_syn(syn)
    assert got is not None and got.fingerprint == "2_64_64240_" + f"{murmur3_32(b'2'):08x}"


def test_ttl_and_hop_limit_from_the_network_header() -> None:
    v4 = bytearray(_v4(tcp()))
    v4[8] = 113
    v6 = bytearray(_v6(tcp()))
    v6[7] = 250
    got4, got6 = from_syn(bytes(v4)), from_syn(bytes(v6))
    assert got4 is not None and got4.fingerprint.startswith("2_128_")
    assert got6 is not None and got6.fingerprint.startswith("2_255_")


@pytest.mark.parametrize("syn", [
    b"",
    _v4(tcp())[:39],
    _v4(tcp(), proto=17),
    _v4(tcp(doff=4, options=b"")),
    _v4(tcp(doff=7, options=b"")),
    _v6(tcp(), [(50, bytes(7))]),
    _v4(tcp(flags=0x012)),                                      # SYN-ACK
])
def test_no_tcpfp(syn: bytes) -> None:
    assert from_syn(syn) is None


def test_ttl_out_of_range() -> None:
    with pytest.raises(ValueError):
        from_tcp(256, tcp())
