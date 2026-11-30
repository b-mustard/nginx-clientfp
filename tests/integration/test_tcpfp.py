# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""TCPFP end to end (decision 053), with SYNs from real TCP stacks, as test_ja4t.py does for JA4T:

- The saved SYN of syn_client.py's own listener and the reference implementation give the four values that nginx
  must report ($clientfp_tcpfp, $clientfp_tcpfp_raw, $clientfp_tcpfp_mss, $clientfp_tcpfp_fastopen), over cleartext
  HTTP/1.1 and over TLS, for each request of a keep-alive connection, with socket options that change the window,
  the MSS and the window scale.
- TCP Fast Open: a SYN that asks for a cookie (kind 34, with its NOP padding) has the TCPFP of the same SYN without
  it, and $clientfp_tcpfp_fastopen is 1; its JA4T lists kind 34.
- The streams of one HTTP/2 connection all see the values of the connection. HTTP/3 and clientfp off give none.

The test with `srv` runs against the package, the ASan build and the valgrind build under memcheck; the others
against the package.
"""

from __future__ import annotations

import json
import re

import httpx
import pytest

from clientfp.fp import ja4t as ref_ja4t
from clientfp.fp import tcpfp as ref_tcpfp

from .conftest import Nginx, custom_nginx, nginx_conf
from .test_ja4t import run_client

pytestmark = [pytest.mark.nginx, pytest.mark.docker]

SHAPE = re.compile(r"^\d{1,4}_(32|64|128|192|255)_\d{1,5}_[0-9a-f]{8}$")
FIELDS = ("tcpfp", "tcpfp_raw", "tcpfp_mss", "tcpfp_fastopen")


def expected(syn: bytes) -> dict[str, str]:
    """The four values for this saved SYN, as nginx writes them."""
    fp = ref_tcpfp.from_syn(syn)
    assert fp is not None and SHAPE.match(fp.fingerprint), syn.hex()
    return {"tcpfp": fp.fingerprint, "tcpfp_raw": fp.raw, "tcpfp_mss": str(fp.mss),
            "tcpfp_fastopen": str(fp.fastopen)}


def reported(fp: dict[str, str]) -> dict[str, str]:
    return {k: fp[k] for k in FIELDS}


@pytest.mark.parametrize("maxseg, rcvbuf", [(0, 0), (1000, 0), (0, 4096), (536, 2048)])
@pytest.mark.parametrize("tls", [False, True], ids=["http", "https"])
def test_tcpfp_is_the_fingerprint_of_the_kernel_syn(srv: Nginx, tls: bool, maxseg: int, rcvbuf: int) -> None:
    syn, fps = run_client(srv, 8443 if tls else 8080, tls, requests=3, maxseg=maxseg, rcvbuf=rcvbuf)
    want = expected(syn)
    assert [reported(fp) for fp in fps] == [want] * 3
    if maxseg:
        assert want["tcpfp_mss"] == str(maxseg)


def test_tcpfp_tcp_fast_open(nginx_pkg: Nginx) -> None:
    plain_syn, (plain,) = run_client(nginx_pkg, 8080, False)
    tfo_syn, (tfo,) = run_client(nginx_pkg, 8080, False, fastopen=True)
    assert "-34-" in (ref_ja4t.from_syn(tfo_syn) or ""), tfo_syn.hex()     # the SYN asks for a cookie
    assert reported(tfo) == expected(tfo_syn)
    assert reported(plain) == expected(plain_syn)
    assert tfo["tcpfp_fastopen"] == "1" and plain["tcpfp_fastopen"] == "0"
    assert tfo["tcpfp"] == plain["tcpfp"] and tfo["tcpfp_raw"] == plain["tcpfp_raw"] == "2,4,8,1,3:7"
    assert tfo["ja4t"] != plain["ja4t"]


@pytest.mark.parametrize("cleartext", [False, True], ids=["h2", "h2c"])
def test_tcpfp_same_for_each_http2_stream(nginx_pkg: Nginx, cleartext: bool) -> None:
    url = (f"http://127.0.0.1:{nginx_pkg.h2c}/fp" if cleartext else f"https://127.0.0.1:{nginx_pkg.tls}/fp")
    with httpx.Client(http1=False, http2=True, verify=False, timeout=30) as client:
        replies = [client.get(url) for _ in range(4)]
    assert all(r.http_version == "HTTP/2" for r in replies)
    values = [reported(r.json()) for r in replies]
    assert all(v == values[0] for v in values) and SHAPE.match(values[0]["tcpfp"])
    assert values[0]["tcpfp_raw"] == "2,4,8,1,3:7" and values[0]["tcpfp_fastopen"] == "0"


@pytest.mark.filterwarnings("ignore:Unverified HTTPS request")     # the test certificate is self-signed
def test_no_tcpfp_over_http3(nginx_pkg: Nginx) -> None:
    import niquests

    with niquests.Session(disable_http1=True, disable_http2=True,
                          resolver="in-memory://default/?hosts=localhost:127.0.0.1") as s:
        reply = s.get(f"https://localhost:{nginx_pkg.tls}/fp", verify=False, timeout=30)
    fp = json.loads(reply.text or "")
    assert fp["protocol"] == "HTTP/3.0" and reported(fp) == dict.fromkeys(FIELDS, "")


def test_no_tcpfp_with_clientfp_off(request: pytest.FixtureRequest) -> None:
    with custom_nginx(request, "pkg", nginx_conf(http="clientfp off;")) as n:
        _, (fp,) = run_client(n, 8080, False)
        assert reported(fp) == dict.fromkeys(FIELDS, "")
