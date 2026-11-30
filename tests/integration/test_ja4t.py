# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""JA4T end to end (decision 051), with SYNs from real TCP stacks:

- Inside the server's container, syn_client.py first connects to a listener of its own with TCP_SAVE_SYN: the
  saved SYN and the reference implementation give the JA4T that the socket options make. Then it connects to nginx
  with the same options. nginx must report the same value, over cleartext HTTP/1.1 and over TLS, for each request
  of a keep-alive connection (the kernel gives the saved SYN only once). TCP_MAXSEG and SO_RCVBUF change the window,
  the MSS and the window scale, shift 0 included.
- The streams of one HTTP/2 connection all see the value of the connection, over TLS and over cleartext h2c.
  HTTP/3 has no JA4T.
- With clientfp off there is no JA4T. A reload that turns clientfp on makes the listening sockets that nginx
  inherits keep SYNs (the init_module handler sets TCP_SAVE_SYN).

The tests with `srv` run against the package, the ASan build and the valgrind build under memcheck; the others
against the package.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import httpx
import pytest

from clientfp.fp import ja4t as ref_ja4t

from .conftest import Nginx, custom_nginx, nginx_conf

pytestmark = [pytest.mark.nginx, pytest.mark.docker]

HELPER = Path(__file__).with_name("syn_client.py")
SHAPE = re.compile(r"^\d{1,5}_(00|\d{1,3}(-\d{1,3})*)_\d{2,5}_\d{1,3}$")


def run_client(n: Nginx, port: int, tls: bool, requests: int = 1, maxseg: int = 0, rcvbuf: int = 0,
               fastopen: bool = False) -> tuple[bytes, list[dict[str, str]]]:
    """(the SYN that these socket options make, the /fp values nginx reports for each request)"""
    (n.workdir / HELPER.name).write_text(HELPER.read_text())
    out = n.exec("python3", f"/etc/nginx/test/{HELPER.name}", str(port), "1" if tls else "0", str(requests),
                 str(maxseg), str(rcvbuf), "1" if fastopen else "0")
    data = json.loads(out)
    return bytes.fromhex(data["syn"]), list(data["fp"])


def in_container(n: Nginx, port: int, tls: bool, requests: int = 1, maxseg: int = 0,
                 rcvbuf: int = 0) -> tuple[str, list[str]]:
    """(the reference's JA4T for the SYN these socket options make, the value nginx reports for each request)"""
    syn, fps = run_client(n, port, tls, requests, maxseg, rcvbuf)
    want = ref_ja4t.from_syn(syn)
    assert want is not None and SHAPE.match(want), syn.hex()
    return want, [fp["ja4t"] for fp in fps]


@pytest.mark.parametrize("maxseg, rcvbuf", [(0, 0), (1000, 0), (0, 4096), (536, 2048)])
@pytest.mark.parametrize("tls", [False, True], ids=["http", "https"])
def test_ja4t_is_the_fingerprint_of_the_kernel_syn(srv: Nginx, tls: bool, maxseg: int, rcvbuf: int) -> None:
    want, got = in_container(srv, 8443 if tls else 8080, tls, requests=3, maxseg=maxseg, rcvbuf=rcvbuf)
    assert got == [want] * 3


def test_ja4t_follows_the_socket_options(nginx_pkg: Nginx) -> None:
    _, (default,) = in_container(nginx_pkg, 8080, False)
    _, (mss,) = in_container(nginx_pkg, 8080, False, maxseg=1000)
    _, (small,) = in_container(nginx_pkg, 8080, False, rcvbuf=4096)
    assert default.split("_")[1] == "2-4-8-1-3"            # Linux: MSS, SACK, timestamps, NOP, window scale
    assert mss.split("_")[2] == "1000"
    assert small.split("_")[3] == "0"                       # a Window Scale option with shift 0 (decision 051)
    assert len({default, mss, small}) == 3


@pytest.mark.parametrize("cleartext", [False, True], ids=["h2", "h2c"])
def test_ja4t_same_for_each_http2_stream(nginx_pkg: Nginx, cleartext: bool) -> None:
    url = (f"http://127.0.0.1:{nginx_pkg.h2c}/fp" if cleartext else f"https://127.0.0.1:{nginx_pkg.tls}/fp")
    with httpx.Client(http1=False, http2=True, verify=False, timeout=30) as client:
        replies = [client.get(url) for _ in range(4)]
    assert all(r.http_version == "HTTP/2" for r in replies)
    values = {r.json()["ja4t"] for r in replies}
    assert len(values) == 1 and SHAPE.match(values.pop())


@pytest.mark.filterwarnings("ignore:Unverified HTTPS request")     # the test certificate is self-signed
def test_no_ja4t_over_http3(nginx_pkg: Nginx) -> None:
    import niquests

    with niquests.Session(disable_http1=True, disable_http2=True,
                          resolver="in-memory://default/?hosts=localhost:127.0.0.1") as s:
        reply = s.get(f"https://localhost:{nginx_pkg.tls}/fp", verify=False, timeout=30)
    fp = json.loads(reply.text or "")
    assert fp["protocol"] == "HTTP/3.0" and fp["ja4"].startswith("q") and fp["ja4t"] == ""


def test_clientfp_off_then_reload_on(request: pytest.FixtureRequest) -> None:
    with custom_nginx(request, "pkg", nginx_conf(http="clientfp off;")) as n:
        _, got = in_container(n, 8080, False)
        assert got == [""]
        (n.workdir / "nginx.conf").write_text(nginx_conf())
        n.exec("sh", "-c", "kill -HUP $(cat /tmp/nginx.pid)")
        deadline = time.monotonic() + 30
        while True:
            want, got = in_container(n, 8080, False)
            if got == [want] or time.monotonic() > deadline:
                break
            time.sleep(1)
        assert got == [want]
