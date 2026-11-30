# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""Runs inside a test container (standard library only, Python 3.11 or later): the SYN that the container's
kernel sends with some socket options, and $clientfp_ja4t as nginx reports it for a connection with the same
options (test_ja4t.py).

    python3 ja4t_client.py <port> <tls: 0|1> <requests> <TCP_MAXSEG or 0> <SO_RCVBUF or 0>

Prints one JSON object: {"syn": hex of the SYN that a listener with TCP_SAVE_SYN saved, "ja4t": [the value of each
request]}. The requests go one after the other on one keep-alive connection, to /fp of tests/integration/
clientfp-test.conf.
"""

from __future__ import annotations

import json
import socket
import ssl
import sys
from typing import BinaryIO

TCP_SAVE_SYN, TCP_SAVED_SYN = 27, 28


def client(maxseg: int, rcvbuf: int) -> socket.socket:
    s = socket.socket()
    if maxseg:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, maxseg)
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.settimeout(60)
    return s


def saved_syn(maxseg: int, rcvbuf: int) -> bytes:
    with socket.socket() as srv:
        srv.setsockopt(socket.IPPROTO_TCP, TCP_SAVE_SYN, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        with client(maxseg, rcvbuf) as c:
            c.connect(srv.getsockname())
            conn, _ = srv.accept()
            with conn:
                return conn.getsockopt(socket.IPPROTO_TCP, TCP_SAVED_SYN, 512)


def response_ja4t(f: BinaryIO) -> str:
    status = f.readline()
    length = 0
    while (line := f.readline()) not in (b"\r\n", b""):
        name, _, value = line.decode("latin-1").partition(":")
        if name.strip().lower() == "content-length":
            length = int(value)
    if b" 200 " not in status:
        raise SystemExit(f"unexpected status line {status!r}")
    return str(json.loads(f.read(length))["ja4t"])


def nginx_ja4t(port: int, tls: bool, requests: int, maxseg: int, rcvbuf: int) -> list[str]:
    s = client(maxseg, rcvbuf)
    s.connect(("127.0.0.1", port))
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        s = ctx.wrap_socket(s, server_hostname="localhost")
    values = []
    with s, s.makefile("rb") as f:
        for _ in range(requests):
            s.sendall(b"GET /fp HTTP/1.1\r\nHost: localhost\r\n\r\n")
            values.append(response_ja4t(f))
    return values


def main(argv: list[str]) -> None:
    port, tls, requests, maxseg, rcvbuf = int(argv[1]), argv[2] == "1", int(argv[3]), int(argv[4]), int(argv[5])
    syn = saved_syn(maxseg, rcvbuf)
    print(json.dumps({"syn": syn.hex(), "ja4t": nginx_ja4t(port, tls, requests, maxseg, rcvbuf)}))


if __name__ == "__main__":
    main(sys.argv)
