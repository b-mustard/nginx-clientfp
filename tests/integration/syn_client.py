# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 nginx-clientfp contributors

"""Runs inside a test container (standard library only, Python 3.11 or later): the SYN that the container's
kernel sends with some socket options, and the fingerprints that nginx reports for a connection with the same
options (test_ja4t.py, test_tcpfp.py).

    python3 syn_client.py <port> <tls: 0|1> <requests> <TCP_MAXSEG or 0> <SO_RCVBUF or 0> <fastopen: 0|1>

Prints one JSON object: {"syn": hex of the SYN that a listener with TCP_SAVE_SYN saved, "fp": [the JSON object of
/fp of tests/integration/clientfp-test.conf for each request]}. The requests go one after the other on one
keep-alive connection. With fastopen 1 (cleartext only), both connections start with sendto(MSG_FASTOPEN): the
servers give no cookie, so each SYN asks for one.
"""

from __future__ import annotations

import errno
import json
import select
import socket
import ssl
import sys
from typing import Any, BinaryIO

TCP_SAVE_SYN, TCP_SAVED_SYN = 27, 28
REQUEST = b"GET /fp HTTP/1.1\r\nHost: localhost\r\n\r\n"


def client(maxseg: int, rcvbuf: int) -> socket.socket:
    s = socket.socket()
    if maxseg:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, maxseg)
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.settimeout(60)
    return s


def connect(s: socket.socket, addr: tuple[str, int], fastopen: bool, data: bytes) -> bool:
    """Connects; with fastopen, the SYN asks for a TCP Fast Open cookie. True if data was sent."""
    if not fastopen:
        s.connect(addr)
        return False
    try:
        s.sendto(data, socket.MSG_FASTOPEN, addr)
        return True
    except BlockingIOError as e:
        # A socket with a timeout is non-blocking: without a cookie, the kernel sends the SYN (with the cookie
        # request) and returns EINPROGRESS without the data. Wait for the handshake as for a non-blocking connect.
        if e.errno != errno.EINPROGRESS:
            raise
    if not select.select([], [s], [], 60)[1]:
        raise TimeoutError("TCP Fast Open connect timed out")
    err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if err:
        raise OSError(err, "TCP Fast Open connect failed")
    return False


def saved_syn(maxseg: int, rcvbuf: int, fastopen: bool) -> bytes:
    with socket.socket() as srv:
        srv.setsockopt(socket.IPPROTO_TCP, TCP_SAVE_SYN, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        with client(maxseg, rcvbuf) as c:
            connect(c, srv.getsockname(), fastopen, b"x")
            conn, _ = srv.accept()
            with conn:
                return conn.getsockopt(socket.IPPROTO_TCP, TCP_SAVED_SYN, 512)


def response(f: BinaryIO) -> dict[str, Any]:
    status = f.readline()
    length = 0
    while (line := f.readline()) not in (b"\r\n", b""):
        name, _, value = line.decode("latin-1").partition(":")
        if name.strip().lower() == "content-length":
            length = int(value)
    if b" 200 " not in status:
        raise SystemExit(f"unexpected status line {status!r}")
    fp: dict[str, Any] = json.loads(f.read(length))
    return fp


def nginx_fp(port: int, tls: bool, requests: int, maxseg: int, rcvbuf: int, fastopen: bool) -> list[dict[str, Any]]:
    s = client(maxseg, rcvbuf)
    sent = connect(s, ("127.0.0.1", port), fastopen, REQUEST)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        s = ctx.wrap_socket(s, server_hostname="localhost")
    values = []
    with s, s.makefile("rb") as f:
        for i in range(requests):
            if i or not sent:
                s.sendall(REQUEST)
            values.append(response(f))
    return values


def main(argv: list[str]) -> None:
    port, tls, requests, maxseg, rcvbuf = int(argv[1]), argv[2] == "1", int(argv[3]), int(argv[4]), int(argv[5])
    fastopen = argv[6] == "1"
    if fastopen and tls:
        raise SystemExit("fastopen is for cleartext only")
    syn = saved_syn(maxseg, rcvbuf, fastopen)
    print(json.dumps({"syn": syn.hex(), "fp": nginx_fp(port, tls, requests, maxseg, rcvbuf, fastopen)}))


if __name__ == "__main__":
    main(sys.argv)
