# Tests

All tests are pytest. Run them through `./build.sh` (it sets up `.venv` and `PYTHONPATH`) or with
`.venv/bin/python -m pytest`. The strategy is recorded in [decision 019](../doc/ai_dec/decision_019.md).

```
./build.sh check                                  # mypy + every test that needs neither docker nor a build
./build.sh test tests/test_c_core.py              # C cores under ASan/UBSan and valgrind vs the Python reference
./build.sh test tests/test_fuzz.py --fuzz-seconds 300
./build.sh build --target ubuntu-26.04 && ./build.sh asan --flavor 1.31 && ./build.sh valgrind --flavor 1.31
./build.sh test tests/integration                 # package, ASan and valgrind nginx (default: --target ubuntu-26.04 --flavor 1.31)
./build.sh test tests/integration --target debian-13 --flavor 1.30
```

## Test sets

What to run when ([decision 054](../doc/ai_dec/decision_054.md)). Run the builds one at a time.

- Every commit: `./build.sh check`.
- C changes: `tests/test_c_core.py`; for parser changes also `tests/test_fuzz.py`.
- nginx, module or patch changes, for 1.31 and 1.30 (about 20 minutes for both lines):
  `./build.sh build --target ubuntu-26.04 --flavor <line>`, `./build.sh asan --flavor <line>`,
  `./build.sh valgrind --flavor <line>`, then `./build.sh test -m nginx --flavor <line>`.
- Before a release (about an hour): `./build.sh build --target all`, and the ASan and valgrind builds for both
  lines. Then `-m nginx` on ubuntu-26.04 for both lines, `-m nginx -k "not asan and not valgrind"` on
  ubuntu-24.04, debian-12 and debian-13 for both lines, `tests/test_c_core.py` and `tests/test_fuzz.py`.

The ASan and valgrind builds of nginx run in the ubuntu-26.04 build image, and the C core and fuzz tests in an
ubuntu-26.04 image.

## Markers

| marker | meaning |
|---|---|
| `docker` | needs a working `docker` (rootless is fine) |
| `nginx` | needs a built package in `dist/<target>/`, or an ASan or valgrind build in `build/{asan,valgrind}/<flavor>/`; skipped otherwise |
| `slow` | minutes, not seconds (live-client probes, libFuzzer) |
| `network` | talks to public reference servers; never needed for a release |

## Layout

| path | what |
|---|---|
| `unit/` | Reference calculators (`tools/clientfp/fp`) against the spec's worked examples and the recorded vectors in `doc/ja4_vectors.json`. These are the oracle for everything else. TLSFP (`test_fp_tlsfp.py`) checks each rule of `doc/tlsfp_sig.md` with hand-written hash inputs, since the draft's own vectors are partly wrong. `test_packager.py` checks the `debian/` files the packager renders: the changelog names the codename of each target (decision 041); and the order of package versions, which picks the package that the integration tests install (decision 048). `test_license.py` checks the license notices (decision 043): `LICENSE`, the SPDX and copyright lines at the top of every code file, and the documents that keep the license of their source. JA4T (`test_fp_ja4t.py`, decision 051): option lists laid out as the published values need, the SYNs of the kernel test of decision 051 and more malformed option lists, real saved SYNs of the development host, and IPv4 and IPv6 network headers. TCPFP (`test_fp_tcpfp.py`, decision 053): every test vector of the draft's Appendix A, MurmurHash3 known answers that do not come from the draft (SMHasher's verification value), each rule of the draft's sections 6 to 8 (segment selection, TTL buckets, NOPs next to TCP Fast Open, EOL, broken lengths, MSS, TFO state, the cursor that must not wrap, the longest raw string), and real saved SYNs. |
| `test_c_core.py` | Builds `c/{ja4,tlsfp,h2,hello,sha256,ja4t,tcpfp}_driver.c` with the module's matching cores (`clientfp_ja4.c`, `clientfp_tlsfp.c`, `clientfp_h2.c`, `clientfp_hello.c`, `clientfp_sha256.c`, `clientfp_ja4t.c`, `clientfp_tcpfp.c`) in the `nginx-clientfp-ctest` image (`docker/Dockerfile.ctest`), twice: with ASan + UBSan at -O1, and without sanitizers at -O2 (as the package) under valgrind's memcheck, which also reports reads of uninitialised memory and every block not freed. Every test below runs with both. JA4: all vectors, about 9,700 mutated hellos (status and all four forms must equal the reference), list caps, impossible input. TLSFP: the same vectors and mutations, plus corrupted ALPN / supported_versions / signature_algorithms / supported_groups inner lists (only that field may be empty) and lists of up to 32,767 entries; the driver aborts on any leaked temporary buffer. HTTP/2: probe cases and 400 random frame sequences translated into the hook calls the nginx patch makes, plus extreme event counts (the MD5 is checked with hashlib, as the module hashes with `ngx_md5`). ClientHello capture: every vector split into records every way, thousands of prefixes, hostile record streams, empty records, and shuffled, overlapping, conflicting QUIC CRYPTO fragments, SSLv2-format hellos, against `clientfp.fp.hello`; the number of bytes the TCP capture says it still needs must be a true lower bound. SHA-256: hashlib's digest for every length around the block boundaries, fed in pieces of every size. JA4T: every option kind with every length byte, 3,000 random option lists, and 6,000 random, cut and corrupted IPv4 and IPv6 SYNs with extension headers give the reference's fingerprint, or none where the reference finds no TCP header. TCPFP: the draft's vectors; every option kind with every length byte; 4,000 random TCP headers with random flags and TTLs and option lists rich in TCP Fast Open, MPTCP and RFC 6994 options next to NOP runs; 6,000 random, cut and corrupted SYNs: the fingerprint, raw string, MSS and TFO state must equal the reference's (`c/tcpfp_check.h` also checks that the hash field is the hash of the raw string); MurmurHash3 for every length up to 69 with several seeds. |
| `test_fuzz.py`, `fuzz/` | libFuzzer targets for the JA4, TLSFP, HTTP/2, JA4T and TCPFP cores and for the capture (whose output feeds JA4 and TLSFP), seeded with the vectors; `--fuzz-seconds` each. The corpus each run leaves is then replayed under memcheck (`fuzz/replay_main.c`, -O2, no sanitizers). Crash reproducers and logs go to `build/fuzz/<target>/`. |
| `integration/conftest.py` | Fixtures. `nginx_pkg` installs the `.deb` with `dpkg -i` into a clean container of the target distribution (`docker/Dockerfile.runtime`). `nginx_asan` runs the ASan/UBSan nginx in the ubuntu-26.04 build image, `nginx_valgrind` the `./build.sh valgrind` nginx under memcheck in the same image (with `valgrind/nginx.supp`); at the end of the session it is stopped gracefully so that memcheck reports leaks, and any memcheck output fails the session. All three serve `integration/clientfp-test.conf` with a fresh self-signed certificate and use `examples/echo_server.py` as the upstream. `srv` is each of the three in turn, checked after every test: still answering, no crashed worker, no sanitizer report, no memcheck error. `custom_nginx()` starts any of them with an `nginx.conf` of the test's own (`nginx_conf()`: other `events` or `http` settings) in a container of its own. Ports are random and published on 127.0.0.1. TCP and UDP share a port number for QUIC. Error logs end up in `build/test-logs/`. |
| `integration/test_package.py` | Package contents, conffiles, dependencies (the distribution's libssl, PCRE2, zlib), libssl and libcrypto resolved as shared libraries, `nginx -V`, packaged config valid, the changelog's distribution is the target's codename, `clientfp_refuse_sslv2_hello off` (a second nginx in the container answers an SSLv2-format hello, without a fingerprint). |
| `integration/test_fingerprints.py` | Against the package, the ASan build and the valgrind build (`srv`). `clientfp-ja4-probe` (41 client cases incl. HTTP/3; JA4 and TLSFP), `clientfp-h2-probe` (synthetic frame sequences), `clientfp-h2-clients` (real HTTP/2 clients over TLS and h2c). nginx must return exactly what the reference computes from the captured bytes. |
| `integration/test_headers.py` | `clientfp_request_header`, against the package, the ASan build and the valgrind build: headers reach the upstream over HTTP/1.1 and HTTP/2; client-sent copies are removed in any letter case; a server-level list replaces the http-level one; invalid names are rejected by `nginx -t`. |
| `integration/test_ja4t.py` | JA4T (decision 051) with SYNs from real TCP stacks. Inside the server's container, `syn_client.py` connects to a listener of its own with `TCP_SAVE_SYN` and then to nginx with the same socket options; nginx must report the reference's JA4T of the saved SYN, over HTTP/1.1 and TLS, for each request of a keep-alive connection, with `TCP_MAXSEG` and `SO_RCVBUF` changing window, MSS and window scale (shift 0 included); against the package, the ASan build and the valgrind build (`srv`). Against the package: the streams of one HTTP/2 connection (TLS and h2c) see one value, HTTP/3 has none, `clientfp off` gives none, and a reload to `clientfp on` makes the inherited listening sockets keep SYNs. |
| `integration/test_tcpfp.py` | TCPFP (decision 053), as `test_ja4t.py`: with the same socket options, nginx must report the four values that the reference computes from the saved SYN, for each request of a keep-alive connection over HTTP/1.1 and TLS (`srv`). Against the package: a SYN with a TCP Fast Open cookie request has the TCPFP of the same SYN without it and `$clientfp_tcpfp_fastopen` 1, while its JA4T lists kind 34; the streams of one HTTP/2 connection see one set of values; HTTP/3 and `clientfp off` give none. |
| `integration/test_hostile.py` | t3 against the package, the ASan build and the valgrind build under memcheck (`srv`). HTTP/2 coverage: every hooked frame split at every byte, floods (2730 settings, 20,000 PRIORITY, 1-octet CONTINUATION), malformed frames, odd pseudo-headers, dropped connections. TLS coverage: mutated hellos with consistent outer framing, impossible records, lists over the 1024 cap, half-open handshake floods, real handshakes whose hello is framed in 1- or 40-byte records or with empty records and sent whole, in 50-byte or in 1-byte TCP segments (the server's JA4 must equal the client's), a half-sent hello followed by FIN (released at once), an SSLv2-format hello (refused by default), real handshakes with up to 3,000 ciphers / 2,000 extensions (no JA4, exact TLSFP). After each test nginx must answer and must show no crashed worker, sanitizer report or memcheck error. |
| `integration/test_hello_wait.py` | How the TCP ClientHello capture waits, each case in an nginx of its own. Under `use poll` and `use select` (ASan and valgrind builds only; the package has epoll alone, decision 039): a hello that arrived whole is fingerprinted, one arriving in pieces is not, and a stalled hello does not make the worker spin. With `worker_connections 32`: connections whose hello has partly arrived survive while nginx closes idle connections to make room, then complete their handshakes with the right JA4 (decision 038). A hello sent a byte every half second is closed at `client_header_timeout`. |
| `valgrind/nginx.supp` | memcheck suppressions for the valgrind nginx: only blocks nginx itself allocates once per worker and never frees (the process exits). |

## When a test fails

- A C-core mismatch prints the hello in hex. Feed it to the reference: `clientfp-ja4 <hex>`. Feed it to the
  driver: `echo "t <hex>" | docker run --rm -i -v $PWD:/work -w /work nginx-clientfp-ctest build/ctest/asan/ja4_driver`.
  TLSFP: `clientfp-tlsfp <hex>` and `build/ctest/asan/tlsfp_driver`.
- An integration failure leaves the nginx error log in `build/test-logs/<container>.log`. ASan reports go to
  `build/test-logs/<container>-asan.log`, the valgrind nginx's full memcheck output to
  `build/test-logs/<container>-valgrind.log`.
- A memcheck finding in a C driver is printed in the test failure. To rerun one input by hand, prefix the driver
  with valgrind: `echo "t <hex>" | docker run --rm -i -v $PWD:/work -w /work nginx-clientfp-ctest valgrind -q
  --leak-check=full --track-origins=yes build/ctest/valgrind/ja4_driver`.
