# pqc-bench

Adversarial testing and benchmarking for post-quantum cryptography. Probe TLS endpoints, check ML-KEM implementations for the kind of bug that leaked wolfSSL keys, test for timing leaks, and benchmark handshake costs.

## Install

```bash
git clone https://github.com/jmrwilliams/pqc-bench.git
cd pqc-bench
uv python install 3.15
uv sync --extra test
```

## What you can do

### Probe a TLS endpoint

Find out what a server actually negotiates — not what a scanner says it supports.

```bash
pqc-bench probe --lab                           # test against local OpenSSL (no network)
pqc-bench probe 127.0.0.1:4433                  # a server on this machine
pqc-bench probe target:443 --scope scope.yaml   # a server you're authorised to test
```

Runs 8 tests against each target and shows, under each verdict, what it sent and what the server did. Here it is against Go's `crypto/tls` server with default settings:

```
$ pqc-bench probe 127.0.0.1:4441
pqc-bench probe: 127.0.0.1:4441

  PASS  group_negotiation   6/8 groups negotiated successfully
        sent:     one ClientHello per group, offering only that group
        accepted: X25519, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, secp256r1, secp384r1
        refused:  MLKEM768: alert 40 handshake_failure
        refused:  MLKEM1024: alert 40 handshake_failure

  PASS  hrr                 Server sent HelloRetryRequest for X25519MLKEM768
        sent:   groups [X25519MLKEM768, X25519], key share for X25519 only
        server: HelloRetryRequest for X25519MLKEM768

  PASS  split_clienthello   Split + padded ClientHello completed
        sent:   X25519MLKEM768 ClientHello, 1,911 bytes with 512 bytes of padding, in two writes (100 bytes, then the rest)
        server: completed the handshake (X25519MLKEM768, ecdsa_secp256r1_sha256)

  PASS  modulus_check       Server rejected invalid ML-KEM key (coefficient >= q)
        sent:   X25519MLKEM768 key share whose ML-KEM-768 key has coefficient 0 set to 3329 (q; valid range is 0-3328)
        server: alert 47 illegal_parameter
        then:   valid X25519MLKEM768 handshake completed (server still serving)

  PASS  wrong_length        Truncated: rejected, All-zero: rejected
        sent:   X25519MLKEM768 key share cut to its first 10 bytes
        server: alert 47 illegal_parameter
        then:   valid X25519MLKEM768 handshake completed (server still serving)
        sent:   X25519 key share of 32 zero bytes (a low-order point)
        server: alert 47 illegal_parameter
        then:   valid X25519 handshake completed (server still serving)

  PASS  p256_ca_detection   No P-256 CA keys in the chain the server sent; leaf key is P-256 (not affected)
        cert[0] leaf P-256    CN=localhost

  PASS  flight_size         S->C: 1,748 bytes, C->S: 1,395 bytes
        sent:   X25519MLKEM768 ClientHello and Finished, 1,395 bytes
        server: completed the handshake (X25519MLKEM768, ecdsa_secp256r1_sha256)
        server: first flight 1,748 bytes (TCP initial window 14,480; QUIC 3x budget 4,185)

  PASS  tls12_fallback      TLS 1.2 refused; TLS 1.3 only
        sent:   ClientHello offering TLS 1.2 only (via Python ssl / OpenSSL)
        server: refused: [SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version (_ssl.c:1148)

  8 passed, 0 failed, 0 flagged, 8 tests

  This is a capability statement: the server can negotiate these configurations, not that it always will.
```

Each test targets a specific way PQC migration silently fails:

| Test | What it catches |
|------|----------------|
| Group negotiation | Which key exchange groups the server actually supports (not just advertises) |
| HelloRetryRequest | Server silently accepting classical when it should prefer hybrid ([openssl#34325](https://github.com/openssl/openssl/issues/34325)) |
| Split ClientHello | Middleboxes or servers that break on large ClientHellos ([tldr.fail](https://tldr.fail)) |
| Modulus check | Missing FIPS 203 input validation (accepts ML-KEM keys with coefficients ≥ q) |
| Wrong-length key share | Missing RFC 8446 length checks |
| P-256 CA detection | P-256 CA keys in the cert chain (Chrome/Edge distrust these March 2027) |
| Flight size | Server response exceeds TCP initial congestion window (14,480 bytes) |
| TLS 1.2 fallback | Endpoint still accepts TLS 1.2 (structural path to classical key exchange) |

Output: terminal summary, HTML report (`--html`), CycloneDX-compatible JSON (`--json`) for integration with CBOM tools.

### Check that ML-KEM really compares the whole ciphertext

ML-KEM decapsulation must re-encrypt what it decrypts and compare the result, byte for byte, with the ciphertext it received. If any byte differs it must return a decoy key. Some code compares too few bytes: wolfSSL's AVX2 and NEON paths did, and for a reused key that let an attacker recover the private key. FIPS validation and constant-time analysis don't catch it, so the only test is to modify ciphertexts and see what comes back, on the build and CPU you actually deploy.

```bash
pqc-bench assure lab                         # prove the tool works first (~30s)
pqc-bench assure decaps                      # test the OpenSSL on this machine
pqc-bench assure decaps --custom my_lib.py   # test your own library
pqc-bench assure client --listen 127.0.0.1:4433   # test a TLS client, no source needed
```

```
$ pqc-bench assure decaps
PASS   OpenSSL ML-KEM-768 (via pyca/cryptography)
       Every modified ciphertext was rejected. (1088 of 1088 ciphertext bytes tested)
PASS   OpenSSL ML-KEM-1024 (via pyca/cryptography)
       Every modified ciphertext was rejected. (1568 of 1568 ciphertext bytes tested)
```

And what a broken implementation looks like (this one is broken on purpose, in `assure lab`):

```
CAUGHT ML-KEM-768 reference with comparison skipping bytes 1056-1087  (broken on purpose)
       Decapsulation accepted a modified ciphertext. At least 32 bytes (2.9% of the ciphertext) are not covered by the comparison: bytes 1056-1087. (143 of 1088 ciphertext bytes tested)
```

`assure client` is the black-box version: pqc-bench acts as the TLS server and sends your client a ciphertext modified so that it still decrypts to the same message. A correct client notices and the handshake fails; a client that skips the byte finishes the handshake. Against the real wolfSSL 5.9.1 client it finds the AVX2 bug over the wire, with no access to wolfSSL's code:

```
$ pqc-bench assure client --listen 127.0.0.1:4433 --group MLKEM1024 --positions all
FAIL   external TLS client via 127.0.0.1:4433 (MLKEM1024)
       The client accepted a modified ciphertext. At least 32 bytes (2.0% of the ciphertext) are not covered by the comparison: bytes 1536-1567. (1568 of 1568 ciphertext bytes tested)
```

Go, BoringSSL, Chrome, OpenSSL and wolfSSL 5.9.2 and later pass. Versions and how to rerun them are in [`interop/`](interop/README.md). See the [assure guide](docs/assure-guide.md).

### Test for timing leaks

Point it at a PQC library and find out if it leaks secret information through timing.

```bash
pqc-bench timing                              # test OpenSSL (12 built-in tests)
pqc-bench timing --suite all --html report.html   # all suites with HTML report
pqc-bench timing --custom my_test.py          # test your own library
```

12 built-in tests across ML-KEM and ML-DSA, plus a calibration suite. See the [timing guide](docs/timing-guide.md).

### Benchmark TLS handshake costs

Measure what PQC costs in real TLS 1.3 handshakes. 9 configurations from classical through hybrid to PQ-only.

```bash
pqc-bench tls                                 # quick benchmark
pqc-bench tls -n 2000 --html report.html      # more samples, HTML report
```

See the [TLS guide](docs/tls-guide.md).

### Combined report

Run everything and produce one report customized to your environment:

```bash
pqc-bench report --html report.html \
  --label "Production API" \
  --connections 500000 \
  --rtt 20 \
  --resumption-rate 0.7 \
  --pqc-client-pct 60 \
  --egress-cost 0.09 \
  --sensitivity-years 10
```

## Environment options

Customize the report for your setup:

| Option | What it does | Example |
|--------|-------------|---------|
| `--label TEXT` | Names the report | `--label "Prod API"` |
| `--connections N` | Daily connection volume | `--connections 500000` |
| `--rtt MS` | Network round-trip time (default: 50ms) | `--rtt 20` |
| `--resumption-rate 0-1` | TLS session resumption rate | `--resumption-rate 0.7` |
| `--pqc-client-pct 0-100` | % of clients that support PQC | `--pqc-client-pct 60` |
| `--egress-cost $/GB` | Cloud egress price → $/year | `--egress-cost 0.09` |
| `--sensitivity-years N` | Data confidentiality window | `--sensitivity-years 25` |
| `--peak-cps N` | Peak connections/second | `--peak-cps 500` |
| `--baseline TEXT` | Baseline config to compare against | `--baseline "RSA-4096"` |

## Custom timing tests

Test any PQC library with Python bindings:

```bash
pqc-bench timing --custom-template > my_test.py
# edit it, then:
pqc-bench timing --custom my_test.py --html report.html
```

A working example is in [examples/test_my_library.py](examples/test_my_library.py).

## Authorization

`probe` refuses to connect to any non-loopback target that isn't in an explicit scope file, and it checks before opening a connection. `--lab` and loopback targets (`localhost`, `127.0.0.1`, `::1`) need no scope file. For anything else:

```yaml
# scope.yaml: the hosts you own and are authorised to test
version: 1
allow:
  - myserver.example.com   # an exact hostname
  - 192.0.2.10             # an exact IP address
  - 10.0.0.0/8             # or a whole network
```

```bash
pqc-bench probe myserver.example.com:443 --scope scope.yaml
```

`assure client --listen` is gated the same way: on a non-loopback address it needs `--scope`, and only client addresses in the file are served.

This is the line between a security tool and an attack tool.

## Documentation

- [Probe guide](docs/probe-guide.md) — the 8 tests, how to read PASS, FAIL, FLAG, SKIP and the evidence lines, scope files, limitations
- [Assure guide](docs/assure-guide.md) — how the ciphertext-modification test works, how to read it, limitations
- [Timing guide](docs/timing-guide.md) — 12 tests, methodology, how to read results
- [TLS guide](docs/tls-guide.md) — 9 configurations, byte counts, scale projections
- [Design decisions](docs/decisions.md) — why the tool is built the way it is
- [Contributing](CONTRIBUTING.md) — how to contribute, DCO sign-off
- [Security](SECURITY.md) — responsible disclosure

## Architecture

```
src/pqc_bench/
    engine/     Adversarial TLS 1.3 protocol engine (byte-level handshake construction)
    probe/      Endpoint capability and conformance testing
    assure/     ML-KEM decapsulation correctness: modified-ciphertext sweeps
    timing/     Timing side-channel harness
    tls/        TLS handshake benchmarks
    mlkem/      ML-KEM reference implementation (FIPS 203, educational)
    report.py   Combined report generation
    cli.py      CLI entry point
```

The adversarial engine constructs TLS handshake messages byte by byte, so tests can send malformed inputs and control packet segmentation. It uses the ML-KEM reference for input crafting and pyca/cryptography for the TLS key schedule.

## License

Apache-2.0
