# Interop: running pqc-bench against other TLS stacks

This directory holds the clients and servers we used to check `pqc-bench` against TLS implementations other than OpenSSL, and the results. Everything runs in Docker except Chrome, which runs from its normal install.

Three things are checked:

1. **The engine speaks each group correctly.** The engine, as a client, completes a handshake with each library's server for every ML-KEM group that library offers. As a server it completes the unmodified control handshakes in step 2.
2. **`assure client` gets the right answer.** A full sweep (`--positions all`, every ciphertext byte) against each library's client. Current releases should pass. wolfSSL 5.9.1, which has the AVX2 comparison bug (CVE-2026-10097), should fail with the exact bytes it skips.
3. **`probe` works against real servers.** All 8 tests against each library's server in its default configuration.

## Results

Run on 20 December 2026 on an Intel Core Ultra 7 265H (x86-64, AVX2), Windows 11 with Docker Desktop. Every sweep tested every ciphertext byte.

| Client | Version | Groups swept | `assure client` result |
|---|---|---|---|
| Go `crypto/tls` | 1.27.5 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024 | PASS on all four |
| BoringSSL `bssl client` | `f825229` (2026-12-18) | X25519MLKEM768, MLKEM1024 | PASS on both |
| wolfSSL example client | master `17ff1cf` (2026-12-20) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024 | PASS on all five |
| wolfSSL example client | 5.9.2 | SecP384r1MLKEM1024, MLKEM1024 | PASS on both (the fixed release) |
| wolfSSL example client | 5.9.1 | the same five | **FAIL** on SecP384r1MLKEM1024 and MLKEM1024: bytes 1536-1567 unchecked. PASS on the three ML-KEM-768 groups¹ |
| Chrome, headless | 159.0.8154.108 (Windows) | X25519MLKEM768 | PASS |
| OpenSSL (Python `ssl`) | 3.5.10 | all five, via `assure client --lab` and the test suite | PASS |

¹ Every row was run with the current code ([decision 019](../docs/decisions.md)) except wolfSSL 5.9.1 on pure MLKEM768. Its full pass came from the run before that change. Three reruns after it stopped partway, each because Docker Desktop's port forwarding stalled, so they produced no verdict (see below).

wolfSSL 5.9.1, ML-KEM-1024, as the tool reports it:

```
❌ FAIL   external TLS client via 127.0.0.1:19501 (MLKEM1024)
         The client accepted a modified ciphertext. At least 32 bytes (2.0% of the ciphertext) are not covered by the comparison: bytes 1536-1567. (1568 of 1568 ciphertext bytes tested)
```

That matches the published bug: the AVX2 comparison covered 1,536 of 1,568 bytes. ML-KEM-768 ciphertexts (1,088 bytes, an exact multiple of 32) aren't affected, and the tool passes them. wolfSSL was built with `--enable-intelasm`, so it used its AVX2 code on this CPU.

The engine as a client completed handshakes with every group each server offers:

| Server | Groups |
|---|---|
| Go 1.27.5 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024 |
| BoringSSL `f825229` | X25519MLKEM768, MLKEM1024 |
| wolfSSL master | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024 |

Go doesn't implement pure MLKEM768. BoringSSL doesn't implement the NIST-curve hybrids or pure MLKEM768. wolfSSL needs `--enable-tls-mlkem-standalone` for the pure ML-KEM groups.

### `probe` against each server, default configuration

| Server | Groups | HRR | Malformed keys | TLS 1.2 | Summary |
|---|---|---|---|---|---|
| Go 1.27.5 | 6/8 | PASS: asks for the hybrid | PASS: alert 47 each time, still serving | PASS: refused | 8 passed |
| BoringSSL `f825229` | 4/8 | PASS: asks for the hybrid | PASS: alert 47 each time, still serving | FLAG: accepted | 7 passed, 1 flagged |
| wolfSSL master, example server | 8/8 | FLAG: takes X25519 without asking | see below | FLAG: accepted | 3 passed, 2 failed, 3 flagged |

The groups each server negotiates by default: Go has everything except MLKEM768 and MLKEM1024; BoringSSL has X25519MLKEM768, X25519, secp256r1 and secp384r1. Both refuse the rest with `alert 40 handshake_failure`.

The wolfSSL row is the example program, not the library. `examples/server/server` exits after any failed handshake, so it ran in a restart loop, and each malformed-key test still catches it down. The evidence shows what happened:

- **Invalid ML-KEM key:** `alert 47 illegal_parameter`, then the follow-up valid handshake failed. The alert proves wolfSSL rejected the key, so this is FLAG (rejected, then stopped serving), not FAIL.
- **Truncated key share:** the same, `alert 47`.
- **All-zero X25519 share:** wolfSSL sent a **ServerHello** and then closed without an alert. It didn't complete the handshake, but without an alert and with the server gone afterwards, the probe can't call it a rejection: inconclusive.
- **Certificate chain:** couldn't be fetched, because the server was still restarting.

Testing wolfSSL's validation properly needs a server built on the library that keeps running after a failed handshake.

```
$ pqc-bench probe 127.0.0.1:4443
pqc-bench probe: 127.0.0.1:4443

  PASS  group_negotiation   8/8 groups negotiated successfully
        sent:     one ClientHello per group, offering only that group
        accepted: X25519, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, SecP384r1MLKEM1024, MLKEM1024, secp256r1, secp384r1

  FLAG  hrr                 Server accepted X25519 without asking for X25519MLKEM768: silent downgrade (see openssl#34325)
        sent:   groups [X25519MLKEM768, X25519], key share for X25519 only
        server: completed the handshake (X25519, ecdsa_secp256r1_sha256)

  PASS  split_clienthello   Split + padded ClientHello completed
        sent:   X25519MLKEM768 ClientHello, 1,911 bytes with 512 bytes of padding, in two writes (100 bytes, then the rest)
        server: completed the handshake (X25519MLKEM768, ecdsa_secp256r1_sha256)

  FLAG  modulus_check       Server rejected invalid ML-KEM key (alert 47 illegal_parameter), then stopped completing valid handshakes
        sent:   MLKEM768 key share whose ML-KEM-768 key has coefficient 0 set to 3329 (q; valid range is 0-3328)
        server: alert 47 illegal_parameter
        then:   valid MLKEM768 handshake failed too: closed the connection without responding

  FAIL  wrong_length        Truncated: rejected, All-zero: inconclusive (the server stopped completing valid handshakes afterwards, so the failure may be a crash rather than a rejection)
        sent:   X25519MLKEM768 key share cut to its first 10 bytes
        server: alert 47 illegal_parameter
        then:   valid X25519MLKEM768 handshake failed too: closed the connection without responding
        sent:   X25519 key share of 32 zero bytes (a low-order point)
        server: closed the connection after its ServerHello
        then:   valid X25519 handshake failed too: closed the connection without responding

  FAIL  p256_ca_detection   Could not fetch the certificate chain
        sent:   ClientHello via Python ssl / OpenSSL, to read the chain
        server: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol (_ssl.c:1148)

  PASS  flight_size         S->C: 2,123 bytes, C->S: 1,395 bytes
        sent:   X25519MLKEM768 ClientHello and Finished, 1,395 bytes
        server: completed the handshake (X25519MLKEM768, ecdsa_secp256r1_sha256)
        server: first flight 2,123 bytes (TCP initial window 14,480; QUIC 3x budget 4,185)

  FLAG  tls12_fallback      Endpoint accepts TLS 1.2 (classical key exchange only on that path)
        sent:   ClientHello offering TLS 1.2 only (via Python ssl / OpenSSL)
        server: completed a TLS 1.2 handshake (ECDHE-ECDSA-AES256-GCM-SHA384)

  3 passed, 2 failed, 3 flagged, 8 tests

  This is a capability statement: the server can negotiate these configurations, not that it always will.
```

### `probe` against the Open Quantum Safe test server

[test.openquantumsafe.org](https://test.openquantumsafe.org/) is a public interop server (nginx with OQS's provider) with one port per signature and key-exchange combination. Probed with the user's authorization on ports 6002 (ECDSA P-256 certificates, default groups) and 6326 (ML-DSA-65 certificates, default groups):

| Port | Groups | HRR | Malformed keys | P-256 CA | Flight | TLS 1.2 | Summary |
|---|---|---|---|---|---|---|---|
| 6002 | 8/8 | FLAG | PASS: alert 47 | FLAG: P-256 intermediate | 2,921 bytes | PASS: refused | 6 passed, 2 flagged |
| 6326 | 8/8 | FLAG | PASS: alert 47 | PASS: ML-DSA-65 chain | 13,164 bytes, over the QUIC 3x budget | PASS: refused | 7 passed, 1 flagged |

```
$ pqc-bench probe test.openquantumsafe.org:6002 --scope scope.yaml
pqc-bench probe: test.openquantumsafe.org:6002

  PASS  group_negotiation   8/8 groups negotiated successfully
        sent:     one ClientHello per group, offering only that group
        accepted: X25519, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, SecP384r1MLKEM1024, MLKEM1024, secp256r1, secp384r1

  FLAG  hrr                 Server accepted X25519 without asking for X25519MLKEM768: silent downgrade (see openssl#34325)
        sent:   groups [X25519MLKEM768, X25519], key share for X25519 only
        server: completed the handshake (X25519, ecdsa_secp256r1_sha256)

  PASS  split_clienthello   Split + padded ClientHello completed
        sent:   X25519MLKEM768 ClientHello, 1,944 bytes with 512 bytes of padding, in two writes (100 bytes, then the rest)
        server: completed the handshake (X25519MLKEM768, ecdsa_secp256r1_sha256)

  PASS  modulus_check       Server rejected invalid ML-KEM key (coefficient >= q)
        sent:   MLKEM768 key share whose ML-KEM-768 key has coefficient 0 set to 3329 (q; valid range is 0-3328)
        server: alert 47 illegal_parameter
        then:   valid MLKEM768 handshake completed (server still serving)

  PASS  wrong_length        Truncated: rejected, All-zero: rejected
        sent:   X25519MLKEM768 key share cut to its first 10 bytes
        server: alert 47 illegal_parameter
        then:   valid X25519MLKEM768 handshake completed (server still serving)
        sent:   X25519 key share of 32 zero bytes (a low-order point)
        server: alert 47 illegal_parameter
        then:   valid X25519 handshake completed (server still serving)

  FLAG  p256_ca_detection   P-256 CA key in 1 certificate(s); leaf key is P-256 (not affected)
        cert[0] leaf P-256    CN=test.openquantumsafe.org
        cert[1] CA   P-256    CN=oqstest_intermediate_ecdsap256

  PASS  flight_size         S->C: 2,921 bytes, C->S: 1,428 bytes
        sent:   X25519MLKEM768 ClientHello and Finished, 1,428 bytes
        server: completed the handshake (X25519MLKEM768, ecdsa_secp256r1_sha256)
        server: first flight 2,921 bytes (TCP initial window 14,480; QUIC 3x budget 4,284)

  PASS  tls12_fallback      TLS 1.2 refused; TLS 1.3 only
        sent:   ClientHello offering TLS 1.2 only (via Python ssl / OpenSSL)
        server: refused: [SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version (_ssl.c:1148)

  6 passed, 0 failed, 2 flagged, 8 tests

  This is a capability statement: the server can negotiate these configurations, not that it always will.
```

**Not covered:** rustls, NSS/Firefox, Safari, Java, and any ARM CPU (wolfSSL's NEON bug, CVE-2026-6330, is untested).

## Reproducing

Build the images (from the repository root):

```bash
docker build -t pqc-interop-go        interop/go
docker build -t pqc-interop-boringssl interop/boringssl
docker build -t pqc-interop-wolfssl   interop/wolfssl
docker build -t pqc-interop-wolfssl:5.9.1 --build-arg WOLFSSL_REF=v5.9.1-stable interop/wolfssl
docker build -t pqc-interop-wolfssl:5.9.2 --build-arg WOLFSSL_REF=v5.9.2-stable interop/wolfssl
```

The BoringSSL and wolfSSL-master images build whatever is at the tip of those repositories that day; the versions above are what we got.

### `assure client` against a library's client

In one terminal, start the listener. `--write-ca` puts the test CA where the containers can read it:

```bash
pqc-bench assure client --listen 127.0.0.1:4433 --write-ca interop/ca.pem --group MLKEM1024 --positions all
```

Wait for the `Listening on` line, then in a second terminal run one of the clients. Containers reach the listener through `host.docker.internal`; Docker Desktop forwards that to the host's loopback, so no scope file is needed.

```bash
# Go
docker run --rm -v "$PWD/interop:/w" pqc-interop-go client host.docker.internal:4433 MLKEM1024 1700 /w/ca.pem

# BoringSSL
docker run --rm -v "$PWD/interop:/w" -e HOST=host.docker.internal -e PORT=4433 -e CURVES=MLKEM1024 \
  -e CA=/w/ca.pem -e N=1700 --entrypoint sh pqc-interop-boringssl /w/boringssl/loop.sh

# wolfSSL 5.9.1 (the vulnerable release)
docker run --rm -v "$PWD/interop:/w" -e HOST=host.docker.internal -e PORT=4433 -e PQC=ML_KEM_1024 \
  -e CA=/w/ca.pem -e N=1700 pqc-interop-wolfssl:5.9.1 sh /w/wolfssl/loop.sh
```

The loop counts (1700) are just "more than the sweep needs" (1,570 for ML-KEM-1024). Connections after the sweep ends are refused, which is harmless. Group names differ between libraries:

| `--group` | Go | BoringSSL `CURVES` | wolfSSL `PQC` |
|---|---|---|---|
| X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| SecP256r1MLKEM768 | SecP256r1MLKEM768 | (not supported) | SecP256r1MLKEM768 |
| SecP384r1MLKEM1024 | SecP384r1MLKEM1024 | (not supported) | SecP384r1MLKEM1024 |
| MLKEM768 | (not supported) | (not supported) | ML_KEM_768 |
| MLKEM1024 | MLKEM1024 | MLKEM1024 | ML_KEM_1024 |

For Chrome, see the PowerShell loop in the [assure guide](../docs/assure-guide.md#assure-client-test-a-tls-client-without-its-source).

### The engine against a library's server

```bash
docker run -d --rm --name srv -p 127.0.0.1:4434:4434 pqc-interop-go server 4434 SecP384r1MLKEM1024
uv run python interop/engine_client.py 4434 SecP384r1MLKEM1024
docker stop srv
```

The BoringSSL server is `pqc-interop-boringssl server -accept 4434 -curves MLKEM1024 -min-version tls1.3 -loop`. The wolfSSL server is `docker run -w /wolfssl ... pqc-interop-wolfssl server -v 4 -b -i -p 4434 --pqc ML_KEM_1024 -c certs/server-ecc.pem -k certs/ecc-key.pem -d`.

### `probe` against a library's server

Start the server with its default groups, then probe it. Loopback needs no scope file.

```bash
docker run -d --rm --name srv -p 127.0.0.1:4441:4441 pqc-interop-go server 4441 default
pqc-bench probe 127.0.0.1:4441
docker stop srv

docker run -d --rm --name srv -p 127.0.0.1:4442:4442 pqc-interop-boringssl server -accept 4442 -loop
pqc-bench probe 127.0.0.1:4442
docker stop srv

# wolfSSL's example server exits after a failed handshake; restart it in a loop
docker run -d --rm --name srv -w /wolfssl -p 127.0.0.1:4443:4443 pqc-interop-wolfssl \
  sh -c 'while true; do server -b -i -p 4443 -c certs/server-ecc.pem -k certs/ecc-key.pem -d -v d; done'
pqc-bench probe 127.0.0.1:4443
docker stop srv
```

## What we learned running these

- **Silence isn't a rejection.** Chrome sometimes tore down a connection mid-handshake as its process exited. On Windows, a client that aborted with records still unread sometimes had its alert destroyed by the TCP reset that followed. The sweep now counts a byte as rejected only when it sees the client's alert, or a record encrypted under a key other than the real one; silent connections are retried, then reported (see [decision 019](../docs/decisions.md)).
- **Strict certificate checks.** Python 3.13+'s default context rejected the test certificates for lacking key identifiers. They now carry the usual extensions ([decision 020](../docs/decisions.md)).
- **Docker Desktop's port forwarding sometimes stalls** for a minute or more partway through a run of a thousand connections, and it got worse over a long day of runs. The listener then reports that the client stopped connecting and gives no verdict, which is the right answer; rerun the sweep. The wolfSSL loop retries refused connects for this reason.
- **Chrome makes about four connections per page load** when the handshake fails, because it retries. Each connection is judged on its own, so a full ML-KEM-768 sweep took about 280 page loads.
