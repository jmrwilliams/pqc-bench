# Interop: running pqc-bench against other TLS stacks

This directory holds the clients and servers we used to check `pqc-bench` against TLS implementations other than OpenSSL, and the results. Everything runs in Docker except Chrome, which runs from its normal install.

Two things are checked:

1. **The engine speaks each group correctly.** The engine, as a client, completes a handshake with each library's server for every ML-KEM group that library offers. As a server it completes the unmodified control handshakes in step 2.
2. **`assure client` gets the right answer.** A full sweep (`--positions all`, every ciphertext byte) against each library's client. Current releases should pass. wolfSSL 5.9.1, which has the AVX2 comparison bug (CVE-2026-10097), should fail with the exact bytes it skips.

## Results

Run on 20 December 2026 on an Intel Core Ultra 7 265H (x86-64, AVX2), Windows 11 with Docker Desktop. Every sweep tested every ciphertext byte.

| Client | Version | Groups swept | `assure client` result |
|---|---|---|---|
| Go `crypto/tls` | 1.27.5 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024 | ✅ PASS on all four |
| BoringSSL `bssl client` | `f825229` (2026-12-18) | X25519MLKEM768, MLKEM1024 | ✅ PASS on both |
| wolfSSL example client | master `17ff1cf` (2026-12-20) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024 | ✅ PASS on all five |
| wolfSSL example client | 5.9.2 | SecP384r1MLKEM1024, MLKEM1024 | ✅ PASS on both (the fixed release) |
| wolfSSL example client | 5.9.1 | the same five | ❌ **FAIL** on SecP384r1MLKEM1024 and MLKEM1024: bytes 1536-1567 unchecked. ✅ PASS on the three ML-KEM-768 groups¹ |
| Chrome, headless | 159.0.8154.108 (Windows) | X25519MLKEM768 | ✅ PASS |
| OpenSSL (Python `ssl`) | 3.5.10 | all five, via `assure client --lab` and the test suite | ✅ PASS |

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

**Not covered:** rustls, NSS/Firefox, Safari, Java, any ARM CPU (wolfSSL's NEON bug, CVE-2026-6330, is untested), and `pqc-bench probe` against these servers, because `probe` only supports `--lab` today.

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

## What we learned running these

- **Silence isn't a rejection.** Chrome sometimes tore down a connection mid-handshake as its process exited. On Windows, a client that aborted with records still unread sometimes had its alert destroyed by the TCP reset that followed. The sweep now counts a byte as rejected only when it sees the client's alert, or a record encrypted under a key other than the real one; silent connections are retried, then reported (see [decision 019](../docs/decisions.md)).
- **Strict certificate checks.** Python 3.13+'s default context rejected the test certificates for lacking key identifiers. They now carry the usual extensions ([decision 020](../docs/decisions.md)).
- **Docker Desktop's port forwarding sometimes stalls** for a minute or more partway through a run of a thousand connections, and it got worse over a long day of runs. The listener then reports that the client stopped connecting and gives no verdict, which is the right answer; rerun the sweep. The wolfSSL loop retries refused connects for this reason.
- **Chrome makes about four connections per page load** when the handshake fails, because it retries. Each connection is judged on its own, so a full ML-KEM-768 sweep took about 280 page loads.
