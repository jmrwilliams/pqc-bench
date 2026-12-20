# pqc-bench

Benchmark post-quantum cryptography on your machine. Measures timing side-channels and TLS handshake costs.

## Install

**Option A: pip** (not yet published to PyPI)

```bash
pip install pqc-bench
```

**Option B: Clone and run with uv**

```bash
git clone https://github.com/jmrwilliams/pqc-bench.git
cd pqc-bench
uv python install 3.15
uv sync --extra test
```

## Run

```bash
pqc-bench report --html report.html
```

This runs both the timing analysis and TLS benchmarks, then produces a combined HTML report:

```
Running timing analysis (5000 samples per class)...

  OpenSSL ML-KEM  (key exchange)
  ✅ PASS  ML-KEM-768 Decaps     (40µs vs 40µs)
  ✅ PASS  ML-KEM-1024 Decaps    (56µs vs 56µs)

  OpenSSL ML-DSA  (digital signatures)
  ✅ PASS  ML-DSA-44 Sign        (122µs vs 122µs)
  ✅ PASS  ML-DSA-65 Sign        (195µs vs 196µs)

Running TLS 1.3 handshake benchmark (5000 handshakes per config)...

  Configuration                        p50       p95     C→S     S→C   Total
  --------------------------------------------------------------------------
  X25519 + ECDSA                     0.3ms     0.3ms    354B  3,364B  3,718B
  X25519MLKEM768 + ECDSA             0.4ms     0.4ms  1,470B  3,397B  4,867B
  X25519MLKEM768 + ML-DSA-65         1.0ms     1.1ms  1,470B 13,803B 15,273B ⚠

  ⚠ X25519MLKEM768 + ML-DSA-65: server sends 13,803 bytes, which exceeds the
    TCP initial congestion window (14,480 bytes). This adds an extra round trip.

HTML report: report.html
```

## What you get

**Timing analysis** tests PQC libraries for timing side-channel leaks. It runs cryptographic operations thousands of times with two types of input and checks whether the timing differs. Each test reports PASS, WARN, or FAIL with statistical confidence based on Welch's t-test.

**TLS benchmarks** measure handshake latency and bytes on the wire for 9 configurations covering classical, hybrid, and fully post-quantum TLS 1.3. The report includes scale projections showing the bandwidth and latency impact at 10K, 1M, and 100M connections per day.

[See a sample report](docs/sample-report.html)

## Individual commands

For more control, run each benchmark separately:

```bash
# Timing analysis only
pqc-bench timing                              # test OpenSSL ML-KEM and ML-DSA
pqc-bench timing --suite all -n 50000         # all suites, more samples
pqc-bench timing --html report.html           # HTML report

# TLS benchmarks only
pqc-bench tls                                 # 500 handshakes per config
pqc-bench tls -n 2000 --html report.html      # more samples, HTML report
pqc-bench tls --json data.json                # machine-readable output
```

See the [timing guide](docs/timing-guide.md) and [TLS guide](docs/tls-guide.md) for details on methodology, how to read results, and limitations.

## Custom tests

Test any PQC library with Python bindings:

```bash
pqc-bench timing --custom-template > my_test.py   # get a template
# edit my_test.py — fill in setup, make_class_a, make_class_b, operation
pqc-bench timing --custom my_test.py --html my_report.html
```

A working example is in [examples/test_my_library.py](examples/test_my_library.py).

## What's tested

### Timing analysis

| Algorithm | Operation | Tests | What it checks |
|-----------|-----------|-------|----------------|
| ML-KEM-768 | Encaps + Decaps | 2 | Does key exchange leak whether a ciphertext is valid? |
| ML-KEM-1024 | Encaps + Decaps | 2 | Same, at higher security level |
| ML-DSA-44 | Sign + Verify | 2 | Does signing leak message content? Does verify leak validity? |
| ML-DSA-65 | Sign + Verify | 2 | Same, at higher security level |
| ML-DSA-87 | Sign + Verify | 2 | Same, at highest security level |
| Calibration | Leaky + Safe compare | 2 | Is the measurement harness working? |

The library tested is OpenSSL via [pyca/cryptography](https://cryptography.io/).

### TLS configurations

| Configuration | Key exchange | Certificates | What it represents |
|--------------|-------------|-------------|-------------------|
| X25519 + ECDSA | Classical | ECDSA P-256 | Baseline — what most websites use today |
| X25519 + RSA-2048 | Classical | RSA-2048 | Common enterprise minimum |
| X25519 + RSA-3072 | Classical | RSA-3072 | NIST 112-bit security equivalent |
| X25519 + RSA-4096 | Classical | RSA-4096 | High-security environments |
| X25519MLKEM768 + ECDSA | Hybrid | ECDSA P-256 | What Chrome/Firefox negotiate today |
| MLKEM768 + ECDSA | PQ-only | ECDSA P-256 | PQ key exchange, no classical fallback |
| X25519 + ML-DSA-65 | Classical | ML-DSA-65 | Classical kex with PQ certificates |
| X25519MLKEM768 + ML-DSA-65 | Hybrid | ML-DSA-65 | Full PQ: hybrid kex + PQ certs |
| MLKEM768 + ML-DSA-65 | PQ-only | ML-DSA-65 | Everything PQ, no classical at all |

The project also includes readable Python implementations of ML-KEM (FIPS 203), validated against NIST test vectors. These are educational — not constant-time, not for production use.

## Documentation

- [Timing guide](docs/timing-guide.md) — methodology, how to read results, limitations
- [TLS guide](docs/tls-guide.md) — configurations, byte counts, scale projections, measurement approach
- [Design decisions](docs/decisions.md) — why the tool is built the way it is
- [Sample report](docs/sample-report.html) — combined HTML output

## License

MIT
