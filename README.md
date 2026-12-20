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

Customize for your environment:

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
  X25519 + ECDSA                     0.9ms     2.0ms    315B  1,062B  1,377B
  X25519MLKEM768 + ECDSA             1.2ms     2.4ms  1,491B  2,150B  3,641B
  X25519MLKEM768 + ML-DSA-65         4.6ms    10.2ms  1,491B 15,656B 17,147B ⚠

  ⚠ X25519MLKEM768 + ML-DSA-65: server sends 15,656 bytes, which exceeds the
    TCP initial congestion window (14,480 bytes). This adds an extra round trip.

HTML report: report.html
```

## What you get

**Timing analysis** tests PQC libraries for timing side-channel leaks. It runs cryptographic operations thousands of times with two types of input and checks whether the timing differs. Each test reports PASS, WARN, or FAIL with statistical confidence based on Welch's t-test.

**TLS benchmarks** measure handshake latency and bytes on the wire for 9 configurations covering classical, hybrid, and fully post-quantum TLS 1.3. The report includes scale projections showing the bandwidth and latency impact at 10K, 1M, and 100M connections per day.

[See a sample report](docs/sample-report.html)

## Environment options

Describe your setup and the report gives you projections specific to it:

| Option | What it does | Example |
|--------|-------------|---------|
| `--label TEXT` | Names the report (shows in header) | `--label "Prod API"` |
| `--connections N` | Your daily connection volume | `--connections 500000` |
| `--rtt MS` | Your network round-trip time (default: 50ms) | `--rtt 20` |
| `--resumption-rate 0-1` | TLS session resumption rate. 0.7 = 70% of connections skip full handshake | `--resumption-rate 0.7` |
| `--pqc-client-pct 0-100` | % of clients that support PQC. Rest fall back to classical | `--pqc-client-pct 60` |
| `--egress-cost $/GB` | Cloud egress price. Turns bandwidth into $/year | `--egress-cost 0.09` |
| `--sensitivity-years N` | How long your data must stay secret. Frames "harvest now, decrypt later" urgency | `--sensitivity-years 25` |
| `--peak-cps N` | Peak new connections/second. Checks if your CPU can handle PQC at peak | `--peak-cps 500` |
| `--chain-depth N` | Certificates in server chain (default: 2). More = more bytes with PQC certs | `--chain-depth 3` |
| `--baseline TEXT` | Compare against this config instead of ECDSA | `--baseline "RSA-4096"` |

Without these options, the report uses generic presets (10K/1M/100M connections, 50ms RTT). With them, it shows your actual numbers: "360,000 full PQC handshakes/day, 777 MB extra bandwidth, $25/year in egress."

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

Apache-2.0
