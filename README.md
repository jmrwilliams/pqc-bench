# pqc-bench

A toolkit for testing and benchmarking post-quantum cryptography.

## What can I do with this right now?

### Check if your PQC library leaks secrets through timing

```
pip install pqc-bench   # or: uv sync
pqc-bench timing
```

That runs 10 tests across ML-KEM and ML-DSA against your installed OpenSSL:

```
============================================================
  OpenSSL ML-KEM
============================================================
  ✅ PASS  |t|=   0.3  ML-KEM-768 Decaps   (40µs vs 40µs)
  ✅ PASS  |t|=   0.6  ML-KEM-1024 Decaps  (56µs vs 56µs)

============================================================
  OpenSSL ML-DSA
============================================================
  ✅ PASS  |t|=   0.3  ML-DSA-44 Sign    (122µs vs 122µs)
  ✅ PASS  |t|=   0.3  ML-DSA-65 Sign    (195µs vs 196µs)
  ✅ PASS  |t|=   0.1  ML-DSA-87 Sign    (249µs vs 249µs)
  ❌ FAIL  |t|= 106.9  ML-DSA-44 Verify  (34µs vs 3µs)  *
  ❌ FAIL  |t|= 178.6  ML-DSA-65 Verify  (52µs vs 4µs)  *
  ❌ FAIL  |t|= 172.7  ML-DSA-87 Verify  (90µs vs 4µs)  *

============================================================
  Calibration
============================================================
  ❌ FAIL  |t|= 150.8  Leaky comparison (expected)
  ✅ PASS  |t|=   2.5  Safe comparison  (expected)

  10 tests: 6 passed, 0 warnings, 4 failed
```

\* ML-DSA Verify FAILs are expected: OpenSSL rejects malformed signatures early (before the expensive math). This is a performance optimization, not a security issue, because the inputs to Verify are public. See the [timing guide](docs/timing-guide.md) for details.

Generate an HTML report you can share with your team:

```
pqc-bench timing --suite all --html report.html
```

The report includes:
- **10 tests** across ML-KEM decapsulation, ML-DSA signing, ML-DSA verification, and calibration
- **Plain-language explanations** of what each test means and whether a failure matters
- **Pass/warn/fail verdicts** with statistical confidence levels
- **Environment metadata** (OS, CPU, Python, OpenSSL version) for reproducibility

[See a sample report](docs/sample-timing-report.html) · [Full documentation](docs/timing-guide.md)

**What gets tested:**
| Suite | Tests | What it checks |
|-------|-------|---------------|
| OpenSSL ML-KEM | 2 tests (768, 1024) | Does decapsulation leak whether a ciphertext is valid? |
| OpenSSL ML-DSA | 6 tests (44/65/87 × sign/verify) | Does signing leak message content? Does verify leak validity? |
| Calibration | 2 tests (leaky + safe) | Is the harness itself working correctly? |

**Options:**
```
pqc-bench timing                           # all OpenSSL tests (default)
pqc-bench timing --suite calibration       # just calibration
pqc-bench timing --suite all               # everything
pqc-bench timing -n 50000                  # more samples = higher sensitivity
pqc-bench timing --html report.html        # shareable HTML report
pqc-bench timing --json data.json          # machine-readable output
pqc-bench timing --list-tests              # show all available tests
```

### Coming soon: TLS handshake benchmarks

Measure what post-quantum security costs in real TLS connections on your network. Compare classical vs hybrid vs PQC-only. Get a report that tells your team whether the performance cost matters for your use case.

```
pqc-bench tls                           # quick benchmark
pqc-bench tls --scenario mobile         # simulate 50ms RTT, 1% loss
pqc-bench tls --html tls-report.html    # shareable report
```

## Setup

Requires Python 3.15+ (for PQC support in the ssl module).

```
uv python install 3.15
uv sync --extra test
```

Or with pip:
```
pip install pqc-bench
```

## What's inside

Three layers, each a tool:

1. **Reference implementations** of ML-KEM (FIPS 203) and ML-DSA (FIPS 204) in Python, validated against NIST test vectors. Written to be read alongside the specs, not for production use.

2. **Timing analysis harness** that tests PQC libraries for side-channel leaks. Points at a library, runs thousands of measurements, and tells you if it leaks. *(Working now.)*

3. **TLS benchmarks** that measure the real-world cost of PQC in TLS 1.3 handshakes. *(Coming soon.)*

## Project structure

```
src/pqc_bench/
    mlkem/      ML-KEM (FIPS 203): key exchange
    mldsa/      ML-DSA (FIPS 204): digital signatures
    timing/     Timing side-channel harness
    tls/        TLS 1.3 handshake benchmarks
    vectors.py  Test vector download and verification
    cli.py      CLI entry point
tests/          125 automated tests
docs/           Design decisions, sample reports
```

## References

- [FIPS 203 (ML-KEM)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) and [FIPS 204 (ML-DSA)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
- [NIST ACVP-Server test vectors](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
- [dudect](https://github.com/oreparaz/dudect) — the constant-time testing methodology this harness is based on
- ["Enough Polynomials and Linear Algebra to Implement Kyber"](https://words.filippo.io/kyber-math/) by Filippo Valsorda

## License

MIT
