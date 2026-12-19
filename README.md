# pqc-bench

A toolkit for testing and benchmarking post-quantum cryptography.

## What can I do with this right now?

### Check if your PQC library leaks secrets through timing

```
pip install pqc-bench   # or: uv sync
pqc-bench timing
```

That's it. It tests OpenSSL's ML-KEM-768 implementation on your machine and tells you whether it leaks:

```
Testing OpenSSL (via pyca/cryptography)...
Running 10,000 measurements per class. This may take a moment.

Target: OpenSSL (via pyca/cryptography)
Operation: ML-KEM-768 Decaps
Test: Valid ciphertexts vs Tampered ciphertexts (10,000 samples each)

  Valid ciphertexts               avg 41.6 µs
  Tampered ciphertexts            avg 41.5 µs
  Difference                      149 ns
  Statistical confidence          |t| = 0.4 (pass < 4.5, fail >= 10.0)

Result: PASS - no timing leak detected with 10,000 samples.
```

Generate an HTML report you can share with your team:

```
pqc-bench timing --target all --html report.html
```

[See a sample report](docs/sample-timing-report.html)

The report includes:
- **Plain-language explanations** of what was tested and what the results mean
- **Pass/warn/fail verdicts** for each library tested
- **A calibration test** using a deliberately broken implementation, proving the harness actually catches leaks
- **Detailed data** (t-statistics, sample counts, timing averages) for engineers and auditors
- **Environment metadata** (OS, CPU, Python, OpenSSL version) for reproducibility

Available targets:
| Target | Command | What it tests |
|--------|---------|--------------|
| OpenSSL | `pqc-bench timing` | ML-KEM in OpenSSL via pyca/cryptography |
| pqc-bench | `pqc-bench timing -t pqcbench` | Our pure Python implementation |
| Calibration | `pqc-bench timing -t leaky` | Deliberately broken code (must fail) |
| All | `pqc-bench timing -t all` | Run everything |

Options:
```
pqc-bench timing --samples 50000       # more samples = more confidence
pqc-bench timing --html report.html    # shareable HTML report
pqc-bench timing --json data.json      # machine-readable output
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
