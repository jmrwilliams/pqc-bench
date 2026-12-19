# pqc-bench

A toolkit for testing and benchmarking post-quantum cryptography.

## Install and run in 60 seconds

You need Python 3.15 and [uv](https://docs.astral.sh/uv/getting-started/installation/). That's it.

**Step 1: Install uv** (if you don't have it)
```bash
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"

# macOS / Linux
curl -LsSf https://astral.sh/uv/install.sh | sh
```

**Step 2: Clone and set up**
```bash
git clone https://github.com/jmrwilliams/pqc-bench.git
cd pqc-bench
uv python install 3.15
uv sync --extra test
```

**Step 3: Run the timing test**
```bash
uv run pqc-bench timing
```

That's it. You'll see results in about 30 seconds.

## What you get

`pqc-bench timing` runs **12 tests** against OpenSSL's post-quantum cryptography:

```
============================================================
  OpenSSL ML-KEM  (key exchange)
============================================================
  ✅ PASS  ML-KEM-768 Encaps    (40µs vs 40µs)
  ✅ PASS  ML-KEM-768 Decaps    (40µs vs 40µs)
  ✅ PASS  ML-KEM-1024 Encaps   (55µs vs 55µs)
  ✅ PASS  ML-KEM-1024 Decaps   (56µs vs 56µs)

============================================================
  OpenSSL ML-DSA  (digital signatures)
============================================================
  ✅ PASS  ML-DSA-44 Sign    (122µs vs 122µs)
  ✅ PASS  ML-DSA-65 Sign    (195µs vs 196µs)
  ✅ PASS  ML-DSA-87 Sign    (249µs vs 249µs)
  ❌ FAIL  ML-DSA-44 Verify  (34µs vs 3µs)  *
  ❌ FAIL  ML-DSA-65 Verify  (52µs vs 4µs)  *
  ❌ FAIL  ML-DSA-87 Verify  (90µs vs 4µs)  *

============================================================
  Calibration
============================================================
  ❌ FAIL  Leaky comparison  (expected — proves the harness works)
  ✅ PASS  Safe comparison   (expected)

  12 tests: 7 passed, 0 warnings, 5 failed
```

\* ML-DSA Verify FAILs are expected and not a vulnerability — OpenSSL rejects malformed signatures early as a performance optimization. The inputs to Verify are public, so no secrets are leaked. See the [timing guide](docs/timing-guide.md) for a full explanation.

### Generate a shareable report

```bash
uv run pqc-bench timing --suite all --html report.html
```

Opens in any browser. Self-contained HTML with:
- Plain-language explanations of what each test means
- Pass/warn/fail verdicts with statistical confidence
- Detailed timing data for engineers
- Your environment info (OS, CPU, OpenSSL version) for reproducibility

[See a sample report](docs/sample-timing-report.html)

### What's being tested

| Algorithm | Operation | # Tests | What the test checks |
|-----------|-----------|---------|---------------------|
| **ML-KEM-768** | Encaps + Decaps | 2 | Does key exchange leak whether a ciphertext is valid? |
| **ML-KEM-1024** | Encaps + Decaps | 2 | Same, at higher security level |
| **ML-DSA-44** | Sign + Verify | 2 | Does signing leak message content? Does verify leak validity? |
| **ML-DSA-65** | Sign + Verify | 2 | Same, at higher security level |
| **ML-DSA-87** | Sign + Verify | 2 | Same, at highest security level |
| **Calibration** | Leaky + Safe compare | 2 | Is the harness itself working? |

**ML-KEM** (FIPS 203) is the new standard for quantum-resistant key exchange. It's what your browser uses when it negotiates an encrypted connection. ML-KEM-768 is the default for TLS. ML-KEM-1024 is the high-security variant. ML-KEM-512 is not tested because pyca/cryptography doesn't expose it.

**ML-DSA** (FIPS 204) is the new standard for quantum-resistant digital signatures. It's used for certificates, code signing, and authentication. We test all three security levels.

**The library being tested** is OpenSSL, accessed through [pyca/cryptography](https://cryptography.io/). This is the same OpenSSL that Python's `ssl` module uses. The specific version tested is recorded in the report.

### Why this matters

If a cryptographic operation takes longer when processing a secret value, an attacker who can measure the response time can recover that secret. This has been demonstrated against real PQC implementations:

- **KyberSlash** (2023): a timing leak in widely deployed Kyber code caused by secret-dependent integer division.
- **Guo-Johansson-Nilsson** (CRYPTO 2020): a full key recovery attack on ML-KEM through timing the ciphertext comparison in decapsulation.

This tool checks for exactly these kinds of leaks.

## Command reference

```bash
# Run all OpenSSL tests (default)
uv run pqc-bench timing

# Run a specific suite
uv run pqc-bench timing --suite openssl-mlkem    # just ML-KEM
uv run pqc-bench timing --suite openssl-mldsa    # just ML-DSA
uv run pqc-bench timing --suite calibration      # just calibration
uv run pqc-bench timing --suite all              # everything

# More samples = more sensitive (default: 10,000)
uv run pqc-bench timing -n 50000

# Generate reports
uv run pqc-bench timing --html report.html       # HTML report
uv run pqc-bench timing --json data.json         # JSON report

# List all available tests
uv run pqc-bench timing --list-tests
```

## Full documentation

- **[Timing guide](docs/timing-guide.md)**: what each test does, how to read results, methodology, limitations, how to add your own tests
- **[Design decisions](docs/decisions.md)**: why the tool is built the way it is
- **[Sample report](docs/sample-timing-report.html)**: what the HTML output looks like

## Also included: PQC reference implementations

The project includes readable Python implementations of ML-KEM (FIPS 203), validated against NIST test vectors. These are educational — not constant-time, not for production use — but useful for understanding what OpenSSL is doing under the hood.

### Test your own library

Create a test file for any PQC library with Python bindings:

```bash
# Get a template
pqc-bench timing --custom-template > my_test.py

# Edit it (change setup/make_class_a/make_class_b/operation)
# Then run it
pqc-bench timing --custom my_test.py --html my_report.html
```

The template has four functions to fill in: `setup()` to initialize your library, `make_class_a()` and `make_class_b()` to generate two types of input, and `operation()` to do the work you want to time. The tool handles measurement, statistics, and reporting.

A working example is in `examples/test_my_library.py`.

## Coming soon

- **TLS benchmarks**: measure the real-world cost of post-quantum security in TLS handshakes on your network
- **liboqs testing**: test the Open Quantum Safe library in addition to OpenSSL

## License

MIT
