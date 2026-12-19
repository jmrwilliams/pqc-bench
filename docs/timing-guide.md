# Timing analysis guide

## What this tool does

pqc-bench timing tests whether a post-quantum cryptography (PQC) library leaks secret information through how long its operations take.

If a cryptographic operation takes a different amount of time depending on a secret value (like a private key or whether a ciphertext is valid), an attacker who can measure that timing can figure out the secret. This is called a timing side-channel attack.

This tool automates the check: it runs an operation thousands of times with two types of input that should take the same time, measures both, and runs a statistical test to see if one type consistently takes longer.

## Quick start

```bash
pqc-bench timing                              # test OpenSSL ML-KEM and ML-DSA
pqc-bench timing --suite all --html report.html   # test everything, get a report
```

## What gets tested

### OpenSSL ML-KEM (key exchange)

**What it is:** ML-KEM is the new post-quantum key exchange standard (FIPS 203). When your browser connects to a website, it uses key exchange to agree on a shared encryption key. ML-KEM is the quantum-resistant replacement for the elliptic curve key exchange used today.

**What we test:** Decapsulation (the private-key operation). We send the library two types of ciphertext:
- **Valid ciphertexts** created normally
- **Tampered ciphertexts** with one bit flipped

A safe implementation takes the same time for both. A leaky one takes different time, because it has a code path that depends on whether the ciphertext is valid.

**Why it matters:** The Guo-Johansson-Nilsson attack (CRYPTO 2020) showed that if you can measure this timing difference, you can recover the entire private key. The attacker sends millions of slightly different ciphertexts and measures which ones take longest. From the timing pattern, they reconstruct the key.

**Parameter sets tested:**
| Test | Key size | Security level | Typical use |
|------|----------|----------------|-------------|
| ML-KEM-768 Decaps | 1184 bytes | ~AES-192 equivalent | General purpose, TLS default |
| ML-KEM-1024 Decaps | 1568 bytes | ~AES-256 equivalent | High security applications |

### OpenSSL ML-DSA (digital signatures)

**What it is:** ML-DSA is the new post-quantum digital signature standard (FIPS 204). Digital signatures prove that a message came from who it claims to come from and hasn't been modified. ML-DSA replaces RSA and ECDSA signatures.

**What we test:**

*Signing (message-dependent timing):*
We sign two classes of messages — a fixed repeated message and fresh random messages — and check whether the timing differs. A safe implementation takes the same time regardless of message content.

Note: ML-DSA signing uses a rejection loop that naturally runs a variable number of iterations. The total signing time varies, and that's expected by design. What we're testing is whether the timing depends on the *message content*, which it shouldn't.

*Verification (valid vs invalid signatures):*
We verify valid signatures and corrupted signatures and check whether the timing differs. A safe implementation takes the same time for both.

**Parameter sets tested:**
| Test | Signature size | Security level | Typical use |
|------|---------------|----------------|-------------|
| ML-DSA-44 Sign/Verify | 2420 bytes | ~AES-128 equivalent | General purpose |
| ML-DSA-65 Sign/Verify | 3309 bytes | ~AES-192 equivalent | TLS certificates |
| ML-DSA-87 Sign/Verify | 4627 bytes | ~AES-256 equivalent | High security |

### Calibration

Two control tests that verify the harness itself is working:

**Leaky comparison (must FAIL):** A byte-by-byte comparison that stops at the first difference. Matching inputs take longer (all 1088 bytes checked) while different inputs return immediately. This is the exact pattern that causes the ML-KEM timing attack. If this test passes, your sample count is too low.

**Safe comparison (must PASS):** The same test using `hmac.compare_digest`, which is constant-time. This should always pass. If it fails, something is wrong with the measurement environment (e.g., heavy background load).

## How to read the results

Each test reports a **verdict** based on |t|, the absolute value of Welch's t-statistic. This measures how confident we are that the two timing distributions are different:

| |t| value | Verdict | What it means |
|-----------|---------|--------------|
| < 4.5 | **PASS** | No timing difference detected. The library looks safe at this sample count. |
| 4.5 — 10 | **WARN** | Possible timing difference. Could be a real leak or noise. Run again with more samples. |
| ≥ 10 | **FAIL** | Timing difference is real. The library leaks. |

The 4.5 threshold comes from TVLA (Test Vector Leakage Assessment), the standard methodology used in hardware side-channel evaluation. The 10 threshold comes from dudect, a widely-used software constant-time testing tool.

**What PASS means and doesn't mean:**
- PASS means: "this test, at this sample count, on this machine, did not detect a leak."
- PASS does **not** mean: "this code is constant-time." A different test design, more samples, or a different machine might find a leak.
- More samples → more sensitive. 10,000 samples catches large leaks. 100,000 catches smaller ones.

**What FAIL means:**
- The two input classes have measurably different timing. An attacker could distinguish them.
- The mean difference tells you the size of the leak. Bigger = easier to exploit.
- The test should be re-run in a fresh process to rule out one-time warm-up effects. (The tool does this automatically for WARN and FAIL results in a future version.)

## Command reference

```bash
# Run the default suite (all OpenSSL tests)
pqc-bench timing

# Run a specific suite
pqc-bench timing --suite openssl-mlkem     # just ML-KEM tests
pqc-bench timing --suite openssl-mldsa     # just ML-DSA tests
pqc-bench timing --suite calibration       # just calibration tests
pqc-bench timing --suite all               # everything

# Control sample count (more = slower but more sensitive)
pqc-bench timing -n 50000                  # 50,000 samples per class

# Generate reports
pqc-bench timing --html report.html        # shareable HTML report
pqc-bench timing --json data.json          # machine-readable JSON
pqc-bench timing --html r.html --json r.json  # both

# List all available tests
pqc-bench timing --list-tests
```

## Output formats

**Terminal:** One-line result per test, plus a summary. Good for quick checks.

**HTML (`--html`):** A self-contained report you can open in any browser or email to your team. Includes plain-language explanations, detailed stats, and environment metadata.

**JSON (`--json`):** Machine-readable output with every data point, for scripting, dashboards, or comparing results across machines.

## What libraries are tested

| Library | What pqc-bench tests | How it accesses the library |
|---------|---------------------|---------------------------|
| **OpenSSL** | ML-KEM-768, ML-KEM-1024 Decaps; ML-DSA-44/65/87 Sign and Verify | Through [pyca/cryptography](https://cryptography.io/), which calls OpenSSL under the hood. The OpenSSL version is the one bundled with pyca/cryptography's wheels. |
| **liboqs** | Planned. ML-KEM and ML-DSA. | Through [liboqs-python](https://github.com/open-quantum-safe/liboqs-python). Requires CMake and a C compiler (or WSL2 on Windows). |

To check which OpenSSL version you're testing:
```bash
python -c "from cryptography.hazmat.backends.openssl.backend import backend; print(backend.openssl_version_text())"
```

## Methodology

Each test follows this procedure:

1. **Generate inputs.** Create all test inputs (ciphertexts, messages, etc.) before timing starts. Each input is tagged as class A or class B.

2. **Interleave randomly.** Shuffle the inputs so class A and B are mixed. This prevents CPU temperature drift and frequency scaling from affecting one class more than the other.

3. **Warm up.** Run 100 unmeasured operations to warm up caches and JIT.

4. **Measure.** For each input, record `time.perf_counter_ns()` before and after the operation. The garbage collector is disabled during measurement.

5. **Analyze.** Feed the timings into Welford's online algorithm (running mean and variance) grouped by class. Compute Welch's t-test (which does not assume equal variances).

6. **Report.** Compare |t| against the thresholds and report the verdict.

## Limitations

- **Python overhead.** When testing native libraries (OpenSSL) through Python, the Python function call overhead adds noise. This makes the test less sensitive to very small leaks (nanosecond-scale). For detecting such leaks, a native C harness like dudect is more appropriate.

- **No cycle counter.** Python's `time.perf_counter_ns()` reads the OS high-resolution timer, not the CPU cycle counter. Resolution is typically 100ns on Windows and 1ns on Linux. Leaks smaller than the timer resolution are invisible.

- **One test design per operation.** Each test uses a specific pair of input classes (e.g., valid vs tampered). A different class split might find different leaks. The tool will add more test designs in future versions.

- **No process pinning.** The tool doesn't pin the process to a specific CPU core. On systems with heterogeneous cores (Intel P-cores/E-cores), this adds noise. Future versions will add `--pin-core`.

## Adding your own tests

If you want to test a library not listed above, you can write a test function and register it. See `src/pqc_bench/timing/targets.py` for examples. Each test function:

1. Sets up the library (generate keys, etc.)
2. Defines `make_class_a()` and `make_class_b()` functions that return one input each
3. Defines `operation(input)` — the function to time
4. Calls `run_timing_test(...)` with descriptive names and returns the result
