# pqc-bench

A toolkit for understanding, testing, and benchmarking post-quantum cryptography.

Three tools in one project:

1. **Understand it.** Step-by-step Python implementations of ML-KEM and ML-DSA (the new NIST standards replacing RSA and elliptic curves), written to be read alongside the specs. Every function maps to a spec algorithm, every variable uses the spec's names, and every step explains what it does and why.

2. **Test it.** A timing analysis harness you can point at any PQC library (OpenSSL, liboqs, or your own) to check whether it leaks secret information through how long operations take. Run it, get a plain-language report telling you whether your library is safe and what the results mean.

3. **Benchmark it.** A TLS handshake benchmarking tool that measures what post-quantum security actually costs in your environment. Run it on your network, get a report you can hand to your team: how much slower, how much bigger, and whether it matters for your use case.

## Who is this for?

- **Engineers evaluating PQC migration.** Run the TLS benchmarks on your infrastructure. Get numbers for your architecture review.
- **Security teams auditing PQC libraries.** Run the timing harness against your library. Find out if it leaks.
- **Developers learning PQC.** Read the implementations. The code is meant to teach, not to be fast.

## Quick start

```
uv python install 3.15      # need Python 3.15+ for PQC TLS support
uv sync --extra test
uv run pqc-bench vectors download
uv run pytest                # make sure everything works
```

## The three layers

### Layer 1: Reference implementations

Python implementations of ML-KEM (FIPS 203) and ML-DSA (FIPS 204), validated against thousands of official NIST test vectors. The code is written to be readable, not fast. Every function cites the spec algorithm it implements and explains the math in plain comments.

```
uv run pqc-bench kat    # run all test vector validation
```

**Not for production use.** This code is not constant-time. It leaks timing information through Python's arithmetic. Use OpenSSL, BoringSSL, or AWS-LC for real applications. This exists to help you understand what those libraries are doing under the hood.

### Layer 2: Timing analysis

A harness that tests whether a PQC library runs in constant time, the way it needs to in order to be safe from side-channel attacks.

```
uv run pqc-bench timing                     # test the built-in implementations
uv run pqc-bench timing --target openssl    # test OpenSSL via pyca/cryptography
uv run pqc-bench timing --target liboqs     # test liboqs (needs WSL2)
```

The output tells you in plain language whether the library leaks, what that means, and how confident the result is. Detailed data (t-statistics, sample counts, detection floor) is there for the engineers who want it.

### Layer 3: TLS benchmarks

Measures what PQC costs in real TLS 1.3 handshakes. Compares classical (X25519 + ECDSA), hybrid (X25519MLKEM768), and post-quantum-only (MLKEM768 + ML-DSA-65) configurations.

```
uv run pqc-bench tls                        # quick benchmark on this machine
uv run pqc-bench tls --scenario mobile      # simulate 50ms RTT, 1% loss
uv run pqc-bench tls --html report.html     # generate a shareable report
```

The output starts with a plain-language summary anyone can read ("quantum-resistant handshakes took 3% longer"), followed by the detailed comparison table, with callouts for things that matter operationally (extra round trips, oversized messages).

## Status

Layer 1 is under active development (ML-KEM-768 implementation in progress). Layers 2 and 3 are designed but not yet built.

## Project structure

```
src/pqc_bench/
    mlkem/      ML-KEM (FIPS 203): key exchange
    mldsa/      ML-DSA (FIPS 204): digital signatures
    timing/     Timing side-channel harness
    tls/        TLS 1.3 handshake benchmarks
    vectors.py  Test vector download and verification
    cli.py      CLI entry point
tests/          Automated tests and test vector validation
docs/           Design decisions and notes
```

## References

- [FIPS 203 (ML-KEM)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) and [FIPS 204 (ML-DSA)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
- [NIST ACVP-Server test vectors](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
- [C2SP CCTV](https://github.com/C2SP/CCTV) and [Wycheproof](https://github.com/C2SP/wycheproof)
- ["Enough Polynomials and Linear Algebra to Implement Kyber"](https://words.filippo.io/kyber-math/) by Filippo Valsorda

## License

MIT
