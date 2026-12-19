# pqc-bench

An educational PQC (post-quantum cryptography) test harness and side-channel analysis toolkit.

This project implements ML-KEM (FIPS 203) and ML-DSA (FIPS 204) in Python from the specifications, validates them against official NIST test vectors, and provides tools for timing analysis and TLS handshake benchmarking.

## Status

This code is **educational and not constant-time**. It is not suitable for production use. Pure Python arithmetic leaks timing information through branch prediction, cache behavior, and variable-time operations like `%`. Use a vetted implementation (OpenSSL, BoringSSL, AWS-LC) for anything that matters.

## Requirements

- Python 3.15+ (for `ssl.SSLContext.set_groups()` and OpenSSL 3.5)
- [uv](https://docs.astral.sh/uv/) for package management

## Setup

```
uv sync
uv run pqc-bench vectors download   # fetch test vectors (~30 MB)
```

## Usage

```
uv run pqc-bench kat       # validate against NIST KAT vectors
uv run pqc-bench timing    # run timing analysis (Layer 2)
uv run pqc-bench tls       # run TLS benchmarks (Layer 3)
```

## Running tests

```
uv sync --extra test
uv run pytest
```

## Project structure

```
src/pqc_bench/
    mlkem/      ML-KEM (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024
    mldsa/      ML-DSA (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87
    timing/     Timing side-channel harness
    tls/        TLS 1.3 handshake benchmarks
    vectors.py  Test vector download and verification
    cli.py      Click CLI
tests/
    vectors/    Manifest for pinned test vector sources
docs/
    decisions.md  Design decisions log
```

## References

- [FIPS 203 (ML-KEM)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)
- [FIPS 204 (ML-DSA)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
- [NIST ACVP-Server test vectors](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files)
- [C2SP CCTV](https://github.com/C2SP/CCTV) and [Wycheproof](https://github.com/C2SP/wycheproof)

## License

MIT
