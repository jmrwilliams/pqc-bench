# Security Policy

## Scope

pqc-bench is a testing and benchmarking tool. It includes:

- An adversarial TLS protocol engine that can send malformed messages
- Timing analysis that measures cryptographic operations
- Reference cryptographic implementations that are NOT constant-time

The reference implementations (ML-KEM in `src/pqc_bench/mlkem/`) are educational and must not be used to protect real data.

## Reporting a vulnerability

If you find a security issue in pqc-bench — for example, a way to bypass the authorization scope gating, or a flaw in the adversarial engine that could be exploited — please report it privately:

**Email:** [create a GitHub Security Advisory](https://github.com/jmrwilliams/pqc-bench/security/advisories/new)

Do NOT open a public issue for security vulnerabilities.

## What counts as a security issue

- Bypass of the `--scope` authorization gating (the engine connecting to non-allowlisted targets)
- A flaw that could make the tool harmful to targets it's authorized to test
- Vulnerabilities in dependencies that affect pqc-bench users

## What does NOT count

- The ML-KEM reference implementation not being constant-time (this is documented and by design)
- Timing analysis producing false positives or negatives (this is a measurement limitation, not a security issue)

## Response

I'll acknowledge reports within 72 hours and aim to fix confirmed issues within 30 days. Credit will be given to reporters unless they prefer anonymity.
