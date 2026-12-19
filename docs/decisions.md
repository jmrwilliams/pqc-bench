# Design decisions

Each entry records a choice with real alternatives, the trade-offs, and what we picked.

## 001: Python 3.15 as minimum version

**Context:** Layer 3 needs `ssl.SSLContext.set_groups()` to select PQC key agreement groups (X25519MLKEM768). This API was added in Python 3.15, which bundles OpenSSL 3.5.

**Alternatives:**
- Python 3.12+ with subprocess calls to an external OpenSSL 3.5 binary. More portable, but Windows doesn't ship OpenSSL and installing it is a separate step.
- Python 3.12+ for Layers 1-2, 3.15 for Layer 3. Splits the project across two Python versions.

**Decision:** Require Python 3.15 for the whole project. uv can install it in one command (`uv python install 3.15`), and it simplifies CI.

## 002: hashlib for SHA-3 / SHAKE, not a custom Keccak

**Context:** ML-KEM and ML-DSA use SHA3-256, SHA3-512, SHAKE128 and SHAKE256 extensively. We could implement Keccak ourselves or use `hashlib`.

**Decision:** Use `hashlib`. Implementing Keccak is not the goal; understanding lattice cryptography is. hashlib's SHAKE returns a fixed-length `digest(n)`, not a stream, so we wrap it in a reader that requests progressively larger outputs. A longer SHAKE output starts with the shorter one, so this is correct. This matters for SampleNTT, where the "unlucky" CCTV vectors need more than 575 bytes.

## 003: Test vectors downloaded on demand, not committed

**Context:** The ACVP ML-DSA sigGen vectors alone are ~9 MB. Committing them bloats the repo.

**Decision:** `tests/vectors/manifest.toml` pins each file to a git commit and SHA-256 hash. The vector downloader fetches missing files into `.vectors_cache/` (git-ignored) and verifies hashes. CI caches the directory keyed on the manifest hash.

## 004: click for CLI

**Context:** The prompt left this open between click and typer.

**Decision:** click. It's the dependency typer wraps anyway, has no Rust build step, and is ubiquitous. One fewer layer.
