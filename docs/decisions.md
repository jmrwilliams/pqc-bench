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

## 005: Layer 3 as a reusable benchmarking tool, not a one-shot validation

**Context:** The original prompt described Layer 3 as a measurement pass that produces a JSON report and a markdown table. That answers "what does PQC cost?" for one person on one machine. It doesn't help the engineer who needs to benchmark PQC in their own environment and present the results to stakeholders who may not know what a key exchange is.

**Decision:** `pqc-bench tls` is a tool other people run, not just a script we run once.

Two audiences, one run:

1. **The operator or decision-maker.** Wants to know: "how much slower is a connection with quantum-resistant security, and should I care?" The output answers in plain language. Example: "Handshakes with quantum-resistant key exchange took 42 ms (3% slower than classical). Certificate chains using quantum-resistant signatures added 9 KB to the server's first message, which may add a round trip on slow links." No acronyms in the summary unless they're defined on the spot. Flag anything that crosses an operational threshold (extra round trip, failure rate, latency spike) with a plain-English explanation of why it matters.

2. **The engineer or auditor.** Wants the raw numbers, per-configuration breakdowns, percentile distributions, byte counts per TLS flight, negotiated groups and signature algorithms, and full environment metadata. Gets JSON (`--json`) and the detailed table.

Design principles:
- Sensible defaults: `pqc-bench tls` with no flags runs a useful comparison on the local machine. Flags (`--delay`, `--loss`, `--samples`, `--configs`) are there for people who need them.
- The plain-language summary is the default output. The detailed table follows it. `--json` gives machine-readable output. `--quiet` gives only the summary.
- Environment is captured automatically (OS, CPU, Python version, OpenSSL version, timer resolution, loopback vs network namespace, configured delay/loss) so results are reproducible and comparable across machines.
- Operational callouts are computed, not canned. If the server's first flight exceeds the initial congestion window (14,480 bytes, RFC 6928), say so and say what it means ("this will add an extra network round trip before the handshake completes"). If a configuration fails, say why.

Output formats:
- **Terminal** (default): plain-language summary, then detailed comparison table. `--quiet` gives only the summary.
- **JSON** (`--json`): machine-readable, full data, for scripting and comparison across machines.
- **HTML** (`--html report.html`): a self-contained single-file report (inline CSS, no external dependencies) that can be emailed, dropped into a slide deck, or served statically. Includes the plain-language summary, the comparison table, a bar chart of latency by configuration, and collapsible sections for the raw data and environment details.

Presets for common scenarios:
- `--scenario loopback` (default): no simulated delay or loss, measures CPU cost only. Works everywhere including Windows.
- `--scenario office`: 5ms RTT, 0% loss. Typical wired LAN or nearby data center.
- `--scenario broadband`: 20ms RTT, 0% loss. Typical home or office internet to a regional endpoint.
- `--scenario mobile`: 50ms RTT, 1% loss. Typical 4G.
- `--scenario satellite`: 300ms RTT, 2% loss. Worst-case long-haul.
- Custom: `--delay 80ms --loss 0.5%` overrides any preset. Network scenarios need Linux network namespaces (WSL2 or native Linux).

Baseline comparison: the tool always measures the classical configuration (X25519 + ECDSA) first and reports PQC results as deltas: "+2.3 ms", "+9.1 KB". The summary interprets those deltas in context: "on a 50ms mobile link, quantum-resistant key exchange adds 2.3 ms (2.3%) to the handshake; quantum-resistant certificates add 9 KB to the server's first message, which exceeds the TCP initial window and adds one extra round trip (~50ms)."

This changes the scope: Layer 3 is not just measurement code, it's output formatting, explanation, and a reusable HTML report. That's more work, but it makes the tool worth sharing.

## 006: All three layers are community tools, not just exercises

**Context:** The original prompt described Layer 1 as a learning exercise and Layer 2 as an internal harness. Only Layer 3 had a clear "other people use this" angle. But Layers 1 and 2 have genuine practical value if framed as tools.

**Decision:** Every layer ships as something other people can run and get value from.

**Layer 1 (reference implementations):**
- Primary value: a readable reference that maps code to spec. When someone asks "how does ML-KEM actually work?", they can read the code, run it, change it, and see what breaks. Every function cites its FIPS algorithm number. Every variable uses the spec's names.
- Secondary value: a test vector validator. If you're implementing ML-KEM in another language, you can compare your intermediate outputs against ours step by step, using the same CCTV and ACVP vectors.
- The README and code comments explain things for a working engineer, not a PhD. No unexplained jargon. If a concept needs math, explain the math first.

**Layer 2 (timing harness):**
- Primary value: "is my PQC library safe from timing attacks?" Run one command, get a plain-language answer. The report says what was tested, whether it passed, what that means, and how confident the result is.
- The detailed numbers (t-statistics, percentiles, detection floor) are there for engineers and auditors who need them, but the first thing you see is a summary in plain English.
- Calibration with a deliberately leaky implementation so the report can say "this harness can detect leaks of X nanoseconds or larger at this sample count."
- Output formats: terminal summary, JSON for automation, HTML for sharing.

**Layer 3 (TLS benchmarks):** Already designed as a tool (see decision 005).

**What this means for development:** code comments and docstrings explain things in plain language first, technical detail second. The CLI defaults are "just works" for the common case. Output always starts with a human-readable summary before showing data tables.

## 007: L1/L2 engine layering

**Context:** The adversarial protocol engine needs to support TLS 1.3 now, with SSH and IKEv2 as future targets. All three protocols share common crypto primitives (HKDF, X25519, AES-GCM, hybrid shared secrets) but differ in message framing and state machines.

**Alternatives:**
- Monolithic TLS-only implementation. Simpler now, but SSH/IKEv2 would require duplicating all crypto code.
- Full protocol abstraction framework. Over-engineered for three protocols.

**Decision:** Separate the engine into two layers. L1 (`engine/crypto.py`) contains protocol-independent crypto: HKDF extract/expand/label, X25519 key exchange, AES-GCM encrypt/decrypt, hybrid shared secret computation (ML-KEM_SS || X25519_SS concatenation per RFC 10024), transcript hashing, and TLS 1.3 key schedule derivation. L2 (`engine/messages.py`, `engine/record.py`, `engine/extensions.py`) handles TLS-specific message construction, parsing, and the record layer. This follows the layering in the PQC Validator architecture (arXiv 2605.01454). When SSH support is added, L1 stays unchanged; only a new L2 is needed.

## 008: Authorization gating with .pqc-bench-scope.yaml

**Context:** The engine can connect to arbitrary network endpoints. This is the line between a security testing tool and an attack tool. Without scope gating, running the engine against an endpoint you don't control is indistinguishable from scanning.

**Alternatives:**
- No gating — trust the user. Reasonable for a local benchmarking tool, but the adversarial engine sends malformed TLS messages on purpose.
- Command-line flags only. Easy to forget or mis-specify.

**Decision:** TCP connections require an explicit scope file (`.pqc-bench-scope.yaml`). The file uses a simple YAML format: a version number and an allow list of hostnames, IP addresses, and CIDR ranges. MemoryBIO transport is exempt because it operates entirely in-process — no network I/O occurs. `ScopeError` is raised for any target not in the allow list. pyyaml is added as a test dependency for parsing the scope file.

## 009: pyca/cryptography for key schedule

**Context:** The TLS 1.3 key schedule needs HKDF-Expand, AES-128-GCM, and X25519. The engine tests protocol correctness, not crypto primitive correctness.

**Alternatives:**
- Custom HKDF and AES-GCM using only hashlib and hmac. Error-prone and unnecessary duplication.
- A different crypto library (pynacl, etc.). Adds a new dependency when pyca/cryptography is already in the test deps.

**Decision:** Use pyca/cryptography for all symmetric and asymmetric crypto except ML-KEM. HKDF-Expand uses `cryptography.hazmat.primitives.kdf.hkdf.HKDFExpand`. AES-128-GCM uses `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. X25519 uses `cryptography.hazmat.primitives.asymmetric.x25519`. HKDF-Extract uses `hmac` from the standard library (it's just HMAC-SHA256, no reason to pull in a heavier API). Certificate handling for the server flow also uses pyca for PEM/DER conversion and signing.

## 010: Repo ML-KEM reference for adversarial input crafting

**Context:** The engine performs ML-KEM key exchange (keygen, encaps, decaps) as part of TLS handshakes. It needs an ML-KEM implementation to construct and process key shares.

**Alternatives:**
- Use OpenSSL's ML-KEM via pyca/cryptography. Fast, constant-time, production-quality — but opaque. Can't inject controlled randomness or access intermediate values.
- Use the repo's reference implementation (`pqc_bench.mlkem.kem`). Educational, not constant-time, but fully transparent.

**Decision:** Use the repo's `pqc_bench.mlkem.kem` for ML-KEM operations. The engine uses ML-KEM to construct handshake messages with known expected behavior, not to protect real secrets. The reference implementation also means adversarial tests can use internal functions (`keygen_internal`, `encaps_internal`) with controlled randomness to craft specific failure cases. The fact that it's not constant-time doesn't matter — the engine runs in a test harness, not in production.

## 011: Mutation-first message design

**Context:** The engine's core purpose is adversarial testing — sending malformed, truncated, or otherwise non-conformant TLS messages to see how peers react. The message construction API needs to support this cleanly.

**Alternatives:**
- Builder API that sends messages directly. Clean for normal handshakes, but mutations require intercepting the send path with hooks or monkey-patching.
- Builder API that returns raw bytes, with mutation applied before sending. The caller has full control.

**Decision:** Every message builder returns raw bytes. The caller mutates before wrapping in a TLS record and sending. The `Handshake` class supports mutation hooks at three stages: `key_share` (mutate key share data before it's included in ClientHello extensions), `ciphertext` (mutate ML-KEM ciphertext before it's included in the server's key share response), and `client_hello` (mutate the entire ClientHello handshake message after construction). The `split_client_hello` parameter demonstrates a different kind of mutation: splitting the ClientHello TLS record at a specified byte boundary to test middlebox compatibility.

## 012: CycloneDX JSON generated directly against spec 1.6

**Context:** The probe module needs to output a CycloneDX SBOM/CBOM describing the server's TLS cryptographic capabilities.

**Alternatives:**
- Use cyclonedx-python-lib to generate the JSON. It handles schema validation and serialization.
- Generate the JSON directly using Python's json module.

**Decision:** Generate CycloneDX JSON directly. The cyclonedx-python-lib adds a heavy dependency chain for what is a straightforward JSON structure. Our output uses a small subset of CycloneDX 1.6: bomFormat, specVersion, metadata, and a flat list of cryptographic-asset components. Direct generation keeps the dependency footprint minimal and the code easy to audit.

## 013: Lab mode uses MemoryBIO only

**Context:** The probe module's lab mode needs to test all 8 TLS 1.3 key exchange groups and several adversarial scenarios (invalid ML-KEM keys, split ClientHello, etc.).

**Alternatives:**
- Download CCTV test vectors for invalid ML-KEM encapsulation keys.
- Construct invalid keys programmatically using the reference ML-KEM implementation.

**Decision:** Lab mode uses MemoryBIO exclusively — no TCP sockets, no scope file, no network. Invalid ML-KEM encapsulation keys are constructed programmatically by modifying coefficients from mlkem_keygen output (setting coefficient[0] = 3329 >= q). This means lab mode works without downloading any test vectors and without network access.

## 014: Probe output is a capability statement

**Context:** The probe reports which TLS configurations a server can negotiate. There's a risk of overclaiming — "the server can negotiate X" could be misread as "the server always uses X."

**Decision:** Probe output is explicitly framed as a capability statement: "the server can negotiate these configurations, not that it always will." This disclaimer appears in every output format (terminal, HTML, CycloneDX JSON). The distinction matters because server configuration, client preferences, and load balancer policies all affect what actually gets negotiated in production.

