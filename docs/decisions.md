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
