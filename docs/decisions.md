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


## 015: assure modifies ciphertexts in a way that keeps them decrypting to the same message

**Context:** `assure` must tell "the comparison caught this byte" from "the comparison skipped this byte". If the modification is large, the ciphertext decrypts to a different message, the re-derived key differs either way, and a correct implementation looks the same as a broken one.

**Alternatives:**
- Flip arbitrary bits. Simple, but most flips change the decrypted message, so it can only detect a skipped byte when the seed is known and the decoy key can be checked.
- Mutate only the ciphertext tail, as the wolfSSL write-up recommends. Finds the AVX2 bug, misses a skipped run elsewhere (the NEON bug skipped the second half).
- For each byte, flip the bit that is the least significant bit of the compressed coefficient stored there.

**Decision:** The third. It moves a decompressed coefficient by at most 13 (of 3329) in the u part and 208 in the v part, against a tolerated margin of 832, so the message decrypts unchanged and the real key coming back means exactly "this byte was not compared". A test checks this for every byte of ML-KEM-512, 768 and 1024. Where the secret seed is known (OpenSSL through pyca, the reference), the decoy key is also checked against `J(z||ciphertext)`.

**Consequence:** A byte contains a bit with a low enough coefficient index in every case (worst case index 3), so every byte is testable. Sampled sweeps report a skipped range as "at least" the bytes seen accepted; `--positions all` gives exact edges.

## 016: assure client: pqc-bench is the server, with controls and a hard line between "rejected" and "gone"

**Context:** Testing a TLS client for an incomplete comparison needs the client to receive a modified ML-KEM ciphertext, which only a server can send. The signal is whether the client completes the handshake.

**Decision:**
- The engine's server sends the modified ciphertext. A client with a correct comparison derives the decoy key and cannot decrypt the server flight, so the handshake fails; a client that skips the byte finishes it.
- An unmodified handshake must succeed before the sweep and again after it. Without that, "the handshake failed" could mean the client doesn't trust our certificate, doesn't offer the group, or has died, and every position would read as "rejected" (a false PASS).
- If the client stops connecting, the sweep raises an error and produces **no verdict**. Treating "no connection" as "rejected" would make a crashed client look safe.
- `--listen` serves loopback peers freely; any other peer must be in the scope file or its connection is closed without a handshake. Listening on a non-loopback address without a scope file is refused.
- The server keeps reading until the client's encrypted Finished arrives or the peer is done. One read could miss a Finished that arrives a few milliseconds after the change-cipher-spec record and be miscounted as a rejection, which would hide a vulnerable client.

**Alternatives considered:** driving the client over a real network from the tool (needs the client's cooperation anyway and adds nothing the listener doesn't); one `recv` per flight (simpler, but produces the false-rejection above).

## 017: Calibration doubles are built with hooks, not forked copies of the reference

**Context:** The checkpoint requires that a decapsulation with an incomplete comparison is detected for every parameter set, and that a client patched to compare half the ciphertext is flagged. That needs broken implementations to test against.

**Decision:** `decaps_with_comparison()` re-implements FIPS 203 Algorithm 18 with the comparison passed in (a test checks it equals the reference decapsulation when the comparison is full), and `Handshake(decaps_fn=...)` lets the engine's client use it. `assure lab` runs correct and broken targets together and reports 14 of 14 as expected or exits non-zero. A broken target the tool flags is shown as CAUGHT, not FAIL; one it misses is MISSED.

**Why:** A test tool that has only ever been shown correct code has not shown it can fail. The reference ML-KEM itself is unchanged.

## 018: The engine's NIST-curve hybrids did not follow RFC 10024; self-interoperability hid it

**Context:** Running `assure client` against OpenSSL showed that SecP256r1MLKEM768 and SecP384r1MLKEM1024 handshakes failed. The probe had been reporting "6/8 groups" and attributing the two missing ones to the OpenSSL build; that explanation was wrong.

**Cause:** Three deviations from RFC 10024, all invisible when the engine talks to itself: the SecP384r1MLKEM1024 code point was 0x11EE instead of 0x11ED; both NIST-curve hybrids put the ML-KEM part first in the key shares (the RFC puts the ECDHE part first; only X25519MLKEM768 is ML-KEM first); and the combined secret was ML-KEM-first for all three (the RFC puts ECDHE first for the NIST curves).

**Decision:** Fix the engine to the RFC and add interoperability tests that run every one of the eight groups against OpenSSL in both directions, plus tests pinning the code points and the secret order. Run against the old engine, exactly the four NIST-hybrid cases fail. The probe now reports 8/8.

**Lesson:** A protocol implementation tested only against itself proves it is self-consistent, not that it is correct. Anything the engine speaks must be exercised against an independent implementation.

## 019: A client rejection must be observed, not inferred from silence
**Context:** Testing `assure client --listen` against Go, BoringSSL, wolfSSL and Chrome showed two ways a sweep could count a byte as "rejected" without evidence. Chrome sometimes abandoned a connection mid-handshake while its process exited. And on Windows, a client that aborted with records still unread in its socket answered its own close with a TCP reset, which sometimes destroyed the alert it had just sent; about 1 in 6 rejections by Python's OpenSSL client arrived as silence. The sweep treated every handshake that didn't finish as a rejection, so a client that crashed or was killed would have looked safe.
**Alternatives:**
- Keep "didn't finish = rejected" and rely on the end-of-sweep control. That catches a client that stops working, but not one that drops individual connections.
- Count silent connections as errors and give no verdict. Safe, but one dropped connection in 1,500 would sink a whole sweep.
- Classify each handshake by what the client sends after our flight, retry the silent ones, and report positions that stay silent.
**Decision:** The third. The server now reports what it saw: a record that doesn't decrypt under our key (the client derived a different key: rejected), a plaintext alert (an active abort: rejected), a record that does decrypt under our key (the client derived the real key: accepted, even if it then aborted), or nothing. A silent connection is retried up to 3 times; a position that stays silent is reported as `no-answer`, which makes the verdict WARN, never PASS. To keep the alert from being destroyed, when a ciphertext is modified the server sends EncryptedExtensions on its own and waits up to 250 ms for an objection before sending the rest of its flight; the client then has nothing unread when it closes. The engine's own client now sends an encrypted `bad_record_mac` alert when a server record won't decrypt, as real stacks do.
**Cost:** The wait ends as soon as the client answers, so a client that alerts on EncryptedExtensions costs nothing extra. A client that waits for the whole flight before answering costs the full wait on every modified handshake (about 6.5 minutes on a full ML-KEM-1024 sweep). The listener also needs a few more connections than the minimum if the client drops some.
**Revised:** the wait was first 50 ms. This repo's own engine client, which uses the pure-Python ML-KEM, sometimes needed longer than that on a cold start, and the test suite caught its alerts being lost. It is now 250 ms.

## 020: Test certificates carry the extensions a public CA would issue
**Context:** Python 3.13+'s default TLS context sets `VERIFY_X509_STRICT`, which rejected the test chain ("Missing Authority Key Identifier"). Any client built that way couldn't complete the control handshake.
**Decision:** All generated chains (ECDSA, RSA, ML-DSA-65) now carry subject and authority key identifiers and key usage, and the leaf carries extended key usage `serverAuth`. This adds about 180 bytes to the server's flight (the probe's lab flight went from 2,134 to 2,318 bytes; ECDSA signature lengths vary by a byte or two).

## 021: Live probing: no bare connects, a liveness check after every rejection, skip what doesn't apply
**Context:** `probe TARGET` was documented but raised NotImplementedError; only `--lab` worked. Building it and running it against Go, BoringSSL and wolfSSL servers turned up three problems with simply pointing the lab tests at a socket.
**Problems and decisions:**
- *A failed handshake was read as a rejection.* wolfSSL's example server exits after any failed handshake, and Docker's port proxy then accepts TCP and closes it, so later malformed-key tests reported "rejected" against a dead server. Decision: after each malformed handshake (modulus check, wrong-length shares) the probe runs a valid handshake on the same group; if that fails, the result is *inconclusive*, never a pass. Same principle as decision 019: silence is not a "no".
- *A reachability pre-check broke a server.* Opening and closing a bare TCP connection before testing killed wolfSSL's example server. Decision: no bare connects; the target is unreachable only if every handshake in the group sweep fails to connect.
- *The lab tests assumed the server supports every group.* Decision: the group sweep runs first, and each later test uses a group the server negotiates (preferring X25519MLKEM768), or is reported as skipped (➖), which counts as neither pass nor fail.
**Also changed, in both lab and live mode:** taking the X25519 share without a HelloRetryRequest when the server supports X25519MLKEM768 is now flagged (⚠), not passed; the guide already called it a silent downgrade. Accepting TLS 1.2 is flagged, not passed. Before, a symbol could mean different things in lab and live mode.
**Alternatives considered:** retrying the liveness check with a delay so restarting servers pass. Rejected: a server that crashes on a malformed key share and is restarted by a supervisor is a finding, and the delay would hide it.

## 022: Probe output shows its evidence; an alert counts as a rejection
**Context:** The probe printed one verdict per test ("Server correctly rejected invalid ML-KEM key") with nothing to check it against. The engine kept what the server did only as free text in an error string.
**Decision:**
- The engine records what the server did as data: `server_alert` (the alert code) and `server_response` (in words: an alert with its RFC 8446 name, a HelloRetryRequest, a completed handshake with group and signature algorithm, or a close, reset or timeout). Every probe test turns that into evidence lines (`sent:`, `server:`, `then:`, `accepted:`, `refused:`, `cert[n]`), printed under each verdict and carried in the HTML and CycloneDX reports. `--quiet` restores one line per test.
- Status is shown as the words PASS, FAIL, FLAG, SKIP instead of emoji. They survive any terminal, log file or CI console (the Windows console turned the emoji into mojibake) and grep cleanly. `assure` does the same with its words (PASS, FAIL, WARN, ERROR, CAUGHT, MISSED).
- Refines decision 021: a malformed handshake answered with an alert counts as a rejection even if the server stops serving afterwards, because an alert means a TLS stack examined the input and refused it, which a proxy in front of a dead backend can't fake. The result is FLAG, so the outage gets looked at. Silence followed by a dead server stays inconclusive.
- The P-256 test now flags only CA certificates (BasicConstraints `CA:TRUE`). It had counted the leaf too, which overstated the March 2027 exposure (two P-256 certificates reported on the OQS test server, of which one is a CA), and it showed a flag even when it found nothing.
**Found by the evidence itself:** the first runs showed wolfSSL's example server sending `alert 47` before exiting (so the old "inconclusive" undersold it), and answering an all-zero X25519 share with a ServerHello before closing.
