# pqc-bench: starter prompt

Paste everything under **Prompt** into a new Kiro session in `C:\Dev\pqc-bench`.

---

## Prompt

I'm building `pqc-bench`, an open-source project for learning the engineering of post-quantum cryptography (PQC). It has three layers:

1. ML-KEM (FIPS 203) and ML-DSA (FIPS 204), implemented in Python from the specifications and validated against official test vectors.
2. A timing side-channel harness that tests my implementations and production ones (OpenSSL, liboqs).
3. A TLS 1.3 benchmark that measures what PQC key exchange and PQC certificates add to a handshake.

What I want to learn is the engineering: turning a spec into code, validating it, measuring timing without fooling myself, and measuring deployment cost. Understanding matters more than speed or features. The code is educational, not constant-time, and not for production use.

### How to work with me

- Work in small steps. For each step: explain what the spec says and why the step exists, write the tests first and say what they check, implement, run the tests, then summarize what I should take away.
- Comment each step with what it does and why. Cite the FIPS algorithm number in each docstring and use the spec's variable names where practical, so the code can be read side by side with the spec.
- When a decision has real alternatives, lay out the options and trade-offs, recommend one, and record it in `docs/decisions.md`.
- Point out where production libraries (OpenSSL, liboqs, BoringSSL) do things differently. Examples: Barrett or Montgomery reduction instead of `%`, constant-time selection, storing private keys as seeds, zeroizing secrets.
- If I say I want to write a component myself, write its tests and a stub, then stop.
- Stop at every **Checkpoint** and wait for my review. Ask before installing software outside the project's virtual environment, running anything that needs admin or sudo rights, or pushing to GitHub.

### Environment

This describes the machine when the prompt was written. Re-check before relying on it.

- Windows, with Python 3.12.10 (its `ssl` module uses OpenSSL 3.0.16), uv 0.11.8 installed through WinGet, Git, and WSL2 with Ubuntu. The OpenSSL command-line tool, CMake and a C compiler are not installed on Windows.
- Use Python 3.15 for the whole project. Layer 3 needs `ssl.SSLContext.set_groups()`, which is new in 3.15, running on OpenSSL 3.5 or later for the ML-KEM groups. uv 0.11.8 predates the Python 3.15.0 release, so update uv (`winget upgrade astral-sh.uv`) before running `uv python install 3.15`. Check that `ssl.OPENSSL_VERSION` in the project environment is 3.5 or later, and stop and tell me if it isn't. The python.org 3.15 Windows build bundles OpenSSL 3.5 and is the fallback.

### Project setup

- Initialize a Git repository and a uv project with a src layout: `pyproject.toml`, `src/pqc_bench/{mlkem,mldsa,timing,tls}/`, `tests/`, `docs/`. Set `requires-python = ">=3.15"`. MIT license.
- A README that says the code is educational, not constant-time, and not for production use.
- CLI built with click and installed as `pqc-bench`, with subcommands `kat` (vector validation), `timing` and `tls`.
- `mlkem` and `mldsa` use only the standard library: `hashlib` for SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (implementing Keccak isn't the goal), `secrets` for randomness and `hmac.compare_digest` for comparisons. Tests use pytest and hypothesis.
- Don't commit the test vectors; the ACVP ML-DSA sigGen file alone is about 9 MB. `tests/vectors/manifest.toml` lists each file's source URL, pinned commit, SHA-256 and license. `pqc-bench kat` and the test suite download missing files into a git-ignored cache and verify the hashes before use.
- GitHub Actions: on every push, run `uv run pytest`, including all vector tests, on ubuntu-latest and windows-latest with Python 3.15. Cache the vectors with the manifest's hash as the key. Timing and TLS runs stay manual.
- **Checkpoint 0:** skeleton, CI, vector download and verification, and the environment checks above.

### Layer 1: ML-KEM and ML-DSA (`src/pqc_bench/mlkem/`, `src/pqc_bench/mldsa/`)

Implement both schemes from the specs without wrapping any PQC library. Expose the deterministic internal functions (`KeyGen_internal`, `Encaps_internal`, `Sign_internal` and the rest) because the test vectors supply the random inputs.

**ML-KEM (FIPS 203):** ML-KEM-512, ML-KEM-768 and ML-KEM-1024.

- Hash functions H, J, G, PRF and XOF. hashlib's SHAKE objects return a fixed-length `digest(n)` and can't be read as a stream, so wrap them in a reader that requests more output when it runs out. A longer SHAKE output starts with the shorter one, so this is correct.
- BitsToBytes, BytesToBits, ByteEncode, ByteDecode, Compress, Decompress.
- SampleNTT (rejection sampling from SHAKE128) and SamplePolyCBD (centered binomial distribution).
- NTT and inverse NTT over `Z_q[X]/(X^256+1)` with q = 3329, plus MultiplyNTTs and BaseCaseMultiply.
- K-PKE KeyGen, Encrypt and Decrypt.
- ML-KEM KeyGen, Encaps and Decaps with the Fujisaki-Okamoto (FO) transform and implicit rejection. Compare ciphertexts with `hmac.compare_digest` and choose the returned key without branching on the result.
- The input checks FIPS 203 requires: encapsulation key length and modulus check, and for Decaps the ciphertext and key lengths and the hash check.

**ML-DSA (FIPS 204):** ML-DSA-44, ML-DSA-65 and ML-DSA-87.

- Hash functions H (SHAKE256) and G (SHAKE128), through the same XOF reader.
- Bit packing: SimpleBitPack, BitPack, HintBitPack and their unpack functions; pkEncode, skEncode, sigEncode, w1Encode and the matching decoders.
- Sampling: RejNTTPoly, RejBoundedPoly, ExpandA, ExpandS, ExpandMask, SampleInBall. ML-DSA has no CBD sampling; that is ML-KEM's.
- Rounding: Power2Round, Decompose, HighBits, LowBits, MakeHint, UseHint.
- NTT and inverse NTT over `Z_q[X]/(X^256+1)` with q = 8380417.
- KeyGen, Sign and Verify: the internal functions, plus the external interface with context strings of 0 to 255 bytes. Both deterministic and hedged signing.
- Verify rejects malformed signatures, including bad hint encodings and out-of-range z.
- HashML-DSA (pre-hash) and external-mu come later, at Checkpoint 4.

**Explain these when we reach them:**

- Why ML-KEM's NTT is incomplete. q = 3329 has no primitive 512th root of unity, so `X^256+1` only splits into 128 quadratic factors and multiplication in the NTT domain needs BaseCaseMultiply. ML-DSA's q = 8380417 has one, so its NTT is complete.
- Why compression loses information and decryption still works.
- Why the matrix A is sampled directly in NTT form.
- What the FO transform and implicit rejection protect against, and why the comparison must be constant-time.
- Why ML-DSA signing uses rejection sampling (Fiat-Shamir with aborts), and what the hints do.
- Deterministic versus hedged signing.
- What changed from round-3 Kyber and Dilithium to FIPS 203 and FIPS 204. The KAT files shipped with the round-3 submissions don't match ML-KEM or ML-DSA, so don't use them.

**Validation sources:**

- NIST ACVP-Server JSON vectors in `gen-val/json-files/`: `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` (encapsulation, decapsulation and both key checks), `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` and `ML-DSA-sigVer-FIPS204`. Each folder has `prompt.json`, `expectedResults.json` and `internalProjection.json`; check which is easiest to use. The `-tr1` folders add tests that supply the private key as a seed or in expanded form.
- C2SP CCTV ML-KEM: `intermediate/` lists every intermediate value of each algorithm, for debugging step by step. `modulus/` has invalid encapsulation keys. The `unlucky/` vectors need more than 575 bytes of SHAKE128 output in SampleNTT. The `strcmp/` vectors catch a ciphertext comparison that stops at a zero byte. `accumulated/` generates 10,000 tests from a deterministic RNG and checks a hash of the outputs (a 1,000,000-test run is also available). For ML-DSA, CCTV has `accumulated/`.
- C2SP Wycheproof `testvectors_v1/mlkem_*` and `mldsa_*`: edge cases and negative tests, including malformed signatures.
- Interop with OpenSSL through pyca/cryptography as a test-only dependency: keys, ciphertexts and signatures produced by either side must work on the other.

The vector runner reports passed, failed and skipped counts per source, parameter set and test group, with a reason for every skip (for example "HashML-DSA not implemented yet"). Validation is complete when there are zero failures and every skip is explained.

**Order and checkpoints:**

1. ML-KEM-768, one component at a time: the NTT with property tests (the round trip returns the input, and NTT-domain multiplication matches schoolbook multiplication mod `X^256+1`), then encoding and compression, sampling, K-PKE checked against the CCTV intermediate values, and the KEM. **Checkpoint 1:** ML-KEM-768 passes the CCTV intermediate values and its ACVP vectors.
2. ML-KEM-512 and ML-KEM-1024, the input checks, the remaining CCTV and Wycheproof vectors, and interop. **Checkpoint 2.**
3. ML-DSA for all three parameter sets: internal and external interfaces, deterministic and hedged signing. **Checkpoint 3.**
4. HashML-DSA, external-mu and the `-tr1` key formats, if I decide to continue. **Checkpoint 4.**

### Layer 2: Timing side-channel harness (`src/pqc_bench/timing/`)

The goal is to learn how constant-time testing works and what a result can and can't show. Before building, propose the design (input classes, sample counts, where each target runs) and wait for my approval.

**Targets**, named by the code that actually runs:

- pqc-bench's own ML-KEM and ML-DSA (pure Python).
- OpenSSL, through pyca/cryptography, whose wheels include ML-KEM and ML-DSA since version 48.0.0. Record the OpenSSL version bundled in those wheels, which is separate from the one Python's `ssl` uses.
- liboqs, through liboqs-python. The PyPI package doesn't bundle liboqs. It builds liboqs on first import, which needs Git, CMake and a C compiler. Windows here has neither CMake nor a compiler, so run this target in WSL2 Ubuntu, or ask me about installing the Visual Studio Build Tools.

**Operations:** ML-KEM Decaps (FO re-encryption, comparison and key selection) and ML-DSA Sign.

**Test designs:**

- Fixed versus random (the dudect design): one fixed input against fresh random inputs. This catches most input-dependent timing, including KyberSlash-style secret-dependent division in decryption and compression.
- Valid versus invalid ciphertexts for Decaps: fresh valid ciphertexts against modified ones. This tests only the FO comparison and key selection.
- ML-DSA Sign repeats its rejection loop a random number of times by design, so total Sign time varies even in a correct implementation. For pqc-bench's code, record the iteration count of each call and compare time per iteration. External libraries don't expose the count; explain how that limits the test.

**Measurement:**

- Generate all inputs before timing. Randomly interleave the two classes so drift in CPU frequency or temperature affects both equally. Warm up, disable the garbage collector while timing, and pin the process to one core.
- Time with `time.perf_counter_ns()`. Record `time.get_clock_info("perf_counter")` and measure the timer's actual granularity. The standard library has no cycle counter.
- Compute Welch's t-test from running (Welford) means and variances, as dudect does, and check it against `scipy.stats.ttest_ind(..., equal_var=False)` in a unit test. Like dudect, also compute t after cropping outliers at several percentiles, and report t/√N so runs with different sample counts can be compared.

**Verdict** from |t|: PASS below 4.5 (the TVLA threshold), WARN from 4.5 to 10, FAIL at 10 or more (where dudect reports "probably not constant time"). The p-value is informational only. Re-run any WARN or FAIL in a fresh process before reporting it. A PASS means no leak was detected with N samples on this machine, and the report must say exactly that.

**Calibration:**

- A deliberately leaky Decaps that compares ciphertexts byte by byte and returns at the first difference. The harness must flag it. Explain how this kind of leak enables the key-recovery attack of Guo, Johansson and Nilsson (CRYPTO 2020).
- For each target, add extra work of a measured duration to one class and sweep its size, to find the smallest timing difference the harness detects at the configured sample count. Every report includes this detection floor.

**Report** (JSON with a `schema_version` field): implementation and version, algorithm, parameter set, operation, test design and class definitions, samples per class, t (raw and per cropping level), t/√N, p-value, mean difference in ns, verdict and thresholds, detection floor, environment (CPU model, OS, Python version, timer and its resolution, power plan, core pinning), git commit and timestamp.

**Later, optional:** a small dudect-style C harness in WSL2 that calls liboqs and OpenSSL directly and reads a cycle counter. Calibration will show how large a leak the Python harness misses, and a native harness can detect smaller ones. Ask before starting it.

**Checkpoint 5:** harness and calibration working on pqc-bench's ML-KEM-768. **Checkpoint 6:** external targets and ML-DSA Sign.

### Layer 3: TLS 1.3 handshake cost (`src/pqc_bench/tls/`)

The goal is to measure what PQC costs in TLS 1.3, keeping key exchange and authentication separate. Propose the design before building and wait for my approval.

**Test matrix:** key exchange {X25519, X25519MLKEM768, MLKEM768} × server certificate chain {ECDSA P-256, ML-DSA-65}. Classical is X25519 with ECDSA, hybrid is X25519MLKEM768, and PQC-only is MLKEM768 with ML-DSA-65. For each signature algorithm, generate a root, an intermediate and a leaf certificate with pyca/cryptography, which can sign certificates with ML-DSA since version 49.0.0. The server sends the leaf and the intermediate.

**Stack:** Python 3.15 `ssl` on OpenSSL 3.5 or later, with no OpenSSL command-line tool. Configure exactly one group on both client and server with `SSLContext.set_groups()`; OpenSSL's default client sends two key shares, which would inflate the ClientHello. After each handshake, read the negotiated group and signature algorithm with `group()` and `server_sigalg()` (new in 3.15, available on `SSLObject` too), and fail the run if they don't match the configuration. This catches silent fallback to X25519.

**Mode 1, in-process (Windows):** client and server `SSLObject`s connected through `MemoryBIO`s in one process. Measure handshake time (with no network, this is CPU cost), exact TLS bytes per direction and per flight, round trips (a HelloRetryRequest adds one), certificate chain size (DER sizes from the client's `get_unverified_chain()`), and success or failure with the error. Set the server's `num_tickets` to 0, or count NewSessionTicket bytes separately, so byte counts cover only the handshake. **Checkpoint 7.**

**Mode 2, network (WSL2 Ubuntu):** on loopback, handshake latency is mostly CPU time. PQC's real cost shows up when the larger messages exceed the MTU and TCP's initial congestion window (10 segments, RFC 6928). Run client and server in separate Linux network namespaces joined by a veth pair, and use `tc netem` to add delay (for example 0, 20 and 100 ms round trip) and loss (0% and 1%). Measure time from TCP connect to handshake complete, and report whether the server's first flight exceeds the initial congestion window. First check that netem works in the WSL2 kernel and that the Python there also uses OpenSSL 3.5 or later. This needs sudo, so ask me before running it. **Checkpoint 8.**

**Statistics:** exclude warm-up handshakes and randomize the order of configurations. Propose sample counts that give a stable p99 in a reasonable run time; 100 handshakes is too few. Report median, p95, p99 and failure count.

**Sanity checks:** measured sizes must match the specs. Key shares (client/server): X25519 32/32 bytes, MLKEM768 1184/1088, X25519MLKEM768 1216/1120. ML-DSA-65 public key 1952 bytes, signature 3309 bytes.

**Output:** JSON for each run and a markdown summary table.

### References

- FIPS 203 (ML-KEM): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
- FIPS 204 (ML-DSA): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
- FIPS 205 (SLH-DSA, future work): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
- NIST ACVP-Server test vectors: https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
- C2SP CCTV: https://github.com/C2SP/CCTV
- C2SP Wycheproof: https://github.com/C2SP/wycheproof
- Filippo Valsorda, "Enough Polynomials and Linear Algebra to Implement Kyber" (with an ML-DSA appendix): https://words.filippo.io/kyber-math/
- kyber-py and dilithium-py (read for comparison, don't copy): https://github.com/GiacomoPope/kyber-py and https://github.com/GiacomoPope/dilithium-py
- pyca/cryptography ML-KEM and ML-DSA: https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/ and https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/
- liboqs-python: https://github.com/open-quantum-safe/liboqs-python
- Reparaz, Balasch, Verbauwhede, "Dude, is my code constant time?" (DATE 2017). Code: https://github.com/oreparaz/dudect
- Guo, Johansson, Nilsson, "A Key-Recovery Timing Attack on Post-Quantum Primitives Using the Fujisaki-Okamoto Transformation and Its Application on FrodoKEM" (CRYPTO 2020)
- KyberSlash: https://kyberslash.cr.yp.to/
- RFC 10024, hybrid ML-KEM key agreement for TLS 1.3 (defines X25519MLKEM768): https://www.rfc-editor.org/info/rfc10024
- Python `ssl` group selection: https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_groups
- Background only, out of scope for a software timing harness: power and EM leakage of FO verification on FPGAs and microcontrollers, https://arxiv.org/abs/2606.31681

Start with Checkpoint 0.
