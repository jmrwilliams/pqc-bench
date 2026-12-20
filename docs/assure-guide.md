# Assure guide

## What this tool does

`pqc-bench assure` checks that an ML-KEM implementation really does the one step that makes ML-KEM safe against tampering.

When ML-KEM decapsulates a ciphertext, it decrypts it, re-encrypts the result, and compares that re-encryption with the ciphertext it received. If **every byte** matches, it returns the real shared key. If **any byte** differs, it must return a decoy key instead, so an attacker can't tell success from failure. That comparison is what makes ML-KEM safe against chosen-ciphertext attacks.

Some code compares too few bytes. wolfSSL's AVX2 code skipped the last 32 bytes of an ML-KEM-1024 ciphertext (CVE-2026-10097) and its ARM NEON code left 784 of 1,568 bytes unchecked (CVE-2026-6330). For a static decapsulation key, a chosen-ciphertext attacker can use that gap to recover the private key ([ePrint 2026/1682](https://eprint.iacr.org/2026/1682)). Neither FIPS validation nor constant-time analysis catches it: the code is constant-time, it just compares the wrong number of bytes. And because it lived in CPU-specific code, the same library was correct on one CPU and broken on another.

`assure` finds this by modifying every byte of a ciphertext, one at a time, and checking that the code notices.

## Quick start

```bash
# Prove the tool works (known-good and known-broken targets, about 30 seconds)
pqc-bench assure lab

# Test the OpenSSL on this machine
pqc-bench assure decaps

# Test your own library
pqc-bench assure decaps --custom-template > my_lib.py     # edit it, then:
pqc-bench assure decaps --custom my_lib.py

# Test a TLS client you don't have the source for
pqc-bench assure client --listen 127.0.0.1:4433 --write-ca ca.pem
```

Run it on the machine and build you actually deploy. A bug in a CPU-specific code path only shows up on a CPU that takes that path.

## How the test works

To learn whether the comparison covers a byte, we have to change that byte. The catch is that a big change makes the ciphertext decrypt to a *different* message, and then the code returns a different key whether or not its comparison is complete. We couldn't tell a careful implementation from a careless one.

So for each byte we flip the bit that is the *least significant* bit of the coefficient stored there. The change moves the decrypted value by at most 13 out of 3,329 in the `u` part and 208 in the `v` part, far below the 832 that ML-KEM tolerates. The message still decrypts to exactly what it did before, so:

- a **correct** implementation notices that the re-encryption no longer matches and returns the decoy key;
- an implementation that **skips that byte** returns the real shared key.

"Did we get the real key back?" is then a direct test for "is this byte checked?". The test suite verifies the claim underneath this for every byte of ML-KEM-512, 768 and 1024: the modified ciphertext always decrypts to the original message.

## The commands

### `assure lab`: is the tool itself working?

Runs the tool against targets whose behaviour is known, and checks it gets them right:

- correct implementations (OpenSSL and this repo's reference) must **PASS**;
- implementations broken on purpose, reproducing the wolfSSL bugs, must be **CAUGHT**, with the right byte range.

```
14 of 14 checks behaved as expected: correct implementations passed, deliberately broken ones were caught.

✅ PASS   OpenSSL ML-KEM-768 (via pyca/cryptography)
         Every modified ciphertext was rejected. (1088 of 1088 ciphertext bytes tested)
✅ CAUGHT ML-KEM-768 reference with comparison skipping bytes 1056-1087  (broken on purpose)
         Decapsulation accepted a modified ciphertext. At least 32 bytes (2.9% of the ciphertext) are not covered by the comparison: bytes 1056-1087. (143 of 1088 ciphertext bytes tested)
✅ CAUGHT ML-KEM-1024 reference with comparison skipping bytes 784-1567  (broken on purpose)
         Decapsulation accepted a modified ciphertext. At least 784 bytes (50.0% of the ciphertext) are not covered by the comparison: bytes 784-1567. (173 of 1568 ciphertext bytes tested)
✅ CAUGHT Engine client patched to compare only the first half  (broken on purpose)
         The client accepted a modified ciphertext. At least 544 bytes (50.0% of the ciphertext) are not covered by the comparison: bytes 544-1087. (143 of 1088 ciphertext bytes tested)
```

If a check misfires, the tool says so and exits non-zero: don't trust its verdicts until that's fixed. [See a full sample report](sample-assure-report.html).

### `assure decaps`: test a library, HSM or KMS directly

Calls decapsulation yourself, with a modified ciphertext at every byte position.

```
$ pqc-bench assure decaps
✅ PASS   OpenSSL ML-KEM-768 (via pyca/cryptography)
         Every modified ciphertext was rejected. (1088 of 1088 ciphertext bytes tested)
✅ PASS   OpenSSL ML-KEM-1024 (via pyca/cryptography)
         Every modified ciphertext was rejected. (1568 of 1568 ciphertext bytes tested)
```

For each byte it checks that the result is not the real key, that asking twice gives the same answer, and, where it knows the key's secret seed, that the decoy key is exactly the value FIPS 203 specifies (`J(z‖ciphertext)`). OpenSSL's seed is available through pyca/cryptography, so for OpenSSL all three checks run at every position.

**Your own library.** `--custom-template` prints a Python file with four functions to fill in: `setup()` creates a key pair, `encaps(ctx)` returns `(shared_secret, ciphertext)`, `decaps(ctx, ciphertext)` returns the shared secret, and an optional `rejection_key(ctx, ciphertext)` supplies the expected decoy key if you know the seed. Any library with Python bindings works. A library that raises an error for a modified ciphertext is reported as a warning: FIPS 203 calls for an implicit-rejection key, not an error, because the error itself leaks.

### `assure client`: test a TLS client without its source

Here `pqc-bench` plays the TLS server. It sends the client an ML-KEM ciphertext modified the same way. A correct client derives the decoy key, can't decrypt the rest of the handshake, and the handshake fails. A client that skips that byte derives the real key and finishes the handshake. You see one of two outcomes per byte, with no access to the client at all.

```bash
pqc-bench assure client --lab                         # an in-process OpenSSL client
pqc-bench assure client --listen 127.0.0.1:4433 --write-ca ca.pem
```

With `--listen`, point your client at the printed address and have it connect repeatedly. The tool tells you how many connections it needs:

```
Listening on 127.0.0.1:4433 for a TLS 1.3 client offering X25519MLKEM768.
The client must connect at least 66 times: 1 unmodified handshake first, then one per tested byte (64), then 1 more at the end. A connection the client closes without answering is retried, so keep it connecting until a result is printed.
Test CA certificate written to ca.pem; make the client trust it, or have it skip certificate verification.
Waiting up to 120s for each connection.
```

A loop in a shell script is enough. Make it run a little longer than the number printed; extra connections after the sweep just get refused:

```bash
# bash
for i in $(seq 1 100); do openssl s_client -connect 127.0.0.1:4433 -groups X25519MLKEM768 </dev/null >/dev/null 2>&1; done
```
```powershell
# PowerShell: headless Chrome, one page load per iteration (Ctrl+C once the result is printed)
$chrome = "C:\Program Files\Google\Chrome\Application\chrome.exe"
while ($true) { Start-Process $chrome -Wait -WindowStyle Hidden -ArgumentList '--headless=new', "--user-data-dir=$env:TEMP\pqc-chrome", '--ignore-certificate-errors', '--dump-dom', 'https://127.0.0.1:4433/' }
```

Start the loop only after the listener prints its "Listening" line. A browser that hits a closed port retries in the background, and a retry torn down as the browser exits shows up as a failed control handshake.

[`interop/`](../interop/README.md) has ready-made Docker clients for Go, BoringSSL and wolfSSL, and the results of running them.

**How a rejection is recognised.** The test never takes silence as a "no". After our server's flight, a correct client that derived the decoy key either sends an alert or sends a record encrypted under its (wrong) key; either one counts as a rejection. If the client's record decrypts under the real key, the client derived the real key from a modified ciphertext, and that counts as accepted even if it aborts afterwards. If the client closes without sending anything, the connection is retried up to 3 times; a byte that stays silent is reported as `no-answer` and the verdict is WARN.

The client must offer a key share for the chosen group (`--group`, default `X25519MLKEM768`; also `MLKEM768`, `MLKEM1024`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), and either trust `ca.pem` or skip certificate verification. The tool refuses to produce a verdict unless the client first completes an unmodified handshake, because "the handshake failed" means nothing from a client that can't handshake at all. It repeats that check at the end of the sweep.

**Authorization.** Listening on loopback needs no scope file. Listening on any other address requires `--scope`, and only peers listed in it are served; anything else is closed without a handshake. See the [probe guide](probe-guide.md) for the scope file format.

## How to read the results

| Result | Meaning |
|---|---|
| ✅ **PASS** | Every tested byte was rejected. On this build and this CPU, the comparison covered everything tested. |
| ❌ **FAIL** | The code returned the real key (or finished the handshake) for a modified ciphertext. The report lists the byte range the comparison does not cover. |
| ⚠️ **WARN** | Nothing was accepted, but behaviour was irregular: an error instead of a decoy key, different answers for the same input, a decoy key that isn't `J(z‖ciphertext)`, or (for a TLS client) a byte where the client kept closing the connection without answering. |
| ⛔ **ERROR** | The control failed: an unmodified ciphertext didn't decapsulate, or the client wouldn't handshake. No verdict is possible. |
| ✅ **CAUGHT** / ⛔ **MISSED** | Only in `lab`. A deliberately broken target that was flagged, or one the tool failed to flag. |

Every command exits `0` when everything behaved as expected and `1` otherwise, so it can gate a CI job.

**Reading a FAIL.** A FAIL means the code returns the real key for a ciphertext an attacker modified. Whether that lets someone recover the private key depends on the key:

- **Static (reused) decapsulation keys** are exposed to key recovery: HPKE, ECH and OHTTP servers, KMS decapsulation APIs, keys embedded in devices.
- **Ephemeral keys**, a fresh key per TLS handshake, can't be recovered this way. The bug is still a correctness failure and a way to tell implementations apart, but not a key-recovery path.

**Reading a PASS.** It means each byte we tested was rejected on this build and this CPU. It doesn't cover bytes not tested, and it says nothing about other kinds of bugs.

### Which bytes get tested

| `--positions` | Tests | Use for |
|---|---|---|
| `all` | every byte | the definitive answer (default for `decaps`) |
| `quick` | every 16th byte, the last 64, and the `u`/`v` seam | fast checks (default for `client` and `lab`) |
| `tail` | the last 64 bytes | the wolfSSL AVX2 pattern, fastest |

A quick or tail sweep catches any skipped tail and any skipped run of 16+ bytes, but it can only report that a range is skipped *at least* as far as the bytes it tested. The 32-byte tail bug shows as `1056-1087` exactly; a skipped range somewhere in the middle may be wider than reported. Use `all` to get exact edges.

## Output formats

- **Terminal**: one verdict per target, the unchecked byte range, and how many bytes were tested.
- **HTML** (`--html report.html`): self-contained, with a coverage strip across the ciphertext (green tested and rejected, red accepted, grey not tested).
- **JSON** (`--json results.json`): every verdict, the unchecked ranges, the non-rejected positions, and the environment.

## Command reference

```bash
pqc-bench assure lab [--positions quick|all|tail] [--html F] [--json F]

pqc-bench assure decaps [--target openssl-768|openssl-1024|openssl]
                        [--custom FILE | --custom-template]
                        [--positions all|quick|tail] [--html F] [--json F]

pqc-bench assure client (--lab | --listen HOST:PORT)
                        [--group GROUP] [--positions quick|all|tail] [--trials N]
                        [--scope FILE] [--write-ca FILE] [--connect-timeout SECONDS]
                        [--html F] [--json F]
```

`--trials N` repeats each position N times and counts any success as "accepted", for clients with occasional noise.

## Limitations

- **ML-KEM only.** The ciphertext-comparison check. ML-DSA signature verification checks and the timing harness's detection-floor work are not part of this release.
- **What it has been run against.** `decaps`: OpenSSL 3.5 through pyca/cryptography. `client`: OpenSSL 3.5, Go 1.27, BoringSSL, wolfSSL (master, 5.9.2, and 5.9.1, where it finds CVE-2026-10097) and Chrome 159, all on one x86-64 CPU with AVX2; see [`interop/`](../interop/README.md) for versions and results. Not yet: rustls, NSS, Firefox, Safari, Java, or any ARM CPU (so wolfSSL's NEON bug, CVE-2026-6330, has not been reproduced). If you run it against something else, we'd like to hear the result.
- **ML-KEM-512.** pyca/cryptography doesn't expose it, so `decaps` covers it only through your own `--custom` target or the reference. The TLS groups the engine speaks carry ML-KEM-768 and ML-KEM-1024.
- **TLS 1.3 only.** SSH and IKEv2 clients aren't covered yet.
- **It finds a missing comparison, not every bug.** It won't find timing leaks, key-generation flaws, or a comparison that is complete but wrong in a way these modifications don't trigger.
- **One CPU path at a time.** Libraries pick a code path at runtime. If yours lets you force one (OpenSSL reads the `OPENSSL_ia32cap` environment variable, for example), run the test once per path.
- **Wrappers can hide things.** `decaps` tests what your binding calls. If a binding checks ciphertext length or content itself, that is what you're testing.
- **A client sweep needs the client to cooperate.** It must reconnect many times, offer the right group, and accept our self-signed certificate. If it stops, you get an error and no verdict.
- **Browsers use more connections than page loads.** Chrome retries a failed page load on new connections, so a sweep takes about a quarter as many page loads as connections. Each connection is judged on its own, so this doesn't affect the result.
