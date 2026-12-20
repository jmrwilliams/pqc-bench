"""assure: is this ML-KEM implementation correct on this hardware?

ML-KEM's decapsulation ends with a re-encryption check: re-encrypt the
recovered message and compare the result, byte for byte, with the
ciphertext that arrived.  If any byte differs the code must return a
decoy key (implicit rejection) instead of the real shared secret.

An implementation that compares too few bytes (wolfSSL's AVX2 and NEON
code did, CVE-2026-10097 and CVE-2026-6330) hands out the real key for
ciphertexts an attacker modified.  FIPS validation and constant-time
analysis do not catch this; the only test is to modify ciphertexts and
see what comes back, on the build and CPU you actually run.

Two modes:

* **decaps**: call the library's decapsulation directly (library, HSM or
  KMS) with a modified ciphertext at every byte position.
* **client**: act as a TLS server that sends a modified ML-KEM ciphertext
  and see whether the client under test still completes the handshake.
  No access to the client's code is needed.

Both rely on the same trick, described in :mod:`pqc_bench.assure.layout`:
modify the ciphertext in a way that does not change what it decrypts to,
so the only thing that can notice is the re-encryption comparison.
"""

from __future__ import annotations

from pqc_bench.assure.layout import CtLayout, Flip, apply_flip, layout_for

__all__ = ["CtLayout", "Flip", "apply_flip", "layout_for"]
