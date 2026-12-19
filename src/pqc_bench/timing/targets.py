"""Timing test targets: the specific PQC operations to test.

Each target defines:
  - How to set up (generate keys, etc.)
  - Two classes of input
  - The operation to time

Targets:
  - pqc-bench: our pure Python ML-KEM (expected to leak)
  - openssl: ML-KEM via pyca/cryptography (should not leak)
"""

from __future__ import annotations

from pqc_bench.timing.measure import TimingConfig, TimingResult, run_timing_test


# ---------------------------------------------------------------------------
# pqc-bench target (our Python ML-KEM-768)
# ---------------------------------------------------------------------------

def test_pqcbench_decaps(config: TimingConfig | None = None) -> TimingResult:
    """Test our ML-KEM-768 Decaps for timing leaks.

    Class A: valid ciphertexts (from honest Encaps)
    Class B: tampered ciphertexts (one flipped bit)

    Our implementation is NOT constant-time, so this should detect a leak.
    That's the point: it proves the harness works.
    """
    from pqc_bench.mlkem.kem import MLKEM768, decaps_internal, encaps, keygen

    ek, dk = keygen(MLKEM768)

    def make_valid():
        _, ct = encaps(ek, MLKEM768)
        return ct

    def make_tampered():
        _, ct = encaps(ek, MLKEM768)
        ct_bad = bytearray(ct)
        ct_bad[0] ^= 0x01
        return bytes(ct_bad)

    def do_decaps(ct):
        return decaps_internal(dk, ct, MLKEM768)

    return run_timing_test(
        target_name="pqc-bench (pure Python)",
        operation_name="ML-KEM-768 Decaps",
        class_a_name="Valid ciphertexts",
        class_b_name="Tampered ciphertexts",
        operation=do_decaps,
        make_class_a=make_valid,
        make_class_b=make_tampered,
        config=config,
    )


# ---------------------------------------------------------------------------
# OpenSSL target (via pyca/cryptography)
# ---------------------------------------------------------------------------

def _check_openssl_available() -> str | None:
    """Check if pyca/cryptography has ML-KEM support.  Returns error or None."""
    try:
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        # Try generating a key to confirm the backend supports it
        MLKEM768PrivateKey.generate()
    except ImportError:
        return (
            "pyca/cryptography is not installed.  Install it with:\n"
            "  uv pip install cryptography"
        )
    except Exception as e:
        return f"ML-KEM not supported by OpenSSL backend: {e}"
    return None


def test_openssl_decaps(config: TimingConfig | None = None) -> TimingResult:
    """Test OpenSSL's ML-KEM-768 Decaps for timing leaks.

    Uses pyca/cryptography, which calls OpenSSL (or AWS-LC/BoringSSL)
    under the hood.  A well-implemented OpenSSL should pass this test.

    Class A: valid ciphertexts
    Class B: tampered ciphertexts
    """
    err = _check_openssl_available()
    if err:
        raise RuntimeError(err)

    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM768PrivateKey,
    )

    private_key = MLKEM768PrivateKey.generate()
    public_key = private_key.public_key()

    def make_valid():
        # encapsulate returns (shared_secret, ciphertext)
        _ss, ct = public_key.encapsulate()
        return ct

    def make_tampered():
        _ss, ct = public_key.encapsulate()
        ct_bad = bytearray(ct)
        ct_bad[0] ^= 0x01
        return bytes(ct_bad)

    def do_decaps(ct):
        try:
            return private_key.decapsulate(ct)
        except Exception:
            # OpenSSL may raise on invalid ciphertext instead of implicit rejection
            return None

    return run_timing_test(
        target_name="OpenSSL (via pyca/cryptography)",
        operation_name="ML-KEM-768 Decaps",
        class_a_name="Valid ciphertexts",
        class_b_name="Tampered ciphertexts",
        operation=do_decaps,
        make_class_a=make_valid,
        make_class_b=make_tampered,
        config=config,
    )


# ---------------------------------------------------------------------------
# Deliberately leaky target (calibration)
# ---------------------------------------------------------------------------

def test_leaky_decaps(config: TimingConfig | None = None) -> TimingResult:
    """A deliberately broken comparison that leaks through early exit.

    This is the calibration target.  It MUST fail.  If it doesn't, the
    harness isn't sensitive enough at the configured sample count.

    The leak: compares two byte strings with early exit instead of
    constant-time comparison.  A matching input takes longer because
    every byte must be checked.  A differing input returns immediately.

    This is the exact vulnerability that enables the Guo-Johansson-Nilsson
    key-recovery attack (CRYPTO 2020): by measuring how long Decaps takes,
    the attacker learns how many bytes matched, which reveals the secret.

    We test the comparison in isolation so the signal isn't buried in the
    noise of the full encryption/decryption.
    """
    import os

    reference = os.urandom(1088)  # simulates a ciphertext

    def _leaky_compare(ct: bytes) -> bool:
        """Early-exit comparison: THE LEAK."""
        for i in range(len(ct)):
            if ct[i] != reference[i]:
                return False  # <-- stops here: fast for different inputs
        return True  # <-- reaches here only if all bytes match: slow

    def make_matching():
        return bytes(reference)  # all 1088 bytes must be compared

    def make_different_at_start():
        bad = bytearray(reference)
        bad[0] ^= 0xFF  # differs at byte 0: comparison exits immediately
        return bytes(bad)

    return run_timing_test(
        target_name="Deliberately leaky (calibration)",
        operation_name="Byte-by-byte comparison (1088 bytes)",
        class_a_name="Matching (checks all bytes)",
        class_b_name="Differs at byte 0 (immediate exit)",
        operation=_leaky_compare,
        make_class_a=make_matching,
        make_class_b=make_different_at_start,
        config=config,
    )


# ---------------------------------------------------------------------------
# Target registry
# ---------------------------------------------------------------------------

TARGETS = {
    "pqcbench": {
        "name": "pqc-bench (pure Python)",
        "description": "Our ML-KEM-768 implementation. Expected to leak (not constant-time).",
        "run": test_pqcbench_decaps,
    },
    "openssl": {
        "name": "OpenSSL (via pyca/cryptography)",
        "description": "OpenSSL's ML-KEM-768 via pyca/cryptography. Should be constant-time.",
        "run": test_openssl_decaps,
        "check": _check_openssl_available,
    },
    "leaky": {
        "name": "Deliberately leaky (calibration)",
        "description": "A broken implementation that compares ciphertexts with early exit. Must fail.",
        "run": test_leaky_decaps,
    },
}
