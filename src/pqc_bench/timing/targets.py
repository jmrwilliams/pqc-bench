"""Timing test definitions: every operation we can test for leaks.

Each test defines:
  - A target library and operation
  - Two classes of input that should take the same time if the code is safe
  - What the test catches and what it doesn't

Available test suites:

  OpenSSL ML-KEM (via pyca/cryptography):
    Tests whether ML-KEM decapsulation leaks information about whether
    a ciphertext is valid or tampered.  This is the Fujisaki-Okamoto
    comparison path.  A leak here enables the Guo-Johansson-Nilsson
    key-recovery attack (CRYPTO 2020).

  OpenSSL ML-DSA (via pyca/cryptography):
    Tests whether ML-DSA signing leaks information through timing
    that depends on the message being signed.  ML-DSA Sign uses a
    rejection loop that runs a variable number of iterations (this is
    expected and public), but within each iteration the operations
    must be constant-time.

  Calibration:
    A deliberately broken comparison that must fail.  Proves the
    harness is sensitive enough to catch leaks at the configured
    sample count.  If this passes, your sample count is too low.
"""

from __future__ import annotations

from pqc_bench.timing.measure import TimingConfig, TimingResult, run_timing_test


# ---------------------------------------------------------------------------
# OpenSSL ML-KEM tests
# ---------------------------------------------------------------------------

def _openssl_mlkem_decaps(param_name: str, key_class_name: str,
                           config: TimingConfig | None) -> TimingResult:
    """Test ML-KEM Decaps for timing leaks at a given parameter set."""
    import importlib
    mlkem = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mlkem")
    KeyClass = getattr(mlkem, key_class_name)

    sk = KeyClass.generate()
    pk = sk.public_key()

    def make_valid():
        _ss, ct = pk.encapsulate()
        return ct

    def make_tampered():
        _ss, ct = pk.encapsulate()
        bad = bytearray(ct)
        bad[0] ^= 0x01
        return bytes(bad)

    def do_decaps(ct):
        try:
            return sk.decapsulate(ct)
        except Exception:
            return None

    return run_timing_test(
        target_name=f"OpenSSL {param_name}",
        operation_name=f"{param_name} Decaps",
        class_a_name="Valid ciphertexts",
        class_b_name="Tampered ciphertexts",
        operation=do_decaps,
        make_class_a=make_valid,
        make_class_b=make_tampered,
        config=config,
    )


def test_openssl_mlkem768_decaps(config=None) -> TimingResult:
    return _openssl_mlkem_decaps("ML-KEM-768", "MLKEM768PrivateKey", config)

def test_openssl_mlkem1024_decaps(config=None) -> TimingResult:
    return _openssl_mlkem_decaps("ML-KEM-1024", "MLKEM1024PrivateKey", config)


def _openssl_mlkem_encaps(param_name: str, key_class_name: str,
                           config: TimingConfig | None) -> TimingResult:
    """Test ML-KEM Encaps for timing that depends on the public key.

    Encaps uses only the public key and fresh randomness, so it shouldn't
    have secret-dependent timing.  We test with two different public keys
    to check that the choice of key doesn't affect timing.
    """
    import importlib
    mlkem = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mlkem")
    KeyClass = getattr(mlkem, key_class_name)

    pk_a = KeyClass.generate().public_key()
    pk_b = KeyClass.generate().public_key()

    def make_key_a():
        return pk_a

    def make_key_b():
        return pk_b

    def do_encaps(pk):
        return pk.encapsulate()

    return run_timing_test(
        target_name=f"OpenSSL {param_name}",
        operation_name=f"{param_name} Encaps",
        class_a_name="Public key A",
        class_b_name="Public key B",
        operation=do_encaps,
        make_class_a=make_key_a,
        make_class_b=make_key_b,
        config=config,
    )


def test_openssl_mlkem768_encaps(config=None) -> TimingResult:
    return _openssl_mlkem_encaps("ML-KEM-768", "MLKEM768PrivateKey", config)

def test_openssl_mlkem1024_encaps(config=None) -> TimingResult:
    return _openssl_mlkem_encaps("ML-KEM-1024", "MLKEM1024PrivateKey", config)

# ---------------------------------------------------------------------------
# OpenSSL ML-DSA tests
# ---------------------------------------------------------------------------

def _openssl_mldsa_sign(param_name: str, key_class_name: str,
                         config: TimingConfig | None) -> TimingResult:
    """Test ML-DSA Sign for message-dependent timing.

    ML-DSA signing uses a rejection loop that runs a variable number of
    iterations.  The total time varies (this is expected and public).
    What matters is whether the time depends on the MESSAGE CONTENT.
    If signing message A consistently takes longer than message B,
    that's a leak.

    Test design: class A signs a fixed message repeatedly, class B signs
    fresh random messages.  If the implementation is safe, both classes
    should have the same timing distribution.
    """
    import importlib
    import os
    mldsa = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    KeyClass = getattr(mldsa, key_class_name)

    sk = KeyClass.generate()
    fixed_msg = b"fixed message for timing test - class A"

    def make_fixed():
        return fixed_msg

    def make_random():
        return os.urandom(39)

    def do_sign(msg):
        return sk.sign(msg)

    return run_timing_test(
        target_name=f"OpenSSL {param_name}",
        operation_name=f"{param_name} Sign",
        class_a_name="Fixed message",
        class_b_name="Random messages",
        operation=do_sign,
        make_class_a=make_fixed,
        make_class_b=make_random,
        config=config,
    )


def _openssl_mldsa_verify(param_name: str, key_class_name: str,
                           config: TimingConfig | None) -> TimingResult:
    """Test ML-DSA Verify for timing leaks.

    Tests whether verifying a valid signature takes a different amount of
    time than rejecting an invalid one.

    Important context: for signature verification, the inputs (message and
    signature) are PUBLIC.  An attacker already has them.  So a timing
    difference in Verify does not leak any secrets.  OpenSSL is known to
    reject malformed signatures early (before the expensive matrix math),
    which is a performance optimization, not a vulnerability.

    We include this test for completeness and to show what expected
    timing variation looks like vs a real leak.
    """
    import importlib
    import os
    mldsa = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
    KeyClass = getattr(mldsa, key_class_name)

    sk = KeyClass.generate()
    pk = sk.public_key()

    def make_valid():
        msg = os.urandom(32)
        sig = sk.sign(msg)
        return (msg, sig)

    def make_invalid():
        msg = os.urandom(32)
        sig = sk.sign(msg)
        bad_sig = bytearray(sig)
        bad_sig[-1] ^= 0x01
        return (msg, bytes(bad_sig))

    def do_verify(pair):
        msg, sig = pair
        try:
            pk.verify(sig, msg)
            return True
        except Exception:
            return False

    return run_timing_test(
        target_name=f"OpenSSL {param_name}",
        operation_name=f"{param_name} Verify",
        class_a_name="Valid signatures",
        class_b_name="Invalid signatures",
        operation=do_verify,
        make_class_a=make_valid,
        make_class_b=make_invalid,
        config=config,
    )


def test_openssl_mldsa44_sign(config=None) -> TimingResult:
    return _openssl_mldsa_sign("ML-DSA-44", "MLDSA44PrivateKey", config)

def test_openssl_mldsa65_sign(config=None) -> TimingResult:
    return _openssl_mldsa_sign("ML-DSA-65", "MLDSA65PrivateKey", config)

def test_openssl_mldsa87_sign(config=None) -> TimingResult:
    return _openssl_mldsa_sign("ML-DSA-87", "MLDSA87PrivateKey", config)

def test_openssl_mldsa44_verify(config=None) -> TimingResult:
    return _openssl_mldsa_verify("ML-DSA-44", "MLDSA44PrivateKey", config)

def test_openssl_mldsa65_verify(config=None) -> TimingResult:
    return _openssl_mldsa_verify("ML-DSA-65", "MLDSA65PrivateKey", config)

def test_openssl_mldsa87_verify(config=None) -> TimingResult:
    return _openssl_mldsa_verify("ML-DSA-87", "MLDSA87PrivateKey", config)


# ---------------------------------------------------------------------------
# Calibration tests
# ---------------------------------------------------------------------------

def test_leaky_compare(config: TimingConfig | None = None) -> TimingResult:
    """Deliberately broken: byte-by-byte comparison with early exit.

    MUST FAIL.  If this passes, the sample count is too low.

    This is the exact vulnerability that enables the Guo-Johansson-Nilsson
    key-recovery attack on ML-KEM: by measuring how long decapsulation takes,
    an attacker learns how many ciphertext bytes matched, and from that
    reconstructs the private key.
    """
    import os
    reference = os.urandom(1088)

    def _leaky_compare(data: bytes) -> bool:
        for i in range(len(data)):
            if data[i] != reference[i]:
                return False
        return True

    def make_matching():
        return bytes(reference)

    def make_different():
        bad = bytearray(reference)
        bad[0] ^= 0xFF
        return bytes(bad)

    return run_timing_test(
        target_name="Calibration (leaky)",
        operation_name="Early-exit byte comparison (1088 bytes)",
        class_a_name="Matching input (checks all bytes)",
        class_b_name="Different at byte 0 (exits immediately)",
        operation=_leaky_compare,
        make_class_a=make_matching,
        make_class_b=make_different,
        config=config,
    )


def test_safe_compare(config: TimingConfig | None = None) -> TimingResult:
    """Calibration: constant-time comparison via hmac.compare_digest.

    MUST PASS.  Proves the harness doesn't produce false positives.
    """
    import hmac
    import os
    reference = os.urandom(1088)

    def _safe_compare(data: bytes) -> bool:
        return hmac.compare_digest(data, reference)

    def make_matching():
        return bytes(reference)

    def make_different():
        bad = bytearray(reference)
        bad[0] ^= 0xFF
        return bytes(bad)

    return run_timing_test(
        target_name="Calibration (safe)",
        operation_name="hmac.compare_digest (1088 bytes)",
        class_a_name="Matching input",
        class_b_name="Different input",
        operation=_safe_compare,
        make_class_a=make_matching,
        make_class_b=make_different,
        config=config,
    )


# ---------------------------------------------------------------------------
# Availability checks
# ---------------------------------------------------------------------------

def _check_openssl():
    try:
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        MLKEM768PrivateKey.generate()
    except ImportError:
        return "pyca/cryptography is not installed. Install with: uv pip install cryptography"
    except Exception as e:
        return f"ML-KEM not available: {e}"
    return None


def _check_openssl_mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        sk = MLDSA65PrivateKey.generate()
        sk.sign(b"test")
    except ImportError:
        return "pyca/cryptography ML-DSA not available"
    except Exception as e:
        return f"ML-DSA not available: {e}"
    return None


# ---------------------------------------------------------------------------
# Test registry
# ---------------------------------------------------------------------------

SUITES = {
    "openssl-mlkem": {
        "name": "OpenSSL ML-KEM",
        "description": "Tests ML-KEM key exchange in OpenSSL for timing leaks. "
                       "Covers encapsulation and decapsulation at both available "
                       "security levels (768 and 1024). ML-KEM-512 is not available "
                       "in pyca/cryptography.",
        "check": _check_openssl,
        "tests": [
            test_openssl_mlkem768_encaps,
            test_openssl_mlkem768_decaps,
            test_openssl_mlkem1024_encaps,
            test_openssl_mlkem1024_decaps,
        ],
    },
    "openssl-mldsa": {
        "name": "OpenSSL ML-DSA",
        "description": "Tests ML-DSA signing and verification in OpenSSL. "
                       "Checks whether timing depends on the message content "
                       "or on whether a signature is valid.",
        "check": _check_openssl_mldsa,
        "tests": [
            test_openssl_mldsa44_sign,
            test_openssl_mldsa65_sign,
            test_openssl_mldsa87_sign,
            test_openssl_mldsa44_verify,
            test_openssl_mldsa65_verify,
            test_openssl_mldsa87_verify,
        ],
    },
    "calibration": {
        "name": "Calibration",
        "description": "A deliberately broken implementation (must fail) and "
                       "a constant-time implementation (must pass). Proves the "
                       "harness is working correctly.",
        "tests": [
            test_leaky_compare,
            test_safe_compare,
        ],
    },
}

# Flat lookup for --target by short name
ALL_TESTS = {}
for suite_key, suite in SUITES.items():
    for fn in suite["tests"]:
        short = fn.__name__.replace("test_", "")
        ALL_TESTS[short] = {"fn": fn, "suite": suite_key, "check": suite.get("check")}
