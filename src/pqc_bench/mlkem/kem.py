"""ML-KEM: the full Key Encapsulation Mechanism (FIPS 203).

K-PKE (kpke.py) can encrypt and decrypt, but it's not safe against an
attacker who can submit chosen ciphertexts and observe the results.  The
Fujisaki-Okamoto (FO) transform wraps K-PKE to fix this.

What does ML-KEM add on top of K-PKE?

    1. Deterministic encryption.
       Instead of using fresh randomness for each encryption, ML-KEM
       hashes the message to derive the randomness.  Same message +
       same key = same ciphertext, every time.  This is essential for
       the re-encryption check below.

    2. Re-encryption check.
       When decapsulating, ML-KEM decrypts the ciphertext to recover
       the message, then re-encrypts it and compares with the original
       ciphertext.  If they match, the ciphertext was honestly created.
       If not, someone tampered with it.

    3. Implicit rejection.
       If the check fails, ML-KEM does NOT return an error.  It returns
       a plausible-looking but unrelated key, derived from a secret
       value z and the bad ciphertext.  The attacker can't tell success
       from failure, so they can't use decapsulation as an oracle to
       learn the secret key.

       This is exactly what the timing harness (Layer 2) tests: the
       "match" and "no match" paths must take the same time, or an
       attacker can distinguish them.

    4. Input validation.
       Encaps checks that the public key is well-formed (right length,
       all polynomial coefficients < q).  Decaps checks key and
       ciphertext lengths.

FIPS 203 algorithms:
    ML-KEM.KeyGen_internal   Algorithm 16
    ML-KEM.Encaps_internal   Algorithm 17
    ML-KEM.Decaps_internal   Algorithm 18
    ML-KEM.KeyGen            Algorithm 19  (calls 16 with random d, z)
    ML-KEM.Encaps            Algorithm 20  (calls 17 with random m)
    ML-KEM.Decaps            Algorithm 21  (calls 18)
"""

from __future__ import annotations

import hmac
import secrets

from pqc_bench.mlkem.kpke import (
    Params,
    MLKEM512,
    MLKEM768,
    MLKEM1024,
    decrypt as kpke_decrypt,
    encrypt_internal as kpke_encrypt,
    keygen_internal as kpke_keygen,
)
from pqc_bench.mlkem.encoding import byte_decode
from pqc_bench.mlkem.sampling import G, H, J
from pqc_bench.mlkem.field import Q

# Re-export parameter sets so users can import from kem
__all__ = [
    "MLKEM512", "MLKEM768", "MLKEM1024",
    "keygen_internal", "encaps_internal", "decaps_internal",
    "keygen", "encaps", "decaps",
]


# ---------------------------------------------------------------------------
# Key sizes  (FIPS 203, Table 3)
# ---------------------------------------------------------------------------

def _ek_size(params: Params) -> int:
    """Expected encryption key size in bytes: k*384 + 32."""
    return params.k * 384 + 32


def _dk_size(params: Params) -> int:
    """Expected full decapsulation key size: dk_PKE + ek + H(ek) + z."""
    return params.k * 384 + _ek_size(params) + 32 + 32


def _ct_size(params: Params) -> int:
    """Expected ciphertext size: k*du*32 + dv*32."""
    return params.k * params.du * 32 + params.dv * 32


# ---------------------------------------------------------------------------
# Input validation  (FIPS 203, Sections 7.1-7.3)
# ---------------------------------------------------------------------------

def _validate_ek(ek: bytes, params: Params) -> bool:
    """Check that an encapsulation key is well-formed.

    Two checks:
    1. Length is exactly k*384 + 32 bytes.
    2. Modulus check: every 12-bit decoded coefficient must be < q.
       ByteDecode_12 reduces mod q, so if any coefficient was >= q,
       re-encoding will produce different bytes.  This catches it.
    """
    if len(ek) != _ek_size(params):
        return False

    # Modulus check: decode each polynomial and re-encode.
    # If any coefficient was in [q, 4096), the round-trip changes the bytes.
    from pqc_bench.mlkem.encoding import byte_encode
    for i in range(params.k):
        chunk = ek[i * 384:(i + 1) * 384]
        coeffs = byte_decode(12, chunk)
        if byte_encode(12, coeffs) != chunk:
            return False
    return True


# ---------------------------------------------------------------------------
# ML-KEM.KeyGen_internal  (FIPS 203, Algorithm 16)
# ---------------------------------------------------------------------------

def keygen_internal(d: bytes, z: bytes, params: Params) -> tuple[bytes, bytes]:
    """Generate an ML-KEM key pair from explicit seeds (for test vectors).

    FIPS 203, Algorithm 16.

    Parameters
    ----------
    d : bytes
        32-byte seed for K-PKE key generation.
    z : bytes
        32-byte seed for implicit rejection (stored in the decapsulation key).
    params : Params
        ML-KEM parameter set.

    Returns
    -------
    (ek, dk) : tuple[bytes, bytes]
        Encapsulation key (public) and decapsulation key (private).
        dk contains everything needed for decapsulation:
        dk_PKE || ek || H(ek) || z
    """
    ek, dk_pke = kpke_keygen(d, params)
    dk = dk_pke + ek + H(ek) + z
    return ek, dk


# ---------------------------------------------------------------------------
# ML-KEM.Encaps_internal  (FIPS 203, Algorithm 17)
# ---------------------------------------------------------------------------

def encaps_internal(
    ek: bytes, m: bytes, params: Params
) -> tuple[bytes, bytes]:
    """Encapsulate a shared secret using explicit randomness (for test vectors).

    FIPS 203, Algorithm 17.

    Steps:
        1. Validate the encapsulation key.
        2. Hash the message m with the key hash H(ek) to get:
           - K: the shared secret (32 bytes)
           - r: the encryption randomness (32 bytes)
        3. Encrypt m using K-PKE with randomness r.
        4. Return (shared_secret, ciphertext).

    The shared secret K is the same value that Decaps will recover
    (if the ciphertext isn't tampered with).

    Parameters
    ----------
    ek : bytes
        Encapsulation key (public).
    m : bytes
        32-byte random message.  In ML-KEM.Encaps (Algorithm 20)
        this is generated randomly; test vectors provide it.
    params : Params
        ML-KEM parameter set.

    Returns
    -------
    (K, ct) : tuple[bytes, bytes]
        Shared secret (32 bytes) and ciphertext.

    Raises
    ------
    ValueError
        If the encapsulation key fails validation.
    """
    if not _validate_ek(ek, params):
        raise ValueError("Invalid encapsulation key (length or modulus check failed)")

    # Hash m with the key hash to get (K_bar, r)
    K_bar, r = G(m + H(ek))

    # Encrypt m using K-PKE with derived randomness r
    ct = kpke_encrypt(ek, m, r, params)

    # The shared secret is K_bar (renamed to K in the spec)
    K = K_bar
    return K, ct


# ---------------------------------------------------------------------------
# ML-KEM.Decaps_internal  (FIPS 203, Algorithm 18)
# ---------------------------------------------------------------------------

def decaps_internal(dk: bytes, ct: bytes, params: Params) -> bytes:
    """Decapsulate: recover the shared secret from a ciphertext.

    FIPS 203, Algorithm 18.

    This is where the FO transform does its work:

        1. Decrypt the ciphertext to recover the message m'.
        2. Re-derive (K_bar, r) from m' and the key hash.
        3. Re-encrypt m' with randomness r to get ct'.
        4. Compare ct with ct':
           - If they match: the ciphertext was honestly generated.
             Return K_bar as the shared secret.
           - If they don't match: someone tampered with it.
             Return J(z || ct) as a fake shared secret (implicit rejection).

    The comparison uses hmac.compare_digest (constant-time) so an attacker
    can't tell which branch was taken by measuring how long it took.

    In production, the key selection must also be constant-time (no branch
    on the comparison result).  Our Python code uses a conditional, which
    is NOT constant-time.  This is one of the things Layer 2 tests for.

    Parameters
    ----------
    dk : bytes
        Full decapsulation key (dk_PKE || ek || H(ek) || z).
    ct : bytes
        Ciphertext to decapsulate.
    params : Params
        ML-KEM parameter set.

    Returns
    -------
    bytes
        32-byte shared secret.

    Raises
    ------
    ValueError
        If the decapsulation key or ciphertext has the wrong length.
    """
    # Unpack the decapsulation key
    dk_pke_len = params.k * 384
    ek_len = _ek_size(params)

    if len(dk) != _dk_size(params):
        raise ValueError(f"Invalid decapsulation key length: {len(dk)}")
    if len(ct) != _ct_size(params):
        raise ValueError(f"Invalid ciphertext length: {len(ct)}")

    dk_pke = dk[:dk_pke_len]
    ek = dk[dk_pke_len:dk_pke_len + ek_len]
    h_ek = dk[dk_pke_len + ek_len:dk_pke_len + ek_len + 32]
    z = dk[dk_pke_len + ek_len + 32:dk_pke_len + ek_len + 64]

    # Step 1: decrypt to recover the message
    m_prime = kpke_decrypt(dk_pke, ct, params)

    # Step 2: re-derive K_bar and r from the recovered message
    K_bar, r = G(m_prime + h_ek)

    # Step 3: compute the implicit rejection key
    K_reject = J(z + ct)

    # Step 4: re-encrypt and compare
    ct_prime = kpke_encrypt(ek, m_prime, r, params)

    # Step 5: return K_bar if match, K_reject if not
    # hmac.compare_digest is constant-time for the comparison itself,
    # but the Python 'if' branch is not.  A production implementation
    # would use a constant-time select (cmov) here.
    if hmac.compare_digest(ct, ct_prime):
        return K_bar
    else:
        return K_reject


# ---------------------------------------------------------------------------
# Public API: ML-KEM.KeyGen / Encaps / Decaps  (Algorithms 19-21)
# ---------------------------------------------------------------------------

def keygen(params: Params = MLKEM768) -> tuple[bytes, bytes]:
    """Generate a fresh ML-KEM key pair.

    FIPS 203, Algorithm 19.  Uses the system random number generator.
    """
    d = secrets.token_bytes(32)
    z = secrets.token_bytes(32)
    return keygen_internal(d, z, params)


def encaps(ek: bytes, params: Params = MLKEM768) -> tuple[bytes, bytes]:
    """Encapsulate: generate a shared secret and ciphertext.

    FIPS 203, Algorithm 20.
    """
    m = secrets.token_bytes(32)
    return encaps_internal(ek, m, params)


def decaps(dk: bytes, ct: bytes, params: Params = MLKEM768) -> bytes:
    """Decapsulate: recover the shared secret from a ciphertext.

    FIPS 203, Algorithm 21.
    """
    return decaps_internal(dk, ct, params)
