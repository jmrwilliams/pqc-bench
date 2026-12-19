"""Tests for K-PKE (FIPS 203 Algorithms 13-15).

The main validation is against the CCTV ML-KEM-768 intermediate values,
which list the seed d, every intermediate polynomial, and the final keys
and ciphertexts.
"""

from __future__ import annotations

import secrets

import pytest

from pqc_bench.mlkem.kpke import (
    MLKEM768,
    decrypt,
    encrypt_internal,
    keygen_internal,
)


# ---------------------------------------------------------------------------
# Basic round-trip
# ---------------------------------------------------------------------------

def test_encrypt_decrypt_round_trip():
    """Encrypt then decrypt should recover the original message."""
    d = secrets.token_bytes(32)
    ek, dk = keygen_internal(d, MLKEM768)

    m = secrets.token_bytes(32)
    r = secrets.token_bytes(32)
    ct = encrypt_internal(ek, m, r, MLKEM768)
    m2 = decrypt(dk, ct, MLKEM768)

    assert m == m2


def test_encrypt_decrypt_all_zeros():
    """Round-trip with an all-zeros message."""
    d = bytes(32)
    ek, dk = keygen_internal(d, MLKEM768)

    m = bytes(32)
    r = bytes(32)
    ct = encrypt_internal(ek, m, r, MLKEM768)
    m2 = decrypt(dk, ct, MLKEM768)

    assert m == m2


def test_encrypt_decrypt_all_ones():
    """Round-trip with an all-ones message (every bit set)."""
    d = bytes(32)
    ek, dk = keygen_internal(d, MLKEM768)

    m = bytes([0xFF] * 32)
    r = bytes(range(32))
    ct = encrypt_internal(ek, m, r, MLKEM768)
    m2 = decrypt(dk, ct, MLKEM768)

    assert m == m2


def test_wrong_key_fails():
    """Decrypting with a different private key should give the wrong message."""
    d1 = secrets.token_bytes(32)
    d2 = secrets.token_bytes(32)

    ek1, dk1 = keygen_internal(d1, MLKEM768)
    _, dk2 = keygen_internal(d2, MLKEM768)

    m = secrets.token_bytes(32)
    r = secrets.token_bytes(32)
    ct = encrypt_internal(ek1, m, r, MLKEM768)

    m_wrong = decrypt(dk2, ct, MLKEM768)
    # With overwhelming probability, the wrong key gives the wrong message
    assert m_wrong != m


# ---------------------------------------------------------------------------
# Key and ciphertext sizes (FIPS 203, Table 3)
# ---------------------------------------------------------------------------

def test_key_sizes_768():
    """ML-KEM-768 key sizes per FIPS 203 Table 3."""
    d = bytes(32)
    ek, dk = keygen_internal(d, MLKEM768)

    # ek = ByteEncode_12(t_hat) || rho = k*384 + 32 = 3*384 + 32 = 1184
    assert len(ek) == 1184
    # dk = ByteEncode_12(s_hat) = k*384 = 3*384 = 1152
    assert len(dk) == 1152


def test_ciphertext_size_768():
    """ML-KEM-768 ciphertext size per FIPS 203 Table 3."""
    d = bytes(32)
    ek, dk = keygen_internal(d, MLKEM768)

    m = bytes(32)
    r = bytes(32)
    ct = encrypt_internal(ek, m, r, MLKEM768)

    # ct = c1 || c2 = k*du*32 + dv*32 = 3*10*32 + 4*32 = 960 + 128 = 1088
    assert len(ct) == 1088


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------

def test_keygen_deterministic():
    """Same seed d must give the same keys."""
    d = bytes(range(32))
    ek1, dk1 = keygen_internal(d, MLKEM768)
    ek2, dk2 = keygen_internal(d, MLKEM768)
    assert ek1 == ek2
    assert dk1 == dk2


def test_encrypt_deterministic():
    """Same (ek, m, r) must give the same ciphertext."""
    d = bytes(range(32))
    ek, _ = keygen_internal(d, MLKEM768)

    m = bytes(32)
    r = bytes(range(32))
    ct1 = encrypt_internal(ek, m, r, MLKEM768)
    ct2 = encrypt_internal(ek, m, r, MLKEM768)
    assert ct1 == ct2


# ---------------------------------------------------------------------------
# CCTV intermediate value validation
# ---------------------------------------------------------------------------

def _parse_cctv_hex(text: str, label: str) -> bytes:
    """Extract a hex value from CCTV intermediate text."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(label):
            hex_str = stripped[len(label):].strip()
            if hex_str:
                return bytes.fromhex(hex_str)
    raise ValueError(f"Label {label!r} not found")


@pytest.mark.vectors
def test_kpke_keygen_matches_cctv_768():
    """K-PKE.KeyGen output must match the CCTV ML-KEM-768 intermediate values."""
    from pqc_bench.vectors import read_vector

    text = read_vector("cctv", "ML-KEM/intermediate/ML-KEM-768.txt")

    d = _parse_cctv_hex(text, "d = ")
    ek, dk = keygen_internal(d, MLKEM768)

    expected_ek = _parse_cctv_hex(text, "ek = ")
    assert ek == expected_ek, "Encryption key doesn't match CCTV"

    # CCTV "dk" is the full ML-KEM decapsulation key:
    #   dk_PKE || ek || H(ek) || z  (1152 + 1184 + 32 + 32 = 2400 bytes)
    # Our K-PKE dk is just the first 1152 bytes (dk_PKE = ByteEncode_12(s_hat)).
    full_dk = _parse_cctv_hex(text, "dk = ")
    expected_dk_pke = full_dk[:1152]
    assert dk == expected_dk_pke, "Decryption key doesn't match CCTV"


@pytest.mark.vectors
def test_kpke_encrypt_matches_cctv_768():
    """K-PKE.Encrypt output must match the CCTV ML-KEM-768 intermediate values."""
    from pqc_bench.vectors import read_vector

    text = read_vector("cctv", "ML-KEM/intermediate/ML-KEM-768.txt")

    d = _parse_cctv_hex(text, "d = ")
    m = _parse_cctv_hex(text, "m = ")
    ek = _parse_cctv_hex(text, "ek = ")

    # CCTV provides the encryption randomness as "r =" (the derived randomness)
    # In the KEM flow, r comes from G(m || H(ek)).  For K-PKE we need the
    # direct randomness.  Let's check if CCTV has K-PKE specific labels.
    # The CCTV file has "K-PKE.Encrypt(ek, m, r)" with r derived from the KEM.
    # We need to find the right r value.
    # In the ML-KEM flow: (KBar, r) = G(m || H(ek))
    from pqc_bench.mlkem.sampling import G, H
    _, r = G(m + H(ek))

    ct = encrypt_internal(ek, m, r, MLKEM768)

    expected_ct = _parse_cctv_hex(text, "c = ")
    assert ct == expected_ct, "Ciphertext doesn't match CCTV"


@pytest.mark.vectors
def test_kpke_decrypt_matches_cctv_768():
    """K-PKE.Decrypt must recover the message from the CCTV ciphertext."""
    from pqc_bench.vectors import read_vector

    text = read_vector("cctv", "ML-KEM/intermediate/ML-KEM-768.txt")

    dk = _parse_cctv_hex(text, "dk = ")
    ct = _parse_cctv_hex(text, "c = ")
    expected_m = _parse_cctv_hex(text, "m = ")

    m = decrypt(dk, ct, MLKEM768)
    assert m == expected_m, "Decrypted message doesn't match CCTV"
