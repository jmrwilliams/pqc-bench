"""Tests for ML-KEM (FIPS 203, Algorithms 16-21).

Validates the full KEM (KeyGen, Encaps, Decaps) including the FO transform,
implicit rejection, and input validation.  Checked against CCTV ML-KEM-768
intermediate values.
"""

from __future__ import annotations

import secrets

import pytest

from pqc_bench.mlkem.kem import (
    MLKEM768,
    _ct_size,
    _dk_size,
    _ek_size,
    decaps,
    decaps_internal,
    encaps,
    encaps_internal,
    keygen,
    keygen_internal,
)


# ---------------------------------------------------------------------------
# Basic round-trip
# ---------------------------------------------------------------------------

def test_encaps_decaps_round_trip():
    """Encaps then Decaps should produce the same shared secret."""
    ek, dk = keygen(MLKEM768)
    K1, ct = encaps(ek, MLKEM768)
    K2 = decaps(dk, ct, MLKEM768)
    assert K1 == K2


def test_shared_secret_is_32_bytes():
    ek, dk = keygen(MLKEM768)
    K, ct = encaps(ek, MLKEM768)
    assert len(K) == 32
    K2 = decaps(dk, ct, MLKEM768)
    assert len(K2) == 32


# ---------------------------------------------------------------------------
# Key and ciphertext sizes  (FIPS 203, Table 3)
# ---------------------------------------------------------------------------

def test_sizes_768():
    """ML-KEM-768 sizes per FIPS 203 Table 3."""
    assert _ek_size(MLKEM768) == 1184
    assert _dk_size(MLKEM768) == 2400
    assert _ct_size(MLKEM768) == 1088

    ek, dk = keygen(MLKEM768)
    assert len(ek) == 1184
    assert len(dk) == 2400

    _, ct = encaps(ek, MLKEM768)
    assert len(ct) == 1088


# ---------------------------------------------------------------------------
# Implicit rejection
# ---------------------------------------------------------------------------

def test_tampered_ciphertext_gives_different_key():
    """A modified ciphertext must produce a different shared secret.

    This is the FO transform at work: the re-encryption check fails,
    so Decaps returns J(z || ct) instead of the real key.
    """
    ek, dk = keygen(MLKEM768)
    K_real, ct = encaps(ek, MLKEM768)

    # Flip one bit in the ciphertext
    ct_bad = bytearray(ct)
    ct_bad[0] ^= 0x01
    ct_bad = bytes(ct_bad)

    K_fake = decaps(dk, ct_bad, MLKEM768)

    # The fake key should be different from the real key
    assert K_fake != K_real
    # And it should still be 32 bytes (not an error)
    assert len(K_fake) == 32


def test_implicit_rejection_is_deterministic():
    """The same bad ciphertext always produces the same rejection key.

    This is because K_reject = J(z || ct), which is deterministic.
    """
    ek, dk = keygen(MLKEM768)
    _, ct = encaps(ek, MLKEM768)

    ct_bad = bytearray(ct)
    ct_bad[0] ^= 0x01
    ct_bad = bytes(ct_bad)

    K1 = decaps(dk, ct_bad, MLKEM768)
    K2 = decaps(dk, ct_bad, MLKEM768)
    assert K1 == K2


def test_wrong_dk_gives_different_key():
    """Using the wrong decapsulation key should produce a different secret."""
    ek1, dk1 = keygen(MLKEM768)
    _, dk2 = keygen(MLKEM768)

    K_real, ct = encaps(ek1, MLKEM768)
    K_wrong = decaps_internal(dk2, ct, MLKEM768)

    assert K_wrong != K_real


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def test_encaps_rejects_bad_ek_length():
    """Encaps must reject an encapsulation key with the wrong length."""
    with pytest.raises(ValueError, match="Invalid encapsulation key"):
        encaps_internal(b"\x00" * 100, secrets.token_bytes(32), MLKEM768)


def test_encaps_rejects_bad_modulus():
    """Encaps must reject a key where a coefficient is >= q.

    We craft a key where one 12-bit coefficient is set to q = 3329 = 0xD01.
    ByteDecode_12 reduces it mod q to 0, so re-encoding changes the bytes.
    """
    ek, _ = keygen(MLKEM768)
    ek_bad = bytearray(ek)
    # 3329 = 0xD01 in 12 bits.  ByteEncode_12 packs LSB first:
    # bits of 3329: 1,0,0,0,0,0,0,0,1,0,1,1
    # Next coefficient 0: 0,0,0,0,0,0,0,0,0,0,0,0
    # byte 0 = bits 0-7 = 0x01, byte 1 = bits 8-15 = 0x0D, byte 2 = bits 16-23 = 0x00
    ek_bad[0] = 0x01
    ek_bad[1] = 0x0D
    ek_bad[2] = 0x00

    with pytest.raises(ValueError, match="Invalid encapsulation key"):
        encaps_internal(bytes(ek_bad), secrets.token_bytes(32), MLKEM768)


def test_decaps_rejects_bad_dk_length():
    with pytest.raises(ValueError, match="Invalid decapsulation key"):
        decaps_internal(b"\x00" * 100, b"\x00" * 1088, MLKEM768)


def test_decaps_rejects_bad_ct_length():
    _, dk = keygen(MLKEM768)
    with pytest.raises(ValueError, match="Invalid ciphertext"):
        decaps_internal(dk, b"\x00" * 100, MLKEM768)


# ---------------------------------------------------------------------------
# CCTV intermediate value validation
# ---------------------------------------------------------------------------

def _parse_cctv_hex(text: str, label: str) -> bytes:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(label):
            hex_str = stripped[len(label):].strip()
            if hex_str:
                return bytes.fromhex(hex_str)
    raise ValueError(f"Label {label!r} not found")


@pytest.mark.vectors
def test_ml_kem_keygen_matches_cctv_768():
    """ML-KEM.KeyGen_internal must produce the CCTV keys."""
    from pqc_bench.vectors import read_vector

    text = read_vector("cctv", "ML-KEM/intermediate/ML-KEM-768.txt")

    d = _parse_cctv_hex(text, "d = ")
    z = _parse_cctv_hex(text, "z = ")

    ek, dk = keygen_internal(d, z, MLKEM768)

    expected_ek = _parse_cctv_hex(text, "ek = ")
    expected_dk = _parse_cctv_hex(text, "dk = ")

    assert ek == expected_ek, "Encapsulation key doesn't match CCTV"
    assert dk == expected_dk, "Full decapsulation key doesn't match CCTV"


@pytest.mark.vectors
def test_ml_kem_encaps_matches_cctv_768():
    """ML-KEM.Encaps_internal must produce the CCTV shared secret and ciphertext."""
    from pqc_bench.vectors import read_vector

    text = read_vector("cctv", "ML-KEM/intermediate/ML-KEM-768.txt")

    ek = _parse_cctv_hex(text, "ek = ")
    m = _parse_cctv_hex(text, "m = ")

    K, ct = encaps_internal(ek, m, MLKEM768)

    expected_ct = _parse_cctv_hex(text, "c = ")
    expected_K = _parse_cctv_hex(text, "K = ")

    assert ct == expected_ct, "Ciphertext doesn't match CCTV"
    assert K == expected_K, "Shared secret doesn't match CCTV"


@pytest.mark.vectors
def test_ml_kem_decaps_matches_cctv_768():
    """ML-KEM.Decaps must recover the CCTV shared secret."""
    from pqc_bench.vectors import read_vector

    text = read_vector("cctv", "ML-KEM/intermediate/ML-KEM-768.txt")

    dk = _parse_cctv_hex(text, "dk = ")
    ct = _parse_cctv_hex(text, "c = ")
    expected_K = _parse_cctv_hex(text, "K = ")

    K = decaps_internal(dk, ct, MLKEM768)
    assert K == expected_K, "Shared secret doesn't match CCTV"
