"""Tests for ML-KEM sampling (FIPS 203, Algorithms 7-8) and hash functions.

We validate against the CCTV intermediate values for ML-KEM-768, which
list every intermediate value of KeyGen including the sampled polynomials.
"""

from __future__ import annotations

import hashlib

import pytest
from hypothesis import given, settings
from hypothesis.strategies import binary, integers

from pqc_bench.mlkem.field import Q
from pqc_bench.mlkem.sampling import (
    G,
    H,
    J,
    PRF,
    XOF,
    XOFReader,
    sample_ntt,
    sample_poly_cbd,
)


# ---------------------------------------------------------------------------
# XOF streaming
# ---------------------------------------------------------------------------

def test_xof_reader_matches_full_digest():
    """Reading in chunks must give the same bytes as one large digest."""
    shake = hashlib.shake_128(b"test seed")
    full = shake.digest(1000)

    xof = XOFReader(hashlib.shake_128(b"test seed"))
    chunk1 = xof.read(100)
    chunk2 = xof.read(200)
    chunk3 = xof.read(700)

    assert chunk1 + chunk2 + chunk3 == full


def test_xof_reader_one_byte_at_a_time():
    """Reading byte by byte must match a single large read."""
    shake = hashlib.shake_128(b"byte by byte")
    full = shake.digest(300)

    xof = XOFReader(hashlib.shake_128(b"byte by byte"))
    result = b"".join(xof.read(1) for _ in range(300))
    assert result == full


# ---------------------------------------------------------------------------
# Hash functions
# ---------------------------------------------------------------------------

def test_H_is_sha3_256():
    assert len(H(b"")) == 32
    assert H(b"abc") == hashlib.sha3_256(b"abc").digest()


def test_G_splits_sha3_512():
    a, b = G(b"test")
    full = hashlib.sha3_512(b"test").digest()
    assert a == full[:32]
    assert b == full[32:]
    assert len(a) == 32
    assert len(b) == 32


def test_J_is_shake256_32():
    assert len(J(b"")) == 32
    assert J(b"abc") == hashlib.shake_256(b"abc").digest(32)


def test_PRF_output_length():
    for eta in (2, 3):
        result = PRF(eta, bytes(32), 0)
        assert len(result) == 64 * eta


def test_PRF_deterministic():
    s = bytes(range(32))
    assert PRF(2, s, 0) == PRF(2, s, 0)
    assert PRF(2, s, 0) != PRF(2, s, 1)  # different counter


def test_XOF_byte_order():
    """XOF(ρ, i, j) feeds ρ||j||i to SHAKE128 (note j before i)."""
    rho = bytes(32)
    # XOF(rho, 0, 1) should use seed rho || 0x01 || 0x00
    xof = XOF(rho, 0, 1)
    actual = xof.read(32)
    expected = hashlib.shake_128(rho + bytes([1, 0])).digest(32)
    assert actual == expected


# ---------------------------------------------------------------------------
# SampleNTT  (Algorithm 7)
# ---------------------------------------------------------------------------

def test_sample_ntt_produces_256_coefficients():
    xof = XOF(bytes(32), 0, 0)
    coeffs = sample_ntt(xof)
    assert len(coeffs) == 256


def test_sample_ntt_all_in_range():
    """Every coefficient must be in [0, q)."""
    xof = XOF(bytes(32), 0, 0)
    coeffs = sample_ntt(xof)
    for c in coeffs:
        assert 0 <= c < Q


def test_sample_ntt_deterministic():
    """Same seed → same output."""
    rho = bytes(range(32))
    c1 = sample_ntt(XOF(rho, 1, 2))
    c2 = sample_ntt(XOF(rho, 1, 2))
    assert c1 == c2


def test_sample_ntt_different_indices_differ():
    """Different (i, j) must produce different polynomials."""
    rho = bytes(32)
    c1 = sample_ntt(XOF(rho, 0, 0))
    c2 = sample_ntt(XOF(rho, 0, 1))
    assert c1 != c2


# ---------------------------------------------------------------------------
# SamplePolyCBD  (Algorithm 8)
# ---------------------------------------------------------------------------

def test_sample_poly_cbd_eta2_length():
    data = PRF(2, bytes(32), 0)
    coeffs = sample_poly_cbd(2, data)
    assert len(coeffs) == 256


def test_sample_poly_cbd_eta2_range():
    """For η=2, coefficients should be in {q-2, q-1, 0, 1, 2}."""
    data = PRF(2, bytes(32), 0)
    coeffs = sample_poly_cbd(2, data)
    allowed = {0, 1, 2, Q - 1, Q - 2}  # {0, 1, 2, 3328, 3327}
    for c in coeffs:
        assert c in allowed, f"CBD_2 coefficient {c} not in {allowed}"


def test_sample_poly_cbd_eta3_range():
    """For η=3, coefficients should be in {q-3, ..., q-1, 0, 1, 2, 3}."""
    data = PRF(3, bytes(32), 0)
    coeffs = sample_poly_cbd(3, data)
    allowed = {0, 1, 2, 3, Q - 1, Q - 2, Q - 3}
    for c in coeffs:
        assert c in allowed, f"CBD_3 coefficient {c} not in {allowed}"


def test_sample_poly_cbd_distribution():
    """CBD_2 should be centered at 0, with 0 being the most common value.

    P(0) = 6/16 = 37.5%, P(±1) = 4/16 = 25% each, P(±2) = 1/16 = 6.25% each.
    With 256 coefficients and a fixed seed, we can check the shape.
    """
    data = PRF(2, bytes(32), 0)
    coeffs = sample_poly_cbd(2, data)

    # Map back to signed values for counting
    def to_signed(c: int) -> int:
        return c if c <= Q // 2 else c - Q

    signed = [to_signed(c) for c in coeffs]
    counts = {v: signed.count(v) for v in range(-2, 3)}

    # With 256 samples, 0 should be most common (expected ~96)
    assert counts[0] > counts[1], "0 should be more common than 1"
    assert counts[0] > counts[-1], "0 should be more common than -1"
    # ±2 should be least common (expected ~16 each)
    assert counts[2] < counts[0], "±2 should be less common than 0"
    assert counts[-2] < counts[0], "±2 should be less common than 0"


def test_sample_poly_cbd_deterministic():
    s = bytes(range(32))
    d1 = sample_poly_cbd(2, PRF(2, s, 0))
    d2 = sample_poly_cbd(2, PRF(2, s, 0))
    assert d1 == d2


# ---------------------------------------------------------------------------
# CCTV intermediate value check
# ---------------------------------------------------------------------------

def _parse_cctv_hex_value(text: str, label: str) -> bytes:
    """Extract a hex-encoded value following a label in CCTV intermediate text."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(label):
            hex_str = stripped[len(label):].strip()
            if hex_str:
                return bytes.fromhex(hex_str)
    raise ValueError(f"Label {label!r} not found in CCTV text")


def _parse_cctv_poly(text: str, label: str) -> list[int]:
    """Extract a polynomial (comma-separated decimal in {}) from CCTV text.

    CCTV format: ``A[0, 0] = {1413, 10, 604, ...}``
    The list may span multiple lines until the closing ``}``.
    """
    lines = text.splitlines()
    collecting = False
    buf = ""
    for line in lines:
        stripped = line.strip()
        if not collecting:
            if stripped.startswith(label):
                # Everything after "= {" on this line
                after_eq = stripped[len(label):].strip()
                if after_eq.startswith("{"):
                    buf = after_eq[1:]  # skip the opening brace
                    collecting = True
                    if "}" in buf:
                        buf = buf[:buf.index("}")]
                        break
        else:
            if "}" in stripped:
                buf += stripped[:stripped.index("}")]
                break
            buf += stripped

    if not buf:
        raise ValueError(f"Label {label!r} not found in CCTV text")
    return [int(x.strip()) for x in buf.split(",") if x.strip()]


@pytest.mark.vectors
def test_sample_ntt_matches_cctv_768():
    """The first element of matrix A for ML-KEM-768 must match CCTV.

    The CCTV intermediate file lists the seed ρ and the resulting matrix
    A in NTT domain as decimal coefficient arrays.  We sample
    A[0,0] = SampleNTT(XOF(ρ, 0, 0)) and compare.
    """
    from pqc_bench.vectors import read_vector

    text = read_vector("cctv", "ML-KEM/intermediate/ML-KEM-768.txt")

    # Extract ρ (rho) - the CCTV file uses the Greek letter ρ (U+03C1)
    rho = _parse_cctv_hex_value(text, "\u03c1 = ")

    # Sample A[0, 0] using our implementation
    a_00 = sample_ntt(XOF(rho, 0, 0))

    # Extract expected A[0, 0] from CCTV (decimal coefficient list)
    expected = _parse_cctv_poly(text, "A[0, 0] = ")

    assert len(expected) == 256, f"Expected 256 coefficients, got {len(expected)}"
    assert a_00 == expected, (
        f"First 5 actual:   {a_00[:5]}\n"
        f"First 5 expected: {expected[:5]}"
    )
