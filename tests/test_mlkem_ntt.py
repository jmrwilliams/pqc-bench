"""Tests for the ML-KEM NTT (FIPS 203 Algorithms 9-12).

The key properties:
  - Round-trip: NTT⁻¹(NTT(f)) = f for any polynomial f.
  - Linearity: NTT(f + g) = NTT(f) + NTT(g).
  - Correctness: NTT-domain multiplication matches schoolbook multiplication
    mod X^256 + 1.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis.strategies import integers, lists

from pqc_bench.mlkem.field import Q, add, mul, sub
from pqc_bench.mlkem.ntt import (
    N,
    ZETA,
    ZETAS,
    base_case_multiply,
    multiply_ntts,
    ntt,
    ntt_inverse,
)


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# A random polynomial: list of 256 coefficients in [0, Q)
poly = lists(integers(min_value=0, max_value=Q - 1), min_size=N, max_size=N)


# ---------------------------------------------------------------------------
# Schoolbook reference multiplier (slow, but obviously correct)
# ---------------------------------------------------------------------------

def schoolbook_mul(f: list[int], g: list[int]) -> list[int]:
    """Multiply two polynomials in Z_q[X]/(X^256+1) using O(n²) schoolbook.

    This is the reference we test the NTT against.
    """
    # Multiply without reduction: result has degree up to 510
    h = [0] * (2 * N)
    for i in range(N):
        for j in range(N):
            h[i + j] = add(h[i + j], mul(f[i], g[j]))

    # Reduce mod X^256 + 1:  X^256 ≡ -1, so coeff[i+256] subtracts from coeff[i]
    result = [0] * N
    for i in range(N):
        result[i] = sub(h[i], h[i + N])
    return result


def poly_add(f: list[int], g: list[int]) -> list[int]:
    """Coefficient-wise addition of two polynomials."""
    return [add(a, b) for a, b in zip(f, g)]


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

def test_zeta_is_primitive_256th_root():
    """ζ = 17 must satisfy ζ^128 ≡ -1 (mod q) and ζ^256 ≡ 1 (mod q).

    ζ^128 ≡ -1 means ζ is a primitive 256th root of unity (not just a
    128th root).
    """
    assert pow(ZETA, 128, Q) == Q - 1, "ζ^128 should be -1 mod q"
    assert pow(ZETA, 256, Q) == 1, "ζ^256 should be 1 mod q"


def test_zeta_order_is_exactly_256():
    """No smaller power of ζ should equal 1."""
    for exp in range(1, 256):
        assert pow(ZETA, exp, Q) != 1, f"ζ^{exp} = 1, so order < 256"


def test_zetas_table_length():
    assert len(ZETAS) == 128


# ---------------------------------------------------------------------------
# NTT round-trip
# ---------------------------------------------------------------------------

@given(f=poly)
def test_ntt_round_trip(f: list[int]):
    """NTT⁻¹(NTT(f)) must return f."""
    assert ntt_inverse(ntt(f)) == f


def test_ntt_round_trip_zero():
    """The zero polynomial round-trips."""
    zero = [0] * N
    assert ntt_inverse(ntt(zero)) == zero


def test_ntt_round_trip_one():
    """The constant polynomial 1 (= [1, 0, 0, ...]) round-trips."""
    one = [1] + [0] * (N - 1)
    assert ntt_inverse(ntt(one)) == one


def test_ntt_round_trip_monomial():
    """X (= [0, 1, 0, ...]) round-trips."""
    x = [0, 1] + [0] * (N - 2)
    assert ntt_inverse(ntt(x)) == x


# ---------------------------------------------------------------------------
# Linearity
# ---------------------------------------------------------------------------

@given(f=poly, g=poly)
def test_ntt_linearity(f: list[int], g: list[int]):
    """NTT(f + g) = NTT(f) + NTT(g), coefficient-wise."""
    ntt_sum = ntt(poly_add(f, g))
    sum_ntt = poly_add(ntt(f), ntt(g))
    assert ntt_sum == sum_ntt


# ---------------------------------------------------------------------------
# NTT-domain multiplication vs schoolbook
# ---------------------------------------------------------------------------

@given(f=poly, g=poly)
@settings(max_examples=20)  # schoolbook is O(n²), so keep count low
def test_ntt_multiply_matches_schoolbook(f: list[int], g: list[int]):
    """Multiplying via NTT must equal schoolbook multiplication mod X^256+1."""
    # NTT-based
    f_hat = ntt(f)
    g_hat = ntt(g)
    h_hat = multiply_ntts(f_hat, g_hat)
    h_ntt = ntt_inverse(h_hat)

    # Schoolbook reference
    h_ref = schoolbook_mul(f, g)

    assert h_ntt == h_ref


def test_multiply_by_one():
    """Multiplying any polynomial by 1 (in NTT domain) returns the original."""
    f = list(range(N))  # a simple non-trivial polynomial
    f = [x % Q for x in f]
    one = [1] + [0] * (N - 1)

    f_hat = ntt(f)
    one_hat = ntt(one)
    h_hat = multiply_ntts(f_hat, one_hat)
    h = ntt_inverse(h_hat)

    assert h == f


def test_multiply_by_zero():
    """Multiplying by zero gives zero."""
    f = [17] * N
    zero = [0] * N

    f_hat = ntt(f)
    zero_hat = ntt(zero)
    h_hat = multiply_ntts(f_hat, zero_hat)
    h = ntt_inverse(h_hat)

    assert h == zero


def test_multiply_x_times_x():
    """X * X = X² = [0, 0, 1, 0, ...] in Z_q[X]/(X^256+1)."""
    x = [0, 1] + [0] * (N - 2)
    expected = [0, 0, 1] + [0] * (N - 3)

    x_hat = ntt(x)
    h_hat = multiply_ntts(x_hat, x_hat)
    h = ntt_inverse(h_hat)

    assert h == expected


def test_multiply_x255_times_x():
    """X^255 * X = X^256 ≡ -1 mod (X^256+1), so result is [q-1, 0, 0, ...]."""
    x255 = [0] * 255 + [1]
    x = [0, 1] + [0] * (N - 2)
    expected = [Q - 1] + [0] * (N - 1)  # -1 mod q

    x255_hat = ntt(x255)
    x_hat = ntt(x)
    h_hat = multiply_ntts(x255_hat, x_hat)
    h = ntt_inverse(h_hat)

    assert h == expected
