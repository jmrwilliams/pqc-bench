"""Tests for ML-KEM field arithmetic over Z_q where q = 3329.

Since q is small (12 bits), we can exhaustively test many properties.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis.strategies import integers

from pqc_bench.mlkem.field import Q, add, mul, mod_q, sub


# Strategy: a random element of Z_q
zq = integers(min_value=0, max_value=Q - 1)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

def test_q_is_prime():
    """q = 3329 must be prime for Z_q to be a field."""
    # Trial division is fine for a 12-bit number.
    for d in range(2, 58):  # sqrt(3329) < 58
        assert Q % d != 0, f"q = {Q} is divisible by {d}"


def test_q_shape():
    """q = 256*13 + 1, so 256 | (q-1). This is why the NTT works."""
    assert (Q - 1) % 256 == 0


# ---------------------------------------------------------------------------
# mod_q basics
# ---------------------------------------------------------------------------

def test_mod_q_in_range():
    """mod_q always returns a value in [0, q)."""
    assert mod_q(0) == 0
    assert mod_q(Q) == 0
    assert mod_q(Q - 1) == Q - 1
    assert mod_q(Q + 1) == 1
    assert mod_q(-1) == Q - 1
    assert mod_q(2 * Q) == 0


# ---------------------------------------------------------------------------
# Addition
# ---------------------------------------------------------------------------

@given(a=zq, b=zq)
def test_add_in_range(a: int, b: int):
    assert 0 <= add(a, b) < Q


@given(a=zq, b=zq)
def test_add_commutative(a: int, b: int):
    assert add(a, b) == add(b, a)


@given(a=zq, b=zq, c=zq)
def test_add_associative(a: int, b: int, c: int):
    assert add(add(a, b), c) == add(a, add(b, c))


@given(a=zq)
def test_add_identity(a: int):
    assert add(a, 0) == a


@given(a=zq)
def test_add_inverse(a: int):
    """a + (q - a) = 0 mod q."""
    assert add(a, sub(0, a)) == 0


def test_add_wraparound():
    """(q-1) + 1 wraps to 0."""
    assert add(Q - 1, 1) == 0


# ---------------------------------------------------------------------------
# Subtraction
# ---------------------------------------------------------------------------

@given(a=zq, b=zq)
def test_sub_in_range(a: int, b: int):
    assert 0 <= sub(a, b) < Q


@given(a=zq)
def test_sub_self_is_zero(a: int):
    assert sub(a, a) == 0


def test_sub_wraparound():
    """0 - 1 wraps to q - 1."""
    assert sub(0, 1) == Q - 1


@given(a=zq, b=zq)
def test_sub_is_add_negative(a: int, b: int):
    """a - b = a + (q - b) mod q."""
    assert sub(a, b) == add(a, sub(0, b))


# ---------------------------------------------------------------------------
# Multiplication
# ---------------------------------------------------------------------------

@given(a=zq, b=zq)
def test_mul_in_range(a: int, b: int):
    assert 0 <= mul(a, b) < Q


@given(a=zq, b=zq)
def test_mul_commutative(a: int, b: int):
    assert mul(a, b) == mul(b, a)


@given(a=zq, b=zq, c=zq)
def test_mul_associative(a: int, b: int, c: int):
    assert mul(mul(a, b), c) == mul(a, mul(b, c))


@given(a=zq)
def test_mul_identity(a: int):
    assert mul(a, 1) == a


@given(a=zq)
def test_mul_zero(a: int):
    assert mul(a, 0) == 0


@given(a=zq, b=zq, c=zq)
def test_distributive(a: int, b: int, c: int):
    """a * (b + c) = a*b + a*c mod q."""
    assert mul(a, add(b, c)) == add(mul(a, b), mul(a, c))


# ---------------------------------------------------------------------------
# Exhaustive tests (q is small enough)
# ---------------------------------------------------------------------------

def test_add_exhaustive_wraparound():
    """Check that every a + (q-1-a) = q-1, and a + (q-a) = 0."""
    for a in range(Q):
        assert add(a, Q - 1 - a) == Q - 1
        assert add(a, Q - a) == 0


@pytest.mark.slow
def test_mul_exhaustive_small_factors():
    """Exhaustively test mul for all a in Z_q against b in [0, 16].

    Covers every value of a and the most common small multipliers.
    """
    for b in range(17):
        for a in range(Q):
            expected = (a * b) % Q
            assert mul(a, b) == expected, f"mul({a}, {b}) failed"
