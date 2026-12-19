"""Field arithmetic over Z_q for ML-KEM (FIPS 203).

ML-KEM operates on polynomials whose coefficients are integers modulo
q = 3329.  This module provides the four basic operations: addition,
subtraction, multiplication, and reduction.

Every coefficient in the scheme passes through these functions, so they
are the foundation of everything else.

Why q = 3329?
    - It is prime, so Z_q is a field (every nonzero element has an inverse).
    - q - 1 = 3328 = 256 * 13, so 256 divides q - 1.  This means there
      exists a primitive 256th root of unity in Z_q, which is what makes
      the Number Theoretic Transform (NTT) possible over this field.
    - q fits in 12 bits (2^11 = 2048 < 3329 < 4096 = 2^12), so a
      coefficient fits in a uint16 and a product fits in a uint32.

Constant-time note:
    This implementation uses Python's % operator, which ultimately invokes
    hardware integer division.  On most CPUs, division takes a variable
    number of cycles depending on the operand values.  Production
    implementations replace % with Barrett reduction: precompute
    v = floor(2^24 / q) = 5039, then approximate x // q as (x * v) >> 24,
    and conditionally subtract q at most once.  This runs in fixed time.
    Our code prioritises clarity; the project README says it is not for
    production use.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# The field modulus
# ---------------------------------------------------------------------------

Q: int = 3329
"""The prime modulus for ML-KEM.  All polynomial coefficients live in [0, Q)."""

# ---------------------------------------------------------------------------
# Arithmetic
# ---------------------------------------------------------------------------


def mod_q(a: int) -> int:
    """Reduce an integer into the range [0, Q).

    This is the canonical reduction.  Negative inputs wrap correctly
    because Python's % always returns a non-negative result when the
    divisor is positive.
    """
    return a % Q


def add(a: int, b: int) -> int:
    """Return (a + b) mod Q.

    Both inputs must be in [0, Q).  The sum fits in 13 bits before
    reduction, so there is no overflow concern even in C.
    """
    return (a + b) % Q


def sub(a: int, b: int) -> int:
    """Return (a - b) mod Q.

    The intermediate value can be negative (when a < b), but Python's %
    handles this correctly.  In C you would add Q before taking the
    remainder: ((a - b) + Q) % Q.
    """
    return (a - b) % Q


def mul(a: int, b: int) -> int:
    """Return (a * b) mod Q.

    Both inputs are in [0, Q), so the product is at most
    3328 * 3328 = 11,075,584, which fits in 24 bits.  In C this fits in
    a uint32.  Production code replaces the % with Barrett reduction:

        v = 5039                     # floor(2^24 / 3329)
        t = (a * b * v) >> 24       # approximate quotient
        r = a * b - t * 3329        # remainder, possibly off by q
        if r >= 3329: r -= 3329     # at most one correction
    """
    return (a * b) % Q
