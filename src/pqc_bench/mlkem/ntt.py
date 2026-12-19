"""Number Theoretic Transform (NTT) for ML-KEM (FIPS 203 Algorithms 9-12).

The NTT converts a polynomial (256 coefficients in Z_q) into an equivalent
representation where multiplication is cheap.  It is the performance core
of ML-KEM: every KeyGen, Encaps, and Decaps uses it.

Overview:
    NTT(f)           Algorithm 9   O(n log n)  polynomial → NTT domain
    NTT⁻¹(f̂)         Algorithm 10  O(n log n)  NTT domain → polynomial
    MultiplyNTTs(f̂,ĝ) Algorithm 11  O(n)        pairwise multiply in NTT domain
    BaseCaseMultiply  Algorithm 12  O(1)        multiply one pair of coefficients

Why an "incomplete" NTT:
    A full 256-point NTT would need a primitive 512th root of unity in Z_q.
    But 512 does not divide q − 1 = 3328, so no such root exists.  Instead,
    ζ = 17 is a primitive 256th root of unity (17^128 ≡ −1 mod 3329), and the
    NTT splits X^256 + 1 into 128 irreducible quadratic factors:

        X^256 + 1 = ∏_{i=0}^{127} (X² − γ_i)

    where γ_i = ζ^(2·BitRev7(i) + 1).  The NTT maps a polynomial to 128
    pairs of coefficients, one pair per factor.  Multiplication in each
    factor is BaseCaseMultiply, a 4-multiplication operation.

    ML-DSA uses q = 8380417 where q − 1 = 2^23 · ... , so 512 | q − 1 and
    the NTT is complete (256 individual values, pointwise multiply).  We'll
    see the difference when we implement ML-DSA.

Constant-time note:
    The NTT's control flow depends only on public constants (the loop bounds
    and the zeta table), not on the data.  In C this is naturally constant-
    time.  In Python, the field operations (add, sub, mul) use %, which is
    not constant-time.  See field.py for discussion.
"""

from __future__ import annotations

from pqc_bench.mlkem.field import Q, add, mul, sub

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

N: int = 256
"""Number of coefficients in an ML-KEM polynomial."""

ZETA: int = 17
"""Primitive 256th root of unity in Z_q.  Satisfies ζ^128 ≡ −1 (mod 3329)."""

N_INV: int = 3303
"""128⁻¹ mod q.  Used to normalize the inverse NTT.

The NTT has 7 layers of butterflies, each of which doubles the implicit
size, giving an accumulated factor of 128.  The inverse NTT undoes the
butterflies but leaves this factor, so we multiply by 128⁻¹ at the end.

Derivation: 3329 = 26·128 + 1, so 128·(−26) ≡ 1 (mod 3329).
−26 mod 3329 = 3303.  Check: 128 · 3303 = 422784 = 127·3329 + 1.  ✓
"""


def _bitrev7(n: int) -> int:
    """Reverse the lower 7 bits of an integer.

    Used to compute the "bit-reversed" order of the zeta powers.
    For example, BitRev7(1) = 64 because 0000001 reversed is 1000000.
    """
    result = 0
    for _ in range(7):
        result = (result << 1) | (n & 1)
        n >>= 1
    return result


# Precomputed table: ZETAS[i] = ζ^BitRev7(i) mod q for i in [0, 128).
#
# The NTT butterflies index into this table sequentially (k = 1, 2, 3, ...
# in Algorithm 9), which corresponds to bit-reversed powers of ζ.  This
# ordering makes the memory access pattern sequential, which is good for
# cache performance in production implementations.
ZETAS: list[int] = [pow(ZETA, _bitrev7(i), Q) for i in range(128)]

# Precomputed gammas for BaseCaseMultiply.
# GAMMAS[i] = ζ^(2·BitRev7(i) + 1) mod q, for i in [0, 128).
#
# Each gamma is the constant in one of the 128 irreducible factors
# (X² − γ_i) that X^256 + 1 splits into under the NTT.
GAMMAS: list[int] = [pow(ZETA, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


# ---------------------------------------------------------------------------
# NTT  (FIPS 203, Algorithm 9)
# ---------------------------------------------------------------------------

def ntt(f: list[int]) -> list[int]:
    """Convert a polynomial to NTT domain.

    FIPS 203, Algorithm 9.  Applies 7 layers of Cooley-Tukey butterflies
    using bit-reversed powers of ζ.

    Parameters
    ----------
    f : list[int]
        256 coefficients in [0, q), representing a polynomial in
        Z_q[X]/(X^256 + 1).

    Returns
    -------
    list[int]
        256 coefficients in NTT domain.  Pairs (f̂[2i], f̂[2i+1]) each
        represent an element of Z_q[X]/(X² − γ_i).
    """
    f_hat = list(f)  # work on a copy
    k = 1  # index into ZETAS table; starts at 1 (ZETAS[0] = 1 is unused)
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k += 1
            for j in range(start, start + length):
                # Butterfly: (a, b) → (a + ζ·b, a − ζ·b)
                t = mul(zeta, f_hat[j + length])
                f_hat[j + length] = sub(f_hat[j], t)
                f_hat[j] = add(f_hat[j], t)
        length //= 2
    return f_hat


# ---------------------------------------------------------------------------
# Inverse NTT  (FIPS 203, Algorithm 10)
# ---------------------------------------------------------------------------

def ntt_inverse(f_hat: list[int]) -> list[int]:
    """Convert from NTT domain back to a polynomial.

    FIPS 203, Algorithm 10.  Applies 7 layers of Gentleman-Sande
    butterflies in reverse order, then multiplies by 128⁻¹ mod q to
    normalize.

    Parameters
    ----------
    f_hat : list[int]
        256 coefficients in NTT domain.

    Returns
    -------
    list[int]
        256 polynomial coefficients in [0, q).
    """
    f = list(f_hat)  # work on a copy
    k = 127  # index into ZETAS table; starts at the end
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[k]
            k -= 1
            for j in range(start, start + length):
                # Gentleman-Sande butterfly: inverse of Cooley-Tukey
                t = f[j]
                f[j] = add(t, f[j + length])
                f[j + length] = mul(zeta, sub(f[j + length], t))
        length *= 2

    # Normalize: multiply every coefficient by 128⁻¹ mod q.
    for i in range(N):
        f[i] = mul(f[i], N_INV)
    return f


# ---------------------------------------------------------------------------
# BaseCaseMultiply  (FIPS 203, Algorithm 12)
# ---------------------------------------------------------------------------

def base_case_multiply(
    a0: int, a1: int, b0: int, b1: int, gamma: int
) -> tuple[int, int]:
    """Multiply two degree-1 polynomials modulo (X² − γ).

    FIPS 203, Algorithm 12.  Each NTT-domain pair (a0, a1) represents the
    polynomial a0 + a1·X in the quotient ring Z_q[X]/(X² − γ).  Since
    X² ≡ γ in that ring:

        (a0 + a1·X)(b0 + b1·X) = a0·b0 + a1·b1·γ + (a0·b1 + a1·b0)·X

    This takes 4 multiplications and 2 additions in Z_q.

    Parameters
    ----------
    a0, a1 : int
        First pair from NTT domain.
    b0, b1 : int
        Second pair from NTT domain.
    gamma : int
        The constant γ for this pair's quotient ring.

    Returns
    -------
    (c0, c1) : tuple[int, int]
        The product pair.
    """
    c0 = add(mul(a0, b0), mul(a1, mul(b1, gamma)))
    c1 = add(mul(a0, b1), mul(a1, b0))
    return c0, c1


# ---------------------------------------------------------------------------
# MultiplyNTTs  (FIPS 203, Algorithm 11)
# ---------------------------------------------------------------------------

def multiply_ntts(f_hat: list[int], g_hat: list[int]) -> list[int]:
    """Multiply two polynomials in NTT domain.

    FIPS 203, Algorithm 11.  Applies BaseCaseMultiply to each of the
    128 pairs independently.

    Parameters
    ----------
    f_hat, g_hat : list[int]
        Two 256-element NTT-domain representations.

    Returns
    -------
    list[int]
        The NTT-domain representation of their product.
    """
    h_hat = [0] * N
    for i in range(128):
        c0, c1 = base_case_multiply(
            f_hat[2 * i], f_hat[2 * i + 1],
            g_hat[2 * i], g_hat[2 * i + 1],
            GAMMAS[i],
        )
        h_hat[2 * i] = c0
        h_hat[2 * i + 1] = c1
    return h_hat
