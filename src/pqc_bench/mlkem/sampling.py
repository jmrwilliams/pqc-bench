"""Sampling and hash functions for ML-KEM (FIPS 203, Sections 4.1-4.2).

This module provides:
  - Named hash wrappers: H, G, J, PRF, XOF  (Section 4.1)
  - SampleNTT: rejection sampling of a uniform polynomial (Algorithm 7)
  - SamplePolyCBD: centered binomial distribution sampling (Algorithm 8)

Everything is deterministic from seeds, which is why test vectors work:
provide the same seed, get the same polynomial.

SHAKE streaming:
    hashlib's SHAKE objects return a fixed-length digest, not a stream.
    But a longer SHAKE output is a prefix extension of a shorter one, so
    we simulate streaming by requesting progressively larger digests and
    slicing off the new bytes.  This matters for SampleNTT, where the
    "unlucky" CCTV vectors need more than 575 bytes of SHAKE128 output.
"""

from __future__ import annotations

import hashlib

from pqc_bench.mlkem.field import Q
from pqc_bench.mlkem.encoding import bytes_to_bits


# ---------------------------------------------------------------------------
# SHAKE streaming wrapper
# ---------------------------------------------------------------------------

class XOFReader:
    """Streaming reader over a SHAKE extendable output function.

    Usage::

        xof = XOFReader(hashlib.shake_128(seed))
        chunk1 = xof.read(168)   # first 168 bytes
        chunk2 = xof.read(100)   # next 100 bytes (bytes 168-267)
    """

    # SHAKE128 absorbs in 168-byte blocks, so we extend in that unit.
    _BLOCK = 168

    def __init__(self, shake: hashlib._Hash) -> None:
        self._shake = shake
        self._buf = b""
        self._total = 0   # total bytes squeezed from SHAKE so far
        self._offset = 0  # read position in _buf

    def read(self, n: int) -> bytes:
        """Read the next *n* bytes from the XOF stream."""
        end = self._offset + n
        if end > self._total:
            # Extend: request enough bytes from SHAKE, rounding up to a block.
            new_total = end + (-end % self._BLOCK) or end
            self._buf = self._shake.digest(new_total)
            self._total = new_total
        result = self._buf[self._offset:end]
        self._offset = end
        return result


# ---------------------------------------------------------------------------
# Named hash functions  (FIPS 203, Section 4.1)
# ---------------------------------------------------------------------------

def H(data: bytes) -> bytes:
    """H = SHA3-256.  Returns 32 bytes.

    Used to hash the encapsulation key in KeyGen, and in the decapsulation
    comparison.
    """
    return hashlib.sha3_256(data).digest()


def G(data: bytes) -> tuple[bytes, bytes]:
    """G = SHA3-512, split into two 32-byte halves.

    Used in ML-KEM.KeyGen and ML-KEM.Encaps to derive (rho, sigma) from
    a seed, or (K_bar, r) from a message and key hash.
    """
    h = hashlib.sha3_512(data).digest()
    return h[:32], h[32:]


def J(data: bytes) -> bytes:
    """J = SHAKE256, truncated to 32 bytes.

    Used in ML-KEM.Decaps for implicit rejection: if the re-encrypted
    ciphertext doesn't match, return J(z || c) instead of the real key.
    """
    return hashlib.shake_256(data).digest(32)


def PRF(eta: int, s: bytes, b: int) -> bytes:
    """PRF_η(s, b) = SHAKE256(s || b), producing 64·η bytes.

    Used to generate the input bytes for SamplePolyCBD.  The counter byte
    b selects which polynomial in the secret or noise vector to sample.

    Parameters
    ----------
    eta : int
        CBD parameter (2 or 3).
    s : bytes
        32-byte seed (sigma from G).
    b : int
        Counter byte in [0, 255].
    """
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def XOF(rho: bytes, i: int, j: int) -> XOFReader:
    """XOF(ρ, i, j) = SHAKE128(ρ || j || i) as a stream.

    Used to generate the matrix A via SampleNTT.  Note the byte order
    is j then i (FIPS 203 specifies this order; getting it backwards
    produces different polynomials and fails the test vectors).

    Parameters
    ----------
    rho : bytes
        32-byte public seed from KeyGen.
    i, j : int
        Matrix row and column indices.
    """
    seed = rho + bytes([j, i])
    return XOFReader(hashlib.shake_128(seed))


# ---------------------------------------------------------------------------
# SampleNTT  (FIPS 203, Algorithm 7)
# ---------------------------------------------------------------------------

def sample_ntt(xof: XOFReader) -> list[int]:
    """Rejection-sample a uniform polynomial in NTT domain from an XOF stream.

    FIPS 203, Algorithm 7.  Reads 3 bytes at a time from the XOF and
    extracts two 12-bit candidates.  Each candidate is accepted if < q
    and discarded otherwise.

    Why rejection sampling?  We need coefficients uniformly distributed
    in [0, q) where q = 3329.  A 12-bit value is uniform in [0, 4096).
    Keeping only values < 3329 gives a uniform distribution over [0, q),
    with no bias.  The rejection rate is (4096-3329)/4096 ≈ 18.7%.

    On average this reads ~480 bytes.  The CCTV "unlucky" vectors need
    > 575 bytes, which catches implementations that allocate a fixed
    buffer.  For a negligible (~2^-128) probability of failure, at least
    704 bytes must be available.

    Parameters
    ----------
    xof : XOFReader
        A SHAKE128 stream seeded with (ρ || j || i).

    Returns
    -------
    list[int]
        256 coefficients in [0, q), in NTT domain.
    """
    coeffs: list[int] = []
    while len(coeffs) < 256:
        b = xof.read(3)
        # Extract two 12-bit values from 3 bytes (24 bits total).
        # d1 uses the low 12 bits: all of byte 0 and the low nibble of byte 1.
        # d2 uses the high 12 bits: the high nibble of byte 1 and all of byte 2.
        d1 = b[0] | ((b[1] & 0x0F) << 8)
        d2 = (b[1] >> 4) | (b[2] << 4)

        if d1 < Q:
            coeffs.append(d1)
        if d2 < Q and len(coeffs) < 256:
            coeffs.append(d2)

    return coeffs


# ---------------------------------------------------------------------------
# SamplePolyCBD  (FIPS 203, Algorithm 8)
# ---------------------------------------------------------------------------

def sample_poly_cbd(eta: int, data: bytes) -> list[int]:
    """Sample a polynomial from the centered binomial distribution CBD_η.

    FIPS 203, Algorithm 8.  For each of the 256 coefficients:
      - Take 2·η consecutive bits from the input.
      - Sum the first η bits (call it x).
      - Sum the last η bits (call it y).
      - The coefficient is (x − y) mod q.

    For η = 2: each coefficient uses 4 bits, giving values in {-2,-1,0,1,2}.
    For η = 3: each coefficient uses 6 bits, giving values in {-3,-2,-1,0,1,2,3}.

    The distribution is bell-shaped and peaked at 0.  This is the "small
    noise" that makes the MLWE problem hard but decryption possible.

    Parameters
    ----------
    eta : int
        CBD parameter (2 or 3).
    data : bytes
        64·η bytes from PRF.

    Returns
    -------
    list[int]
        256 coefficients in [0, q).  Negative values are stored mod q,
        so -1 becomes q - 1 = 3328.
    """
    assert len(data) == 64 * eta
    bits = bytes_to_bits(data)
    coeffs = []
    for i in range(256):
        # First η bits: sum them
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        # Next η bits: sum them
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        # Coefficient is x - y mod q
        coeffs.append((x - y) % Q)
    return coeffs
