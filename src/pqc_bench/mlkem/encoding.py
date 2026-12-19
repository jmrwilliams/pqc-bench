"""Encoding and compression for ML-KEM (FIPS 203 Algorithms 2-7).

Two distinct jobs:

1. **Encoding** (ByteEncode / ByteDecode): serialise polynomial coefficients
   to bytes and back, using exactly d bits per coefficient.  This is lossless
   for d < 12 (coefficients in [0, 2^d)), and for d = 12 it reduces mod q
   on decode (since 12 bits can hold up to 4095 > q = 3329).

2. **Compression** (Compress / Decompress): trade precision for size.
   Compress_d maps a coefficient from [0, q) to [0, 2^d).  Decompress_d
   maps back.  The round-trip is *not* exact — information is lost — but
   the error is bounded and small enough that decryption still works.

   Think of it as reducing resolution.  A coefficient has ~12 bits of
   information.  Compressing to d=10 throws away ~2 bits; to d=4 throws
   away ~8 bits.  ML-KEM's noise budget is designed so this doesn't matter.

Sizes for ML-KEM-768:
    ByteEncode_12 → 384 bytes per polynomial  (public key)
    ByteEncode_10 → 320 bytes per polynomial  (ciphertext u vector)
    ByteEncode_4  → 128 bytes per polynomial  (ciphertext v scalar)
    ByteEncode_1  →  32 bytes per polynomial  (message)
"""

from __future__ import annotations

from pqc_bench.mlkem.field import Q


# ---------------------------------------------------------------------------
# BitsToBytes / BytesToBits  (FIPS 203, Algorithms 2-3)
# ---------------------------------------------------------------------------

def bits_to_bytes(bits: list[int]) -> bytes:
    """Pack a bit array into bytes, least significant bit first.

    FIPS 203, Algorithm 2.  The input length must be a multiple of 8.
    """
    assert len(bits) % 8 == 0
    out = bytearray(len(bits) // 8)
    for i in range(len(bits)):
        out[i >> 3] |= bits[i] << (i & 7)
    return bytes(out)


def bytes_to_bits(data: bytes) -> list[int]:
    """Unpack bytes into a bit array, least significant bit first.

    FIPS 203, Algorithm 3.
    """
    bits = []
    for byte in data:
        for j in range(8):
            bits.append((byte >> j) & 1)
    return bits


# ---------------------------------------------------------------------------
# ByteEncode / ByteDecode  (FIPS 203, Algorithms 4-5)
# ---------------------------------------------------------------------------

def byte_encode(d: int, f: list[int]) -> bytes:
    """Encode 256 integers of d bits each into 32·d bytes.

    FIPS 203, Algorithm 4.  Each coefficient is serialised least significant
    bit first.

    Parameters
    ----------
    d : int
        Bits per coefficient (1, 4, 5, 10, 11, or 12).
    f : list[int]
        256 coefficients, each in [0, 2^d) for d < 12 or [0, q) for d = 12.

    Returns
    -------
    bytes
        32·d bytes.
    """
    bits = []
    for coeff in f:
        for j in range(d):
            bits.append((coeff >> j) & 1)
    return bits_to_bytes(bits)


def byte_decode(d: int, data: bytes) -> list[int]:
    """Decode 32·d bytes into 256 integers of d bits each.

    FIPS 203, Algorithm 5.  For d = 12, each decoded value is reduced
    mod q, because a 12-bit value can be up to 4095 > q.

    For d < 12 the decoded values are guaranteed to be in [0, 2^d) and
    no reduction is needed.

    The modulus check in ML-KEM.Encaps verifies that an encapsulation key's
    coefficients are all < q *before* this reduction.  If any coefficient
    is in [q, 4096), the key is invalid.

    Parameters
    ----------
    d : int
        Bits per coefficient.
    data : bytes
        32·d bytes.

    Returns
    -------
    list[int]
        256 coefficients.
    """
    bits = bytes_to_bits(data)
    result = []
    for i in range(256):
        val = 0
        for j in range(d):
            val |= bits[i * d + j] << j
        # For d=12, reduce mod q.  For smaller d, val is already < 2^d < q.
        if d == 12:
            val = val % Q
        result.append(val)
    return result


# ---------------------------------------------------------------------------
# Compress / Decompress  (FIPS 203, Algorithms 6-7)
# ---------------------------------------------------------------------------

def compress(d: int, x: int) -> int:
    """Round a coefficient from [0, q) down to [0, 2^d).

    FIPS 203, Algorithm 6 (applied to a single coefficient).

    Compress_d(x) = ⌈(2^d / q) · x⌋ mod 2^d

    where ⌈y⌋ = ⌊y + ½⌋ is rounding to nearest integer.

    Implementation: to avoid floating point, we compute
        ⌊(2^d · x + q/2) / q⌋ mod 2^d
    using integer arithmetic.  The + q/2 gives the rounding.

    Parameters
    ----------
    d : int
        Target bit width (1, 4, 5, 10, or 11).
    x : int
        Coefficient in [0, q).

    Returns
    -------
    int
        Compressed value in [0, 2^d).
    """
    # (2^d * x + ⌊q/2⌋) // q, taken mod 2^d
    return (((1 << d) * x + Q // 2) // Q) & ((1 << d) - 1)


def decompress(d: int, y: int) -> int:
    """Scale a d-bit value back to [0, q).

    FIPS 203, Algorithm 7 (applied to a single coefficient).

    Decompress_d(y) = ⌈(q / 2^d) · y⌋

    Implementation:
        ⌊(q · y + 2^(d-1)) / 2^d⌋
    The + 2^(d-1) gives the rounding.

    Parameters
    ----------
    d : int
        Source bit width.
    y : int
        Compressed value in [0, 2^d).

    Returns
    -------
    int
        Coefficient in [0, q).
    """
    return (Q * y + (1 << (d - 1))) >> d
