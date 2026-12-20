"""Where each ciphertext byte lives, and how to modify it safely.

An ML-KEM ciphertext is two parts glued together:

* ``u``: ``k`` polynomials of 256 coefficients, each compressed to ``du`` bits
* ``v``: one polynomial of 256 coefficients, each compressed to ``dv`` bits

(ML-KEM-768: k=3, du=10, dv=4, so 960 bytes of u + 128 bytes of v = 1088.)

The coefficients are packed back to back, least significant bit first, so
a coefficient can straddle a byte boundary.

Why "safe" flips
----------------
To find out whether the decapsulation comparison covers a given byte we
must change that byte.  But if the change is large, decryption recovers a
*different* message, the re-derived key is different anyway, and we cannot
tell "the comparison caught it" from "the comparison skipped it".

So we flip the bit of the byte that is the *least significant* bit of its
coefficient.  That moves the decompressed coefficient by only
``q / 2**d * 2**bit`` (about 3 out of 3329 for the u part of ML-KEM-768, 208
for the v part), far below the ``q/4`` = 832 margin decryption tolerates.
The message still decrypts to the same value, so:

* a correct implementation notices the changed byte in the re-encryption
  comparison and returns the decoy key;
* an implementation whose comparison skips that byte returns the *real*
  shared secret.

That makes "did we get the real key back?" a clean test for "is this byte
checked?".
"""

from __future__ import annotations

from dataclasses import dataclass

Q = 3329


@dataclass(frozen=True)
class Flip:
    """One safe single-bit modification of a ciphertext."""

    byte_index: int
    mask: int           # exactly one bit set
    region: str         # "u" or "v"
    coeff_bit: int      # bit position inside the compressed coefficient (0 = LSB)
    shift: int          # approximate change to the decompressed coefficient, in Z_q units


@dataclass(frozen=True)
class CtLayout:
    """Ciphertext geometry for one ML-KEM parameter set."""

    name: str
    k: int
    du: int
    dv: int

    @property
    def u_bytes(self) -> int:
        return 32 * self.k * self.du

    @property
    def v_bytes(self) -> int:
        return 32 * self.dv

    @property
    def size(self) -> int:
        return self.u_bytes + self.v_bytes

    def safe_flip(self, byte_index: int) -> Flip:
        """The least disruptive single-bit flip inside byte ``byte_index``."""
        if not 0 <= byte_index < self.size:
            raise IndexError(f"byte {byte_index} outside 0..{self.size - 1}")
        if byte_index < self.u_bytes:
            region, d, base = "u", self.du, 0
        else:
            region, d, base = "v", self.dv, self.u_bytes

        best_bit, best_idx = 0, d
        for bit in range(8):
            stream_pos = (byte_index - base) * 8 + bit
            idx = stream_pos % d          # bit index inside its coefficient
            if idx < best_idx:
                best_bit, best_idx = bit, idx
        shift = round(Q * (1 << best_idx) / (1 << d))
        return Flip(byte_index, 1 << best_bit, region, best_idx, shift)


def layout_for(params) -> CtLayout:
    """Build a layout from a ``pqc_bench.mlkem.kpke.Params``."""
    return CtLayout(params.name, params.k, params.du, params.dv)


def apply_flip(ct: bytes, flip: Flip) -> bytes:
    """Return ``ct`` with the flip applied."""
    out = bytearray(ct)
    out[flip.byte_index] ^= flip.mask
    return bytes(out)


def select_positions(layout: CtLayout, mode: str = "quick") -> list[int]:
    """Which byte positions to test.

    ``all``    every byte.
    ``quick``  every 16th byte, plus the last 64 bytes and the u/v seam.
               Finds any tail truncation (the wolfSSL pattern) and any
               skipped run of 16 or more bytes.
    ``tail``   the last 64 bytes only.
    """
    n = layout.size
    if mode == "all":
        return list(range(n))
    tail = set(range(max(0, n - 64), n))
    if mode == "tail":
        return sorted(tail)
    if mode == "quick":
        seam = set(range(max(0, layout.u_bytes - 8), min(n, layout.u_bytes + 8)))
        return sorted(set(range(0, n, 16)) | tail | seam)
    raise ValueError(f"unknown positions mode {mode!r} (all, quick, tail)")
