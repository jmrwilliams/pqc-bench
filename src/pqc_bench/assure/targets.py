"""Decapsulation targets: anything that can turn a ciphertext into a key.

A target gives the sweep three things:

* ``encaps()``: a fresh ``(shared_secret, ciphertext)`` pair that the
  target's own key will decapsulate correctly,
* ``decaps(ct)``: the call under test,
* ``rejection_key(ct)``: optionally, the decoy key FIPS 203 says a
  modified ciphertext must produce, ``J(z || ct)``.  Only targets that
  know the secret seed can supply it.

Built-in targets:

* :class:`OpenSSLTarget`: ML-KEM through pyca/cryptography (OpenSSL).
* :class:`ReferenceTarget`: this repo's educational ML-KEM, correct.
* :class:`ReferenceTarget` with ``ignore=(start, end)``: the same code with
  a deliberately incomplete ciphertext comparison.  This is the test
  double that reproduces the wolfSSL bug class; ``assure`` must flag it.
* :class:`CustomTarget`: your own library, loaded from a Python file.
"""

from __future__ import annotations

import hmac
import importlib.util
import os
from collections.abc import Callable
from pathlib import Path

from pqc_bench.assure.layout import CtLayout, layout_for
from pqc_bench.mlkem.kem import encaps_internal, keygen_internal
from pqc_bench.mlkem.kpke import (
    MLKEM512,
    MLKEM768,
    MLKEM1024,
    Params,
    decrypt as kpke_decrypt,
    encrypt_internal as kpke_encrypt,
)
from pqc_bench.mlkem.sampling import G, J

PARAMS_BY_NAME = {p.name: p for p in (MLKEM512, MLKEM768, MLKEM1024)}


class DecapsTarget:
    """Base class for things ``assure`` can test."""

    name: str
    layout: CtLayout
    note: str = ""

    def encaps(self) -> tuple[bytes, bytes]:
        raise NotImplementedError

    def decaps(self, ct: bytes) -> bytes:
        raise NotImplementedError

    def rejection_key(self, ct: bytes) -> bytes | None:
        """``J(z || ct)`` if the target's seed is known, else ``None``."""
        return None


# ---------------------------------------------------------------------------
# Reference implementation, with a swappable ciphertext comparison
# ---------------------------------------------------------------------------

def decaps_with_comparison(
    dk: bytes,
    ct: bytes,
    params: Params,
    compare: Callable[[bytes, bytes], bool],
) -> bytes:
    """FIPS 203 Algorithm 18 with the ciphertext comparison made pluggable.

    Identical to :func:`pqc_bench.mlkem.kem.decaps_internal` when ``compare``
    is a full constant-time comparison (a test checks this).  Passing a
    comparison that ignores some bytes builds the broken decapsulation that
    ``assure`` is meant to catch.
    """
    dk_pke_len = params.k * 384
    ek_len = params.k * 384 + 32
    dk_pke = dk[:dk_pke_len]
    ek = dk[dk_pke_len:dk_pke_len + ek_len]
    h_ek = dk[dk_pke_len + ek_len:dk_pke_len + ek_len + 32]
    z = dk[dk_pke_len + ek_len + 32:dk_pke_len + ek_len + 64]

    m_prime = kpke_decrypt(dk_pke, ct, params)
    k_bar, r = G(m_prime + h_ek)
    k_reject = J(z + ct)
    ct_prime = kpke_encrypt(ek, m_prime, r, params)
    return k_bar if compare(ct, ct_prime) else k_reject


def full_comparison(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def comparison_ignoring(start: int, end: int) -> Callable[[bytes, bytes], bool]:
    """A comparison that skips bytes ``start`` up to (not including) ``end``."""
    def compare(a: bytes, b: bytes) -> bool:
        return hmac.compare_digest(a[:start] + a[end:], b[:start] + b[end:])
    return compare


class ReferenceTarget(DecapsTarget):
    """This repo's ML-KEM.  Correct, unless ``ignore`` makes it broken on purpose."""

    def __init__(
        self,
        params: Params,
        *,
        ignore: tuple[int, int] | None = None,
        name: str | None = None,
    ) -> None:
        self.params = params
        self.layout = layout_for(params)
        self.ignore = ignore
        self._z = os.urandom(32)
        self._ek, self._dk = keygen_internal(os.urandom(32), self._z, params)
        self._compare = (
            comparison_ignoring(*ignore) if ignore else full_comparison
        )
        if name:
            self.name = name
        elif ignore:
            self.name = (
                f"{params.name} reference with comparison skipping bytes "
                f"{ignore[0]}-{ignore[1] - 1}"
            )
        else:
            self.name = f"{params.name} reference implementation"

    def encaps(self) -> tuple[bytes, bytes]:
        return encaps_internal(self._ek, os.urandom(32), self.params)

    def decaps(self, ct: bytes) -> bytes:
        return decaps_with_comparison(self._dk, ct, self.params, self._compare)

    def rejection_key(self, ct: bytes) -> bytes | None:
        return J(self._z + ct)


def truncated_tail(params: Params, ignored_bytes: int = 32) -> ReferenceTarget:
    """Ignores the last ``ignored_bytes`` bytes, like wolfSSL's AVX2 bug (32 bytes)."""
    size = layout_for(params).size
    return ReferenceTarget(params, ignore=(size - ignored_bytes, size))


def truncated_half(params: Params) -> ReferenceTarget:
    """Ignores the second half, like wolfSSL's NEON bug (784 of 1568 bytes)."""
    size = layout_for(params).size
    return ReferenceTarget(params, ignore=(size // 2, size))


# ---------------------------------------------------------------------------
# OpenSSL via pyca/cryptography
# ---------------------------------------------------------------------------

class OpenSSLTarget(DecapsTarget):
    """ML-KEM-768 or ML-KEM-1024 through pyca/cryptography (OpenSSL).

    pyca does not expose ML-KEM-512.
    """

    def __init__(self, level: int) -> None:
        from cryptography.hazmat.primitives.asymmetric import mlkem

        classes = {768: mlkem.MLKEM768PrivateKey, 1024: mlkem.MLKEM1024PrivateKey}
        if level not in classes:
            raise ValueError("pyca/cryptography provides ML-KEM-768 and ML-KEM-1024")
        params = MLKEM768 if level == 768 else MLKEM1024
        self.layout = layout_for(params)
        self.name = f"OpenSSL {params.name} (via pyca/cryptography)"
        self._sk = classes[level].generate()
        self._pk = self._sk.public_key()

        # The private key's raw form is the 64-byte seed d || z.  With z we
        # can check the decoy key itself, not just "is it the real key?".
        self._z: bytes | None = None
        try:
            seed = self._sk.private_bytes_raw()
            if len(seed) == 64:
                candidate = seed[32:]
                _ss, ct = self._pk.encapsulate()
                probe = bytes([ct[0] ^ 1]) + ct[1:]
                if self._sk.decapsulate(probe) == J(candidate + probe):
                    self._z = candidate
        except Exception:
            self._z = None
        self.note = (
            "decoy key verified against J(z||ct)" if self._z
            else "decoy key not independently checkable"
        )

    def encaps(self) -> tuple[bytes, bytes]:
        ss, ct = self._pk.encapsulate()
        return ss, ct

    def decaps(self, ct: bytes) -> bytes:
        return self._sk.decapsulate(ct)

    def rejection_key(self, ct: bytes) -> bytes | None:
        return J(self._z + ct) if self._z else None


# ---------------------------------------------------------------------------
# Your own library
# ---------------------------------------------------------------------------

class CustomTarget(DecapsTarget):
    """A target defined by a Python file (see ``assure decaps --custom-template``)."""

    def __init__(self, module, path: str) -> None:
        self._m = module
        params = PARAMS_BY_NAME.get(module.param)
        if params is None:
            raise ValueError(
                f"{path}: param must be one of {sorted(PARAMS_BY_NAME)}, "
                f"got {module.param!r}"
            )
        self.layout = layout_for(params)
        self.name = module.target_name
        self._ctx = module.setup()

    def encaps(self) -> tuple[bytes, bytes]:
        ss, ct = self._m.encaps(self._ctx)
        return ss, ct

    def decaps(self, ct: bytes) -> bytes:
        return self._m.decaps(self._ctx, ct)

    def rejection_key(self, ct: bytes) -> bytes | None:
        fn = getattr(self._m, "rejection_key", None)
        return fn(self._ctx, ct) if fn else None


def load_custom_target(path: str) -> CustomTarget:
    p = Path(path).resolve()
    spec = importlib.util.spec_from_file_location("assure_custom_target", p)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    missing = [a for a in ("target_name", "param", "setup", "encaps", "decaps")
               if not hasattr(mod, a)]
    if missing:
        raise ValueError(
            f"{path} is missing: {', '.join(missing)}. "
            "Run `pqc-bench assure decaps --custom-template` for an example."
        )
    return CustomTarget(mod, path)


CUSTOM_TEMPLATE = '''\
"""A decapsulation target for `pqc-bench assure decaps --custom`.

Fill in the four functions for the library you want to test, then run:

    pqc-bench assure decaps --custom this_file.py

Run it on the machine and build you actually deploy.  The bugs this finds
(an incomplete ciphertext comparison) can depend on the CPU path the library
picks at runtime (AVX2 vs scalar vs NEON).
"""

target_name = "My ML-KEM library"
param = "ML-KEM-768"          # ML-KEM-512, ML-KEM-768 or ML-KEM-1024


def setup():
    """Create a key pair.  Whatever you return is passed to the functions below."""
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    sk = MLKEM768PrivateKey.generate()
    return {"sk": sk, "pk": sk.public_key()}


def encaps(ctx):
    """Return (shared_secret, ciphertext) for ctx's public key."""
    ss, ct = ctx["pk"].encapsulate()
    return ss, ct


def decaps(ctx, ct):
    """Return the shared secret for ct, using ctx's private key."""
    return ctx["sk"].decapsulate(ct)


# Optional: if you know the key's secret seed z, return the decoy key a
# modified ciphertext must produce, J(z || ct) = SHAKE256(z + ct)[:32].
# def rejection_key(ctx, ct): ...
'''
