"""TLS clients that ``assure client`` can test.

Each client exposes ``handshake(mutator)``: run one TLS 1.3 handshake against
our adversarial server, which sends the client an ML-KEM ciphertext passed
through ``mutator`` (``None`` leaves it untouched).  The return value is the
server-side :class:`~pqc_bench.engine.handshake.HandshakeResult`; ``success``
means the client verified our key exchange and finished the handshake.

* :class:`OpenSSLClient`: a real OpenSSL TLS client (Python ``ssl``).
* :class:`EngineClient`: this repo's engine acting as a client.  With a
  custom ``decaps_fn`` it becomes a client with a deliberately broken
  ciphertext comparison, the test double ``assure`` must flag.
"""

from __future__ import annotations

import shutil
import ssl
import tempfile
from collections.abc import Callable
from pathlib import Path

from pqc_bench.assure.layout import layout_for
from pqc_bench.assure.targets import comparison_ignoring, decaps_with_comparison
from pqc_bench.engine.handshake import Handshake, HandshakeResult
from pqc_bench.engine.transport import LoopbackPair, MemoryBIOTransport
from pqc_bench.mlkem.kpke import MLKEM768, MLKEM1024, Params
from pqc_bench.tls.certs import ecdsa_chain

# TLS groups that carry an ML-KEM share, and the ML-KEM parameter set each uses.
GROUP_PARAMS: dict[str, Params] = {
    "X25519MLKEM768": MLKEM768,
    "SecP256r1MLKEM768": MLKEM768,
    "MLKEM768": MLKEM768,
    "SecP384r1MLKEM1024": MLKEM1024,
    "MLKEM1024": MLKEM1024,
}


class OpenSSLClient:
    """A real OpenSSL TLS 1.3 client, driven in-process."""

    def __init__(self, group: str = "X25519MLKEM768") -> None:
        if group not in GROUP_PARAMS:
            raise ValueError(f"group must be one of {sorted(GROUP_PARAMS)}")
        self.group = group
        self.layout = layout_for(GROUP_PARAMS[group])
        self.name = f"OpenSSL TLS client, {group} ({ssl.OPENSSL_VERSION.split()[1]})"
        self._chain = ecdsa_chain()
        self._ctx = self._make_context()

    def _make_context(self) -> ssl.SSLContext:
        tmp = Path(tempfile.mkdtemp(prefix="pqcassure_"))
        try:
            ca = tmp / "ca.pem"
            ca.write_bytes(self._chain.ca_cert_pem)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_verify_locations(str(ca))
            ctx.set_groups(self.group)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return ctx

    def handshake(self, mutator: Callable[[bytes], bytes] | None) -> HandshakeResult:
        c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = self._ctx.wrap_bio(
            c_in, c_out, server_side=False, server_hostname="localhost",
        )

        def pump() -> None:
            try:
                client.do_handshake()
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                pass  # the alert it wrote is what the server reads next

        transport = MemoryBIOTransport(peer_in=c_in, peer_out=c_out, pump_fn=pump)
        return Handshake(
            transport=transport, role="server", groups=[self.group],
            cert_chain=self._chain,
            mutators={"ciphertext": mutator} if mutator else None,
        ).execute()


class EngineClient:
    """This repo's TLS engine as a client, with a swappable decapsulation."""

    def __init__(
        self,
        group: str = "X25519MLKEM768",
        *,
        decaps_fn: Callable[[bytes, bytes, Params], bytes] | None = None,
        name: str | None = None,
    ) -> None:
        if group not in GROUP_PARAMS:
            raise ValueError(f"group must be one of {sorted(GROUP_PARAMS)}")
        self.group = group
        self.layout = layout_for(GROUP_PARAMS[group])
        self._decaps_fn = decaps_fn
        self.name = name or f"Engine reference client, {group}"
        self._chain = ecdsa_chain()

    def handshake(self, mutator: Callable[[bytes], bytes] | None) -> HandshakeResult:
        pair = LoopbackPair()
        _client, server = pair.run(
            lambda t: Handshake(
                transport=t, role="client", groups=[self.group],
                decaps_fn=self._decaps_fn,
            ).execute(),
            lambda t: Handshake(
                transport=t, role="server", groups=[self.group],
                cert_chain=self._chain,
                mutators={"ciphertext": mutator} if mutator else None,
            ).execute(),
        )
        return server or HandshakeResult(success=False, error="server side did not finish")


def broken_decaps(ignore_last: int | None = None) -> Callable[[bytes, bytes, Params], bytes]:
    """A decapsulation whose ciphertext comparison skips bytes.

    ``ignore_last=N`` skips the last N bytes (wolfSSL AVX2: 32).  ``None``
    skips the second half (wolfSSL NEON: half the ciphertext).
    """
    def decaps(dk: bytes, ct: bytes, params: Params) -> bytes:
        size = layout_for(params).size
        start = size // 2 if ignore_last is None else size - ignore_last
        return decaps_with_comparison(
            dk, ct, params, comparison_ignoring(start, size),
        )
    return decaps
