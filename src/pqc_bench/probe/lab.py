"""Lab infrastructure: 5 OpenSSL MemoryBIO server configurations.

All lab servers run in-process via MemoryBIO — no TCP, no scope file,
no network.
"""

from __future__ import annotations

import shutil
import ssl
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from pqc_bench.engine.transport import MemoryBIOTransport
from pqc_bench.tls.certs import CertChain, ecdsa_chain


@dataclass
class LabConfig:
    """One OpenSSL server configuration for lab testing."""
    name: str
    groups: str | None
    tls_version: str
    chain_fn: Callable[[], CertChain]


OPENSSL_LAB_CONFIGS: list[LabConfig] = [
    LabConfig(
        name='default',
        groups=None,
        tls_version='1.3',
        chain_fn=ecdsa_chain,
    ),
    LabConfig(
        name='pq_only',
        groups='MLKEM768:MLKEM1024',
        tls_version='1.3',
        chain_fn=ecdsa_chain,
    ),
    LabConfig(
        name='classical_only',
        groups='X25519:secp256r1:secp384r1',
        tls_version='1.3',
        chain_fn=ecdsa_chain,
    ),
    LabConfig(
        name='pinned_groups',
        groups='MLKEM768:MLKEM1024:X25519:secp256r1:secp384r1',
        tls_version='1.3',
        chain_fn=ecdsa_chain,
    ),
    LabConfig(
        name='tls12_enabled',
        groups=None,
        tls_version='1.2',
        chain_fn=ecdsa_chain,
    ),
]


def _make_pump(ssl_obj: ssl.SSLObject):
    """Return a callable that drives one do_handshake step."""
    def pump():
        try:
            ssl_obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:
            # The server rejected something.  Like a real server it has
            # written an alert; let the client read it from the BIO.
            pass
    return pump


def make_lab_server(
    chain: CertChain,
    groups: str | None = None,
    tls_version: str = '1.3',
) -> tuple[ssl.SSLObject, ssl.MemoryBIO, ssl.MemoryBIO]:
    """Create an OpenSSL server backed by MemoryBIOs.

    Parameters
    ----------
    chain : CertChain
        Certificate chain for the server.
    groups : str | None
        Colon-separated group list for set_groups(). None = OpenSSL defaults.
    tls_version : str
        '1.3' or '1.2'.
    """
    tmp = Path(tempfile.mkdtemp(prefix='pqcprobe_'))
    try:
        chain_file = tmp / 'chain.pem'
        key_file = tmp / 'key.pem'
        chain_file.write_bytes(chain.chain_pem)
        key_file.write_bytes(chain.leaf_key_pem)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if tls_version == '1.2':
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        else:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(chain_file), str(key_file))
        if groups is not None:
            ctx.set_groups(groups)
        ctx.num_tickets = 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    s_in = ssl.MemoryBIO()
    s_out = ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(s_in, s_out, server_side=True)
    return ssl_obj, s_in, s_out


def make_lab_transport(
    chain: CertChain,
    groups: str | None = None,
    tls_version: str = '1.3',
) -> MemoryBIOTransport:
    """Create a lab server and return a MemoryBIOTransport wired to it."""
    ssl_obj, s_in, s_out = make_lab_server(chain, groups, tls_version)
    return MemoryBIOTransport(
        peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(ssl_obj),
    )
