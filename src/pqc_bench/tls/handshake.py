"""In-process TLS 1.3 handshake measurement using MemoryBIO.

Runs client and server SSLObjects in the same process, connected through
memory buffers. This measures pure CPU cost with exact byte counts —
no network involved.

How it works:
  Client and server each have their own pair of MemoryBIOs (in/out).
  After each handshake step, we shuttle data from client's outgoing BIO
  to server's incoming BIO (and vice versa), counting the bytes.

Each handshake records:
  - Time from start to finish (nanoseconds)
  - Bytes sent client → server and server → client
  - Negotiated key exchange group
  - Server signature algorithm
  - Success or failure with error message
"""

from __future__ import annotations

import ssl
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from pqc_bench.tls.certs import CertChain


@dataclass
class HandshakeResult:
    """Measurements from one TLS 1.3 handshake."""
    elapsed_ns: int
    client_to_server_bytes: int
    server_to_client_bytes: int
    group: str | None
    server_sigalg: str | None
    success: bool
    error: str | None = None


def _shuttle(src: ssl.MemoryBIO, dst: ssl.MemoryBIO) -> int:
    """Move all pending data from one BIO to another. Return byte count."""
    data = src.read()
    if data:
        dst.write(data)
        return len(data)
    return 0


def do_handshake(
    chain: CertChain,
    group: str,
    *,
    num_tickets: int = 0,
    _contexts: tuple | None = None,
) -> HandshakeResult:
    """Perform one TLS 1.3 handshake in-process and measure it.

    Parameters
    ----------
    chain : CertChain
        Certificate chain (CA + leaf) for the server.
    group : str
        Key exchange group name, e.g. "X25519" or "X25519MLKEM768".
    num_tickets : int
        NewSessionTicket count. 0 keeps byte counts handshake-only.
    _contexts : tuple, optional
        Pre-built (server_ctx, client_ctx) for repeated handshakes.
    """
    if _contexts:
        server_ctx, client_ctx = _contexts
    else:
        server_ctx, client_ctx = _make_contexts(chain, group, num_tickets)

    # Four BIOs: separate in/out for each side so we can count bytes
    c_in = ssl.MemoryBIO()
    c_out = ssl.MemoryBIO()
    s_in = ssl.MemoryBIO()
    s_out = ssl.MemoryBIO()

    client = client_ctx.wrap_bio(
        c_in, c_out, server_side=False, server_hostname="localhost",
    )
    server = server_ctx.wrap_bio(
        s_in, s_out, server_side=True,
    )

    c2s = 0
    s2c = 0
    client_done = False
    server_done = False

    start = time.perf_counter_ns()
    try:
        for _ in range(20):  # TLS 1.3 needs ~3 round trips max
            if not client_done:
                try:
                    client.do_handshake()
                    client_done = True
                except ssl.SSLWantReadError:
                    pass

            c2s += _shuttle(c_out, s_in)

            if not server_done:
                try:
                    server.do_handshake()
                    server_done = True
                except ssl.SSLWantReadError:
                    pass

            s2c += _shuttle(s_out, c_in)

            if client_done and server_done:
                break

        elapsed = time.perf_counter_ns() - start

        # Read negotiated parameters
        grp = None
        sigalg = None
        try:
            grp = client.group()
        except Exception:
            pass
        try:
            sigalg = client.server_sigalg()
        except Exception:
            pass

        return HandshakeResult(
            elapsed_ns=elapsed,
            client_to_server_bytes=c2s,
            server_to_client_bytes=s2c,
            group=grp,
            server_sigalg=sigalg,
            success=client_done and server_done,
            error=None if (client_done and server_done) else "Handshake incomplete",
        )

    except Exception as e:
        elapsed = time.perf_counter_ns() - start
        return HandshakeResult(
            elapsed_ns=elapsed,
            client_to_server_bytes=c2s,
            server_to_client_bytes=s2c,
            group=None,
            server_sigalg=None,
            success=False,
            error=str(e),
        )


def _make_contexts(
    chain: CertChain, group: str, num_tickets: int
) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Build server and client SSLContexts. Reusable across handshakes."""
    tmp = Path(tempfile.mkdtemp(prefix="pqcbench_"))
    try:
        chain_file = tmp / "chain.pem"
        key_file = tmp / "key.pem"
        ca_file = tmp / "ca.pem"

        chain_file.write_bytes(chain.chain_pem)
        key_file.write_bytes(chain.leaf_key_pem)
        ca_file.write_bytes(chain.ca_cert_pem)

        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        server_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        server_ctx.load_cert_chain(str(chain_file), str(key_file))
        server_ctx.set_groups(group)
        server_ctx.num_tickets = num_tickets

        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        client_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        client_ctx.load_verify_locations(str(ca_file))
        client_ctx.set_groups(group)
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    return server_ctx, client_ctx
