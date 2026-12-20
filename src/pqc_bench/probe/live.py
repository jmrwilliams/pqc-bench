"""Live targets: scope-checked TCP connections for the probe tests.

Every connection to a live target goes through :class:`LiveConnector`, which
refuses to connect unless the host is on loopback or listed in the scope
file.  The scope check happens once, when the connector is created, and the
connector only ever connects to that one host and port.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl

from pqc_bench.engine.scope import ScopeConfig, ScopeError, is_loopback
from pqc_bench.engine.transport import SocketTransport
from pqc_bench.probe import ProbeTestResult

# Every group Python's OpenSSL may offer, so the certificate fetch and the
# TLS 1.2 check reach servers configured for PQ-only or classical-only.
_OPENSSL_GROUPS = (
    'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:'
    'X25519:secp256r1:secp384r1'
)


def parse_target(target: str, default_port: int = 443) -> tuple[str, int]:
    """Split ``host``, ``host:port``, ``[v6]`` or ``[v6]:port``."""
    target = target.strip()
    if target.startswith('['):
        host, _, rest = target[1:].partition(']')
        port = int(rest[1:]) if rest.startswith(':') else default_port
        return host, port
    if target.count(':') == 1:
        host, port = target.split(':')
        return host, int(port)
    return target, default_port          # bare host, or a bare IPv6 literal


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class LiveConnector:
    """Opens scope-checked TCP connections to one target.

    Call it like the lab connector: ``connector(server_groups)`` returns a
    new :class:`SocketTransport`.  ``server_groups`` is ignored because a
    live server's configuration is whatever it is.
    """

    def __init__(self, host: str, port: int, scope: ScopeConfig | None,
                 timeout: float = 10.0) -> None:
        if not is_loopback(host):
            if scope is None:
                raise ScopeError(
                    f'{host} is not a loopback address; testing it needs a '
                    'scope file (--scope) that lists it.'
                )
            if not scope.is_allowed(host, port):
                raise ScopeError(f'{host} is not in the scope file.')
        self.host, self.port, self.timeout = host, port, timeout
        # SNI: the hostname, or nothing for an IP literal (RFC 6066 3).
        self.server_name = None if _is_ip(host) else host

    def socket(self) -> socket.socket:
        return socket.create_connection((self.host, self.port), timeout=self.timeout)

    def __call__(self, server_groups: str | None = None) -> SocketTransport:
        return SocketTransport(self.socket(), timeout=self.timeout)

    # -- checks done with Python's ssl (OpenSSL) rather than the engine -----

    def _ssl_context(self, max_version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE      # we inspect the chain, not trust it
        if max_version is not None:
            ctx.maximum_version = max_version
        try:
            ctx.set_groups(_OPENSSL_GROUPS)
        except (AttributeError, ssl.SSLError):
            pass
        return ctx

    def fetch_chain_pem(self) -> bytes:
        """The certificate chain the server sends, as PEM."""
        ctx = self._ssl_context()
        with self.socket() as sock:
            with ctx.wrap_socket(sock, server_hostname=self.server_name) as tls:
                chain = tls.get_unverified_chain() or []
        pem = b''
        for cert in chain:
            # DER bytes on Python 3.15+; Certificate objects on 3.13-3.14.
            if isinstance(cert, bytes):
                pem += ssl.DER_cert_to_PEM_cert(cert).encode()
            else:
                data = cert.public_bytes(ssl.ENCODING_PEM)
                pem += data.encode() if isinstance(data, str) else data
        return pem

    def tls12_result(self) -> ProbeTestResult:
        """Does the endpoint still complete a TLS 1.2 handshake?

        Accepting TLS 1.2 is flagged, not failed: it is common and often
        deliberate, but it is a path to classical-only key exchange.
        """
        ctx = self._ssl_context(max_version=ssl.TLSVersion.TLSv1_2)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        accepted, error = False, None
        try:
            sock = self.socket()
        except OSError as e:
            # Not a refusal of TLS 1.2: we never reached the server.
            return ProbeTestResult(
                test_name='tls12_fallback', passed=False,
                detail='Could not connect to test TLS 1.2',
                negotiated_group=None, server_sigalg=None,
                client_to_server_bytes=0, server_to_client_bytes=0,
                error=str(e), metadata={'tls12_accepted': None},
                evidence=[f'connect: {e}'],
            )
        cipher = None
        try:
            with sock, ctx.wrap_socket(sock, server_hostname=self.server_name) as tls:
                accepted = tls.version() == 'TLSv1.2'
                cipher = (tls.cipher() or (None,))[0]
        except (ssl.SSLError, OSError) as e:
            error = str(e)
        evidence = ['sent:   ClientHello offering TLS 1.2 only (via Python ssl / OpenSSL)']
        if accepted:
            evidence.append(f'server: completed a TLS 1.2 handshake ({cipher})')
        else:
            evidence.append(f'server: refused: {error}')
        return ProbeTestResult(
            test_name='tls12_fallback',
            passed=None if accepted else True,
            detail=(
                'Endpoint accepts TLS 1.2 (classical key exchange only on that path)'
                if accepted else 'TLS 1.2 refused; TLS 1.3 only'
            ),
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=None,
            metadata={'tls12_accepted': accepted, 'tls12_error': error},
            evidence=evidence,
        )
