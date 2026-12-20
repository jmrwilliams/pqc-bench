"""All 8 probe tests for TLS capability detection.

The handshake tests take a *connect* callable: ``connect(server_groups)``
returns a fresh :class:`~pqc_bench.engine.transport.Transport` to the
server under test.

* In lab mode it builds an in-process OpenSSL server configured with
  ``server_groups`` (OpenSSL group names, or None for defaults).
* Against a live target the server's configuration is fixed, so
  ``server_groups`` is ignored and each call opens a new TCP connection.

A connect callable may carry a ``server_name`` attribute (the SNI to send;
None for none).  Tests that need a particular group take ``supported``, the
groups the sweep found; when a test's group isn't supported it is reported
as skipped rather than as a pass or a fail.  ``supported=None`` (lab mode)
means "assume everything".
"""

from __future__ import annotations

import ssl
import shutil
import tempfile
from pathlib import Path
from typing import Callable

from pqc_bench.engine.extensions import OPENSSL_GROUP_NAMES
from pqc_bench.engine.handshake import Handshake, HandshakeResult
from pqc_bench.probe import ALL_GROUPS, ProbeTestResult
from pqc_bench.tls.certs import CertChain

# TCP initial congestion window (RFC 6928)
INITIAL_CWND_BYTES = 14_480

# Groups carrying an ML-KEM share, in the order tests prefer them.
_MLKEM_GROUPS = [
    'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024',
    'MLKEM768', 'MLKEM1024',
]


def _handshake(connect: Callable, group: str, **kwargs) -> HandshakeResult:
    """One engine-client handshake over a fresh connection."""
    transport = connect(OPENSSL_GROUP_NAMES.get(group, group))
    try:
        return Handshake(
            transport=transport, role='client',
            server_name=getattr(connect, 'server_name', 'localhost'),
            **kwargs,
        ).execute()
    finally:
        transport.close()


def _still_serving(connect: Callable, group: str) -> bool:
    """After a malformed handshake, does the server still complete a valid one?

    A failed handshake only shows the server *rejected* the bad input if the
    server is still there.  A server that crashed, or a proxy in front of a
    dead backend that accepts TCP and closes, looks exactly like a rejection.
    """
    try:
        return _handshake(connect, group, groups=[group]).success
    except Exception:
        return False


_NOT_SERVING = (
    'the server stopped completing valid handshakes afterwards, so the '
    'failure may be a crash rather than a rejection'
)


def _pick(supported: list[str] | None, preferred: list[str]) -> str | None:
    if supported is None:
        return preferred[0]
    return next((g for g in preferred if g in supported), None)


def _skipped(name: str, why: str) -> ProbeTestResult:
    return ProbeTestResult(
        test_name=name, passed=None, detail=f'Skipped: {why}',
        negotiated_group=None, server_sigalg=None,
        client_to_server_bytes=0, server_to_client_bytes=0,
        error=None, metadata={'skipped': True},
    )


def _errored(name: str, e: Exception) -> ProbeTestResult:
    return ProbeTestResult(
        test_name=name, passed=False, detail=str(e),
        negotiated_group=None, server_sigalg=None,
        client_to_server_bytes=0, server_to_client_bytes=0,
        error=str(e),
    )


# ---------------------------------------------------------------------------
# (a) Group negotiation sweep
# ---------------------------------------------------------------------------

def test_group_negotiation_sweep(
    connect: Callable,
    chain: CertChain | None = None,
) -> ProbeTestResult:
    """Offer each group on its own and record which ones the server completes."""
    supported: list[str] = []
    unsupported: list[str] = []
    connect_errors: list[str] = []

    for group in ALL_GROUPS:
        try:
            result = _handshake(connect, group, groups=[group])
        except OSError as e:          # could not even open the connection
            unsupported.append(group)
            connect_errors.append(str(e))
            continue
        except Exception:
            unsupported.append(group)
            continue
        (supported if result.success else unsupported).append(group)

    return ProbeTestResult(
        test_name='group_negotiation',
        passed=len(supported) > 0,
        detail=f'{len(supported)}/{len(ALL_GROUPS)} groups negotiated successfully',
        negotiated_group=None,
        server_sigalg=None,
        client_to_server_bytes=0,
        server_to_client_bytes=0,
        error=None,
        metadata={
            'supported_groups': supported,
            'unsupported_groups': unsupported,
            'connect_errors': connect_errors,
        },
    )


# ---------------------------------------------------------------------------
# (b) HelloRetryRequest detection
# ---------------------------------------------------------------------------

def test_hrr(
    connect: Callable,
    chain: CertChain | None = None,
    *,
    supported: list[str] | None = None,
) -> ProbeTestResult:
    """Offer X25519MLKEM768 first but send only an X25519 key share.

    A server that prefers the hybrid should ask for its key share with a
    HelloRetryRequest; one that takes X25519 straight away has settled for
    classical key exchange.
    """
    if supported is not None and 'X25519MLKEM768' not in supported:
        return _skipped('hrr', 'server does not negotiate X25519MLKEM768')
    try:
        # In lab mode the server is configured to prefer the hybrid.
        transport_groups = 'X25519MLKEM768:X25519'
        transport = connect(transport_groups)
        try:
            result = Handshake(
                transport=transport, role='client',
                groups=['X25519MLKEM768', 'X25519'],
                key_share_groups=['X25519'],
                server_name=getattr(connect, 'server_name', 'localhost'),
            ).execute()
        finally:
            transport.close()

        if result.negotiated_group and result.negotiated_group.startswith('HRR:'):
            return ProbeTestResult(
                test_name='hrr',
                passed=True,
                detail=(
                    f'Server sent HelloRetryRequest for '
                    f'{result.negotiated_group[4:]}'
                ),
                negotiated_group=result.negotiated_group,
                server_sigalg=result.server_sigalg,
                client_to_server_bytes=result.client_to_server_bytes,
                server_to_client_bytes=result.server_to_client_bytes,
                error=None,
                metadata={'hrr_detected': True},
            )
        if result.success:
            # The server supports the hybrid but settled for classical
            # rather than asking for the hybrid key share: a silent
            # downgrade.  Flagged, not failed: it is legal TLS.
            return ProbeTestResult(
                test_name='hrr',
                passed=None,
                detail=(
                    f'Server accepted {result.negotiated_group} without asking '
                    f'for X25519MLKEM768: silent downgrade (see openssl#34325)'
                ),
                negotiated_group=result.negotiated_group,
                server_sigalg=result.server_sigalg,
                client_to_server_bytes=result.client_to_server_bytes,
                server_to_client_bytes=result.server_to_client_bytes,
                error=None,
                metadata={'hrr_detected': False},
            )
        return ProbeTestResult(
            test_name='hrr',
            passed=False,
            detail=f'Handshake failed: {result.error}',
            negotiated_group=None,
            server_sigalg=None,
            client_to_server_bytes=result.client_to_server_bytes,
            server_to_client_bytes=result.server_to_client_bytes,
            error=result.error,
        )
    except Exception as e:
        return _errored('hrr', e)


# ---------------------------------------------------------------------------
# (c) Split ClientHello
# ---------------------------------------------------------------------------

def test_split_clienthello(
    connect: Callable,
    chain: CertChain | None = None,
    *,
    supported: list[str] | None = None,
) -> ProbeTestResult:
    """Test that a split + padded ClientHello still completes."""
    group = _pick(supported, _MLKEM_GROUPS)
    if group is None:
        return _skipped('split_clienthello', 'server negotiates no ML-KEM group')
    try:
        result = _handshake(
            connect, group, groups=[group], split_client_hello=100, padding=512,
        )
        return ProbeTestResult(
            test_name='split_clienthello',
            passed=result.success,
            detail=(
                'Split + padded ClientHello completed'
                if result.success
                else f'Failed: {result.error}'
            ),
            negotiated_group=result.negotiated_group,
            server_sigalg=result.server_sigalg,
            client_to_server_bytes=result.client_to_server_bytes,
            server_to_client_bytes=result.server_to_client_bytes,
            error=None if result.success else result.error,
        )
    except Exception as e:
        return _errored('split_clienthello', e)


# ---------------------------------------------------------------------------
# (d) Modulus check (invalid ML-KEM encapsulation key)
# ---------------------------------------------------------------------------

def _with_invalid_ek(group: str, invalid_ek: bytes) -> Callable[[bytes], bytes]:
    """Replace the ML-KEM-768 part of *group*'s key share with *invalid_ek*."""
    if group == 'X25519MLKEM768':          # ML-KEM first, then X25519
        return lambda ks: invalid_ek + ks[len(invalid_ek):]
    if group == 'SecP256r1MLKEM768':       # ECDHE first (RFC 10024)
        return lambda ks: ks[:len(ks) - len(invalid_ek)] + invalid_ek
    return lambda ks: invalid_ek          # MLKEM768


def test_modulus_check(
    connect: Callable,
    chain: CertChain | None = None,
    *,
    supported: list[str] | None = None,
) -> ProbeTestResult:
    """Test that the server rejects an ML-KEM key with coefficient >= q."""
    group = _pick(supported, ['MLKEM768', 'X25519MLKEM768', 'SecP256r1MLKEM768'])
    if group is None:
        return _skipped('modulus_check', 'server negotiates no ML-KEM-768 group')
    try:
        from pqc_bench.mlkem.encoding import byte_decode, byte_encode
        from pqc_bench.mlkem.kem import MLKEM768, keygen as mlkem_keygen

        # Construct invalid encapsulation key
        ek, _dk = mlkem_keygen(MLKEM768)
        coeffs = byte_decode(12, ek[:384])
        coeffs[0] = 3329  # >= q, invalid
        invalid_ek = byte_encode(12, coeffs) + ek[384:]

        result = _handshake(
            connect, group, groups=[group],
            mutators={'key_share': _with_invalid_ek(group, invalid_ek)},
        )

        rejected = not result.success
        if rejected and not _still_serving(connect, group):
            return ProbeTestResult(
                test_name='modulus_check', passed=False,
                detail=f'Inconclusive: invalid ML-KEM key failed, but {_NOT_SERVING}',
                negotiated_group=None, server_sigalg=None,
                client_to_server_bytes=result.client_to_server_bytes,
                server_to_client_bytes=result.server_to_client_bytes,
                error=result.error,
                metadata={'server_rejected': None, 'group': group, 'server_error': result.error},
            )
        return ProbeTestResult(
            test_name='modulus_check',
            passed=rejected,
            detail=(
                'Server correctly rejected invalid ML-KEM key '
                '(coefficient >= q)'
                if rejected
                else 'Server accepted invalid ML-KEM key (unexpected)'
            ),
            negotiated_group=result.negotiated_group,
            server_sigalg=result.server_sigalg,
            client_to_server_bytes=result.client_to_server_bytes,
            server_to_client_bytes=result.server_to_client_bytes,
            error=None,
            metadata={'server_rejected': rejected, 'group': group,
                      'server_error': result.error},
        )
    except Exception as e:
        return _errored('modulus_check', e)


# ---------------------------------------------------------------------------
# (e) Wrong-length key share
# ---------------------------------------------------------------------------

def test_wrong_length(
    connect: Callable,
    chain: CertChain | None = None,
    *,
    supported: list[str] | None = None,
) -> ProbeTestResult:
    """Test that the server rejects truncated / all-zero key shares."""
    hybrid = _pick(supported, _MLKEM_GROUPS)
    x25519 = _pick(supported, ['X25519'])
    if hybrid is None and x25519 is None:
        return _skipped('wrong_length', 'server negotiates neither ML-KEM nor X25519')
    try:
        parts: list[str] = []
        metadata: dict = {}
        results: list[bool] = []

        inconclusive = False

        def subtest(label: str, key: str, group: str, mutate) -> None:
            nonlocal inconclusive
            r = _handshake(connect, group, groups=[group],
                           mutators={'key_share': mutate})
            if not r.success and not _still_serving(connect, group):
                inconclusive = True
                metadata[key] = None
                parts.append(f'{label}: inconclusive')
                return
            metadata[key] = not r.success
            results.append(not r.success)
            parts.append(f'{label}: {"rejected" if not r.success else "accepted"}')

        if hybrid is not None:
            subtest('Truncated', 'truncated_rejected', hybrid, lambda ks: ks[:10])
        if x25519 is not None:
            subtest('All-zero', 'allzero_rejected', 'X25519', lambda ks: b'\x00' * 32)

        detail = ', '.join(parts)
        if inconclusive:
            detail += f' ({_NOT_SERVING})'
        return ProbeTestResult(
            test_name='wrong_length',
            passed=bool(results) and all(results) and not inconclusive,
            detail=detail,
            negotiated_group=None,
            server_sigalg=None,
            client_to_server_bytes=0,
            server_to_client_bytes=0,
            error=None,
            metadata=metadata,
        )
    except Exception as e:
        return _errored('wrong_length', e)


# ---------------------------------------------------------------------------
# (f) P-256 CA detection
# ---------------------------------------------------------------------------

def test_p256_ca_detection(chain: CertChain | bytes) -> ProbeTestResult:
    """Detect P-256 keys in a certificate chain (a CertChain or PEM bytes)."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec

        p256_certs: list[str] = []
        pem = chain if isinstance(chain, bytes) else chain.chain_pem
        begin = b'-----BEGIN CERTIFICATE-----'
        end_marker = b'-----END CERTIFICATE-----'
        cert_index = 0
        while begin in pem:
            start = pem.index(begin)
            stop = pem.index(end_marker, start) + len(end_marker)
            cert = x509.load_pem_x509_certificate(pem[start:stop])
            pub = cert.public_key()
            if (
                isinstance(pub, ec.EllipticCurvePublicKey)
                and isinstance(pub.curve, ec.SECP256R1)
            ):
                subject = cert.subject.rfc4514_string()
                p256_certs.append(f'cert[{cert_index}] ({subject})')
            pem = pem[stop:]
            cert_index += 1

        has_p256 = len(p256_certs) > 0
        return ProbeTestResult(
            test_name='p256_ca_detection',
            passed=None,  # Detection / flag, not pass/fail
            detail=(
                f'P-256 keys detected in {len(p256_certs)} certificate(s)'
                if has_p256
                else 'No P-256 CA keys detected'
            ),
            negotiated_group=None,
            server_sigalg=None,
            client_to_server_bytes=0,
            server_to_client_bytes=0,
            error=None,
            metadata={'p256_certs': p256_certs},
        )
    except Exception as e:
        return _errored('p256_ca_detection', e)


# ---------------------------------------------------------------------------
# (g) Flight size measurement
# ---------------------------------------------------------------------------

def test_flight_size(
    connect: Callable,
    chain: CertChain | None = None,
    *,
    supported: list[str] | None = None,
) -> ProbeTestResult:
    """Measure server-to-client bytes and check against CWND thresholds."""
    group = _pick(supported, _MLKEM_GROUPS)
    if group is None:
        return _skipped('flight_size', 'server negotiates no ML-KEM group')
    try:
        result = _handshake(connect, group, groups=[group])

        c2s = result.client_to_server_bytes
        s2c = result.server_to_client_bytes
        quic_budget = 3 * c2s

        thresholds: list[str] = []
        if s2c > INITIAL_CWND_BYTES:
            thresholds.append('TCP initial CWND')
        if s2c > quic_budget:
            thresholds.append('QUIC 3x amplification')

        detail = f'S\u2192C: {s2c:,d} bytes, C\u2192S: {c2s:,d} bytes'
        if supported is not None:
            detail += f' ({group})'
        if thresholds:
            detail += f' \u2014 exceeds {", ".join(thresholds)}'
        if not result.success:
            detail = f'Handshake failed ({result.error}); {detail}'

        return ProbeTestResult(
            test_name='flight_size',
            passed=result.success,
            detail=detail,
            negotiated_group=result.negotiated_group,
            server_sigalg=result.server_sigalg,
            client_to_server_bytes=c2s,
            server_to_client_bytes=s2c,
            error=None if result.success else result.error,
            metadata={
                'group': group,
                'server_to_client_bytes': s2c,
                'client_to_server_bytes': c2s,
                'initial_cwnd_bytes': INITIAL_CWND_BYTES,
                'quic_3x_budget': quic_budget,
                'exceeds_cwnd': s2c > INITIAL_CWND_BYTES,
                'exceeds_quic_3x': s2c > quic_budget,
            },
        )
    except Exception as e:
        return _errored('flight_size', e)


# ---------------------------------------------------------------------------
# (h) TLS 1.2 fallback
# ---------------------------------------------------------------------------

def test_tls12_fallback(chain: CertChain) -> ProbeTestResult:
    """Lab: check that a TLS 1.2-only server is detected as accepting TLS 1.2."""
    try:
        tmp = Path(tempfile.mkdtemp(prefix='pqcprobe_'))
        try:
            chain_file = tmp / 'chain.pem'
            key_file = tmp / 'key.pem'
            ca_file = tmp / 'ca.pem'
            chain_file.write_bytes(chain.chain_pem)
            key_file.write_bytes(chain.leaf_key_pem)
            ca_file.write_bytes(chain.ca_cert_pem)

            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            server_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            server_ctx.load_cert_chain(str(chain_file), str(key_file))

            client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            client_ctx.load_verify_locations(str(ca_file))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

        # MemoryBIO handshake using the shuttle pattern
        c_in = ssl.MemoryBIO()
        c_out = ssl.MemoryBIO()
        s_in = ssl.MemoryBIO()
        s_out = ssl.MemoryBIO()

        client = client_ctx.wrap_bio(
            c_in, c_out, server_side=False, server_hostname='localhost',
        )
        server = server_ctx.wrap_bio(s_in, s_out, server_side=True)

        client_done = server_done = False
        for _ in range(20):
            if not client_done:
                try:
                    client.do_handshake()
                    client_done = True
                except ssl.SSLWantReadError:
                    pass

            data = c_out.read()
            if data:
                s_in.write(data)

            if not server_done:
                try:
                    server.do_handshake()
                    server_done = True
                except ssl.SSLWantReadError:
                    pass

            data = s_out.read()
            if data:
                c_in.write(data)

            if client_done and server_done:
                break

        success = client_done and server_done
        # Same reading as a live target: accepting TLS 1.2 is flagged.
        return ProbeTestResult(
            test_name='tls12_fallback',
            passed=None if success else False,
            detail=(
                'Endpoint accepts TLS 1.2 (classical key exchange only on that path)'
                if success
                else 'TLS 1.2 handshake failed'
            ),
            negotiated_group=None,
            server_sigalg=None,
            client_to_server_bytes=0,
            server_to_client_bytes=0,
            error=None if success else 'Handshake incomplete',
            metadata={'tls_version': '1.2', 'tls12_accepted': success},
        )
    except Exception as e:
        return _errored('tls12_fallback', e)
