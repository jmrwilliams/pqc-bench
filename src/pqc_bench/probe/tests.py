"""All 8 probe tests for TLS capability detection.

Each function returns a ProbeTestResult. Test functions accept either
a make_server callable (for engine-based tests) or just a CertChain
(for tests that use Python ssl directly).
"""

from __future__ import annotations

import ssl
import shutil
import tempfile
from pathlib import Path
from typing import Callable

from pqc_bench.engine.extensions import OPENSSL_GROUP_NAMES
from pqc_bench.engine.handshake import Handshake
from pqc_bench.engine.transport import MemoryBIOTransport
from pqc_bench.probe import ALL_GROUPS, ProbeTestResult
from pqc_bench.probe.lab import make_lab_server, _make_pump
from pqc_bench.tls.certs import CertChain

# TCP initial congestion window (RFC 6928)
INITIAL_CWND_BYTES = 14_480


# ---------------------------------------------------------------------------
# (a) Group negotiation sweep
# ---------------------------------------------------------------------------

def test_group_negotiation_sweep(
    make_server_fn: Callable,
    chain: CertChain,
) -> ProbeTestResult:
    """Iterate ALL_GROUPS and test which ones OpenSSL can negotiate."""
    supported: list[str] = []
    unsupported: list[str] = []

    for group in ALL_GROUPS:
        try:
            ossl_name = OPENSSL_GROUP_NAMES.get(group, group)
            ssl_obj, s_in, s_out = make_server_fn(ossl_name)
            transport = MemoryBIOTransport(
                peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(ssl_obj),
            )
            hs = Handshake(
                transport=transport, role='client', groups=[group],
            )
            result = hs.execute()
            if result.success:
                supported.append(group)
            else:
                unsupported.append(group)
        except Exception:
            unsupported.append(group)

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
        },
    )


# ---------------------------------------------------------------------------
# (b) HelloRetryRequest detection
# ---------------------------------------------------------------------------

def test_hrr(
    make_server_fn: Callable,
    chain: CertChain,
) -> ProbeTestResult:
    """Test whether the server sends HRR when preferred group has no key share."""
    try:
        ssl_obj, s_in, s_out = make_server_fn('X25519MLKEM768:X25519')
        transport = MemoryBIOTransport(
            peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(ssl_obj),
        )
        hs = Handshake(
            transport=transport,
            role='client',
            groups=['X25519MLKEM768', 'X25519'],
            key_share_groups=['X25519'],
        )
        result = hs.execute()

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
        elif result.success:
            return ProbeTestResult(
                test_name='hrr',
                passed=True,
                detail=(
                    f'Server accepted {result.negotiated_group} without HRR '
                    f'(openssl#34325)'
                ),
                negotiated_group=result.negotiated_group,
                server_sigalg=result.server_sigalg,
                client_to_server_bytes=result.client_to_server_bytes,
                server_to_client_bytes=result.server_to_client_bytes,
                error=None,
                metadata={'hrr_detected': False},
            )
        else:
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
        return ProbeTestResult(
            test_name='hrr', passed=False, detail=str(e),
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=str(e),
        )


# ---------------------------------------------------------------------------
# (c) Split ClientHello
# ---------------------------------------------------------------------------

def test_split_clienthello(
    make_server_fn: Callable,
    chain: CertChain,
) -> ProbeTestResult:
    """Test that a split + padded ClientHello still completes."""
    try:
        ssl_obj, s_in, s_out = make_server_fn('X25519MLKEM768')
        transport = MemoryBIOTransport(
            peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(ssl_obj),
        )
        hs = Handshake(
            transport=transport,
            role='client',
            groups=['X25519MLKEM768'],
            split_client_hello=100,
            padding=512,
        )
        result = hs.execute()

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
        return ProbeTestResult(
            test_name='split_clienthello', passed=False, detail=str(e),
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=str(e),
        )


# ---------------------------------------------------------------------------
# (d) Modulus check (invalid ML-KEM encapsulation key)
# ---------------------------------------------------------------------------

def test_modulus_check(
    make_server_fn: Callable,
    chain: CertChain,
) -> ProbeTestResult:
    """Test that the server rejects an ML-KEM key with coefficient >= q."""
    try:
        from pqc_bench.mlkem.encoding import byte_decode, byte_encode
        from pqc_bench.mlkem.kem import MLKEM768, keygen as mlkem_keygen

        # Construct invalid encapsulation key
        ek, _dk = mlkem_keygen(MLKEM768)
        coeffs = byte_decode(12, ek[:384])
        coeffs[0] = 3329  # >= q, invalid
        modified_chunk = byte_encode(12, coeffs)
        invalid_ek = modified_chunk + ek[384:]

        ssl_obj, s_in, s_out = make_server_fn('MLKEM768')
        transport = MemoryBIOTransport(
            peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(ssl_obj),
        )
        hs = Handshake(
            transport=transport,
            role='client',
            groups=['MLKEM768'],
            mutators={'key_share': lambda ks: invalid_ek},
        )
        result = hs.execute()

        rejected = not result.success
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
            metadata={'server_rejected': rejected},
        )
    except Exception as e:
        return ProbeTestResult(
            test_name='modulus_check', passed=False, detail=str(e),
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=str(e),
        )


# ---------------------------------------------------------------------------
# (e) Wrong-length key share
# ---------------------------------------------------------------------------

def test_wrong_length(
    make_server_fn: Callable,
    chain: CertChain,
) -> ProbeTestResult:
    """Test that the server rejects truncated / all-zero key shares."""
    try:
        # Sub-test 1: truncated hybrid key share
        ssl_obj, s_in, s_out = make_server_fn('X25519MLKEM768')
        transport = MemoryBIOTransport(
            peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(ssl_obj),
        )
        hs = Handshake(
            transport=transport,
            role='client',
            groups=['X25519MLKEM768'],
            mutators={'key_share': lambda ks: ks[:10]},
        )
        r1 = hs.execute()

        # Sub-test 2: all-zero X25519 public key
        ssl_obj2, s_in2, s_out2 = make_server_fn('X25519')
        transport2 = MemoryBIOTransport(
            peer_in=s_in2, peer_out=s_out2, pump_fn=_make_pump(ssl_obj2),
        )
        hs2 = Handshake(
            transport=transport2,
            role='client',
            groups=['X25519'],
            mutators={'key_share': lambda ks: b'\x00' * 32},
        )
        r2 = hs2.execute()

        both_failed = not r1.success and not r2.success
        return ProbeTestResult(
            test_name='wrong_length',
            passed=both_failed,
            detail=(
                f'Truncated: {"rejected" if not r1.success else "accepted"}, '
                f'All-zero: {"rejected" if not r2.success else "accepted"}'
            ),
            negotiated_group=None,
            server_sigalg=None,
            client_to_server_bytes=0,
            server_to_client_bytes=0,
            error=None,
            metadata={
                'truncated_rejected': not r1.success,
                'allzero_rejected': not r2.success,
            },
        )
    except Exception as e:
        return ProbeTestResult(
            test_name='wrong_length', passed=False, detail=str(e),
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=str(e),
        )


# ---------------------------------------------------------------------------
# (f) P-256 CA detection
# ---------------------------------------------------------------------------

def test_p256_ca_detection(chain: CertChain) -> ProbeTestResult:
    """Detect P-256 keys in the certificate chain."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec

        p256_certs: list[str] = []
        pem = chain.chain_pem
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
        return ProbeTestResult(
            test_name='p256_ca_detection', passed=False, detail=str(e),
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=str(e),
        )


# ---------------------------------------------------------------------------
# (g) Flight size measurement
# ---------------------------------------------------------------------------

def test_flight_size(
    make_server_fn: Callable,
    chain: CertChain,
) -> ProbeTestResult:
    """Measure server-to-client bytes and check against CWND thresholds."""
    try:
        ssl_obj, s_in, s_out = make_server_fn('X25519MLKEM768')
        transport = MemoryBIOTransport(
            peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(ssl_obj),
        )
        hs = Handshake(
            transport=transport,
            role='client',
            groups=['X25519MLKEM768'],
        )
        result = hs.execute()

        c2s = result.client_to_server_bytes
        s2c = result.server_to_client_bytes
        quic_budget = 3 * c2s

        thresholds: list[str] = []
        if s2c > INITIAL_CWND_BYTES:
            thresholds.append('TCP initial CWND')
        if s2c > quic_budget:
            thresholds.append('QUIC 3x amplification')

        detail = f'S\u2192C: {s2c:,d} bytes, C\u2192S: {c2s:,d} bytes'
        if thresholds:
            detail += f' \u2014 exceeds {", ".join(thresholds)}'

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
                'server_to_client_bytes': s2c,
                'client_to_server_bytes': c2s,
                'initial_cwnd_bytes': INITIAL_CWND_BYTES,
                'quic_3x_budget': quic_budget,
                'exceeds_cwnd': s2c > INITIAL_CWND_BYTES,
                'exceeds_quic_3x': s2c > quic_budget,
            },
        )
    except Exception as e:
        return ProbeTestResult(
            test_name='flight_size', passed=False, detail=str(e),
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=str(e),
        )


# ---------------------------------------------------------------------------
# (h) TLS 1.2 fallback
# ---------------------------------------------------------------------------

def test_tls12_fallback(chain: CertChain) -> ProbeTestResult:
    """Test whether a TLS 1.2-only server accepts the connection."""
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
        return ProbeTestResult(
            test_name='tls12_fallback',
            passed=success,
            detail=(
                'TLS 1.2 handshake completed successfully'
                if success
                else 'TLS 1.2 handshake failed'
            ),
            negotiated_group=None,
            server_sigalg=None,
            client_to_server_bytes=0,
            server_to_client_bytes=0,
            error=None if success else 'Handshake incomplete',
            metadata={'tls_version': '1.2'},
        )
    except Exception as e:
        return ProbeTestResult(
            test_name='tls12_fallback', passed=False, detail=str(e),
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=str(e),
        )
