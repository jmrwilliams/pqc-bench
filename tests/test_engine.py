"""Integration tests for the adversarial TLS 1.3 protocol engine.

These tests run the engine against OpenSSL via MemoryBIO, verifying
that the custom TLS stack can complete handshakes with a conformant
peer and that adversarial mutations produce expected failures.
"""

from __future__ import annotations

import os
import ssl
import tempfile
from pathlib import Path

import pytest

from pqc_bench.engine.handshake import Handshake, HandshakeResult
from pqc_bench.engine.scope import ScopeConfig, ScopeError
from pqc_bench.engine.transport import MemoryBIOTransport, TCPTransport
from pqc_bench.tls.certs import ecdsa_chain, mldsa65_chain


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _make_openssl_server(chain, group: str):
    """Create an OpenSSL TLS 1.3 server SSLObject backed by MemoryBIOs."""
    tmp = Path(tempfile.mkdtemp(prefix="pqctest_"))
    try:
        chain_file = tmp / "chain.pem"
        key_file = tmp / "key.pem"
        chain_file.write_bytes(chain.chain_pem)
        key_file.write_bytes(chain.leaf_key_pem)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(chain_file), str(key_file))
        ctx.set_groups(group)
        ctx.num_tickets = 0
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    s_in = ssl.MemoryBIO()
    s_out = ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(s_in, s_out, server_side=True)
    return ssl_obj, s_in, s_out


def _make_openssl_client(chain, group: str):
    """Create an OpenSSL TLS 1.3 client SSLObject backed by MemoryBIOs."""
    tmp = Path(tempfile.mkdtemp(prefix="pqctest_"))
    try:
        ca_file = tmp / "ca.pem"
        ca_file.write_bytes(chain.ca_cert_pem)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(str(ca_file))
        ctx.set_groups(group)
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    c_in = ssl.MemoryBIO()
    c_out = ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(c_in, c_out, server_side=False, server_hostname='localhost')
    return ssl_obj, c_in, c_out


def _make_pump(ssl_obj):
    """Return a callable that drives one do_handshake step."""
    def pump():
        try:
            ssl_obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
    return pump


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

def test_x25519mlkem768_client_handshake():
    """Engine as client completes a hybrid PQ handshake against OpenSSL."""
    chain = ecdsa_chain()
    server_obj, s_in, s_out = _make_openssl_server(chain, 'X25519MLKEM768')

    transport = MemoryBIOTransport(
        peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(server_obj),
    )
    hs = Handshake(
        transport=transport, role='client', groups=['X25519MLKEM768'],
    )
    result = hs.execute()

    assert result.success is True, f"Handshake failed: {result.error}"
    assert result.error is None


def test_x25519mlkem768_server_handshake():
    """Engine as server completes a hybrid PQ handshake against OpenSSL."""
    chain = ecdsa_chain()
    client_obj, c_in, c_out = _make_openssl_client(chain, 'X25519MLKEM768')

    transport = MemoryBIOTransport(
        peer_in=c_in, peer_out=c_out, pump_fn=_make_pump(client_obj),
    )
    hs = Handshake(
        transport=transport, role='server', groups=['X25519MLKEM768'],
        cert_chain=chain,
    )
    result = hs.execute()

    assert result.success is True, f"Handshake failed: {result.error}"


def test_reads_negotiated_group_and_sigalg():
    """Engine reports the negotiated group and server signature algorithm."""
    chain = ecdsa_chain()
    server_obj, s_in, s_out = _make_openssl_server(chain, 'X25519MLKEM768')

    transport = MemoryBIOTransport(
        peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(server_obj),
    )
    hs = Handshake(
        transport=transport, role='client', groups=['X25519MLKEM768'],
    )
    result = hs.execute()

    assert result.success is True, f"Handshake failed: {result.error}"
    assert result.negotiated_group == 'X25519MLKEM768'
    assert result.server_sigalg is not None
    # OpenSSL may return various formats; match on 'ecdsa' or the numeric code
    assert 'ecdsa' in result.server_sigalg.lower() or '0x0403' in result.server_sigalg


def test_split_clienthello():
    """Engine splits a ClientHello at a boundary and OpenSSL still completes."""
    chain = ecdsa_chain()
    server_obj, s_in, s_out = _make_openssl_server(chain, 'X25519MLKEM768')

    transport = MemoryBIOTransport(
        peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(server_obj),
    )
    hs = Handshake(
        transport=transport, role='client', groups=['X25519MLKEM768'],
        split_client_hello=100,
    )
    result = hs.execute()

    assert result.success is True, f"Split ClientHello handshake failed: {result.error}"


def test_scope_refuses_non_allowlisted():
    """TCPTransport raises ScopeError for a host outside the allow list."""
    tmp = tempfile.NamedTemporaryFile(
        mode='w', suffix='.yaml', delete=False,
    )
    try:
        tmp.write('version: 1\nallow:\n  - 192.168.99.0/24\n')
        tmp.close()

        scope = ScopeConfig.from_file(tmp.name)
        transport = TCPTransport(scope=scope)

        with pytest.raises(ScopeError) as exc_info:
            transport.connect('10.0.0.1', 443)

        assert '10.0.0.1' in str(exc_info.value)
    finally:
        os.unlink(tmp.name)


def test_mutated_key_share_wrong_length():
    """A truncated key share causes the handshake to fail."""
    chain = ecdsa_chain()
    server_obj, s_in, s_out = _make_openssl_server(chain, 'X25519MLKEM768')

    transport = MemoryBIOTransport(
        peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(server_obj),
    )
    hs = Handshake(
        transport=transport, role='client', groups=['X25519MLKEM768'],
        mutators={'key_share': lambda ks: ks[:10]},
    )
    result = hs.execute()

    assert result.success is False


def test_mutated_mlkem_ciphertext_flipped_byte():
    """Flipping a byte in the ML-KEM ciphertext causes decapsulation failure."""
    chain = ecdsa_chain()
    client_obj, c_in, c_out = _make_openssl_client(chain, 'X25519MLKEM768')

    transport = MemoryBIOTransport(
        peer_in=c_in, peer_out=c_out, pump_fn=_make_pump(client_obj),
    )
    hs = Handshake(
        transport=transport, role='server', groups=['X25519MLKEM768'],
        cert_chain=chain,
        mutators={'ciphertext': lambda ct: bytes([ct[0] ^ 0x01]) + ct[1:]},
    )
    result = hs.execute()

    assert result.success is False


# ---------------------------------------------------------------------------
# Interoperability with OpenSSL for every group the engine speaks.
#
# Regression: SecP256r1MLKEM768 and SecP384r1MLKEM1024 once worked only
# engine-to-engine, because the engine used the X25519MLKEM768 layout
# (ML-KEM first) and the wrong code point.  RFC 10024 puts the ECDHE part
# first for the NIST-curve hybrids and assigns 0x11ED to SecP384r1MLKEM1024.
# A self-test cannot catch that; only a different implementation can.
# ---------------------------------------------------------------------------

ALL_ENGINE_GROUPS = [
    'X25519', 'secp256r1', 'secp384r1',
    'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024',
    'MLKEM768', 'MLKEM1024',
]


@pytest.mark.parametrize('group', ALL_ENGINE_GROUPS)
def test_engine_client_interoperates_with_openssl_server(group):
    chain = ecdsa_chain()
    server_obj, s_in, s_out = _make_openssl_server(chain, group)
    transport = MemoryBIOTransport(
        peer_in=s_in, peer_out=s_out, pump_fn=_make_pump(server_obj),
    )
    result = Handshake(transport=transport, role='client', groups=[group]).execute()
    assert result.success is True, f'{group}: {result.error}'
    assert result.negotiated_group == group


@pytest.mark.parametrize('group', ALL_ENGINE_GROUPS)
def test_engine_server_interoperates_with_openssl_client(group):
    chain = ecdsa_chain()
    client_obj, c_in, c_out = _make_openssl_client(chain, group)
    transport = MemoryBIOTransport(
        peer_in=c_in, peer_out=c_out, pump_fn=_make_pump(client_obj),
    )
    result = Handshake(
        transport=transport, role='server', groups=[group], cert_chain=chain,
    ).execute()
    assert result.success is True, f'{group}: {result.error}'
    assert result.negotiated_group == group


def test_group_code_points_match_rfc_10024():
    from pqc_bench.engine.extensions import GROUP_IDS
    assert GROUP_IDS['SecP256r1MLKEM768'] == 0x11EB   # 4587
    assert GROUP_IDS['X25519MLKEM768'] == 0x11EC      # 4588
    assert GROUP_IDS['SecP384r1MLKEM1024'] == 0x11ED  # 4589


def test_hybrid_secret_order_follows_rfc_10024():
    from pqc_bench.engine.crypto import compute_hybrid_shared_secret
    m, e = b'M' * 32, b'E' * 32
    assert compute_hybrid_shared_secret(m, e) == m + e                     # X25519MLKEM768
    assert compute_hybrid_shared_secret(m, e, ecdhe_first=True) == e + m   # NIST hybrids
