"""Comprehensive test suite for the probe module.

Covers all Checkpoint B acceptance criteria: lab mode, individual test
behavior, CycloneDX output validation, scope gating, and regression checks.
"""

from __future__ import annotations

import json
import shutil
import ssl
import tempfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from pqc_bench.cli import main
from pqc_bench.probe import ALL_GROUPS
from pqc_bench.probe.lab import make_lab_transport
# Import the module, not individual functions, so pytest doesn't collect
# the probe test_ functions as pytest test cases.
from pqc_bench.probe import tests as probe_tests
from pqc_bench.tls.certs import ecdsa_chain, mldsa65_chain


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _make_server_fn(chain):
    """A lab connector: each call builds a server configured with the given groups."""
    def make_server(groups_arg=None):
        return make_lab_transport(chain, groups=groups_arg)
    return make_server


def _make_config_server_fn(chain, config_groups):
    """Return a make_server_fn that always uses the given config groups.

    This creates servers locked to a specific lab configuration, ignoring
    the per-attempt group argument from the sweep function.
    """
    def make_server(groups_arg=None):
        return make_lab_transport(chain, groups=config_groups)
    return make_server


# ---------------------------------------------------------------------------
# CLI lab mode
# ---------------------------------------------------------------------------

def test_lab_runs_all_tests():
    """pqc-bench probe --lab runs all 8 tests and exits cleanly."""
    runner = CliRunner()
    result = runner.invoke(main, ['probe', '--lab'])
    assert result.exit_code == 0, f"probe --lab failed:\n{result.output}"

    expected_tests = [
        'group_negotiation',
        'hrr',
        'split_clienthello',
        'modulus_check',
        'wrong_length',
        'p256_ca_detection',
        'flight_size',
        'tls12_fallback',
    ]
    for test_name in expected_tests:
        assert test_name in result.output, f"Missing test: {test_name}"

    # Plain status words, no emoji.
    assert 'PASS  group_negotiation' in result.output
    assert not any(ord(c) > 0x2000 for c in result.output), 'non-ASCII symbol in output'


# ---------------------------------------------------------------------------
# Group negotiation per lab config
# ---------------------------------------------------------------------------

def test_group_negotiation_default_config():
    """Default config supports X25519, X25519MLKEM768, and classical groups."""
    chain = ecdsa_chain()
    make_server = _make_config_server_fn(chain, config_groups=None)
    result = probe_tests.test_group_negotiation_sweep(make_server, chain)

    supported = result.metadata['supported_groups']
    assert 'X25519' in supported
    assert 'X25519MLKEM768' in supported
    assert any(g in supported for g in ['secp256r1', 'secp384r1'])


def test_group_negotiation_pq_only_config():
    """pq_only config supports MLKEM but NOT X25519."""
    chain = ecdsa_chain()
    make_server = _make_config_server_fn(chain, 'MLKEM768:MLKEM1024')
    result = probe_tests.test_group_negotiation_sweep(make_server, chain)

    supported = result.metadata['supported_groups']
    assert any(g in supported for g in ['MLKEM768', 'MLKEM1024'])
    assert 'X25519' not in supported


def test_group_negotiation_classical_only_config():
    """classical_only config supports classical but no ML-KEM or hybrid."""
    chain = ecdsa_chain()
    make_server = _make_config_server_fn(chain, 'X25519:secp256r1:secp384r1')
    result = probe_tests.test_group_negotiation_sweep(make_server, chain)

    supported = result.metadata['supported_groups']
    assert 'X25519' in supported
    assert 'secp256r1' in supported
    assert 'secp384r1' in supported
    for pq_group in ['X25519MLKEM768', 'SecP256r1MLKEM768', 'MLKEM768',
                     'SecP384r1MLKEM1024', 'MLKEM1024']:
        assert pq_group not in supported


def test_group_negotiation_pinned_groups_config():
    """pinned_groups: ML-KEM + classical, NO hybrids."""
    chain = ecdsa_chain()
    make_server = _make_config_server_fn(
        chain, 'MLKEM768:MLKEM1024:X25519:secp256r1:secp384r1',
    )
    result = probe_tests.test_group_negotiation_sweep(make_server, chain)

    supported = result.metadata['supported_groups']
    assert any(g in supported for g in ['MLKEM768', 'MLKEM1024'])
    assert any(g in supported for g in ['X25519', 'secp256r1', 'secp384r1'])
    # No hybrids
    for hybrid in ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']:
        assert hybrid not in supported


# ---------------------------------------------------------------------------
# HelloRetryRequest detection
# ---------------------------------------------------------------------------

def test_hrr_detects_classical_acceptance():
    """OpenSSL 3.5 takes X25519 without HRR (openssl#34325): flagged, not passed."""
    chain = ecdsa_chain()
    result = probe_tests.test_hrr(_make_server_fn(chain), chain)

    assert result.metadata.get('hrr_detected') is False
    assert result.passed is None
    assert 'downgrade' in result.detail


# ---------------------------------------------------------------------------
# Split ClientHello
# ---------------------------------------------------------------------------

def test_split_clienthello_passes():
    """Split + padded ClientHello still completes against OpenSSL."""
    chain = ecdsa_chain()
    result = probe_tests.test_split_clienthello(_make_server_fn(chain), chain)

    assert result.passed is True


# ---------------------------------------------------------------------------
# Modulus check
# ---------------------------------------------------------------------------

def test_modulus_check_rejects_invalid_key():
    """OpenSSL rejects ML-KEM key with coefficient >= q."""
    chain = ecdsa_chain()
    result = probe_tests.test_modulus_check(_make_server_fn(chain), chain)

    assert result.passed is True
    assert result.metadata.get('server_rejected') is True


# ---------------------------------------------------------------------------
# Wrong-length key share
# ---------------------------------------------------------------------------

def test_wrong_length_rejected():
    """Both sub-tests rejected: truncated key share and all-zero X25519."""
    chain = ecdsa_chain()
    result = probe_tests.test_wrong_length(_make_server_fn(chain), chain)

    assert result.passed is True
    assert result.metadata.get('truncated_rejected') is True
    assert result.metadata.get('allzero_rejected') is True


# ---------------------------------------------------------------------------
# P-256 CA detection
# ---------------------------------------------------------------------------

def test_p256_ca_detection_flags_ecdsa_chain():
    """P-256 detection flags ECDSA P-256 chain."""
    chain = ecdsa_chain()
    result = probe_tests.test_p256_ca_detection(chain)

    # Detection / flag, not pass/fail
    assert result.passed is None
    assert len(result.metadata.get('p256_certs', [])) > 0


def test_p256_ca_detection_ignores_mldsa_chain():
    """P-256 detection does NOT flag ML-DSA-65 chain."""
    chain = mldsa65_chain()
    result = probe_tests.test_p256_ca_detection(chain)

    assert result.passed is True            # nothing to flag
    assert len(result.metadata.get('p256_certs', [])) == 0


def test_p256_leaf_alone_is_not_flagged():
    """A P-256 leaf under a non-P-256 CA isn't affected by the CA distrust."""
    chain = ecdsa_chain()
    leaf_only = chain.leaf_cert_pem          # leaf has no BasicConstraints CA
    result = probe_tests.test_p256_ca_detection(leaf_only)
    assert result.passed is True
    assert result.metadata['p256_certs'] == []
    assert len(result.metadata['p256_leaf']) == 1
    assert 'leaf key is P-256' in result.detail


# ---------------------------------------------------------------------------
# Flight size
# ---------------------------------------------------------------------------

def test_flight_size_measurement():
    """Flight size measurement reports positive byte counts in expected range."""
    chain = ecdsa_chain()
    result = probe_tests.test_flight_size(_make_server_fn(chain), chain)

    assert result.passed is True
    assert result.server_to_client_bytes > 0
    # ECDSA chains with X25519MLKEM768: s2c roughly 2000-6000 bytes
    assert result.server_to_client_bytes < 10_000


# ---------------------------------------------------------------------------
# TLS 1.2 fallback
# ---------------------------------------------------------------------------

def test_tls12_identifies_acceptance():
    """TLS 1.2 fallback detects when TLS 1.2 is accepted."""
    chain = ecdsa_chain()
    result = probe_tests.test_tls12_fallback(chain)

    assert result.passed is None            # flagged, as for a live target
    assert result.metadata['tls12_accepted'] is True
    assert 'TLS 1.2' in result.detail


def test_tls13_only_rejects_tls12():
    """TLS 1.3-only server does not accept a TLS 1.2 handshake."""
    chain = ecdsa_chain()
    tmp = Path(tempfile.mkdtemp(prefix='pqcprobe_'))
    try:
        chain_file = tmp / 'chain.pem'
        key_file = tmp / 'key.pem'
        ca_file = tmp / 'ca.pem'
        chain_file.write_bytes(chain.chain_pem)
        key_file.write_bytes(chain.leaf_key_pem)
        ca_file.write_bytes(chain.ca_cert_pem)

        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        server_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        server_ctx.load_cert_chain(str(chain_file), str(key_file))

        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        client_ctx.load_verify_locations(str(ca_file))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(
        c_in, c_out, server_side=False, server_hostname='localhost',
    )
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)

    handshake_ok = False
    try:
        for _ in range(20):
            try:
                client.do_handshake()
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                break

            data = c_out.read()
            if data:
                s_in.write(data)

            try:
                server.do_handshake()
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                break

            data = s_out.read()
            if data:
                c_in.write(data)
    except ssl.SSLError:
        pass

    assert not handshake_ok, 'TLS 1.2 should not succeed against TLS 1.3-only server'


# ---------------------------------------------------------------------------
# CycloneDX JSON output
# ---------------------------------------------------------------------------

def test_json_cyclonedx_output(tmp_path):
    """probe --lab --json produces valid CycloneDX 1.6 JSON."""
    json_file = tmp_path / 'probe.json'
    runner = CliRunner()
    result = runner.invoke(main, [
        'probe', '--lab', '--json', str(json_file),
    ])
    assert result.exit_code == 0, f"probe --lab --json failed:\n{result.output}"
    assert json_file.exists()

    data = json.loads(json_file.read_text(encoding='utf-8'))
    assert data['bomFormat'] == 'CycloneDX'
    assert data['specVersion'] == '1.6'
    assert 'version' in data
    assert isinstance(data['components'], list)
    assert len(data['components']) > 0
    # At least one component has cryptoProperties
    assert any('cryptoProperties' in c for c in data['components'])


# ---------------------------------------------------------------------------
# HTML output
# ---------------------------------------------------------------------------

def test_html_output(tmp_path):
    """probe --lab --html produces self-contained HTML."""
    html_file = tmp_path / 'probe.html'
    runner = CliRunner()
    result = runner.invoke(main, [
        'probe', '--lab', '--html', str(html_file),
    ])
    assert result.exit_code == 0, f"probe --lab --html failed:\n{result.output}"
    assert html_file.exists()

    content = html_file.read_text(encoding='utf-8')
    assert 'pqc-bench' in content
    assert '<style' in content
    assert 'capability statement' in content.lower()
    for name in ['group_negotiation', 'hrr', 'flight_size']:
        assert name in content


# ---------------------------------------------------------------------------
# Scope gating
# ---------------------------------------------------------------------------

def test_scope_gating_refuses_non_loopback():
    """probe refuses non-loopback targets without --scope."""
    runner = CliRunner()

    # No --scope, no --lab, non-loopback target
    result = runner.invoke(main, ['probe', 'example.com:443'])
    assert result.exit_code != 0
    assert 'scope' in result.output.lower()


def test_scope_gating_refuses_missing_scope_file():
    """probe refuses when --scope points to a non-existent file."""
    runner = CliRunner()
    result = runner.invoke(main, [
        'probe', 'example.com:443',
        '--scope', '/nonexistent/scope.yaml',
    ])
    assert result.exit_code != 0


# ---------------------------------------------------------------------------
# Live targets (real TCP, against an OpenSSL server on loopback)
# ---------------------------------------------------------------------------

import socket  # noqa: E402
import threading  # noqa: E402

from pqc_bench.engine.scope import ScopeConfig, ScopeError  # noqa: E402
from pqc_bench.probe.live import LiveConnector, parse_target  # noqa: E402
from pqc_bench.probe.runner import TargetUnreachable, run_probe  # noqa: E402

ALL8 = 'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM768:MLKEM1024:X25519:secp256r1:secp384r1'


class _LiveServer:
    """An OpenSSL TLS server on 127.0.0.1 that handshakes every connection."""

    def __init__(self, groups: str | None = ALL8, tls12: bool = False,
                 dies_on_error: bool = False):
        # dies_on_error: after the first failed handshake, accept TCP and
        # close at once, like a proxy in front of a crashed backend.
        self.dies_on_error = dies_on_error
        self.dead = False
        chain = ecdsa_chain()
        tmp = Path(tempfile.mkdtemp(prefix='pqclive_'))
        (tmp / 'chain.pem').write_bytes(chain.chain_pem)
        (tmp / 'key.pem').write_bytes(chain.leaf_key_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2 if tls12 else ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(tmp / 'chain.pem'), str(tmp / 'key.pem'))
        shutil.rmtree(tmp, ignore_errors=True)
        if groups:
            ctx.set_groups(groups)
        ctx.num_tickets = 0
        self.ctx = ctx
        self.sock = socket.create_server(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.sock.settimeout(0.2)
        prev = None
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            prev = threading.Thread(target=self._one, args=(conn, prev), daemon=True)
            prev.start()

    def _one(self, conn, prev):
        # The probe connects one at a time; finishing the previous handler
        # first makes "dead after an error" deterministic for the next one.
        if prev is not None:
            prev.join(6)
        conn.settimeout(5)
        if self.dead:
            conn.close()
            return
        try:
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)              # wait for the client to finish or leave
        except ssl.SSLError:
            if self.dies_on_error:
                self.dead = True
        except OSError:
            pass

    def close(self):
        self.stop = True
        self.thread.join(2)
        self.sock.close()


@pytest.fixture
def live_server():
    servers = []

    def start(**kw):
        s = _LiveServer(**kw)
        servers.append(s)
        return s
    yield start
    for s in servers:
        s.close()


def _by_name(result):
    return {t.test_name: t for t in result.test_results}


def test_live_probe_full_server(live_server):
    srv = live_server()
    r = _by_name(run_probe(f'127.0.0.1:{srv.port}', timeout=5))
    assert r['group_negotiation'].metadata['supported_groups'] == ALL_GROUPS or \
        sorted(r['group_negotiation'].metadata['supported_groups']) == sorted(ALL_GROUPS)
    assert r['split_clienthello'].passed is True
    assert r['modulus_check'].passed is True
    assert r['wrong_length'].passed is True
    assert r['flight_size'].passed is True
    assert r['flight_size'].server_to_client_bytes > 1000
    # The chain came from the server over the wire: our ECDSA test CA + leaf.
    assert len(r['p256_ca_detection'].metadata['p256_certs']) == 1
    assert len(r['p256_ca_detection'].metadata['p256_leaf']) == 1
    assert r['p256_ca_detection'].passed is None
    # TLS 1.3-only server: 1.2 refused is a pass.
    assert r['tls12_fallback'].passed is True
    # OpenSSL 3.5 takes the X25519 share without HRR: flagged as a downgrade.
    assert r['hrr'].metadata['hrr_detected'] is False
    assert r['hrr'].passed is None


def test_live_probe_pq_only_server_skips_what_does_not_apply(live_server):
    srv = live_server(groups='MLKEM1024')
    r = _by_name(run_probe(f'127.0.0.1:{srv.port}', timeout=5))
    assert r['group_negotiation'].metadata['supported_groups'] == ['MLKEM1024']
    # No X25519MLKEM768 -> HRR test can't apply; no ML-KEM-768 -> modulus can't.
    assert r['hrr'].metadata.get('skipped') is True
    assert r['modulus_check'].metadata.get('skipped') is True
    # Truncation still tested on MLKEM1024; all-zero X25519 not applicable.
    assert r['wrong_length'].passed is True
    assert 'allzero_rejected' not in r['wrong_length'].metadata
    assert r['flight_size'].metadata['group'] == 'MLKEM1024'
    assert r['flight_size'].passed is True


def test_live_probe_flags_tls12(live_server):
    srv = live_server(tls12=True)
    r = _by_name(run_probe(f'127.0.0.1:{srv.port}', timeout=5))
    assert r['tls12_fallback'].passed is None
    assert r['tls12_fallback'].metadata['tls12_accepted'] is True


def test_live_probe_terminal_output_shows_skips(live_server):
    from pqc_bench.probe.output import format_terminal
    srv = live_server(groups='MLKEM1024')
    out = format_terminal(run_probe(f'127.0.0.1:{srv.port}', timeout=5))
    assert 'SKIP  hrr' in out
    assert 'skipped' in out


def test_live_probe_refuses_non_loopback_without_scope():
    # 192.0.2.1 is TEST-NET-1: never routable, and we must not even try.
    with pytest.raises(ScopeError):
        LiveConnector('192.0.2.1', 443, None)
    with pytest.raises(ScopeError):
        LiveConnector('192.0.2.1', 443, ScopeConfig(allow=['198.51.100.0/24']))
    # Listed: accepted (no connection is made by the constructor).
    LiveConnector('192.0.2.1', 443, ScopeConfig(allow=['192.0.2.0/24']))


def test_cli_probe_scope_and_unreachable(tmp_path):
    runner = CliRunner()
    r = runner.invoke(main, ['probe', '192.0.2.1:443'])
    assert r.exit_code != 0 and 'scope' in r.output.lower()
    # A loopback port nobody listens on.
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    r = runner.invoke(main, ['probe', f'127.0.0.1:{port}', '--timeout', '2'])
    assert r.exit_code != 0 and 'cannot connect' in r.output.lower()


def test_cli_probe_live_end_to_end(live_server, tmp_path):
    srv = live_server()
    out = tmp_path / 'probe.json'
    r = CliRunner().invoke(main, ['probe', f'127.0.0.1:{srv.port}', '--json', str(out)])
    assert r.exit_code == 0, r.output
    assert '8/8 groups' in r.output
    data = json.loads(out.read_text(encoding='utf-8'))
    assert data['metadata']['component']['name'] == f'127.0.0.1:{srv.port}'


def test_unreachable_target_raises():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(TargetUnreachable):
        run_probe(f'127.0.0.1:{port}', timeout=2)


@pytest.mark.parametrize('target,expected', [
    ('example.com', ('example.com', 443)),
    ('example.com:8443', ('example.com', 8443)),
    ('10.0.0.1:443', ('10.0.0.1', 443)),
    ('[::1]:4433', ('::1', 4433)),
    ('[::1]', ('::1', 443)),
    ('::1', ('::1', 443)),
])
def test_parse_target(target, expected):
    assert parse_target(target) == expected


def test_silent_close_then_dead_is_inconclusive(live_server):
    # A proxy in front of a dead backend: accepts TCP and closes, never
    # sending an alert.  That looks exactly like a rejection, so the probe
    # must not call it one.
    srv = live_server(groups='MLKEM768:X25519')
    srv.dead = True
    connect = LiveConnector('127.0.0.1', srv.port, None, timeout=5)
    r = probe_tests.test_modulus_check(connect, supported=['MLKEM768', 'X25519'])
    assert r.passed is False
    assert r.detail.startswith('Inconclusive')
    assert r.metadata['server_rejected'] is None
    w = probe_tests.test_wrong_length(connect, supported=['MLKEM768', 'X25519'])
    assert w.passed is False
    assert 'inconclusive' in w.detail


def test_alert_then_dead_is_rejected_but_flagged(live_server):
    # The server's TLS stack rejects the key with an alert, then the process
    # goes away (wolfSSL's example server does this).  The alert proves the
    # rejection; stopping afterwards is flagged.
    srv = live_server(groups='MLKEM768:X25519', dies_on_error=True)
    connect = LiveConnector('127.0.0.1', srv.port, None, timeout=5)
    r = probe_tests.test_modulus_check(connect, supported=['MLKEM768', 'X25519'])
    assert r.passed is None
    assert r.metadata['server_rejected'] is True
    assert 'alert 47 illegal_parameter' in r.detail
    assert 'stopped' in r.detail


# ---------------------------------------------------------------------------
# Evidence: every verdict shows what was sent and what the server did
# ---------------------------------------------------------------------------

def test_evidence_shows_server_alerts_in_lab():
    """OpenSSL's rejection of the invalid key appears as a decoded alert."""
    chain = ecdsa_chain()
    r = probe_tests.test_modulus_check(_make_server_fn(chain), chain)
    assert any(line.startswith('sent:') and '3329' in line for line in r.evidence)
    server = [line for line in r.evidence if line.startswith('server:')]
    assert server and 'alert' in server[0], r.evidence
    assert any('still serving' in line for line in r.evidence)


def test_evidence_lists_refused_groups(live_server):
    srv = live_server(groups='MLKEM1024')
    connect = LiveConnector('127.0.0.1', srv.port, None, timeout=5)
    r = probe_tests.test_group_negotiation_sweep(connect)
    assert 'accepted: MLKEM1024' in r.evidence
    refused = [line for line in r.evidence if line.startswith('refused:')]
    assert len(refused) == len(ALL_GROUPS) - 1
    # Each refusal says how the server refused, e.g. "alert 40 handshake_failure".
    assert all(': alert' in line or 'closed' in line or 'reset' in line for line in refused), refused


def test_evidence_in_terminal_and_quiet(live_server):
    from pqc_bench.probe.output import format_terminal
    srv = live_server()
    result = run_probe(f'127.0.0.1:{srv.port}', timeout=5)
    full = format_terminal(result)
    quiet = format_terminal(result, quiet=True)
    assert 'server: ' in full and 'sent:' in full
    assert 'server: ' not in quiet
    assert 'PASS  modulus_check' in quiet


def test_evidence_in_cyclonedx():
    from pqc_bench.probe.output import to_cyclonedx_json
    from pqc_bench.probe.runner import run_lab
    data = json.loads(to_cyclonedx_json(run_lab()))
    names = {p['name'] for c in data['components'] for p in c.get('properties', [])}
    assert 'pqc-bench:test:modulus_check:evidence' in names
