"""Probe orchestrator: runs all tests and collects results."""

from __future__ import annotations

from datetime import datetime, timezone

from pqc_bench.engine.scope import ScopeConfig
from pqc_bench.probe import ALL_GROUPS, ProbeResult, ProbeTestResult
from pqc_bench.probe.lab import make_lab_transport
from pqc_bench.probe.live import LiveConnector, parse_target
from pqc_bench.probe.tests import (
    test_flight_size,
    test_group_negotiation_sweep,
    test_hrr,
    test_modulus_check,
    test_p256_ca_detection,
    test_split_clienthello,
    test_tls12_fallback,
    test_wrong_length,
)
from pqc_bench.tls.certs import ecdsa_chain


def run_lab(timeout: float = 10.0) -> ProbeResult:
    """Run all 8 probe tests against in-process OpenSSL lab servers.

    Uses MemoryBIO only — no TCP, no network, no scope file required.
    """
    chain = ecdsa_chain()

    def connect(groups: str | None = None):
        return make_lab_transport(chain, groups=groups)

    results = []

    # 1. Group negotiation sweep
    results.append(test_group_negotiation_sweep(connect, chain))

    # 2. HelloRetryRequest detection
    results.append(test_hrr(connect, chain))

    # 3. Split ClientHello
    results.append(test_split_clienthello(connect, chain))

    # 4. Modulus check (invalid ML-KEM key)
    results.append(test_modulus_check(connect, chain))

    # 5. Wrong-length key share
    results.append(test_wrong_length(connect, chain))

    # 6. P-256 CA detection
    results.append(test_p256_ca_detection(chain))

    # 7. Flight size measurement
    results.append(test_flight_size(connect, chain))

    # 8. TLS 1.2 fallback
    results.append(test_tls12_fallback(chain))

    return ProbeResult(
        target='lab (MemoryBIO)',
        timestamp=datetime.now(timezone.utc).isoformat(),
        test_results=results,
        lab_mode=True,
    )


class TargetUnreachable(Exception):
    """The target refused or timed out on a plain TCP connection."""


def run_probe(
    target: str,
    scope_path: str | None = None,
    timeout: float = 10.0,
) -> ProbeResult:
    """Run the 8 probe tests against a live TLS server.

    ``target`` is ``host``, ``host:port`` or ``[v6]:port`` (port defaults to
    443).  Non-loopback hosts must be listed in the scope file; otherwise
    :class:`~pqc_bench.engine.scope.ScopeError` is raised before any
    connection is made.
    """
    host, port = parse_target(target)
    scope = ScopeConfig.from_file(scope_path) if scope_path else None
    connect = LiveConnector(host, port, scope, timeout=timeout)

    # No bare "is it up?" TCP connect first: some servers (wolfSSL's example
    # server, for one) don't survive a connection that closes without a
    # ClientHello.  Reachability is judged from the handshakes themselves.
    results = []
    negotiation = test_group_negotiation_sweep(connect)
    errors = negotiation.metadata['connect_errors']
    if len(errors) == len(ALL_GROUPS):
        raise TargetUnreachable(f'Cannot connect to {host}:{port}: {errors[0]}')
    supported = negotiation.metadata['supported_groups']
    results.append(negotiation)
    results.append(test_hrr(connect, supported=supported))
    results.append(test_split_clienthello(connect, supported=supported))
    results.append(test_modulus_check(connect, supported=supported))
    results.append(test_wrong_length(connect, supported=supported))
    try:
        results.append(test_p256_ca_detection(connect.fetch_chain_pem()))
    except Exception as e:  # noqa: BLE001 - report, don't abort the probe
        results.append(ProbeTestResult(
            test_name='p256_ca_detection', passed=False,
            detail='Could not fetch the certificate chain',
            negotiated_group=None, server_sigalg=None,
            client_to_server_bytes=0, server_to_client_bytes=0,
            error=str(e),
            evidence=['sent:   ClientHello via Python ssl / OpenSSL, to read the chain',
                      f'server: {e}'],
        ))
    results.append(test_flight_size(connect, supported=supported))
    results.append(connect.tls12_result())

    shown = f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    return ProbeResult(
        target=shown,
        timestamp=datetime.now(timezone.utc).isoformat(),
        test_results=results,
        lab_mode=False,
    )
