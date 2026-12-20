"""Probe orchestrator: runs all tests and collects results."""

from __future__ import annotations

from datetime import datetime, timezone

from pqc_bench.probe import ProbeResult
from pqc_bench.probe.lab import make_lab_server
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

    def make_server(groups: str | None = None):
        return make_lab_server(chain, groups=groups)

    results = []

    # 1. Group negotiation sweep
    results.append(test_group_negotiation_sweep(make_server, chain))

    # 2. HelloRetryRequest detection
    results.append(test_hrr(make_server, chain))

    # 3. Split ClientHello
    results.append(test_split_clienthello(make_server, chain))

    # 4. Modulus check (invalid ML-KEM key)
    results.append(test_modulus_check(make_server, chain))

    # 5. Wrong-length key share
    results.append(test_wrong_length(make_server, chain))

    # 6. P-256 CA detection
    results.append(test_p256_ca_detection(chain))

    # 7. Flight size measurement
    results.append(test_flight_size(make_server, chain))

    # 8. TLS 1.2 fallback
    results.append(test_tls12_fallback(chain))

    return ProbeResult(
        target='lab (MemoryBIO)',
        timestamp=datetime.now(timezone.utc).isoformat(),
        test_results=results,
        lab_mode=True,
    )


def run_probe(
    target: str,
    scope_path: str | None = None,
    timeout: float = 10.0,
) -> ProbeResult:
    """Run probe tests against a live target.

    Checkpoint B implements lab mode only. Live target probing will be
    added in a future checkpoint.
    """
    raise NotImplementedError(
        'Live target probing is not yet implemented. '
        'Use --lab to test against in-process OpenSSL servers.'
    )
