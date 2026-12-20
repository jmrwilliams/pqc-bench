"""Probe module: TLS capability detection and reporting.

Provides data types, lab infrastructure, 8 probe tests, orchestration,
and CycloneDX JSON / HTML / terminal output.
"""

from __future__ import annotations

from dataclasses import dataclass, field


ALL_GROUPS: list[str] = [
    'X25519',
    'X25519MLKEM768',
    'SecP256r1MLKEM768',
    'MLKEM768',
    'SecP384r1MLKEM1024',
    'MLKEM1024',
    'secp256r1',
    'secp384r1',
]


@dataclass
class ProbeTestResult:
    """Outcome of a single probe test."""
    test_name: str
    passed: bool | None
    detail: str
    negotiated_group: str | None
    server_sigalg: str | None
    client_to_server_bytes: int
    server_to_client_bytes: int
    error: str | None
    metadata: dict = field(default_factory=dict)
    # What was sent and what the server did, one "label: text" line each,
    # e.g. "server: alert 47 illegal_parameter".  Shown under the verdict.
    evidence: list[str] = field(default_factory=list)


@dataclass
class ProbeResult:
    """Aggregated result of all probe tests."""
    target: str
    timestamp: str
    test_results: list[ProbeTestResult]
    lab_mode: bool
    capability_statement: str = (
        'This is a capability statement: the server can negotiate '
        'these configurations, not that it always will.'
    )
