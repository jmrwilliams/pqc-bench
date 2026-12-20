"""The built-in validation suite: real targets plus calibration doubles.

``assure lab`` proves the tool works before you trust it on anything else:

* real, correct implementations (OpenSSL, the reference) must PASS,
* deliberately broken ones, built to reproduce the wolfSSL bug class, must
  be flagged, with the right byte range.

If either half fails, the tool itself is wrong and its verdicts mean nothing.
"""

from __future__ import annotations

from collections.abc import Callable

from pqc_bench.assure.clients import EngineClient, OpenSSLClient, broken_decaps
from pqc_bench.assure.sweep import SweepResult, run_client_sweep, run_decaps_sweep
from pqc_bench.assure.targets import (
    OpenSSLTarget,
    ReferenceTarget,
    truncated_half,
    truncated_tail,
)
from pqc_bench.mlkem.kpke import MLKEM512, MLKEM768, MLKEM1024


def lab_jobs(positions_mode: str = "quick") -> list[tuple[str, Callable[[], SweepResult]]]:
    """(label, run) pairs for every lab check, in display order."""
    pm = positions_mode
    jobs: list[tuple[str, Callable[[], SweepResult]]] = []

    def add(label, fn):
        jobs.append((label, fn))

    # Library / HSM / KMS style: call decapsulation directly.
    # OpenSSL is fast enough to sweep every byte regardless of mode.
    add("OpenSSL ML-KEM-768 decapsulation",
        lambda: run_decaps_sweep(OpenSSLTarget(768), positions_mode="all"))
    add("OpenSSL ML-KEM-1024 decapsulation",
        lambda: run_decaps_sweep(OpenSSLTarget(1024), positions_mode="all"))
    for p in (MLKEM512, MLKEM768, MLKEM1024):
        add(f"{p.name} reference decapsulation (correct)",
            lambda p=p: run_decaps_sweep(ReferenceTarget(p), positions_mode=pm))
    for p in (MLKEM512, MLKEM768, MLKEM1024):
        add(f"{p.name} comparison skips last 32 bytes (wolfSSL AVX2 pattern)",
            lambda p=p: run_decaps_sweep(truncated_tail(p, 32), positions_mode=pm,
                                         expect="fail"))
    add("ML-KEM-1024 comparison skips second half (wolfSSL NEON pattern)",
        lambda: run_decaps_sweep(truncated_half(MLKEM1024), positions_mode=pm,
                                 expect="fail"))

    # TLS client: we are the server and send a modified ciphertext.
    add("OpenSSL TLS client, X25519MLKEM768",
        lambda: run_client_sweep(OpenSSLClient("X25519MLKEM768"), positions_mode=pm))
    add("OpenSSL TLS client, MLKEM1024",
        lambda: run_client_sweep(OpenSSLClient("MLKEM1024"), positions_mode=pm))
    add("Engine reference client (correct)",
        lambda: run_client_sweep(EngineClient("X25519MLKEM768"), positions_mode=pm))
    add("Engine client patched to compare only half the ciphertext",
        lambda: run_client_sweep(
            EngineClient("X25519MLKEM768", decaps_fn=broken_decaps(None),
                         name="Engine client patched to compare only the first half"),
            positions_mode=pm, expect="fail"))
    add("Engine client patched to ignore the last 32 bytes",
        lambda: run_client_sweep(
            EngineClient("X25519MLKEM768", decaps_fn=broken_decaps(32),
                         name="Engine client patched to ignore the last 32 bytes"),
            positions_mode=pm, expect="fail"))
    return jobs


def run_lab(positions_mode: str = "quick",
            on_result: Callable[[str, SweepResult], None] | None = None) -> list[SweepResult]:
    results = []
    for label, job in lab_jobs(positions_mode):
        r = job()
        results.append(r)
        if on_result:
            on_result(label, r)
    return results
