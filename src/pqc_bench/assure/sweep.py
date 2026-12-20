"""The mutation sweeps.

Both sweeps do the same thing: for each ciphertext byte position, modify the
ciphertext with a flip that cannot change what it decrypts to (see
:mod:`pqc_bench.assure.layout`), and watch what the code under test does.

* decaps sweep: calls ``decaps()`` directly.  Getting the real shared secret
  back means the re-encryption comparison did not cover that byte.
* client sweep: sends the modified ciphertext to a TLS client.  Completing
  the handshake means the client derived the real key, i.e. the same thing.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from pqc_bench.assure.layout import CtLayout, apply_flip, select_positions

REJECTED = "rejected"
ACCEPTED = "ACCEPTED"
ERROR = "error"
NONDETERMINISTIC = "nondeterministic"
BAD_REJECTION_KEY = "wrong-rejection-key"
NO_ANSWER = "no-answer"

# A client that closes a connection without sending anything has told us
# nothing: it may have rejected the ciphertext, or crashed, or been killed.
# Such connections are retried this many times before the position is
# reported as "no-answer" (a WARN, never a PASS).
NO_ANSWER_RETRIES = 3


@dataclass
class PositionResult:
    byte_index: int
    region: str
    coeff_bit: int
    shift: int
    outcome: str
    detail: str = ""


@dataclass
class SweepResult:
    """Everything one sweep learned about one target."""

    mode: str                      # "decaps" or "tls-client"
    target: str
    param: str
    ct_size: int
    results: list[PositionResult] = field(default_factory=list)
    control_ok: bool = True
    control_detail: str = ""
    expect: str = "pass"           # "fail" marks a calibration double that must be caught
    positions_mode: str = "quick"
    elapsed_seconds: float = 0.0
    notes: list[str] = field(default_factory=list)

    # -- derived -----------------------------------------------------------
    def _with(self, outcome: str) -> list[PositionResult]:
        return [r for r in self.results if r.outcome == outcome]

    @property
    def mode_noun(self) -> str:
        return "The client" if self.mode == "tls-client" else "Decapsulation"

    @property
    def tested(self) -> int:
        return len(self.results)

    @property
    def accepted(self) -> list[PositionResult]:
        return self._with(ACCEPTED)

    @property
    def verdict(self) -> str:
        if not self.control_ok or not self.results:
            return "ERROR"
        if self.accepted:
            return "FAIL"
        if any(r.outcome != REJECTED for r in self.results):
            return "WARN"
        return "PASS"

    @property
    def behaved_as_expected(self) -> bool:
        """True if the verdict matches what this target is supposed to produce."""
        want = "FAIL" if self.expect == "fail" else "PASS"
        return self.verdict == want

    @property
    def unchecked_ranges(self) -> list[tuple[int, int]]:
        """Inclusive byte ranges the comparison demonstrably does not cover.

        Runs are merged when they are adjacent *among the tested positions*,
        so a sampled sweep reports the span between sampled bytes it saw
        accepted.  The edges are only as precise as the sampling.
        """
        accepted = {r.byte_index for r in self.accepted}
        if not accepted:
            return []
        tested = sorted(r.byte_index for r in self.results)
        ranges: list[tuple[int, int]] = []
        start = prev = None
        for idx in tested:
            if idx in accepted:
                if start is None:
                    start = idx
                prev = idx
            elif start is not None:
                ranges.append((start, prev))
                start = prev = None
        if start is not None:
            ranges.append((start, prev))
        return ranges

    @property
    def unchecked_bytes(self) -> int:
        return sum(e - s + 1 for s, e in self.unchecked_ranges)


# ---------------------------------------------------------------------------
# decaps sweep
# ---------------------------------------------------------------------------

def run_decaps_sweep(
    target,
    positions: list[int] | None = None,
    *,
    positions_mode: str = "quick",
    expect: str = "pass",
    progress: Callable[[int, int], None] | None = None,
) -> SweepResult:
    """Modify every chosen byte position and check what ``decaps`` returns."""
    layout: CtLayout = target.layout
    if positions is None:
        positions = select_positions(layout, positions_mode)

    out = SweepResult(
        mode="decaps", target=target.name, param=layout.name,
        ct_size=layout.size, expect=expect, positions_mode=positions_mode,
    )
    t0 = time.perf_counter()

    # Control: an unmodified ciphertext must give back the real key.  If it
    # does not, the target is mis-wired and nothing below means anything.
    try:
        ss, ct = target.encaps()
        out.control_ok = target.decaps(ct) == ss
        if not out.control_ok:
            out.control_detail = "unmodified ciphertext did not decapsulate to the encapsulated key"
    except Exception as e:  # noqa: BLE001 - report any failure of the target
        out.control_ok = False
        out.control_detail = f"control decapsulation raised {type(e).__name__}: {e}"
    if not out.control_ok:
        out.elapsed_seconds = time.perf_counter() - t0
        return out

    has_oracle = False
    for i, pos in enumerate(positions):
        flip = layout.safe_flip(pos)
        ss, ct = target.encaps()
        bad = apply_flip(ct, flip)
        outcome, detail = _classify_decaps(target, ss, bad)
        if target.rejection_key(bad) is not None:
            has_oracle = True
        out.results.append(PositionResult(
            pos, flip.region, flip.coeff_bit, flip.shift, outcome, detail,
        ))
        if progress:
            progress(i + 1, len(positions))

    if has_oracle:
        out.notes.append(
            "Decoy key checked against J(z||ciphertext) at every position."
        )
    else:
        out.notes.append(
            "Target does not expose its secret seed, so the decoy key itself "
            "was not checked; only 'real key returned or not' was."
        )
    out.elapsed_seconds = time.perf_counter() - t0
    return out


def _classify_decaps(target, real_ss: bytes, bad_ct: bytes) -> tuple[str, str]:
    try:
        k1 = target.decaps(bad_ct)
        k2 = target.decaps(bad_ct)
    except Exception as e:  # noqa: BLE001
        return ERROR, f"decapsulation raised {type(e).__name__}: {e}"
    if k1 == real_ss:
        return ACCEPTED, "returned the real shared secret for a modified ciphertext"
    if k1 != k2:
        return NONDETERMINISTIC, "same modified ciphertext gave two different keys"
    expected = target.rejection_key(bad_ct)
    if expected is not None and k1 != expected:
        return BAD_REJECTION_KEY, "decoy key is not J(z||ciphertext) as FIPS 203 requires"
    return REJECTED, ""


# ---------------------------------------------------------------------------
# TLS client sweep
# ---------------------------------------------------------------------------

def run_client_sweep(
    client,
    positions: list[int] | None = None,
    *,
    positions_mode: str = "quick",
    trials: int = 1,
    expect: str = "pass",
    progress: Callable[[int, int], None] | None = None,
) -> SweepResult:
    """Send a modified ciphertext to a TLS client at every chosen position.

    ``client.handshake(mutator)`` runs one handshake against our adversarial
    server and returns an engine ``HandshakeResult``; ``success`` means the
    client finished the handshake.
    """
    layout: CtLayout = client.layout
    if positions is None:
        positions = select_positions(layout, positions_mode)

    out = SweepResult(
        mode="tls-client", target=client.name, param=layout.name,
        ct_size=layout.size, expect=expect, positions_mode=positions_mode,
    )
    t0 = time.perf_counter()

    # Control: with no modification the client must complete the handshake.
    # Otherwise "handshake failed" would mean nothing at all.
    first = client.handshake(None)
    out.control_ok = bool(first.success)
    if not out.control_ok:
        out.control_detail = (
            "the client did not complete an unmodified handshake with the test "
            f"server ({first.error or 'no detail'}); a failed handshake with a "
            "modified ciphertext would therefore prove nothing"
        )
        out.elapsed_seconds = time.perf_counter() - t0
        return out

    for i, pos in enumerate(positions):
        flip = layout.safe_flip(pos)

        def mutate(ct: bytes, _f=flip) -> bytes:
            return apply_flip(ct, _f)

        outcome, detail = _classify_client(client, mutate, trials)
        out.results.append(PositionResult(
            pos, flip.region, flip.coeff_bit, flip.shift, outcome, detail,
        ))
        if progress:
            progress(i + 1, len(positions))

    # Control again: the client must still be able to complete a clean
    # handshake, otherwise it was failing for unrelated reasons.
    last = client.handshake(None)
    if not last.success:
        out.control_ok = False
        out.control_detail = (
            "the client could no longer complete an unmodified handshake after "
            "the sweep, so earlier rejections cannot be trusted"
        )
    out.elapsed_seconds = time.perf_counter() - t0
    return out


def _classify_client(client, mutate, trials: int) -> tuple[str, str]:
    """Run handshakes with one modified ciphertext and decide what happened.

    The server side reports what the client sent after our flight
    (``HandshakeResult.client_key``):

    * finished, or a record that decrypts under our key: the client derived
      the real shared secret from a modified ciphertext.  Accepted.
    * a record that doesn't decrypt under our key, or a plaintext alert: the
      client derived a different key (the decoy) or actively aborted.
      Rejected.
    * nothing: no evidence either way.  Retried, then reported as no-answer.
    """
    from pqc_bench.engine.handshake import (
        CLIENT_ALERT, CLIENT_KEY_DIFFERENT, CLIENT_KEY_EXPECTED,
    )
    evidence = silent = 0
    last_error = ""
    while evidence < max(1, trials) and silent < NO_ANSWER_RETRIES:
        res = client.handshake(mutate)
        if res.success:
            return ACCEPTED, "client completed the handshake with a modified ciphertext"
        if res.client_key == CLIENT_KEY_EXPECTED:
            return ACCEPTED, (
                "client derived the real key from a modified ciphertext (its next "
                f"record decrypted under it) but did not finish: {res.error}"
            )
        last_error = res.error or ""
        if res.client_key in (CLIENT_KEY_DIFFERENT, CLIENT_ALERT):
            evidence += 1
        else:
            silent += 1
    if evidence:
        return REJECTED, last_error
    return NO_ANSWER, (
        f"client closed {silent} connections without sending anything, so a "
        f"rejection can't be told apart from a dropout ({last_error or 'no detail'})"
    )
