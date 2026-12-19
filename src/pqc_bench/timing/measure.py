"""Core measurement engine for timing analysis.

Times an operation on two classes of input, randomly interleaved,
and feeds the results into Welford accumulators for online statistics.

Methodology:
  - All inputs are generated before timing starts.
  - The two classes are randomly interleaved so CPU temperature drift
    and frequency scaling affect both equally.
  - Warm-up runs are discarded.
  - The garbage collector is disabled during measurement.
  - time.perf_counter_ns() is used for timing (best available on all platforms).
"""

from __future__ import annotations

import gc
import os
import random
import time
from dataclasses import dataclass
from typing import Any, Callable

from pqc_bench.timing.stats import TTestResult, WelfordAccumulator, welch_t_test


@dataclass
class TimingConfig:
    """Configuration for a timing measurement run."""

    samples_per_class: int = 10_000
    """How many times to run the operation per class."""

    warmup: int = 100
    """Unmeasured warm-up runs (split across both classes)."""

    seed: int = 42
    """RNG seed for the interleaving order.  Fixed for reproducibility."""


@dataclass
class TimingResult:
    """Full result of a timing measurement run."""

    target_name: str
    operation: str
    class_a_name: str
    class_b_name: str
    config: TimingConfig
    test: TTestResult
    timer_resolution_ns: int
    elapsed_seconds: float

    @property
    def verdict(self) -> str:
        return self.test.verdict

    def summary(self) -> str:
        """Plain-language summary of the result."""
        t = self.test
        v = self.verdict

        # Format timing in human-readable units
        def fmt_ns(ns: float) -> str:
            if abs(ns) >= 1_000_000:
                return f"{ns / 1_000_000:.1f} ms"
            elif abs(ns) >= 1_000:
                return f"{ns / 1_000:.1f} \u00b5s"
            else:
                return f"{ns:.0f} ns"

        lines = []
        lines.append(f"Target: {self.target_name}")
        lines.append(f"Operation: {self.operation}")
        lines.append(f"Test: {self.class_a_name} vs {self.class_b_name}"
                      f" ({t.n_a:,} samples each)")
        lines.append("")
        lines.append(f"  {self.class_a_name:30s}  avg {fmt_ns(t.mean_a)}")
        lines.append(f"  {self.class_b_name:30s}  avg {fmt_ns(t.mean_b)}")
        lines.append(f"  {'Difference':30s}  {fmt_ns(t.mean_diff_ns)}")
        lines.append(f"  {'Statistical confidence':30s}  |t| = {t.abs_t:.1f}"
                      f" (pass < {t.THRESHOLD_PASS}, fail >= {t.THRESHOLD_FAIL})")
        lines.append("")

        if v == "PASS":
            lines.append(
                f"Result: PASS - no timing leak detected with {t.n_a:,} samples.\n"
                f"This means the two classes took statistically the same time.\n"
                f"Note: this does not prove the code is constant-time. It means\n"
                f"this test, at this sample count, on this machine, didn't find a leak."
            )
        elif v == "WARN":
            lines.append(
                f"Result: WARN - possible timing leak.\n"
                f"|t| = {t.abs_t:.1f} is between the pass threshold ({t.THRESHOLD_PASS})\n"
                f"and the fail threshold ({t.THRESHOLD_FAIL}). This could be a real\n"
                f"leak or noise. Try running again with more samples."
            )
        else:
            lines.append(
                f"Result: LEAK DETECTED\n"
                f"The two classes have measurably different timing.\n"
                f"Average difference: {fmt_ns(t.mean_diff_ns)} "
                f"({abs(t.mean_diff_ns / t.mean_a * 100):.1f}% of class A mean).\n"
                f"|t| = {t.abs_t:.1f}, which is well above the detection threshold."
            )

        return "\n".join(lines)


def measure(
    operation: Callable[[Any], Any],
    make_class_a: Callable[[], Any],
    make_class_b: Callable[[], Any],
    config: TimingConfig | None = None,
) -> tuple[WelfordAccumulator, WelfordAccumulator]:
    """Time an operation on two classes of input.

    Parameters
    ----------
    operation : callable
        The function to time.  Called as operation(input).
    make_class_a, make_class_b : callable
        Factories that produce one input each.  Called before timing starts.
    config : TimingConfig, optional
        Measurement parameters.

    Returns
    -------
    (acc_a, acc_b) : tuple[WelfordAccumulator, WelfordAccumulator]
        Online statistics for each class.
    """
    if config is None:
        config = TimingConfig()

    n = config.samples_per_class

    # Generate all inputs upfront (outside the timed region)
    inputs_a = [make_class_a() for _ in range(n)]
    inputs_b = [make_class_b() for _ in range(n)]

    # Build the interleaved schedule: 0 = class A, 1 = class B
    schedule = [0] * n + [1] * n
    rng = random.Random(config.seed)
    rng.shuffle(schedule)

    # Indices into each class's input list
    idx_a = 0
    idx_b = 0
    inputs = []
    for cls in schedule:
        if cls == 0:
            inputs.append((0, inputs_a[idx_a]))
            idx_a += 1
        else:
            inputs.append((1, inputs_b[idx_b]))
            idx_b += 1

    # Warm up
    for i in range(min(config.warmup, len(inputs))):
        operation(inputs[i][1])

    # Measure
    acc_a = WelfordAccumulator()
    acc_b = WelfordAccumulator()
    timer = time.perf_counter_ns

    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for cls, inp in inputs:
            start = timer()
            operation(inp)
            elapsed = timer() - start

            if cls == 0:
                acc_a.push(float(elapsed))
            else:
                acc_b.push(float(elapsed))
    finally:
        if gc_was_enabled:
            gc.enable()

    return acc_a, acc_b


def run_timing_test(
    target_name: str,
    operation_name: str,
    class_a_name: str,
    class_b_name: str,
    operation: Callable[[Any], Any],
    make_class_a: Callable[[], Any],
    make_class_b: Callable[[], Any],
    config: TimingConfig | None = None,
) -> TimingResult:
    """Run a complete timing test and return a structured result."""
    if config is None:
        config = TimingConfig()

    # Get timer resolution
    info = time.get_clock_info("perf_counter")
    resolution_ns = int(info.resolution * 1e9)

    t0 = time.monotonic()
    acc_a, acc_b = measure(operation, make_class_a, make_class_b, config)
    elapsed = time.monotonic() - t0

    test = welch_t_test(acc_a, acc_b)

    return TimingResult(
        target_name=target_name,
        operation=operation_name,
        class_a_name=class_a_name,
        class_b_name=class_b_name,
        config=config,
        test=test,
        timer_resolution_ns=resolution_ns,
        elapsed_seconds=elapsed,
    )
