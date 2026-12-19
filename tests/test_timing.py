"""Tests for the timing analysis harness."""

from __future__ import annotations

import time

from pqc_bench.timing.stats import WelfordAccumulator, welch_t_test
from pqc_bench.timing.measure import TimingConfig, run_timing_test


# ---------------------------------------------------------------------------
# Welford accumulator
# ---------------------------------------------------------------------------

def test_welford_mean():
    acc = WelfordAccumulator()
    for x in [2, 4, 6, 8, 10]:
        acc.push(x)
    assert acc.n == 5
    assert abs(acc.mean - 6.0) < 1e-10


def test_welford_variance():
    acc = WelfordAccumulator()
    for x in [2, 4, 6, 8, 10]:
        acc.push(x)
    # Sample variance of [2,4,6,8,10] = 10.0
    assert abs(acc.variance - 10.0) < 1e-10


# ---------------------------------------------------------------------------
# Welch's t-test
# ---------------------------------------------------------------------------

def test_t_test_identical_distributions():
    """Two identical distributions should give t ≈ 0."""
    a = WelfordAccumulator()
    b = WelfordAccumulator()
    for x in range(1000):
        a.push(100.0)
        b.push(100.0)
    result = welch_t_test(a, b)
    assert result.abs_t < 0.1
    assert result.verdict == "PASS"


def test_t_test_different_distributions():
    """Two clearly different distributions should give large |t|."""
    a = WelfordAccumulator()
    b = WelfordAccumulator()
    import random
    rng = random.Random(42)
    for _ in range(1000):
        a.push(100.0 + rng.gauss(0, 5))
        b.push(200.0 + rng.gauss(0, 5))
    result = welch_t_test(a, b)
    assert result.abs_t > 100  # very clearly different
    assert result.verdict == "FAIL"


# ---------------------------------------------------------------------------
# Measurement engine
# ---------------------------------------------------------------------------

def test_measure_detects_obvious_difference():
    """The measurement engine should detect a large timing difference."""
    def fast_op(x):
        return x * 2

    def slow_op(x):
        # Waste ~100 µs
        t = time.perf_counter_ns()
        while time.perf_counter_ns() - t < 100_000:
            pass
        return x * 2

    # We'll measure slow_op, but class A gets 0 (fast) and class B gets 1 (slow)
    def operation(inp):
        if inp == 0:
            return fast_op(inp)
        else:
            return slow_op(inp)

    result = run_timing_test(
        target_name="test",
        operation_name="fast vs slow",
        class_a_name="fast",
        class_b_name="slow",
        operation=operation,
        make_class_a=lambda: 0,
        make_class_b=lambda: 1,
        config=TimingConfig(samples_per_class=200, warmup=10),
    )

    assert result.verdict == "FAIL", f"Expected FAIL, got {result.verdict} (|t|={result.test.abs_t:.1f})"


def test_measure_passes_for_equal_operations():
    """Two identical operations should produce a PASS."""
    counter = 0

    def operation(inp):
        nonlocal counter
        counter += inp  # trivial work, same for both classes

    result = run_timing_test(
        target_name="test",
        operation_name="identical",
        class_a_name="A",
        class_b_name="B",
        operation=operation,
        make_class_a=lambda: 1,
        make_class_b=lambda: 1,
        config=TimingConfig(samples_per_class=1000, warmup=10),
    )

    # Should pass (or at worst warn, never fail)
    assert result.verdict in ("PASS", "WARN"), (
        f"Identical operations should not FAIL: |t|={result.test.abs_t:.1f}"
    )
