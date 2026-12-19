"""Online statistics and Welch's t-test for timing analysis.

Uses Welford's algorithm to compute running mean and variance in one
pass, without storing all the samples.  This is how dudect does it.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field


class WelfordAccumulator:
    """Running mean and variance using Welford's online algorithm.

    Add samples one at a time with push().  Read the stats at any point.
    Uses numerically stable incremental updates, no need to store samples.
    """

    def __init__(self) -> None:
        self.n: int = 0
        self.mean: float = 0.0
        self._m2: float = 0.0  # sum of squared deviations from the mean

    def push(self, x: float) -> None:
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        delta2 = x - self.mean
        self._m2 += delta * delta2

    @property
    def variance(self) -> float:
        """Sample variance (Bessel-corrected, divides by n-1)."""
        if self.n < 2:
            return 0.0
        return self._m2 / (self.n - 1)

    @property
    def stddev(self) -> float:
        return math.sqrt(self.variance)


@dataclass
class TTestResult:
    """Result of a Welch's t-test comparing two timing distributions."""

    # Per-class statistics
    n_a: int
    n_b: int
    mean_a: float  # nanoseconds
    mean_b: float
    var_a: float
    var_b: float

    # Test results
    t_statistic: float
    mean_diff_ns: float  # mean_a - mean_b in nanoseconds

    # Verdict thresholds (from dudect)
    THRESHOLD_PASS: float = 4.5    # TVLA threshold
    THRESHOLD_FAIL: float = 10.0   # dudect "probably not constant time"

    @property
    def abs_t(self) -> float:
        return abs(self.t_statistic)

    @property
    def verdict(self) -> str:
        if self.abs_t < self.THRESHOLD_PASS:
            return "PASS"
        elif self.abs_t < self.THRESHOLD_FAIL:
            return "WARN"
        else:
            return "FAIL"

    @property
    def t_per_sqrt_n(self) -> float:
        """t / sqrt(N), for comparing runs with different sample counts."""
        total = self.n_a + self.n_b
        if total == 0:
            return 0.0
        return self.t_statistic / math.sqrt(total)


def welch_t_test(a: WelfordAccumulator, b: WelfordAccumulator) -> TTestResult:
    """Compute Welch's t-test from two Welford accumulators.

    Welch's t-test does not assume equal variances, which is correct
    for timing data where the two classes may have different spread.

    t = (mean_a - mean_b) / sqrt(var_a/n_a + var_b/n_b)
    """
    if a.n < 2 or b.n < 2:
        return TTestResult(
            n_a=a.n, n_b=b.n,
            mean_a=a.mean, mean_b=b.mean,
            var_a=a.variance, var_b=b.variance,
            t_statistic=0.0,
            mean_diff_ns=a.mean - b.mean,
        )

    se = math.sqrt(a.variance / a.n + b.variance / b.n)
    if se == 0:
        t = 0.0
    else:
        t = (a.mean - b.mean) / se

    return TTestResult(
        n_a=a.n, n_b=b.n,
        mean_a=a.mean, mean_b=b.mean,
        var_a=a.variance, var_b=b.variance,
        t_statistic=t,
        mean_diff_ns=a.mean - b.mean,
    )
