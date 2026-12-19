"""Generate HTML and JSON reports for timing analysis results."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from pqc_bench.timing.environment import Environment
from pqc_bench.timing.measure import TimingResult


def _fmt_ns(ns: float) -> str:
    """Format nanoseconds in human-readable units."""
    if abs(ns) >= 1_000_000:
        return f"{ns / 1_000_000:.1f} ms"
    elif abs(ns) >= 1_000:
        return f"{ns / 1_000:.1f} \u00b5s"
    else:
        return f"{ns:.0f} ns"


def _verdict_class(verdict: str) -> str:
    if verdict == "PASS":
        return "pass"
    elif verdict == "WARN":
        return "warn"
    return "fail"


def _verdict_emoji(verdict: str) -> str:
    if verdict == "PASS":
        return "\u2705"
    elif verdict == "WARN":
        return "\u26a0\ufe0f"
    return "\u274c"


def _explain(result: TimingResult) -> str:
    """Plain-language explanation of one result."""
    t = result.test
    v = result.verdict

    if v == "PASS":
        return (
            f"No timing leak was detected. The two input classes "
            f"({result.class_a_name} and {result.class_b_name}) "
            f"took statistically the same time, with an average difference of "
            f"{_fmt_ns(t.mean_diff_ns)}. "
            f"This does not prove the code is constant-time — it means this test, "
            f"at {t.n_a:,} samples on this machine, didn't find a difference."
        )
    elif v == "WARN":
        return (
            f"A possible timing difference was detected (|t| = {t.abs_t:.1f}). "
            f"This is between the pass threshold ({t.THRESHOLD_PASS}) and the "
            f"fail threshold ({t.THRESHOLD_FAIL}). It could be a real leak or "
            f"noise. Run again with more samples to be sure."
        )
    else:
        pct = abs(t.mean_diff_ns / t.mean_a * 100) if t.mean_a else 0
        return (
            f"A timing leak was detected. {result.class_a_name} took "
            f"{_fmt_ns(t.mean_a)} on average, while {result.class_b_name} "
            f"took {_fmt_ns(t.mean_b)} — a difference of {_fmt_ns(t.mean_diff_ns)} "
            f"({pct:.1f}%). The statistical confidence is |t| = {t.abs_t:.1f}, "
            f"well above the detection threshold of {t.THRESHOLD_FAIL}. "
            f"This means an attacker could distinguish the two cases by measuring timing."
        )


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def to_json(results: list[TimingResult], env: Environment) -> str:
    """Serialize results and environment to JSON."""
    data = {
        "tool": "pqc-bench timing",
        "version": env.pqc_bench_version,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": env.to_dict(),
        "results": [],
    }
    for r in results:
        data["results"].append({
            "target": r.target_name,
            "operation": r.operation,
            "class_a": r.class_a_name,
            "class_b": r.class_b_name,
            "samples_per_class": r.test.n_a,
            "mean_a_ns": round(r.test.mean_a, 1),
            "mean_b_ns": round(r.test.mean_b, 1),
            "mean_diff_ns": round(r.test.mean_diff_ns, 1),
            "t_statistic": round(r.test.t_statistic, 2),
            "abs_t": round(r.test.abs_t, 2),
            "verdict": r.verdict,
            "explanation": _explain(r),
            "elapsed_seconds": round(r.elapsed_seconds, 1),
        })
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

_CSS = """\
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
       max-width: 900px; margin: 40px auto; padding: 0 20px; color: #1a1a1a;
       line-height: 1.6; }
h1 { font-size: 1.6rem; margin-bottom: 4px; }
.subtitle { color: #666; font-size: 0.9rem; margin-bottom: 30px; }
h2 { font-size: 1.2rem; margin: 30px 0 12px; border-bottom: 1px solid #e0e0e0;
     padding-bottom: 6px; }
.result-card { border: 1px solid #e0e0e0; border-radius: 8px; padding: 20px;
               margin-bottom: 20px; }
.result-card.pass { border-left: 4px solid #22c55e; }
.result-card.warn { border-left: 4px solid #f59e0b; }
.result-card.fail { border-left: 4px solid #ef4444; }
.verdict { font-size: 1.1rem; font-weight: 600; margin-bottom: 8px; }
.verdict.pass { color: #16a34a; }
.verdict.warn { color: #d97706; }
.verdict.fail { color: #dc2626; }
.explanation { color: #444; margin-bottom: 16px; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 0.9rem; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid #eee; }
th { color: #666; font-weight: 500; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
.env-table td:first-child { font-weight: 500; color: #666; width: 180px; }
details { margin: 20px 0; }
summary { cursor: pointer; color: #666; font-size: 0.9rem; }
.footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid #e0e0e0;
          color: #999; font-size: 0.8rem; }
"""


def to_html(results: list[TimingResult], env: Environment) -> str:
    """Generate a self-contained HTML report."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # Summary line
    n_pass = sum(1 for r in results if r.verdict == "PASS")
    n_warn = sum(1 for r in results if r.verdict == "WARN")
    n_fail = sum(1 for r in results if r.verdict == "FAIL")

    parts = []
    if n_pass:
        parts.append(f"{n_pass} passed")
    if n_warn:
        parts.append(f"{n_warn} warnings")
    if n_fail:
        parts.append(f"{n_fail} leaks detected")
    summary_line = ", ".join(parts) if parts else "No results"

    # Build result cards
    cards = ""
    for r in results:
        vc = _verdict_class(r.verdict)
        emoji = _verdict_emoji(r.verdict)
        t = r.test
        cards += f"""
    <div class="result-card {vc}">
      <div class="verdict {vc}">{emoji} {r.target_name}: {r.verdict}</div>
      <div class="explanation">{_explain(r)}</div>
      <table>
        <tr><th>Metric</th><th>Value</th></tr>
        <tr><td>Operation</td><td>{r.operation}</td></tr>
        <tr><td>Samples per class</td><td class="num">{t.n_a:,}</td></tr>
        <tr><td>{r.class_a_name}</td><td class="num">{_fmt_ns(t.mean_a)}</td></tr>
        <tr><td>{r.class_b_name}</td><td class="num">{_fmt_ns(t.mean_b)}</td></tr>
        <tr><td>Mean difference</td><td class="num">{_fmt_ns(t.mean_diff_ns)}</td></tr>
        <tr><td>|t| statistic</td><td class="num">{t.abs_t:.1f}</td></tr>
        <tr><td>Pass threshold</td><td class="num">&lt; {t.THRESHOLD_PASS}</td></tr>
        <tr><td>Fail threshold</td><td class="num">&ge; {t.THRESHOLD_FAIL}</td></tr>
        <tr><td>Measurement time</td><td class="num">{r.elapsed_seconds:.1f}s</td></tr>
      </table>
    </div>"""

    # Environment table
    env_rows = ""
    for k, v in env.to_dict().items():
        env_rows += f"<tr><td>{k}</td><td>{v}</td></tr>\n"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pqc-bench Timing Report</title>
<style>{_CSS}</style>
</head>
<body>
  <h1>pqc-bench Timing Report</h1>
  <div class="subtitle">{now} &mdash; {summary_line}</div>

  <h2>What is this?</h2>
  <p>This report tests whether a PQC (post-quantum cryptography) library leaks
  secret information through how long its operations take. If the library takes
  a different amount of time depending on the secret input, an attacker who can
  measure response times can recover the secret key.</p>
  <p>Each test runs an operation thousands of times with two types of input and
  checks whether one type consistently takes longer. A <strong>PASS</strong>
  means no timing difference was detected. A <strong>FAIL</strong> means the
  library leaks.</p>

  <h2>Results</h2>
  {cards}

  <details>
    <summary>Environment details</summary>
    <table class="env-table">
      {env_rows}
    </table>
  </details>

  <h2>How to read these results</h2>
  <p>The key number is <strong>|t|</strong>, the absolute value of Welch's
  t-statistic. It measures how confident we are that the two timing
  distributions are different:</p>
  <ul style="margin: 10px 0 10px 20px;">
    <li><strong>|t| &lt; 4.5:</strong> PASS. No detectable difference. (This is
    the TVLA threshold used in hardware side-channel evaluation.)</li>
    <li><strong>4.5 &le; |t| &lt; 10:</strong> WARN. Possible difference, needs
    more samples to be sure.</li>
    <li><strong>|t| &ge; 10:</strong> FAIL. The timing difference is real. (This
    is the threshold used by dudect, a widely-used constant-time testing tool.)</li>
  </ul>
  <p>A PASS does not prove constant-time behavior. It means this specific test,
  at this sample count, on this machine, did not detect a leak. More samples or
  a different test design might find one.</p>

  <div class="footer">
    Generated by <a href="https://github.com/jmrwilliams/pqc-bench">pqc-bench</a>
    v{env.pqc_bench_version}
  </div>
</body>
</html>"""
    return html
