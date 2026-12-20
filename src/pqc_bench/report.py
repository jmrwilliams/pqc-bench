"""Combined report generation for pqc-bench.

Runs both timing analysis and TLS benchmarks, producing a unified
HTML or JSON report that covers side-channel testing and handshake
performance in one document.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from pqc_bench import __version__
from pqc_bench.timing.environment import Environment


def run_all(
    samples: int,
    timing_only: bool = False,
    tls_only: bool = False,
    baseline_name: str | None = None,
) -> dict:
    """Run timing analysis and/or TLS benchmarks.

    Returns a dict with timing_results, tls_results, env, and timestamp.
    """
    from pqc_bench.timing.environment import capture as capture_env

    env = capture_env()
    timing_results: list = []
    tls_results: list = []

    if not tls_only:
        from pqc_bench.timing.measure import TimingConfig
        from pqc_bench.timing.targets import SUITES

        config = TimingConfig(samples_per_class=samples)
        for suite_key in ["openssl-mlkem", "openssl-mldsa"]:
            s = SUITES[suite_key]
            check = s.get("check")
            if check:
                err = check()
                if err:
                    continue
            for test_fn in s["tests"]:
                result = test_fn(config)
                timing_results.append(result)

    if not timing_only:
        from pqc_bench.tls.benchmark import run_benchmark

        tls_results = run_benchmark(samples=samples)

    return {
        "timing_results": timing_results,
        "tls_results": tls_results,
        "env": env,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def format_terminal_summary(
    timing_results: list,
    tls_results: list,
    *,
    rtt_ms: float = 50.0,
    connections_per_day: int | None = None,
    baseline_name: str | None = None,
    label: str | None = None,
) -> str:
    """Combined terminal summary."""
    parts: list[str] = []

    if label:
        parts.append(f"Environment: {label}")
        parts.append("")

    if timing_results:
        n_pass = sum(1 for r in timing_results if r.verdict == "PASS")
        n_warn = sum(1 for r in timing_results if r.verdict == "WARN")
        n_fail = sum(1 for r in timing_results if r.verdict == "FAIL")
        parts.append(
            f"Timing: {len(timing_results)} tests, "
            f"{n_pass} passed, {n_warn} warnings, {n_fail} failed"
        )

    if tls_results:
        from pqc_bench.tls.benchmark import format_summary, compute_scale

        summary = format_summary(tls_results)
        if summary:
            parts.append(f"TLS: {summary}")

        # Custom scale projection if user provided their numbers
        if connections_per_day:
            projections = compute_scale(tls_results, rtt_ms=rtt_ms)
            # Find the PQC configs in projections
            # Recompute with user's connection count
            baseline = tls_results[0]
            parts.append("")
            parts.append(f"Your environment ({connections_per_day:,d} connections/day, {rtt_ms:.0f}ms RTT):")
            for cr in tls_results[1:]:
                if "MLKEM" not in cr.config.group and "ML-DSA" not in cr.config.name:
                    continue
                extra_bytes = cr.median_total - baseline.median_total
                extra_ms = cr.p50_ms - baseline.p50_ms
                cwnd_hit = cr.exceeds_cwnd and not baseline.exceeds_cwnd
                effective_ms = extra_ms + (rtt_ms if cwnd_hit else 0)
                bw_mb = (extra_bytes * connections_per_day) / (1024 * 1024)
                bw_gb_mo = (bw_mb * 30) / 1024

                bw_str = f"{bw_mb:.0f} MB/day" if bw_mb < 1024 else f"{bw_mb/1024:.1f} GB/day"
                lat_str = f"+{effective_ms:.1f}ms/conn"
                if cwnd_hit:
                    lat_str += f" (incl. {rtt_ms:.0f}ms extra round trip)"
                parts.append(f"  {cr.config.name:36s}  {bw_str:>14s}  {lat_str}")

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def to_json(
    timing_results: list,
    tls_results: list,
    env: Environment,
    *,
    rtt_ms: float = 50.0,
    connections_per_day: int | None = None,
    baseline_name: str | None = None,
    label: str | None = None,
) -> str:
    """Combined JSON report."""
    from pqc_bench.timing.report import _explain

    data: dict = {
        "tool": "pqc-bench",
        "version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": env.to_dict(),
        "user_config": {
            "rtt_ms": rtt_ms,
            "connections_per_day": connections_per_day,
            "baseline": baseline_name,
            "label": label,
        },
    }

    # Timing section
    if timing_results:
        timing_data = []
        for r in timing_results:
            timing_data.append({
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
        data["timing"] = {"results": timing_data}
    else:
        data["timing"] = None

    # TLS section
    if tls_results:
        from pqc_bench.tls.benchmark import (
            format_summary, compute_scale, INITIAL_CWND_BYTES,
        )

        tls_data = []
        for cr in tls_results:
            tls_data.append({
                "config": cr.config.name,
                "description": cr.config.description,
                "group": cr.config.group,
                "sig_algorithm": cr.sigalgs[0] if cr.sigalgs else None,
                "samples": cr.samples,
                "failures": cr.failures,
                "p50_ms": round(cr.p50_ms, 2),
                "p95_ms": round(cr.p95_ms, 2),
                "p99_ms": round(cr.p99_ms, 2),
                "client_to_server_bytes": cr.median_c2s,
                "server_to_client_bytes": cr.median_s2c,
                "total_bytes": cr.median_total,
                "exceeds_cwnd": cr.exceeds_cwnd,
            })

        summary = format_summary(tls_results)
        projections = compute_scale(tls_results, rtt_ms=rtt_ms)
        scale_data = []
        for p in projections:
            scale_data.append({
                "label": p.label,
                "connections_per_day": p.connections_per_day,
                "config": p.config_name,
                "extra_bytes": p.extra_bytes_per_handshake,
                "extra_ms": round(p.extra_ms_per_handshake, 2),
                "extra_bandwidth_mb_per_day": round(p.extra_bandwidth_mb_per_day, 1),
                "extra_bandwidth_gb_per_month": round(p.extra_bandwidth_gb_per_month, 2),
                "cwnd_extra_rtt": p.cwnd_extra_rtt,
                "effective_latency_ms": round(p.effective_latency_ms, 2),
                "throughput_reduction_pct": round(p.throughput_reduction_pct, 1),
            })

        data["tls"] = {
            "results": tls_data,
            "summary": summary,
            "initial_cwnd_bytes": INITIAL_CWND_BYTES,
            "scale_projections": scale_data,
        }
    else:
        data["tls"] = None

    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

def to_html(
    timing_results: list,
    tls_results: list,
    env: Environment,
    *,
    rtt_ms: float = 50.0,
    connections_per_day: int | None = None,
    baseline_name: str | None = None,
    label: str | None = None,
) -> str:
    """Generate a self-contained combined HTML report."""
    from pqc_bench.timing.report import (
        _CSS, _fmt_ns, _verdict_class, _verdict_emoji, _explain,
    )

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    env_dict = env.to_dict()

    # Extend base CSS with TLS-specific styles
    css = _CSS + """\
.summary { background: #f8f9fa; border-radius: 8px; padding: 16px 20px;
           margin-bottom: 24px; }
tr.warn td { background: #fff8e1; }
small { color: #888; }
.callout { background: #fff3cd; border: 1px solid #ffc107; border-radius: 6px;
           padding: 12px 16px; margin: 12px 0; }
"""

    # -- Executive summary ---------------------------------------------------
    summary_parts: list[str] = []
    report_title = "pqc-bench Report"
    if label:
        report_title = f"pqc-bench Report: {label}"
        summary_parts.append(f"<strong>Environment:</strong> {label}. "
                             f"RTT: {rtt_ms:.0f}ms."
                             + (f" Connections/day: {connections_per_day:,d}."
                                if connections_per_day else ""))
    if timing_results:
        n_pass = sum(1 for r in timing_results if r.verdict == "PASS")
        n_warn = sum(1 for r in timing_results if r.verdict == "WARN")
        n_fail = sum(1 for r in timing_results if r.verdict == "FAIL")
        summary_parts.append(
            f"Timing analysis: {len(timing_results)} tests &mdash; "
            f"{n_pass} passed, {n_warn} warnings, {n_fail} leaks detected."
        )
    if tls_results:
        from pqc_bench.tls.benchmark import format_summary

        tls_summary = format_summary(tls_results)
        if tls_summary:
            summary_parts.append(tls_summary)

    executive = " ".join(summary_parts) if summary_parts else "No results."

    # -- Timing section ------------------------------------------------------
    timing_html = ""
    if timing_results:
        cards = ""
        for r in timing_results:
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

        timing_html = f"""
  <h2>Timing Analysis</h2>
  {cards}
"""

    # -- TLS section ---------------------------------------------------------
    tls_html = ""
    if tls_results:
        from pqc_bench.tls.benchmark import (
            compute_scale, INITIAL_CWND_BYTES, SCALE_PRESETS,
        )

        baseline = tls_results[0]

        rows = ""
        for cr in tls_results:
            cwnd_flag = ' class="warn"' if cr.exceeds_cwnd else ""
            delta = ""
            if cr is not baseline:
                dt = cr.p50_ms - baseline.p50_ms
                db = cr.median_total - baseline.median_total
                sign_t = "+" if dt >= 0 else ""
                sign_b = "+" if db >= 0 else ""
                delta = (
                    f"<br><small>{sign_t}{dt:.1f}ms / "
                    f"{sign_b}{db:,d}B</small>"
                )
            rows += f"""<tr{cwnd_flag}>
          <td>{cr.config.name}{delta}</td>
          <td class="num">{cr.p50_ms:.1f}</td>
          <td class="num">{cr.p95_ms:.1f}</td>
          <td class="num">{cr.median_c2s:,d}</td>
          <td class="num">{cr.median_s2c:,d}</td>
          <td class="num">{cr.median_total:,d}</td>
        </tr>\n"""

        callouts = ""
        for cr in tls_results:
            if cr.exceeds_cwnd:
                callouts += (
                    f'<div class="callout">\u26a0 <strong>{cr.config.name}'
                    f"</strong>: The server sends {cr.median_s2c:,d} bytes, "
                    f"which exceeds the TCP initial congestion window "
                    f"({INITIAL_CWND_BYTES:,d} bytes). On a real network, "
                    f"this adds at least one extra round trip to every new "
                    f"connection.</div>"
                )

        scale_rows = ""
        projections = compute_scale(tls_results, rtt_ms=rtt_ms)
        for scale_label, conn_per_day in SCALE_PRESETS:
            scale_projs = [
                p for p in projections if p.label == scale_label
            ]
            interesting = [
                p for p in scale_projs
                if "MLKEM768" in p.config_name or "ML-DSA" in p.config_name
            ]
            if not interesting:
                interesting = scale_projs[:3]
            for p in interesting:
                bw = (
                    f"{p.extra_bandwidth_mb_per_day:.0f} MB"
                    if p.extra_bandwidth_mb_per_day < 1024
                    else f"{p.extra_bandwidth_gb_per_month / 30 * 1024:.0f} MB"
                )
                bw_mo = (
                    f"{p.extra_bandwidth_gb_per_month:.1f} GB"
                    if p.extra_bandwidth_gb_per_month < 1024
                    else f"{p.extra_bandwidth_gb_per_month / 1024:.1f} TB"
                )
                latency = f"+{p.effective_latency_ms:.1f}ms"
                if p.cwnd_extra_rtt:
                    latency += "*"
                scale_rows += f"""<tr>
              <td>{scale_label}</td>
              <td>{conn_per_day:,d}</td>
              <td>{p.config_name}</td>
              <td class="num">{bw}/day</td>
              <td class="num">{bw_mo}/mo</td>
              <td class="num">{latency}</td>
              <td class="num">{p.throughput_reduction_pct:.0f}%</td>
            </tr>\n"""

        tls_html = f"""
  <h2>TLS Benchmark</h2>
  <table>
    <tr>
      <th>Configuration</th>
      <th>p50 (ms)</th><th>p95 (ms)</th>
      <th>Client\u2192Server</th><th>Server\u2192Client</th><th>Total</th>
    </tr>
    {rows}
  </table>

  {callouts}

  <h2>Impact at Scale</h2>
  <p>Per-handshake costs add up. The table below shows the additional bandwidth
  and latency for each PQC configuration at different connection volumes,
  assuming a 50ms network round trip. Configurations that exceed the TCP
  congestion window get an extra 50ms per connection (marked with *).</p>
  <table>
    <tr>
      <th>Scale</th><th>Conn/day</th><th>Configuration</th>
      <th>Extra BW</th><th>Extra BW/mo</th>
      <th>Latency</th><th>Throughput loss</th>
    </tr>
    {scale_rows}
  </table>
  <p><small>* Includes one extra network round trip ({rtt_ms:.0f}ms) because the
  server\u2019s response exceeds the TCP initial congestion window.
  Throughput loss is CPU-only and assumes single-threaded handshake
  processing.</small></p>
"""

        # Add user-specific projection if they provided --connections
        if connections_per_day:
            user_rows = ""
            baseline_cr = tls_results[0]
            for cr in tls_results[1:]:
                extra_bytes = cr.median_total - baseline_cr.median_total
                extra_ms = cr.p50_ms - baseline_cr.p50_ms
                cwnd_hit = cr.exceeds_cwnd and not baseline_cr.exceeds_cwnd
                effective_ms = extra_ms + (rtt_ms if cwnd_hit else 0)
                bw_mb = (extra_bytes * connections_per_day) / (1024 * 1024)
                bw_gb_mo = (bw_mb * 30) / 1024
                bw_str = (f"{bw_mb:.0f} MB" if bw_mb < 1024
                          else f"{bw_mb/1024:.1f} GB")
                bw_mo_str = (f"{bw_gb_mo:.1f} GB" if bw_gb_mo < 1024
                             else f"{bw_gb_mo/1024:.1f} TB")
                lat = f"+{effective_ms:.1f}ms"
                if cwnd_hit:
                    lat += "*"
                user_rows += f"""<tr>
                  <td>{cr.config.name}</td>
                  <td class="num">{bw_str}/day</td>
                  <td class="num">{bw_mo_str}/mo</td>
                  <td class="num">{lat}</td>
                </tr>\n"""

            tls_html += f"""
  <h2>Your Environment</h2>
  <p>Based on your inputs: <strong>{connections_per_day:,d} connections/day</strong>,
  <strong>{rtt_ms:.0f}ms RTT</strong>. All values compared to {baseline_cr.config.name}.</p>
  <table>
    <tr><th>Configuration</th><th>Extra BW</th><th>Extra BW/mo</th><th>Latency</th></tr>
    {user_rows}
  </table>
"""

    # -- How to read ---------------------------------------------------------
    howto_parts: list[str] = []
    if timing_results:
        howto_parts.append(
            """<p><strong>Timing analysis:</strong> The key number is
  <strong>|t|</strong>, the absolute value of Welch\u2019s t-statistic.
  It measures confidence that two timing distributions differ:</p>
  <ul style="margin: 10px 0 10px 20px;">
    <li><strong>PASS (|t| &lt; 4.5):</strong> No detectable timing
    difference.</li>
    <li><strong>WARN (4.5 &le; |t| &lt; 10):</strong> Possible
    difference \u2014 run with more samples.</li>
    <li><strong>FAIL (|t| &ge; 10):</strong> The timing difference is
    real and exploitable.</li>
  </ul>
  <p>A PASS does not prove constant-time behavior. It means this specific
  test, at this sample count, on this machine, did not detect a leak.</p>"""
        )
    if tls_results:
        howto_parts.append(
            """<p><strong>TLS benchmark:</strong> Latency numbers are CPU-only
  (no network). Byte counts are exact TLS record sizes. Configurations
  that exceed the TCP initial congestion window (14,480 bytes) require
  an extra network round trip.</p>"""
        )

    howto = ""
    if howto_parts:
        howto = "  <h2>How to read these results</h2>\n" + "\n".join(howto_parts)

    # -- Environment ---------------------------------------------------------
    env_rows = ""
    for k, v in env_dict.items():
        env_rows += f"<tr><td>{k}</td><td>{v}</td></tr>\n"

    # -- Assemble page -------------------------------------------------------
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{report_title}</title>
<style>{css}</style>
</head>
<body>
  <h1>{report_title}</h1>
  <div class="subtitle">{now}</div>

  <h2>Executive Summary</h2>
  <div class="summary"><p>{executive}</p></div>

  {timing_html}
  {tls_html}

  {howto}

  <details>
    <summary>Environment details</summary>
    <table class="env-table">
      {env_rows}
    </table>
  </details>

  <div class="footer">
    Generated by <a href="https://github.com/jmrwilliams/pqc-bench">pqc-bench</a>
    v{env.pqc_bench_version}
  </div>
</body>
</html>"""
